#pragma once

#include <Windows.h>
#include <algorithm>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace Crash::Reports
{
	// Borrow the sink's handle while it is open. The writer may have a different view of Documents.
	inline std::expected<std::filesystem::path, DWORD> physical_path(HANDLE file)
	{
		std::wstring path(MAX_PATH, L'\0');
		for (;;) {
			const auto length = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
			if (!length)
				return std::unexpected(GetLastError());
			if (length < path.size()) {
				path.resize(length);
				// Keep ordinary DOS paths usable by shell consumers. Preserve extended paths when needed.
				if (length < MAX_PATH && path.starts_with(L"\\\\?\\") && path.size() > 6 && path[5] == L':')
					path.erase(0, 4);
				return std::filesystem::path(std::move(path));
			}
			path.resize(length);
		}
	}

	// Accept the original timestamp and the new timestamp-pidNNN form only.
	inline bool matches(std::wstring_view name, std::wstring_view prefix, std::wstring_view extension)
	{
		if (!name.starts_with(prefix) || !name.ends_with(extension) || name.size() < prefix.size() + extension.size())
			return false;

		name.remove_prefix(prefix.size());
		name.remove_suffix(extension.size());
		constexpr std::wstring_view timestamp = L"0000-00-00-00-00-00";
		if (name.size() < timestamp.size())
			return false;
		for (size_t i = 0; i < timestamp.size(); ++i) {
			const bool digit = name[i] >= L'0' && name[i] <= L'9';
			if (timestamp[i] == L'-' ? name[i] != L'-' : !digit)
				return false;
		}

		name.remove_prefix(timestamp.size());
		return name.empty() || (name.starts_with(L"-pid") && name.size() > 4 &&
			name.find_first_not_of(L"0123456789", 4) == std::wstring_view::npos);
	}

	inline std::error_code prune(const std::filesystem::path& current, int limit)
	{
		namespace fs = std::filesystem;
		if (limit <= 0)
			return {};

		const auto name = current.filename();
		const auto prefix = name.native().starts_with(L"crash-") ? L"crash-" :
		                    name.native().starts_with(L"freezedump-") ? L"freezedump-" : L"threaddump-";
		const auto extension = current.extension();
		if ((extension != L".log" && extension != L".dmp") || !matches(current.filename().native(), prefix, extension.native()))
			return std::make_error_code(std::errc::invalid_argument);

		struct Entry
		{
			fs::path path;
			fs::file_time_type time;
		};

		// Reserve a slot for the active report even when timestamps tie.
		const auto previousLimit = static_cast<size_t>(limit - 1);
		bool foundCurrent = false;
		std::vector<Entry> files;
		std::error_code error;
		fs::directory_iterator it(current.parent_path(), error);
		for (; !error && it != fs::directory_iterator{}; it.increment(error)) {
			const auto& path = it->path();
			if (!matches(path.filename().native(), prefix, extension.native()))
				continue;
			if (!fs::is_regular_file(it->symlink_status(error))) {
				if (error)
					return error;
				continue;
			}
			if (path == current) {
				foundCurrent = true;
				continue;
			}
			const auto time = it->last_write_time(error);
			if (error)
				return error;
			files.push_back({ path, time });
		}
		if (!error && !foundCurrent)
			return std::make_error_code(std::errc::no_such_file_or_directory);
		if (error || files.size() <= previousLimit)
			return error;

		std::sort(files.begin(), files.end(), [](const Entry& a, const Entry& b) {
			return a.time != b.time ? a.time > b.time : a.path > b.path;
		});

		std::error_code firstFailure;
		for (size_t i = previousLimit; i < files.size(); ++i) {
			auto& path = files[i].path;
			if (fs::remove(path, error) && extension == L".log") {
				path.replace_extension(L".dmp");
				if (fs::is_regular_file(fs::symlink_status(path, error)))
					fs::remove(path, error);
				else if (error == std::errc::no_such_file_or_directory)
					error.clear();
			}
			if (error && !firstFailure)
				firstFailure = error;
		}
		return firstFailure;
	}
}
