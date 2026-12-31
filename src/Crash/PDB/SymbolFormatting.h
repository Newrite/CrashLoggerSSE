#pragma once

#include <Windows.h>

#include <DbgHelp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <string>
#include <string_view>

namespace Crash::PDB::detail
{
	inline std::string source_path(std::string_view source, bool verbose)
	{
		if (verbose)
			return std::string(source);
		std::string path(source);
		std::replace(path.begin(), path.end(), '\\', '/');
		auto lower = path;
		std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		if (lower.starts_with("src/") || lower.starts_with("source/") || lower.starts_with("include/"))
			return path;
		std::size_t root = std::string::npos;
		for (const auto marker : { "/src/", "/source/", "/include/" }) {
			const auto found = lower.rfind(marker);
			if (found != std::string::npos && (root == std::string::npos || found > root))
				root = found;
		}
		if (root != std::string::npos)
			return path.substr(root + 1);
		const auto last = path.find_last_of('/');
		if (last == std::string::npos)
			return path;
		const auto parent = last ? path.find_last_of('/', last - 1) : std::string::npos;
		if (parent != std::string::npos)
			return path.substr(parent + 1);
		return path.find(':') != std::string::npos ? path.substr(last + 1) : path;
	}

	inline std::wstring function_name(const std::wstring& symbol, bool verbose)
	{
		if (symbol.empty() || symbol.front() != L'?')
			return symbol;
		// PdbHandler serializes DbgHelp calls with its crash-aware timed lock.
		std::array<wchar_t, 0x2000> buffer{};
		DWORD flags = UNDNAME_NO_LEADING_UNDERSCORES | UNDNAME_NO_MS_KEYWORDS |
		              UNDNAME_NO_ALLOCATION_MODEL | UNDNAME_NO_ALLOCATION_LANGUAGE | UNDNAME_NO_THISTYPE |
		              UNDNAME_NO_ACCESS_SPECIFIERS | UNDNAME_NO_THROW_SIGNATURES | UNDNAME_NO_RETURN_UDT_MODEL | 0x8000;
		if (!verbose)
			flags |= UNDNAME_NO_FUNCTION_RETURNS | UNDNAME_NO_MEMBER_TYPE;
		// MSVC may append a C++ module annotation which DbgHelp does not understand.
		const auto module = symbol.find(L"::<!");
		const auto input = !verbose && module != std::wstring::npos ? symbol.substr(0, module) : symbol;
		const auto length = UnDecorateSymbolNameW(input.c_str(), buffer.data(), static_cast<DWORD>(buffer.size()), flags);
		if (!length || length >= buffer.size())
			return symbol;
		std::wstring result(buffer.data(), length);
		const auto first = result.find_first_not_of(L" \t\r\n");
		if (first == std::wstring::npos)
			return symbol;
		result = result.substr(first, result.find_last_not_of(L" \t\r\n") - first + 1);
		if (result == L"<unknown>" || result == L"UNKNOWN" || result.starts_with(L"??"))
			return symbol;
		if (result == input)
			return symbol;  // Failed undecoration must not duplicate the raw name.
		if (!verbose && module != std::wstring::npos)
			result += L" " + symbol.substr(module + 2);
		return verbose ? result + L" [" + symbol + L"]" : result;
	}
}
