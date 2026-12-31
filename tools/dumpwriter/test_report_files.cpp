#include "Crash/ReportFiles.h"

#include <chrono>
#include <fstream>
#include <iostream>

namespace fs = std::filesystem;
using namespace Crash::Reports;

int wmain(int argc, wchar_t** argv)
{
	std::error_code ec;
	auto root = fs::temp_directory_path(ec);
	if (ec)
		return 1;
	root /= "CrashLogger-test-" + std::to_string(GetCurrentProcessId());
	if (!fs::create_directory(root, ec))
		return 1;

	// A test runner can supply a junction as TEMP and the expected physical parent as argv[1].
	const auto old = root / "crash-2026-01-01-00-00-00.dmp";
	const auto current = root / "crash-2026-01-02-00-00-00-pid1.dmp";
	const auto other = root / "crash-2026-01-02-00-00-00-pid2.dmp";
	const auto manual = root / "threaddump-2026-01-01-00-00-00.dmp";
	const auto freeze = root / "freezedump-2026-01-02-00-00-00-pid1.dmp";
	const auto staleFreeze = root / "freezedump-2026-01-01-00-00-00.dmp";
	const auto unrelated = root / "crash-archive.dmp";
	const auto partial = root / "crash-2026-01-01-00-00-00.dmp.9.partial";
	auto log = current;
	log.replace_extension(".log");
	auto previous = old;
	previous.replace_extension(".log");
	for (const auto& file : { old, current, other, manual, freeze, staleFreeze, unrelated, partial, log, previous }) {
		if (!(std::ofstream(file) << "fixture"))
			return 1;
	}

	const auto handle = CreateFileW(log.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
	if (handle == INVALID_HANDLE_VALUE)
		return 1;
	const auto resolved = physical_path(handle);
	CloseHandle(handle);
	if (!resolved || !fs::equivalent(*resolved, log, ec) || physical_path(INVALID_HANDLE_VALUE))
		return 2;

	if (argc == 2 && resolved->parent_path().parent_path() != fs::path(argv[1]))
		return 10;
	auto physicalDump = *resolved;
	physicalDump.replace_extension(".dmp");

	fs::last_write_time(old, fs::file_time_type::clock::now() - std::chrono::hours(1), ec);
	if (ec || prune(current, 0) || !fs::exists(old))
		return 3;
	if (prune(physicalDump, 2) || fs::exists(old) || !fs::exists(current) || !fs::exists(other))
		return 4;
	if (!fs::exists(manual) || !fs::exists(unrelated) || !fs::exists(partial) || !fs::exists(previous))
		return 5;

	if (!(std::ofstream(old) << "paired dump"))
		return 6;
	if (prune(log, 1) || fs::exists(previous) || fs::exists(old) || !fs::exists(current))
		return 7;
	if (!prune(old, 1) || !fs::exists(other))
		return 8;

	const auto locked = CreateFileW(other.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
	if (locked == INVALID_HANDLE_VALUE)
		return 11;
	const auto failure = prune(physicalDump, 1);
	CloseHandle(locked);
	if (!failure || !fs::exists(other) || !fs::exists(current))
		return 12;
	if (prune(physicalDump, 1) || fs::exists(other) || !fs::exists(current))
		return 13;

	if (prune(freeze, 1) || fs::exists(staleFreeze) || !fs::exists(freeze) || !fs::exists(manual) || !fs::exists(current))
		return 14;
	fs::remove_all(root, ec);
	if (ec)
		return 9;
	std::cout << "PASS physical log path, invalid handle, PID separation, retention, locked files and paired cleanup\n";
}
