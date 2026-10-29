#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <DbgHelp.h>

#include "MemorySelection.h"
#include "../../src/Crash/MemoryInvestigation.h"

#include <cstdint>
#include <cwchar>
#include <limits>
#include <string>

namespace
{
	struct Handle
	{
		HANDLE value{ INVALID_HANDLE_VALUE };
		~Handle()
		{
			if (value && value != INVALID_HANDLE_VALUE)
				CloseHandle(value);
		}
	};

	struct MemorySummary
	{
		std::uint64_t privateBytes{};
		std::uint64_t mappedBytes{};
		std::uint64_t imageBytes{};
		std::uint64_t omittedBytes{};
	};

	struct CallbackContext
	{
		bool full;
		bool includeMapped;
		bool hasExceptionContext{};
		bool objectsCollected{};
		CONTEXT exceptionContext{};
		dumpwriter::MemorySelection memory;
	};

	bool omit_mapping(DWORD type, DWORD protect, bool includeMapped)
	{
		// Preserve writable and copy-on-write mappings: they may contain live game state.
		const auto access = protect & 0xFF;
		return !includeMapped && type == MEM_MAPPED &&
		       (access == PAGE_READONLY || access == PAGE_EXECUTE_READ);
	}

	BOOL CALLBACK dump_callback(void* context, PMINIDUMP_CALLBACK_INPUT input, PMINIDUMP_CALLBACK_OUTPUT output)
	{
		auto& capture = *static_cast<CallbackContext*>(context);
		try {
			switch (input->CallbackType) {
			case IncludeVmRegionCallback:
				output->Continue = TRUE;
				if (omit_mapping(output->VmRegion.Type, output->VmRegion.Protect, capture.includeMapped)) {
					output->VmRegion.RegionSize = 0;
				}
				return TRUE;
			case MemoryCallback:
				if (capture.full)
					return FALSE;
				if (capture.hasExceptionContext && !capture.objectsCollected) {
					capture.memory.add_objects(capture.exceptionContext);
					capture.objectsCollected = true;
				}
				return capture.memory.next(output) ? TRUE : FALSE;
			case ModuleCallback:
				if (!capture.full)
					capture.memory.add_module(input->Module.BaseOfImage, input->Module.SizeOfImage);
				return TRUE;
			case ThreadCallback:
			case ThreadExCallback:
				if (!capture.full && !capture.hasExceptionContext)
					capture.memory.add_objects(input->Thread.Context, 16 * 1024);
				return TRUE;
			case RemoveMemoryCallback:
				return FALSE;  // No additional memory ranges to supply/remove.
			case CancelCallback:
				output->CheckCancel = FALSE;
				output->Cancel = FALSE;
				return TRUE;
			case IoStartCallback:
			case VmStartCallback:
				output->Status = S_OK;  // Use DbgHelp's normal file I/O and memory access.
				return TRUE;
			case IsProcessSnapshotCallback:
				output->Status = S_OK;  // Live process, not a PSS snapshot handle.
				return TRUE;
			case ReadMemoryFailureCallback:
				output->Status = S_OK;  // Skip an unreadable block instead of losing the whole dump.
				return TRUE;
			default:
				return TRUE;
			}
		} catch (...) {
			// Optional enrichment must not throw through DbgHelp or invalidate the base dump.
			return input->CallbackType == MemoryCallback ? FALSE : TRUE;
		}
	}

	MemorySummary memory_summary(HANDLE process, bool includeMapped)
	{
		MemorySummary summary;
		std::uintptr_t address = 0;
		MEMORY_BASIC_INFORMATION region{};
		while (VirtualQueryEx(process, reinterpret_cast<void*>(address), &region, sizeof(region)) == sizeof(region)) {
			if (region.State == MEM_COMMIT) {
				if (region.Type == MEM_PRIVATE)
					summary.privateBytes += region.RegionSize;
				if (region.Type == MEM_MAPPED)
					summary.mappedBytes += region.RegionSize;
				if (region.Type == MEM_IMAGE)
					summary.imageBytes += region.RegionSize;
				if (omit_mapping(region.Type, region.Protect, includeMapped))
					summary.omittedBytes += region.RegionSize;
			}
			const auto next = reinterpret_cast<std::uintptr_t>(region.BaseAddress) + region.RegionSize;
			if (next <= address)
				break;
			address = next;
		}
		return summary;
	}

	std::string import_investigation(HANDLE process, std::uintptr_t address, dumpwriter::MemorySelection& memory)
	{
		if (!address) return {};
		Crash::Memory::Request request{};
		SIZE_T bytes{};
		const auto read = [&](std::uint64_t source, void* target, std::size_t size) {
			return ReadProcessMemory(process, reinterpret_cast<void*>(source), target, size, &bytes) && bytes == size;
		};
		if (!read(address, &request, sizeof(request)) || request.version != 1 || request.count > 16384 ||
			request.reportSize > Crash::Memory::Investigation::reportLimit) return "\nObject investigation: invalid request\n";
		std::vector<Crash::Memory::Range> ranges(request.count);
		std::string report(request.reportSize, '\0');
		if ((!ranges.empty() && !read(request.ranges, ranges.data(), ranges.size() * sizeof(ranges[0]))) ||
			(!report.empty() && !read(request.report, report.data(), report.size()))) return "\nObject investigation: request unreadable\n";
		std::size_t total = 0;
		for (const auto range : ranges) {
			if (!range.size || range.size > Crash::Memory::Investigation::byteLimit - total || range.address + range.size < range.address)
				return "\nObject investigation: invalid range budget\n";
			total += range.size;
		}
		for (const auto range : ranges) memory.add_evidence(range.address, range.size);
		return "\nOBJECT MEMORY INVESTIGATION:\n" + report;
	}

	DWORD write_dump(DWORD processId, DWORD threadId, std::uintptr_t exceptionAddress,
		bool full, bool includeMapped, const wchar_t* destination, std::uintptr_t investigation)
	{
		Handle process{ OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, FALSE, processId) };
		if (!process.value)
			return GetLastError();

		// Publish only complete dumps; a failed write must not replace a good dump.
		const std::wstring temporary = std::wstring(destination) + L"." + std::to_wstring(GetCurrentProcessId()) + L".partial";
		DWORD error = ERROR_SUCCESS;
		{
			Handle file{ CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr) };
			if (file.value == INVALID_HANDLE_VALUE)
				return GetLastError();

			MINIDUMP_EXCEPTION_INFORMATION exception{};
			exception.ThreadId = threadId;
			exception.ExceptionPointers = reinterpret_cast<EXCEPTION_POINTERS*>(exceptionAddress);
			exception.ClientPointers = TRUE;  // Exception pointers live in the game process.

			auto flags = MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules | MiniDumpWithFullMemoryInfo |
			             MiniDumpWithHandleData | MiniDumpWithProcessThreadData | MiniDumpWithModuleHeaders;
			if (full)
				flags |= MiniDumpWithFullMemory | MiniDumpIgnoreInaccessibleMemory;
			else
				flags |= MiniDumpWithCodeSegs;
			CallbackContext capture{ full, includeMapped, false, false, {}, dumpwriter::MemorySelection(process.value) };
			if (!full && exceptionAddress) {
				EXCEPTION_POINTERS pointers{};
				SIZE_T bytes{};
				if (ReadProcessMemory(process.value, reinterpret_cast<void*>(exceptionAddress), &pointers, sizeof(pointers), &bytes) &&
					ReadProcessMemory(process.value, pointers.ContextRecord, &capture.exceptionContext, sizeof(CONTEXT), &bytes))
					capture.hasExceptionContext = true;
			}
			MINIDUMP_CALLBACK_INFORMATION callback{ dump_callback, &capture };
			std::string evidence;
			try { evidence = import_investigation(process.value, investigation, capture.memory); }
			catch (...) { evidence = "\nObject investigation: import failed\n"; }

			const auto summary = memory_summary(process.value, includeMapped);
			// Keep size diagnostics inside the dump, without a second sidecar file.
			const auto comment = std::string("CrashLogger dump mode: ") + (full ? "full" : "mini") +
			                     "\nCommitted private bytes: " + std::to_string(summary.privateBytes) +
			                     "\nCommitted mapped bytes: " + std::to_string(summary.mappedBytes) +
			                     "\nCommitted image bytes: " + std::to_string(summary.imageBytes) +
			                     "\nRead-only mapped bytes excluded by full-mode policy: " + std::to_string(full ? summary.omittedBytes : 0) +
			                     "\nMini object memory budget bytes: " + std::to_string(dumpwriter::MemorySelection::objectBudget) +
			                     "\nMini module unwind/export memory budget bytes: " + std::to_string(dumpwriter::MemorySelection::metadataBudget) + "\n" + evidence;
			MINIDUMP_USER_STREAM stream{ CommentStreamA, static_cast<ULONG>(comment.size() + 1), const_cast<char*>(comment.c_str()) };
			MINIDUMP_USER_STREAM_INFORMATION streams{ 1, &stream };
			if (!MiniDumpWriteDump(process.value, processId, file.value, static_cast<MINIDUMP_TYPE>(flags),
					exceptionAddress ? &exception : nullptr, &streams, &callback)) {
				error = GetLastError();
				if (!error)
					error = ERROR_GEN_FAILURE;
			}
			if (!error && !FlushFileBuffers(file.value))
				error = GetLastError();
		}
		if (!error && !MoveFileExW(temporary.c_str(), destination, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
			error = GetLastError();
		}
		if (error)
			DeleteFileW(temporary.c_str());
		return error;
	}
}

int wmain(int argc, wchar_t** argv)
{
	if (argc != 7 && argc != 8)
		return ERROR_INVALID_PARAMETER;
	wchar_t* end{};
	const auto pid = std::wcstoull(argv[1], &end, 10);
	if (!pid || *end || pid > MAXDWORD)
		return ERROR_INVALID_PARAMETER;
	const auto tid = std::wcstoull(argv[2], &end, 10);
	if (!tid || *end || tid > MAXDWORD)
		return ERROR_INVALID_PARAMETER;
	const auto exception = std::wcstoull(argv[3], &end, 10);
	if (*end || exception > std::numeric_limits<std::uintptr_t>::max())
		return ERROR_INVALID_PARAMETER;
	const bool full = std::wcscmp(argv[4], L"full") == 0;
	if (!full && std::wcscmp(argv[4], L"mini") != 0)
		return ERROR_INVALID_PARAMETER;
	if (std::wcscmp(argv[5], L"0") != 0 && std::wcscmp(argv[5], L"1") != 0)
		return ERROR_INVALID_PARAMETER;
	const auto investigation = argc == 8 ? std::wcstoull(argv[7], &end, 10) : 0;
	if (argc == 8 && (*end || investigation > std::numeric_limits<std::uintptr_t>::max())) return ERROR_INVALID_PARAMETER;
	try {
		return static_cast<int>(write_dump(static_cast<DWORD>(pid), static_cast<DWORD>(tid), static_cast<std::uintptr_t>(exception),
			full, argv[5][0] == L'1', argv[6], static_cast<std::uintptr_t>(investigation)));
	} catch (...) {
		return ERROR_UNHANDLED_EXCEPTION;
	}
}
