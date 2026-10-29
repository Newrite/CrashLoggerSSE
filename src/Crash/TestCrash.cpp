#include "Settings.h"
#include "Crash/NativeCrashTest.h"

namespace Crash::Diagnostics
{
	// Real, non-inlined plugin frames exercise source lines, arguments and a long
	// template return type in both compact and verbose PDB output.
	__declspec(noinline) std::vector<std::uint32_t> capture_test_frame(std::uint32_t sequence, const char* label)
	{
		const ULONG_PTR arguments[]{ sequence, reinterpret_cast<ULONG_PTR>(label) };
		RaiseException(0xE0424242, EXCEPTION_NONCONTINUABLE, 2, arguments);
		return { sequence };
	}

	__declspec(noinline) std::uint32_t request_test_crash(std::uint32_t sequence)
	{
		const auto frames = capture_test_frame(sequence, "CrashLogger PDB test");
		return static_cast<std::uint32_t>(frames.size());
	}
}

extern "C" DLLEXPORT DWORD WINAPI CrashLoggerTestCrash(void*)
{
	if (!Settings::GetSingleton()->GetDebug().enableTestCrash)
		return ERROR_ACCESS_DENIED;
	logger::warn("Intentional CrashLogger PDB test requested (exception 0xE0424242)");
	return Crash::Diagnostics::request_test_crash(1);
}

extern "C" DLLEXPORT DWORD WINAPI CrashLoggerTestNativeCrash(void*)
{
	if (!Settings::GetSingleton()->GetDebug().enableTestCrash)
		return ERROR_ACCESS_DENIED;
	const auto tasks = SKSE::GetTaskInterface();
	if (!tasks)
		return ERROR_NOT_READY;
	auto* target = static_cast<volatile std::uint64_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS));
	if (!target)
		return GetLastError();
	try {
		logger::warn("Intentional native write AV queued on the game task thread (PAGE_NOACCESS)");
		tasks->AddTask([target]() { Crash::Diagnostics::native_crash_task(target); });
	} catch (...) {
		VirtualFree(const_cast<std::uint64_t*>(target), 0, MEM_RELEASE);
		return ERROR_UNHANDLED_EXCEPTION;
	}
	return ERROR_SUCCESS;
}
