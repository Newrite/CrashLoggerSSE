#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include "../../src/Crash/NativeCrashTest.h"
#include <cstdio>

static void* target;
static unsigned found;
static bool correctException;

static LONG inspect(EXCEPTION_POINTERS* exception)
{
	correctException = exception->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
		exception->ExceptionRecord->NumberParameters == 2 && exception->ExceptionRecord->ExceptionInformation[0] == 1 &&
		exception->ExceptionRecord->ExceptionInformation[1] == reinterpret_cast<ULONG_PTR>(target);
	CONTEXT context = *exception->ContextRecord;
	const std::uint64_t expected[]{ reinterpret_cast<std::uint64_t>(&Crash::Diagnostics::native_crash_leaf),
		reinterpret_cast<std::uint64_t>(&Crash::Diagnostics::native_crash_middle),
		reinterpret_cast<std::uint64_t>(&Crash::Diagnostics::native_crash_task) };
	for (unsigned frame = 0; frame < 32 && context.Rip; ++frame) {
		DWORD64 image{};
		const auto function = RtlLookupFunctionEntry(context.Rip, &image, nullptr);
		if (!function) break;
		for (unsigned i = 0; i < 3; ++i)
			if (image + function->BeginAddress == expected[i]) found |= 1u << i;
		void* handler{};
		DWORD64 establisher{};
		RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, context.Rip, function, &context, &handler, &establisher, nullptr);
	}
	return EXCEPTION_EXECUTE_HANDLER;
}

int main()
{
	target = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
	if (!target) return 1;
	__try {
		Crash::Diagnostics::native_crash_task(static_cast<volatile std::uint64_t*>(target));
	} __except (inspect(GetExceptionInformation())) {}
	VirtualFree(target, 0, MEM_RELEASE);
	if (!correctException || found != 7) {
		std::printf("FAIL native write AV / unwind: exception=%u frames=%u\n", correctException, found);
		return 1;
	}
	std::puts("PASS CPU write AV and RtlVirtualUnwind through all three native test frames");
	return 0;
}
