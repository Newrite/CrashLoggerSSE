#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <DbgHelp.h>

#include "MemorySelection.h"

#include <iostream>
#include <stdexcept>

static void check(bool condition, const char* message)
{
	if (!condition)
		throw std::runtime_error(message);
}

static std::size_t selected_bytes(dumpwriter::MemorySelection& selection)
{
	MINIDUMP_CALLBACK_OUTPUT output{};
	std::size_t bytes = 0;
	std::uintptr_t previousEnd = 0;
	while (selection.next(&output)) {
		check(output.MemoryBase >= previousEnd, "Selected ranges overlap");
		previousEnd = output.MemoryBase + output.MemorySize;
		bytes += output.MemorySize;
	}
	return bytes;
}

int main()
{
	auto* arena = static_cast<std::uintptr_t*>(VirtualAlloc(nullptr, 12 * 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
	auto* stack = static_cast<std::uintptr_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
	void* blocked = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
	void* largeImage = VirtualAlloc(nullptr, 32 * 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
	try {
		check(arena && stack && blocked && largeImage, "Fixture allocation failed");
		const auto base = reinterpret_cast<std::uintptr_t>(arena);
		// Many roots and second-level targets, enough to exceed the 2 MiB object budget.
		for (std::size_t i = 0; i < 256; ++i) {
			stack[i] = base + i * 512 + 128;
			for (std::size_t j = 0; j < 64; ++j) arena[i * 64 + j] = base + (256 + i * 64 + j) * 512 + 128;
		}
		arena[0] = stack[0];  // A cycle must not cause an unbounded walk.
		CONTEXT context{};
		context.Rcx = stack[0];
		context.Rsp = reinterpret_cast<std::uintptr_t>(stack);
		dumpwriter::MemorySelection objects(GetCurrentProcess());
		objects.add_objects(context);
		check(selected_bytes(objects) == dumpwriter::MemorySelection::objectBudget, "Object selection did not stop at its byte budget");

		dumpwriter::MemorySelection perThread(GetCurrentProcess());
		perThread.add_objects(context, 16 * 1024);
		check(selected_bytes(perThread) == 16 * 1024, "Manual thread allowance exceeded");

		context = {};
		context.Rcx = reinterpret_cast<std::uintptr_t>(blocked);
		dumpwriter::MemorySelection invalid(GetCurrentProcess());
		invalid.add_objects(context);
		invalid.add_module(reinterpret_cast<std::uintptr_t>(blocked), 4096);
		check(selected_bytes(invalid) == 0, "Inaccessible pointers should be skipped");

		// Repeated module callbacks must deduplicate metadata and honor the separate cap.
		dumpwriter::MemorySelection metadata(GetCurrentProcess());
		const auto module = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
		const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
		const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(module + dos->e_lfanew);
		metadata.add_module(module, nt->OptionalHeader.SizeOfImage);
		metadata.add_module(module, nt->OptionalHeader.SizeOfImage);
		const auto metadataSize = selected_bytes(metadata);
		check(metadataSize > 0 && metadataSize <= dumpwriter::MemorySelection::metadataBudget, "Module metadata missing or over budget");
		dumpwriter::MemorySelection once(GetCurrentProcess());
		once.add_module(module, nt->OptionalHeader.SizeOfImage);
		check(selected_bytes(once) == metadataSize, "Repeated module metadata was not deduplicated");

		// A valid-looking oversized export directory must stop at the metadata budget.
		const auto imageBase = reinterpret_cast<std::uintptr_t>(largeImage);
		auto* fakeDos = static_cast<IMAGE_DOS_HEADER*>(largeImage);
		fakeDos->e_magic = IMAGE_DOS_SIGNATURE;
		fakeDos->e_lfanew = 0x100;
		auto* fakeNt = reinterpret_cast<IMAGE_NT_HEADERS64*>(imageBase + 0x100);
		fakeNt->Signature = IMAGE_NT_SIGNATURE;
		fakeNt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
		fakeNt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
		fakeNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = { 4096, 32 * 1024 * 1024 - 4096 };
		dumpwriter::MemorySelection capped(GetCurrentProcess());
		capped.add_module(imageBase, 32 * 1024 * 1024);
		check(selected_bytes(capped) == dumpwriter::MemorySelection::metadataBudget, "Module metadata byte limit exceeded");
		std::cout << "PASS bounded two-level object graph, cycles, thread allowance, unreadable pointers and module metadata\n";
	} catch (const std::exception& error) {
		std::cerr << error.what() << '\n';
		return 1;
	}
	VirtualFree(arena, 0, MEM_RELEASE);
	VirtualFree(stack, 0, MEM_RELEASE);
	VirtualFree(blocked, 0, MEM_RELEASE);
	VirtualFree(largeImage, 0, MEM_RELEASE);
	return 0;
}
