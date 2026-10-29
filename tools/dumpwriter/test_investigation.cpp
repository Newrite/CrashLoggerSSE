#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../../src/Crash/MemoryInvestigation.h"
#include <iostream>
#include <memory>
#include <stdexcept>

// Native MSVC RTTI/COL and image vtables, with the runtime layouts used by the collector.
namespace RE
{
	class ExtraWorn { public: virtual ~ExtraWorn() = default; virtual int GetType() { throw std::runtime_error("must not call"); } virtual bool IsNotEqual() { return false; } ExtraWorn* next{}; };
	class ExtraContainerChanges { public: virtual ~ExtraContainerChanges() = default; virtual int GetType() { throw std::runtime_error("must not call"); } virtual bool IsNotEqual() { return false; } void* next{}; void* changes{}; };
	class PlayerCharacter
	{
	public:
		virtual ~PlayerCharacter() = default;
		std::array<std::byte, 0x68> padding{};
		std::array<std::uintptr_t, 4> list{};
	};
}

static void check(bool condition, const char* message)
{
	if (!condition) throw std::runtime_error(message);
}

int main()
{
	void* arena = VirtualAlloc(nullptr, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
	void* blocked = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
	try {
		check(arena && blocked, "fixture allocation failed");
		const auto base = reinterpret_cast<std::uintptr_t>(arena);
		auto* owner = new (arena) RE::PlayerCharacter;
		auto* worn = new (reinterpret_cast<void*>(base + 4096)) RE::ExtraWorn;
		auto* bits = reinterpret_cast<unsigned char*>(base + 8192);
		CONTEXT context{};
		context.Rsi = base;
		context.Rax = 2;
		context.Rdx = reinterpret_cast<std::uintptr_t>(blocked);
		for (const bool shifted : { false, true }) {
			owner->list = {};
			owner->list[shifted ? 1 : 0] = reinterpret_cast<std::uintptr_t>(worn);
			owner->list[shifted ? 2 : 1] = reinterpret_cast<std::uintptr_t>(bits);
			bits[0x16 / 8] = 1u << (0x16 % 8);
			worn->next = nullptr;
			Crash::Memory::Investigation valid(GetCurrentProcess(), shifted);
			valid.collect(context, 3);
			check(valid.report().find("TESObjectREFR::extraList") != std::string::npos, "reference owner not recognized");
			check(valid.report().find("known checked types=1") != std::string::npos, "ExtraWorn node not recognized");
			check(valid.report().find("SUSPECT") == std::string::npos, "valid list falsely flagged");
			check(valid.report().find("RAX=0x2") != std::string::npos && valid.report().find("unreadable") != std::string::npos, "bad roots omitted");
			bool capturedPresence = false;
			for (const auto range : valid.ranges())
				capturedPresence |= range.address == reinterpret_cast<std::uintptr_t>(bits) && range.size >= 24;
			check(capturedPresence, "presence bytes not selected");
			const auto overview = valid.log_report(+[](const std::string& raw) {
				return raw == ".?AVPlayerCharacter@RE@@" ? std::string("RE::PlayerCharacter") : std::string("RE::ExtraWorn");
			});
			check(overview.find("RE::PlayerCharacter x1") != std::string::npos, "overview type formatter not applied");
			check(overview.find(".?AV") == std::string::npos && overview.find("protect=") == std::string::npos &&
				overview.find("words:") == std::string::npos, "raw diagnostic noise leaked into overview");
			check(overview.find("Findings:") != std::string::npos && overview.find("Limits reached: none") != std::string::npos,
				"overview status missing");
			check(valid.report().find("RTTI=.?AV") != std::string::npos, "overview removed raw dump report");

			// A genuine image vtable/COL can survive while a dispatch slot is overwritten.
			// Verify that RTTI success does not hide a non-executable GetType target.
			auto* table = *reinterpret_cast<std::uintptr_t**>(worn);
			const auto originalTarget = table[1];
			DWORD protection{}, ignored{};
			check(VirtualProtect(table + 1, sizeof(std::uintptr_t), PAGE_READWRITE, &protection) != FALSE, "vtable fixture protection failed");
			table[1] = 2;
			VirtualProtect(table + 1, sizeof(std::uintptr_t), protection, &ignored);
			Crash::Memory::Investigation badDispatch(GetCurrentProcess(), shifted);
			badDispatch.collect(context, 3);
			VirtualProtect(table + 1, sizeof(std::uintptr_t), PAGE_READWRITE, &ignored);
			table[1] = originalTarget;
			VirtualProtect(table + 1, sizeof(std::uintptr_t), protection, &ignored);
			check(badDispatch.report().find("SUSPECT non-executable") != std::string::npos, "corrupt dispatch slot hidden by valid RTTI");

			bits[0x16 / 8] = 0;
			worn->next = worn;
			Crash::Memory::Investigation corrupt(GetCurrentProcess(), shifted);
			corrupt.collect(context, 3);
			check(corrupt.report().find("next-pointer cycle") != std::string::npos, "cycle not detected");
			check(corrupt.report().find("missing from presence") != std::string::npos, "bitfield mismatch not detected");
			check(corrupt.log_report().find("next-pointer cycle") != std::string::npos &&
				corrupt.log_report().find("missing from presence") != std::string::npos &&
				corrupt.log_report().find("node[") != std::string::npos, "overview lost findings or their object location");

			owner->list[shifted ? 2 : 1] = 2;
			Crash::Memory::Investigation badPresence(GetCurrentProcess(), shifted);
			badPresence.collect(context, 3);
			check(badPresence.report().find("presence pointer unreadable") != std::string::npos, "corrupt presence not diagnosed");
			check(badPresence.log_report().find("presence=0x2") != std::string::npos, "overview lost bad presence address");

			owner->list[shifted ? 2 : 1] = reinterpret_cast<std::uintptr_t>(bits);
			*reinterpret_cast<std::uintptr_t*>(worn) = 2; // stale/overwritten vtable, no virtual call allowed
			Crash::Memory::Investigation badTable(GetCurrentProcess(), shifted);
			badTable.collect(context, 3);
			check(badTable.report().find("no recognized Extra* RTTI") != std::string::npos, "bad vtable not reported");
			worn = new (worn) RE::ExtraWorn;
		}
		// A non-polymorphic inventory list is found from its head's RTTI, not a fake vtable.
		auto* list = reinterpret_cast<std::uintptr_t*>(base + 12288);
		list[0] = reinterpret_cast<std::uintptr_t>(worn);
		list[1] = reinterpret_cast<std::uintptr_t>(bits);
		context = {};
		context.Rcx = reinterpret_cast<std::uintptr_t>(list);
		Crash::Memory::Investigation inferred(GetCurrentProcess(), false);
		inferred.collect(context, 0);
		check(inferred.report().find("inferred from head RTTI") != std::string::npos, "inventory list not inferred");

		// Actual owner -> ExtraContainerChanges -> InventoryChanges -> entryList ->
		// InventoryEntryData -> extraLists -> a list whose head cannot identify it.
		auto* container = new (reinterpret_cast<void*>(base + 16384)) RE::ExtraContainerChanges;
		auto* changes = reinterpret_cast<std::uintptr_t*>(base + 20480);
		auto* entryLink = reinterpret_cast<std::uintptr_t*>(base + 24576);
		auto* entry = reinterpret_cast<std::uintptr_t*>(base + 28672);
		auto* extraLink = reinterpret_cast<std::uintptr_t*>(base + 32768);
		auto* corruptList = reinterpret_cast<std::uintptr_t*>(base + 36864);
		auto* ownerBits = reinterpret_cast<unsigned char*>(base + 45056);
		ownerBits[0x15 / 8] = 1u << (0x15 % 8);
		owner->list = { reinterpret_cast<std::uintptr_t>(container), reinterpret_cast<std::uintptr_t>(ownerBits), 0, 0 };
		container->changes = changes;
		changes[0] = reinterpret_cast<std::uintptr_t>(entryLink);
		entryLink[0] = reinterpret_cast<std::uintptr_t>(entry);
		entry[1] = reinterpret_cast<std::uintptr_t>(extraLink);
		extraLink[0] = reinterpret_cast<std::uintptr_t>(corruptList);
		corruptList[0] = reinterpret_cast<std::uintptr_t>(blocked);
		corruptList[1] = 2;
		context = {};
		context.Rsi = base;
		Crash::Memory::Investigation inventory(GetCurrentProcess(), false);
		inventory.collect(context, 3);
		check(inventory.report().find("-> extraLists[0]") != std::string::npos, "inventory owner chain missing");
		check(inventory.report().find("presence pointer unreadable") != std::string::npos, "corrupt inventory list lost");
		check(inventory.report().find("unreadable node") != std::string::npos, "unreadable inventory node lost");
		check(inventory.log_report().find("node memory is unreadable") != std::string::npos &&
			inventory.log_report().find("-> extraLists[0]") != std::string::npos, "overview lost inventory findings");
		check(inferred.report().size() <= Crash::Memory::Investigation::reportLimit, "report limit exceeded");
		std::size_t bytes = 0;
		for (const auto range : inferred.ranges()) bytes += range.size;
		check(bytes <= Crash::Memory::Investigation::byteLimit, "range byte limit exceeded");

		// Dense cyclic pointer-looking data must stop at the queue/byte limits.
		auto* graph = static_cast<std::uintptr_t*>(arena);
		for (unsigned i = 0; i < 8192; ++i) graph[i] = base + ((i + 1) % 8192) * 8;
		context = {};
		context.Rcx = base;
		Crash::Memory::Investigation stress(GetCurrentProcess(), false);
		stress.collect(context, 0);
		check(stress.report().find("candidate limit=yes") != std::string::npos, "dense graph did not exercise candidate cap");
		check(stress.log_report().find("pointer queue") != std::string::npos && stress.log_report().find("collection is incomplete") != std::string::npos,
			"overview omitted collection limit");
		check(stress.report().size() <= Crash::Memory::Investigation::reportLimit, "stress report limit exceeded");
		bytes = 0;
		for (const auto range : stress.ranges()) bytes += range.size;
		check(bytes <= Crash::Memory::Investigation::byteLimit && stress.ranges().size() <= 16384, "stress range limits exceeded");
		std::cout << "PASS native RTTI, SE/AE ExtraData layouts, valid list, cycles, bitfield mismatch, corrupt presence/vtable, inventory owner chain and evidence selection\n";
	} catch (const std::exception& error) {
		std::cerr << error.what() << '\n';
		return 1;
	}
	VirtualFree(arena, 0, MEM_RELEASE);
	VirtualFree(blocked, 0, MEM_RELEASE);
	return 0;
}
