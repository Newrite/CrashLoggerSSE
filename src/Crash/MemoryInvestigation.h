#pragma once

// Read-only crash evidence collection. No game methods, heap locks or allocator hooks.
// The same addresses/report are passed to the external writer while this storage is alive.
#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Crash::Memory
{
	struct Range { std::uint64_t address; std::uint32_t size; std::uint32_t reserved{}; };
	struct Request
	{
		std::uint32_t version{ 1 }, count{};
		std::uint64_t ranges{}, report{};
		std::uint32_t reportSize{}, reserved{};
	};
	static_assert(sizeof(Request) == 32 && sizeof(Range) == 16);

	class Investigation
	{
	public:
		static constexpr std::size_t byteLimit = 8 * 1024 * 1024;
		static constexpr std::size_t candidateLimit = 4096;
		static constexpr std::size_t reportLimit = 64 * 1024;
		explicit Investigation(HANDLE process, bool shiftedExtraList) : _process(process), _shift(shiftedExtraList ? 8 : 0) {}

		static std::string hex(std::uint64_t value)
		{
			char text[24]{};
			std::snprintf(text, sizeof(text), "0x%llX", static_cast<unsigned long long>(value));
			return text;
		}

		template <class T> bool read(std::uintptr_t address, T& value) const
		{
			SIZE_T bytes{};
			return ReadProcessMemory(_process, reinterpret_cast<void*>(address), &value, sizeof(value), &bytes) && bytes == sizeof(value);
		}

		void collect(const CONTEXT& context, std::uintptr_t faultAddress)
		{
			_deadline = GetTickCount64() + 1500;
			_faultAddress = faultAddress;
			_faultMemory = brief_memory(faultAddress);
			line("Snapshot checks are heuristic; readable memory/valid RTTI do not prove a live allocation. No allocation/free history.");
			line("ExtraDataList layout: " + std::string(_shift ? "AE 1.6.629+" : "SE / older AE / VR"));
			line(faultAddress ? "Fault address " + hex(faultAddress) + ": " + describe(faultAddress) : "No access-violation address supplied");
			capture(faultAddress, 256);
			const std::array<const char*, 15> names{ "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15" };
			const std::array<std::uintptr_t, 15> values{ context.Rax, context.Rbx, context.Rcx, context.Rdx, context.Rsi, context.Rdi, context.Rbp, context.R8, context.R9, context.R10, context.R11, context.R12, context.R13, context.R14, context.R15 };
			for (std::size_t i = 0; i < values.size(); ++i) _queue.push_back({ values[i], names[i], 0 });
			MEMORY_BASIC_INFORMATION stackRegion{};
			VirtualQueryEx(_process, reinterpret_cast<void*>(context.Rsp), &stackRegion, sizeof(stackRegion));
			_stackAllocation = reinterpret_cast<std::uintptr_t>(stackRegion.AllocationBase);
			std::array<std::uintptr_t, 256> stack{};
			SIZE_T bytes{};
			ReadProcessMemory(_process, reinterpret_cast<void*>(context.Rsp), stack.data(), sizeof(stack), &bytes);
			for (std::size_t i = 0; i < bytes / sizeof(std::uintptr_t); ++i)
				if (stack[i] >= 0x10000) _queue.push_back({ stack[i], "RSP+" + hex(i * 8), 0 });
			for (std::size_t i = 0; i < _queue.size() && !expired() && _bytes < byteLimit; ++i) {
				const auto candidate = _queue[i]; // queue may grow during inspection
				if (!_visited.insert(candidate.address).second) continue;
				inspect(candidate);
			}
			// Summary has reserved space even if detailed output was truncated.
			_timeLimitReached = expired();
			_report += "Summary: candidates=" + std::to_string(_visited.size()) + "/" + std::to_string(candidateLimit) +
				", selected bytes=" + std::to_string(_bytes) + "/" + std::to_string(byteLimit) +
				", unreadable=" + std::to_string(_unreadable) + ", ExtraData lists=" + std::to_string(_lists.size()) +
				", time limit=" + (expired() ? "yes" : "no") + ", candidate limit=" + (_queue.size() >= candidateLimit ? "yes" : "no") +
				", byte limit=" + (_bytes >= byteLimit ? "yes" : "no") + ", list limit=" + (_lists.size() >= 64 ? "yes" : "no") +
				", inventory limit=" + (_inventories.size() >= 4 ? "yes" : "no") +
				", range limit=" + (_ranges.size() >= 16384 ? "yes" : "no") + ", report truncated=" + (_truncated ? "yes" : "no") + "\n";
		}

		const std::string& report() const { return _report; }

		// The text log presents the overview; the dump retains the full diagnostic report.
		std::string log_report(std::string (*formatType)(const std::string&) = nullptr) const
		{
			std::string result = "  Checked: " + std::to_string(_visited.size()) + " pointer candidates, " +
				std::to_string(_recognizedObjects) + " recognized objects, " + std::to_string(_lists.size()) + " ExtraData lists\n";
			result += "  Extra memory selected: " + std::to_string((_bytes + 1023) / 1024) + " KiB / 8192 KiB\n";
			if (_faultAddress) result += "  Fault memory: " + hex(_faultAddress) + " | " + _faultMemory + "\n";
			result += "\n  Findings:\n";
			if (_findings.empty()) result += "    No suspicious structural checks triggered. This does not prove memory is intact.\n";
			for (const auto& finding : _findings) result += "    " + finding + "\n";
			if (_findingCount > _findings.size()) result += "    ... " + std::to_string(_findingCount - _findings.size()) + " more findings in the detailed dump report\n";
			if (_lists.empty()) result += "    No ExtraDataList found; ExtraData consistency was not checked.\n";
			else result += "    ExtraData nodes visited: " + std::to_string(_checkedNodes) + "; nodes checked against presence bits: " + std::to_string(_knownNodes) + "\n";
			if (!_objectTypes.empty()) {
				result += "\n  Recognized object types (first location shown):\n";
				for (const auto& type : _objectTypes) {
					auto name = formatType ? formatType(type.name) : type.name;
					if (name.size() > 120) name = name.substr(0, 117) + "...";
					result += "    " + name + " x" + std::to_string(type.count) + " | " + type.firstPath + " = " + hex(type.firstAddress) + "\n";
				}
			}
			std::string limits;
			const auto limit = [&](bool reached, const char* name) { if (reached) { if (!limits.empty()) limits += ", "; limits += name; } };
			limit(_timeLimitReached, "collection time");
			limit(_queue.size() >= candidateLimit, "pointer queue");
			limit(_bytes >= byteLimit, "memory budget");
			limit(_lists.size() >= 64, "ExtraData lists");
			limit(_inventories.size() >= 4, "inventories");
			limit(_ranges.size() >= 16384, "memory ranges");
			limit(_truncated, "detailed report size");
			result += "\n  Limits reached: " + (limits.empty() ? std::string("none") : limits + "; collection is incomplete") + "\n";
			result += "  Unreadable candidates skipped: " + std::to_string(_unreadable) + " (includes scalars and stale stack values)\n";
			result += "  Snapshot checks cannot prove use-after-free; concurrent changes can cause inconsistencies.\n";
			result += "  Raw words, memory regions, RTTI and vtable details are retained in the dump when enabled.\n";
			return result;
		}
		const std::vector<Range>& ranges() const { return _ranges; }
		Request request() const
		{
			return { 1, static_cast<std::uint32_t>(_ranges.size()), reinterpret_cast<std::uint64_t>(_ranges.data()),
				reinterpret_cast<std::uint64_t>(_report.data()), static_cast<std::uint32_t>(_report.size()), 0 };
		}

	private:
		struct Candidate { std::uintptr_t address; std::string path; unsigned depth; };
		struct ObjectType { std::string name, firstPath; std::uintptr_t firstAddress; std::size_t count; };
		struct Scope
		{
			std::string& current;
			std::string previous;
			Scope(std::string& slot, std::string value) : current(slot), previous(std::exchange(slot, std::move(value))) {}
			~Scope() { current = std::move(previous); }
		};
		bool expired() const { return GetTickCount64() >= _deadline; }
		void line(const std::string& value)
		{
			if (value.find("SUSPECT") != std::string::npos || value.find("Incomplete:") != std::string::npos ||
				value.find("traversal incomplete") != std::string::npos || value.find("unreadable header") != std::string::npos ||
				value.find("unreadable InventoryChanges") != std::string::npos) {
				++_findingCount;
				if (_findings.size() < 24) {
					auto message = value.substr(value.find_first_not_of(" \t"));
					if (value.find("SUSPECT non-executable") != std::string::npos || value.find("SUSPECT unreadable vtable") != std::string::npos)
						message = "SUSPECT: ExtraData vtable has a non-executable or unreadable entry";
					else if (value.find("SUSPECT: unreadable node:") != std::string::npos)
						message = "SUSPECT: node memory is unreadable";
					_findings.push_back(_context.empty() || message.starts_with(_context) ? message : _context + "\n      " + message);
				}
			}
			if (_report.size() + value.size() + 1 < reportLimit - 1024) _report += value + '\n';
			else _truncated = true;
		}
		std::string brief_memory(std::uintptr_t address) const
		{
			MEMORY_BASIC_INFORMATION region{};
			if (VirtualQueryEx(_process, reinterpret_cast<void*>(address), &region, sizeof(region)) != sizeof(region)) return "memory query failed";
			if (region.State == MEM_FREE) return "unmapped";
			if (region.State == MEM_RESERVE) return "reserved, not committed";
			const char* protection = "unknown protection";
			switch (region.Protect & 0xFF) {
			case PAGE_NOACCESS: protection = "no access"; break;
			case PAGE_READONLY: protection = "read-only"; break;
			case PAGE_READWRITE: protection = "read/write"; break;
			case PAGE_WRITECOPY: protection = "copy-on-write"; break;
			case PAGE_EXECUTE: protection = "execute-only"; break;
			case PAGE_EXECUTE_READ: protection = "read/execute"; break;
			case PAGE_EXECUTE_READWRITE: protection = "read/write/execute"; break;
			case PAGE_EXECUTE_WRITECOPY: protection = "execute/copy-on-write"; break;
			}
			const char* type = region.Type == MEM_PRIVATE ? "private memory" : region.Type == MEM_IMAGE ? "module image" : region.Type == MEM_MAPPED ? "file mapping" : "memory";
			return std::string(type) + ", " + protection + ((region.Protect & PAGE_GUARD) ? ", guard page" : "");
		}
		static bool readable(const MEMORY_BASIC_INFORMATION& region)
		{
			const auto access = region.Protect & 0xFF;
			return region.State == MEM_COMMIT && !(region.Protect & PAGE_GUARD) &&
				(access == PAGE_READONLY || access == PAGE_READWRITE || access == PAGE_WRITECOPY ||
				 access == PAGE_EXECUTE_READ || access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY);
		}
		std::string describe(std::uintptr_t address) const
		{
			MEMORY_BASIC_INFORMATION region{};
			if (VirtualQueryEx(_process, reinterpret_cast<void*>(address), &region, sizeof(region)) != sizeof(region)) return "query failed";
			const char* state = region.State == MEM_FREE ? "FREE" : region.State == MEM_RESERVE ? "RESERVED" : "COMMITTED";
			const char* type = region.Type == MEM_PRIVATE ? "private" : region.Type == MEM_IMAGE ? "image" : region.Type == MEM_MAPPED ? "mapped" : "none";
			return std::string(state) + " " + type + " protect=" + hex(region.Protect) + " allocation=" + hex(reinterpret_cast<std::uintptr_t>(region.AllocationBase)) +
				" region=" + hex(reinterpret_cast<std::uintptr_t>(region.BaseAddress)) + " size=" + hex(region.RegionSize) +
				(readable(region) ? " readable" : " unreadable");
		}
		void capture(std::uintptr_t address, std::size_t requested)
		{
			if (address < 0x10000 || _bytes >= byteLimit || _ranges.size() >= 16384 || expired()) return;
			MEMORY_BASIC_INFORMATION region{};
			if (VirtualQueryEx(_process, reinterpret_cast<void*>(address), &region, sizeof(region)) != sizeof(region) || !readable(region)) return;
			const auto end = reinterpret_cast<std::uintptr_t>(region.BaseAddress) + region.RegionSize;
			const auto size = std::min({ requested, end - address, byteLimit - _bytes });
			if (!size || !_captured.insert(address).second) return;
			_ranges.push_back({ address, static_cast<std::uint32_t>(size), 0 });
			_bytes += size;
		}
		std::string type_name(std::uintptr_t object)
		{
			std::uintptr_t vtable{};
			if (!read(object, vtable) || vtable < 0x10000) return {};
			if (const auto it = _types.find(vtable); it != _types.end()) return it->second;
			MEMORY_BASIC_INFORMATION tableRegion{}, colRegion{};
			std::uintptr_t col{};
			std::string name;
			if (VirtualQueryEx(_process, reinterpret_cast<void*>(vtable), &tableRegion, sizeof(tableRegion)) == sizeof(tableRegion) &&
				tableRegion.Type == MEM_IMAGE && readable(tableRegion) && read(vtable - 8, col) &&
				VirtualQueryEx(_process, reinterpret_cast<void*>(col), &colRegion, sizeof(colRegion)) == sizeof(colRegion) &&
				colRegion.AllocationBase == tableRegion.AllocationBase && readable(colRegion)) {
				std::array<std::uint32_t, 6> locator{};
				const auto base = reinterpret_cast<std::uintptr_t>(tableRegion.AllocationBase);
				if (read(col, locator) && locator[0] == 1 && base + locator[5] == col) {
					capture(vtable - 8, 512); capture(col, 32);
					const auto descriptor = base + locator[3];
					MEMORY_BASIC_INFORMATION descRegion{};
					std::array<char, 128> raw{};
					if (VirtualQueryEx(_process, reinterpret_cast<void*>(descriptor), &descRegion, sizeof(descRegion)) == sizeof(descRegion) &&
						descRegion.AllocationBase == tableRegion.AllocationBase && read(descriptor + 16, raw)) {
						const auto end = std::find(raw.begin(), raw.end(), '\0');
						if (end != raw.end() && std::all_of(raw.begin(), end, [](unsigned char ch) { return ch >= 32 && ch < 127; })) {
							name.assign(raw.begin(), end);
							capture(vtable - 8, 512); capture(col, 32); capture(descriptor, 256);
						}
					}
				}
			}
			_types.emplace(vtable, name);
			return name;
		}
		static int extra_type(const std::string& name)
		{
			// Exact native RTTI names only. Never guess unknown node types or call GetType().
			constexpr std::pair<const char*, int> types[]{ {"ExtraContainerChanges", 0x15}, {"ExtraWorn", 0x16}, {"ExtraWornLeft", 0x17},
				{"ExtraOwnership", 0x21}, {"ExtraRank", 0x23}, {"ExtraCount", 0x24}, {"ExtraHealth", 0x25}, {"ExtraCharge", 0x28},
				{"ExtraTextDisplayData", 0x99}, {"ExtraSoul", 0x9C}, {"ExtraUniqueID", 0x9F} };
			for (const auto& [type, id] : types)
				if (name == std::string(".?AV") + type + "@RE@@" || name == std::string(".?AV") + type + "@@") return id;
			return -1;
		}
		static bool extra_name(const std::string& name) { return name.starts_with(".?AVExtra"); }
		std::string vtable_info(std::uintptr_t object, bool expectedExtraNode = false)
		{
			std::uintptr_t table{};
			if (!read(object, table)) return "object header unreadable";
			std::string result = "first word / vtable candidate=" + hex(table) + " " + describe(table);
			std::array<std::uintptr_t, 3> functions{};
			if (read(table, functions)) {
				capture(table - 8, 512);
				for (const auto function : functions) {
					MEMORY_BASIC_INFORMATION region{};
					VirtualQueryEx(_process, reinterpret_cast<void*>(function), &region, sizeof(region));
					const auto access = region.Protect & 0xFF;
					const bool executable = region.State == MEM_COMMIT && !(region.Protect & PAGE_GUARD) &&
						(access == PAGE_EXECUTE || access == PAGE_EXECUTE_READ || access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY);
					result += " entry=" + hex(function) + (executable ? " executable" : expectedExtraNode ? " SUSPECT non-executable" : " non-executable");
					if (executable) capture(function, 128);
				}
			} else if (expectedExtraNode) result += " SUSPECT unreadable vtable entries";
			return result;
		}
		void extra_list(std::uintptr_t address, const std::string& path, bool inferred)
		{
			if (_lists.size() >= 64 || !_lists.insert(address).second || expired()) return;
			Scope scope(_context, path + " | ExtraDataList " + hex(address));
			capture(address, 32);
			std::array<std::uintptr_t, 2> list{};
			if (!read(address + _shift, list)) { line(path + " ExtraDataList: unreadable header"); return; }
			_context += " | head=" + hex(list[0]) + ", presence=" + hex(list[1]);
			line(path + " " + hex(address) + (inferred ? " ExtraDataList candidate (inferred from head RTTI)" : " ExtraDataList (typed owner)"));
			line("  data=" + hex(list[0]) + " presence=" + hex(list[1]) + " " + describe(list[1]));
			std::array<unsigned char, 24> presence{};
			const bool hasPresence = list[1] && read(list[1], presence);
			if (list[1]) capture(list[1], 24);
			if (list[1] && !hasPresence) line("  SUSPECT: presence pointer unreadable");
			if (list[0] && !list[1]) line("  SUSPECT: nonempty list without presence bitfield (snapshot may race mutation)");
			std::unordered_set<std::uintptr_t> nodes;
			std::unordered_set<int> knownTypes;
			bool allKnown = true;
			auto node = list[0];
			for (unsigned i = 0; node && i < 128 && !expired(); ++i) {
				_context = path + " | node[" + std::to_string(i) + "] " + hex(node);
				if (!nodes.insert(node).second) { line("  SUSPECT: next-pointer cycle at " + hex(node)); return; }
				++_checkedNodes;
				capture(node, 256);
				std::array<std::uintptr_t, 2> header{};
				const auto name = type_name(node);
				line("  node[" + std::to_string(i) + "]=" + hex(node) + " RTTI=" + (name.empty() ? "unrecognized" : name));
				if (!read(node, header)) { line("  SUSPECT: unreadable node: " + describe(node)); return; }
				if (!extra_name(name)) line("  SUSPECT: node has no recognized Extra* RTTI");
				line("  " + vtable_info(node, true));
				const int id = extra_type(name);
				if (id >= 0) {
					++_knownNodes;
					knownTypes.insert(id);
					if (hasPresence && !(presence[id / 8] & (1u << (id % 8))))
						line("  SUSPECT: known node type " + hex(id) + " missing from presence bitfield (possible concurrent mutation)");
				} else allKnown = false;
				if (id == 0x15) {
					std::uintptr_t changes{};
					if (read(node + 0x10, changes) && changes) inventory(changes, path + " -> ExtraContainerChanges");
				}
				node = header[1];
			}
			_context = path + " | ExtraDataList " + hex(address);
			if (node) line("  Incomplete: node/time limit reached");
			if (!node && allKnown && hasPresence) {
				for (unsigned id = 0; id < presence.size() * 8; ++id)
					if ((presence[id / 8] & (1u << (id % 8))) && !knownTypes.contains(id))
						line("  SUSPECT: presence bit " + hex(id) + " has no node in fully recognized list (possible concurrent mutation)");
			}
			line("  Traversed nodes=" + std::to_string(nodes.size()) + "; known checked types=" + std::to_string(knownTypes.size()) + "; unknown types are not validated against bits");
		}
		void inventory(std::uintptr_t address, const std::string& path)
		{
			if (_inventories.size() >= 4 || !_inventories.insert(address).second || expired()) return;
			Scope scope(_context, path + " | InventoryChanges " + hex(address));
			capture(address, 32);
			std::uintptr_t cursor{};
			if (!read(address, cursor)) { line(path + ": unreadable InventoryChanges"); return; }
			struct Entry { std::uintptr_t address; bool priority; };
			std::vector<Entry> entries;
			std::unordered_set<std::uintptr_t> seen;
			// BSSimpleList<T*>: embedded head { data, next }; InventoryEntryData { object, extraLists, count }.
			while (cursor && entries.size() < 512 && !expired()) {
				if (!seen.insert(cursor).second) { line(path + " SUSPECT: inventory entry-list cycle"); break; }
				capture(cursor, 16);
				std::array<std::uintptr_t, 2> link{}, entry{}, extra{};
				if (!read(cursor, link)) { line(path + " SUSPECT: unreadable inventory link " + hex(cursor)); break; }
				if (link[0] && read(link[0], entry)) {
					bool priority = false;
					if (entry[1] && read(entry[1], extra) && extra[0]) {
						std::uintptr_t presence{};
						std::array<unsigned char, 24> bits{};
						priority = !read(extra[0] + _shift + 8, presence) || (presence && !read(presence, bits)) || (bits[2] & 0xC0);
					}
					entries.push_back({ link[0], priority });
				} else if (link[0]) line(path + " SUSPECT: unreadable InventoryEntryData " + hex(link[0]));
				cursor = link[1];
			}
			if (cursor) line(path + " InventoryChanges: traversal incomplete (cycle/read/512-entry/time limit)");
			std::stable_sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) { return a.priority > b.priority; });
			for (const auto entry : entries) {
				if (expired() || _lists.size() >= 64) break;
				capture(entry.address, 24);
				std::array<std::uintptr_t, 2> data{};
				if (!read(entry.address, data)) continue;
				capture(data[0], 256);
				cursor = data[1];
				seen.clear();
				for (unsigned i = 0; cursor && i < 32 && !expired() && _lists.size() < 64; ++i) {
					if (!seen.insert(cursor).second) { line(path + " SUSPECT: inventory extraLists cycle at " + hex(cursor)); break; }
					capture(cursor, 16);
					std::array<std::uintptr_t, 2> link{};
					if (!read(cursor, link)) { line(path + " SUSPECT: unreadable extraLists link " + hex(cursor)); break; }
					if (link[0]) extra_list(link[0], path + " -> entry " + hex(entry.address) + " object=" + hex(data[0]) + " -> extraLists[" + std::to_string(i) + "]", false);
					cursor = link[1];
				}
				if (cursor) line(path + " extraLists traversal incomplete (cycle/read/node/global/time limit)");
			}
		}
		void inspect(const Candidate& candidate)
		{
			const auto address = candidate.address;
			Scope scope(_context, candidate.path + " = " + hex(address));
			const bool reg = candidate.depth == 0 && !candidate.path.starts_with("RSP+");
			MEMORY_BASIC_INFORMATION region{};
			if (address < 0x10000 || VirtualQueryEx(_process, reinterpret_cast<void*>(address), &region, sizeof(region)) != sizeof(region) || !readable(region)) {
				++_unreadable;
				if (reg) line(candidate.path + "=" + hex(address) + " " + describe(address) + " (may be a scalar)");
				return;
			}
			if (reinterpret_cast<std::uintptr_t>(region.AllocationBase) == _stackAllocation) {
				if (reg) line(candidate.path + "=" + hex(address) + " points into faulting thread stack (normal dump stack capture)");
				return;
			}
			if (region.Type == MEM_IMAGE) {
				if (reg) { line(candidate.path + "=" + hex(address) + " " + describe(address)); capture(address, 256); }
				return;
			}
			capture(address, candidate.depth == 0 ? 1024 : 512);
			const auto name = type_name(address);
			if (!name.empty()) {
				++_recognizedObjects;
				const auto found = std::find_if(_objectTypes.begin(), _objectTypes.end(), [&](const auto& type) { return type.name == name; });
				if (found != _objectTypes.end()) ++found->count;
				else _objectTypes.push_back({ name, candidate.path, address, 1 });
			}
			std::array<std::uintptr_t, 64> words{};
			SIZE_T bytes{};
			ReadProcessMemory(_process, reinterpret_cast<void*>(address), words.data(), sizeof(words), &bytes);
			if (reg || !name.empty()) {
				line(candidate.path + "=" + hex(address) + " " + describe(address) + " RTTI=" + (name.empty() ? "unrecognized (not proof of corruption)" : name));
				line("  words: " + hex(words[0]) + " " + hex(words[1]) + " " + hex(words[2]) + " " + hex(words[3]));
				line("  " + vtable_info(address));
				if (words[0] == 0xDDDDDDDDDDDDDDDDull || words[0] == 0xFEEEFEEEFEEEFEEEull || words[0] == 0xCDCDCDCDCDCDCDCDull)
					line("  SUSPECT: debug allocator fill pattern; not sufficient to prove use-after-free");
			}
			const bool reference = name == ".?AVTESObjectREFR@RE@@" || name == ".?AVActor@RE@@" || name == ".?AVCharacter@RE@@" || name == ".?AVPlayerCharacter@RE@@" ||
				name == ".?AVTESObjectREFR@@" || name == ".?AVActor@@" || name == ".?AVCharacter@@" || name == ".?AVPlayerCharacter@@";
			if (reference) {
				std::uintptr_t col{};
				std::array<std::uint32_t, 6> locator{};
				// RTTI may describe a secondary base pointer rather than the complete object.
				if (read(words[0] - 8, col) && read(col, locator) && locator[1] <= address)
					extra_list(address - locator[1] + 0x70, candidate.path + " -> TESObjectREFR::extraList (complete object +0x70)", false);
			}
			// Non-polymorphic inventory ExtraDataLists have no RTTI of their own.
			// Require a real Extra* RTTI at the runtime-specific head before inferring one.
			if (bytes >= _shift + 16 && name.empty() && words[_shift / 8] >= 0x10000 && extra_name(type_name(words[_shift / 8])))
				extra_list(address, candidate.path, true);
			if (candidate.depth >= 2) return;
			for (std::size_t i = 0; i < bytes / 8 && _queue.size() < candidateLimit; ++i)
				if (words[i] >= 0x10000) _queue.push_back({ words[i], candidate.path + " -> [+" + hex(i * 8) + "]", candidate.depth + 1 });
		}
		HANDLE _process;
		std::size_t _shift, _bytes{}, _unreadable{};
		std::uintptr_t _stackAllocation{};
		ULONGLONG _deadline{};
		bool _truncated{}, _timeLimitReached{};
		std::string _report, _context, _faultMemory;
		std::uintptr_t _faultAddress{};
		std::size_t _findingCount{}, _recognizedObjects{}, _checkedNodes{}, _knownNodes{};
		std::vector<std::string> _findings;
		std::vector<ObjectType> _objectTypes;
		std::vector<Range> _ranges;
		std::vector<Candidate> _queue;
		std::unordered_set<std::uintptr_t> _visited, _captured, _lists, _inventories;
		std::unordered_map<std::uintptr_t, std::string> _types;
	};
}
