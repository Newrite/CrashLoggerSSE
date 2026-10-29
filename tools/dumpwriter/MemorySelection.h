#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <unordered_set>
#include <vector>

namespace dumpwriter
{
	struct MemoryRange
	{
		std::uintptr_t base;
		ULONG size;
	};

	// Extra memory only: normal stacks, module headers and code are selected by DbgHelp.
	class MemorySelection
	{
	public:
		static constexpr std::size_t objectBudget = 2 * 1024 * 1024;
		static constexpr std::size_t metadataBudget = 24 * 1024 * 1024;
		static constexpr std::size_t candidateLimit = 16384;

		explicit MemorySelection(HANDLE process) : _process(process) {}

		// Already bounded/validated by the writer. Imported before normal enrichment.
		void add_evidence(std::uintptr_t address, ULONG size) { _ranges.push_back({ address, size }); }

		void add_module(std::uintptr_t base, ULONG imageSize)
		{
			if (_metadataBytes >= metadataBudget)
				return;
			IMAGE_DOS_HEADER dos{};
			IMAGE_NT_HEADERS64 nt{};
			if (!read(base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
				static_cast<ULONG>(dos.e_lfanew) > imageSize || imageSize - dos.e_lfanew < sizeof(nt) ||
				!read(base + dos.e_lfanew, nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
				nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
				nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION)
				return;

			const auto add_directory = [&](const IMAGE_DATA_DIRECTORY& directory) {
				if (directory.VirtualAddress && directory.VirtualAddress < imageSize && directory.Size <= imageSize - directory.VirtualAddress)
					add_metadata(base + directory.VirtualAddress, directory.Size);
			};
			add_directory(nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]);
			const auto& table = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
			if (!table.VirtualAddress || table.VirtualAddress >= imageSize || table.Size > imageSize - table.VirtualAddress ||
				table.Size > 8 * 1024 * 1024)
				return;
			add_directory(table);
			std::vector<RUNTIME_FUNCTION> functions(table.Size / sizeof(RUNTIME_FUNCTION));
			SIZE_T bytes{};
			if (functions.empty() || !ReadProcessMemory(_process, reinterpret_cast<void*>(base + table.VirtualAddress),
										 functions.data(), functions.size() * sizeof(RUNTIME_FUNCTION), &bytes))
				return;
			// UNWIND_INFO lives in .xdata or .rdata, which WithCodeSegs alone need not retain.
			// Two pages cover the unwind record even when it straddles a page boundary.
			for (const auto& function : functions) {
				if (_metadataBytes >= metadataBudget)
					break;
				const auto rva = function.UnwindData & ~1u;
				if (!rva || rva >= imageSize)
					continue;
				const auto page = (base + rva) & ~std::uintptr_t{ 0xFFF };
				add_metadata(page, static_cast<ULONG>(std::min<std::uintptr_t>(8192, base + imageSize - page)));
			}
		}

		void add_objects(const CONTEXT& context, std::size_t threadBudget = objectBudget)
		{
			if (_objectBytes >= objectBudget || _objects.size() >= candidateLimit)
				return;
			const auto startBytes = _objectBytes;
			struct Candidate
			{
				std::uintptr_t address;
				unsigned depth;
			};
			std::vector<Candidate> candidates;
			candidates.reserve(512);
			for (const auto address : { context.Rip, context.Rax, context.Rbx, context.Rcx, context.Rdx, context.Rsi, context.Rdi,
					 context.Rbp, context.R8, context.R9, context.R10, context.R11, context.R12, context.R13, context.R14, context.R15 }) {
				candidates.push_back({ address, 0 });
			}
			MEMORY_BASIC_INFORMATION stackRegion{};
			VirtualQueryEx(_process, reinterpret_cast<void*>(context.Rsp), &stackRegion, sizeof(stackRegion));
			std::array<std::uintptr_t, 256> stack{};
			SIZE_T bytes{};
			ReadProcessMemory(_process, reinterpret_cast<void*>(context.Rsp), stack.data(), sizeof(stack), &bytes);
			for (std::size_t i = 0; i < bytes / sizeof(std::uintptr_t); ++i) candidates.push_back({ stack[i], 0 });

			for (std::size_t i = 0; i < candidates.size() && _objectBytes < objectBudget && _objects.size() < candidateLimit && _objectBytes - startBytes < threadBudget; ++i) {
				const auto [address, depth] = candidates[i];
				if (address < 0x10000 || !_objects.insert(address).second)
					continue;
				MEMORY_BASIC_INFORMATION region{};
				if (VirtualQueryEx(_process, reinterpret_cast<void*>(address), &region, sizeof(region)) != sizeof(region) ||
					region.Type != MEM_PRIVATE || !readable(region) ||
					(stackRegion.AllocationBase && region.AllocationBase == stackRegion.AllocationBase))
					continue;
				const auto regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
				const auto begin = std::max(regionBase, (address & ~std::uintptr_t{ 15 }) - 128);
				const auto size = std::min({ std::size_t{ 512 }, regionBase + region.RegionSize - begin,
					objectBudget - _objectBytes, threadBudget - (_objectBytes - startBytes) });
				std::array<std::uintptr_t, 64> contents{};
				bytes = 0;
				ReadProcessMemory(_process, reinterpret_cast<void*>(begin), contents.data(), size, &bytes);
				if (!bytes)
					continue;
				_ranges.push_back({ begin, static_cast<ULONG>(bytes) });
				_objectBytes += bytes;
				// At most two pointer levels, a fixed queue, and a shared byte budget.
				if (depth == 0) {
					for (std::size_t j = 0; j < bytes / sizeof(std::uintptr_t) && candidates.size() < candidateLimit; ++j)
						candidates.push_back({ contents[j], 1 });
				}
			}
		}

		bool next(PMINIDUMP_CALLBACK_OUTPUT output)
		{
			if (!_prepared) {
				std::sort(_ranges.begin(), _ranges.end(), [](auto a, auto b) { return a.base < b.base; });
				std::vector<MemoryRange> merged;
				for (const auto range : _ranges) {
					if (!merged.empty() && range.base <= merged.back().base + merged.back().size) {
						auto& last = merged.back();
						last.size = static_cast<ULONG>(std::max(last.base + last.size, range.base + range.size) - last.base);
					} else
						merged.push_back(range);
				}
				_ranges = std::move(merged);
				_prepared = true;
			}
			if (_next == _ranges.size())
				return false;
			output->MemoryBase = _ranges[_next].base;
			output->MemorySize = _ranges[_next++].size;
			return true;
		}

	private:
		static bool readable(const MEMORY_BASIC_INFORMATION& region)
		{
			if (region.State != MEM_COMMIT || (region.Protect & PAGE_GUARD))
				return false;
			const auto access = region.Protect & 0xFF;
			return access == PAGE_READONLY || access == PAGE_READWRITE || access == PAGE_WRITECOPY ||
			       access == PAGE_EXECUTE_READ || access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY;
		}

		template <class T>
		bool read(std::uintptr_t address, T& value)
		{
			SIZE_T bytes{};
			return ReadProcessMemory(_process, reinterpret_cast<void*>(address), &value, sizeof(value), &bytes) && bytes == sizeof(value);
		}

		void add_metadata(std::uintptr_t address, ULONG size)
		{
			const auto end = address + size;
			for (auto page = address & ~std::uintptr_t{ 0xFFF }; page < end && _metadataBytes < metadataBudget; page += 4096) {
				if (!_metadataPages.insert(page).second)
					continue;
				MEMORY_BASIC_INFORMATION region{};
				if (VirtualQueryEx(_process, reinterpret_cast<void*>(page), &region, sizeof(region)) != sizeof(region) || !readable(region))
					continue;
				_ranges.push_back({ page, 4096 });
				_metadataBytes += 4096;
			}
		}

		HANDLE _process;
		std::vector<MemoryRange> _ranges;
		std::unordered_set<std::uintptr_t> _metadataPages;
		std::unordered_set<std::uintptr_t> _objects;
		std::size_t _objectBytes{}, _metadataBytes{}, _next{};
		bool _prepared{};
	};
}
