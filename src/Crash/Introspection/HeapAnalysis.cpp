#include "HeapAnalysis.h"

#include "Settings.h"

#include <Windows.h>

namespace Crash::Introspection::Heap
{
	namespace
	{
		[[nodiscard]] bool is_valid_heap_handle(HANDLE a_heap) noexcept
		{
			if (!a_heap || a_heap == INVALID_HANDLE_VALUE) {
				return false;
			}

			try {
				// Try to query heap information to validate handle
				ULONG heap_info = 0;
				if (::HeapQueryInformation(a_heap, HeapCompatibilityInformation,
						&heap_info, sizeof(heap_info), nullptr)) {
					return true;
				}
			} catch (...) {
				return false;
			}

			return false;
		}

		[[nodiscard]] std::optional<HeapInfo> check_process_heaps(
			const void* a_ptr,
			int a_max_heaps,
			int a_max_iterations)
		{
			try {
				// Get all process heaps
				DWORD num_heaps = ::GetProcessHeaps(0, nullptr);
				if (num_heaps == 0 || num_heaps > 1024) {  // Sanity check
					return HeapInfo{ nullptr, 0, "Windows heap lookup", "heap enumeration unavailable; allocation status unknown" };
				}

				std::vector<HANDLE> heaps(num_heaps);
				if (::GetProcessHeaps(num_heaps, heaps.data()) == 0) {
					return HeapInfo{ nullptr, 0, "Windows heap lookup", "heap enumeration failed; allocation status unknown" };
				}
				// The first configured heap is explicitly the process heap.
				if (const auto it = std::find(heaps.begin(), heaps.end(), ::GetProcessHeap()); it != heaps.end())
					std::iter_swap(heaps.begin(), it);
				bool limited = false;
				bool failed = false;

				// Limit heaps to check (0 = check all)
				const auto heaps_to_check = (a_max_heaps > 0) ?
				                                std::min(static_cast<DWORD>(a_max_heaps), num_heaps) :
				                                num_heaps;

				for (DWORD heap_idx = 0; heap_idx < heaps_to_check; ++heap_idx) {
					const auto heap = heaps[heap_idx];
					if (!is_valid_heap_handle(heap)) {
						failed = true;
						continue;
					}

					// Lock heap for safe traversal
					if (!::HeapLock(heap)) {
						failed = true;
						continue;
					}

					// RAII scope guard to ensure HeapUnlock is called
					struct HeapLockGuard
					{
						HANDLE heap;
						~HeapLockGuard() { ::HeapUnlock(heap); }
					} guard{ heap };

					PROCESS_HEAP_ENTRY entry{};
					bool found = false;
					HeapInfo info{};

					// Limit iterations (0 = unlimited)
					std::size_t iterations = 0;
					bool heapLimited = false;
					const auto max_iterations = static_cast<std::size_t>(a_max_iterations);

					while (::HeapWalk(heap, &entry) != FALSE) {
						if (a_max_iterations > 0) {
							++iterations;
							if (iterations > max_iterations) {
								limited = true;
								heapLimited = true;
								break;
							}
						}

						if (entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
							const auto block_start = reinterpret_cast<std::uintptr_t>(entry.lpData);
							const auto ptr_byte = reinterpret_cast<std::uintptr_t>(a_ptr);

							if (ptr_byte >= block_start && ptr_byte - block_start < entry.cbData) {
								info.heap_base = entry.lpData;
								info.allocation_size = entry.cbData;
								info.heap_type = (heap == ::GetProcessHeap()) ? "Process Heap" : "Private Heap";
								info.coverage = "busy Windows heap block; object lifetime/custom suballocations not verified";

								found = true;
								break;
							}
						}
					}

					if (found) {
						return info;
					}
					if (!heapLimited && ::GetLastError() != ERROR_NO_MORE_ITEMS) failed = true;
				}
				return HeapInfo{ nullptr, 0, "Windows heap lookup", std::string("not found; ") +
					(limited ? "allocation scan limit reached; " : "") + (failed ? "heap query/walk failed; " : "") +
					(heaps_to_check < num_heaps ? "heap count limit reached; " : "") +
					"does not prove freed/invalid memory; custom suballocators not covered" };
			} catch (...) {
				// Query failure alone does not establish heap corruption.
			}

			return HeapInfo{ nullptr, 0, "Windows heap lookup", "lookup failed; allocation status unknown" };
		}
	}

	std::optional<HeapInfo> analyze_heap_pointer(const void* a_ptr)
	{
		if (!a_ptr) {
			return std::nullopt;
		}

		// Check configuration
		const auto settings = Settings::GetSingleton();
		if (!settings || !settings->GetDebug().enableHeapAnalysis) {
			return std::nullopt;
		}

		const auto max_heaps = settings->GetDebug().maxHeapsToCheck;
		const auto max_iterations = settings->GetDebug().maxHeapIterationsPerHeap;

		// Only annotate confirmed blocks, including in object-specific filters.
		// A failed/bounded search is not evidence about the lifetime of this pointer.
		auto result = check_process_heaps(a_ptr, max_heaps, max_iterations);
		if (result && result->heap_base) return result;
		return std::nullopt;
	}

	std::string format_heap_info(const HeapInfo& a_info)
	{
		std::string result = a_info.heap_type;
		if (a_info.heap_base) result += fmt::format(", base=0x{:X}, size={}", reinterpret_cast<std::uintptr_t>(a_info.heap_base), a_info.allocation_size);
		// Limits and lifetime caveats are explained once in the report, not at every pointer.
		if (!a_info.heap_base) result += " [" + a_info.coverage + "]";

		return result;
	}
}
