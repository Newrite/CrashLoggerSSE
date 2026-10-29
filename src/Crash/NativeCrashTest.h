#pragma once

#include <cstdint>

namespace Crash::Diagnostics
{
	// Volatile stack storage and post-call work keep real frames and prevent tail calls.
	// The caller supplies a PAGE_NOACCESS allocation: the CPU raises a write AV.
	__declspec(noinline) inline std::uint64_t native_crash_leaf(volatile std::uint64_t* target, std::uint64_t cookie)
	{
		volatile std::uint64_t locals[32]{};
		locals[cookie & 31] = cookie;
		*target = locals[cookie & 31];
		return locals[cookie & 31];
	}

	__declspec(noinline) inline std::uint64_t native_crash_middle(volatile std::uint64_t* target)
	{
		volatile std::uint64_t locals[64]{};
		locals[7] = 0x43524153484C4F47ull;
		const auto result = native_crash_leaf(target, locals[7]);
		return result + locals[7];
	}

	__declspec(noinline) inline std::uint64_t native_crash_task(volatile std::uint64_t* target)
	{
		volatile std::uint64_t locals[128]{};
		locals[3] = 17;
		const auto result = native_crash_middle(target);
		return result + locals[3];
	}
}
