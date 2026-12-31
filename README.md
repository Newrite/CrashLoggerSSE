# CrashLoggerSSE

SKSE/SKSEVR plugin that generates crash logs when the game Just Works™.
*	[AE Version](https://www.nexusmods.com/skyrimspecialedition/mods/59596)
*	[VR Version](https://www.nexusmods.com/skyrimspecialedition/mods/59818)

## Requirements
* [xmake](https://xmake.io/) 3.0.0 or newer, available on `PATH`
* [Visual Studio 2022 or newer](https://visualstudio.microsoft.com/) with Desktop development with C++ and the DIA SDK (C++ profiling tools)
* Git and CMake (used by xmake to build some dependencies)
* [CommonLibSSE-NG](https://github.com/alandtse/CommonLibVR/tree/ng), with xmake support

## User Requirements
* [Address Library for SKSE](https://www.nexusmods.com/skyrimspecialedition/mods/32444)
	* Needed for AE
* [VR Address Library for SKSEVR](https://www.nexusmods.com/skyrimspecialedition/mods/58101)
	* Needed for VR

## Building
```powershell
git clone --branch codex/xmake --recurse-submodules https://github.com/Newrite/CrashLoggerSSE.git
cd CrashLoggerSSE
xmake f -y -m releasedbg
xmake build -y
```

To use an existing CommonLibSSE-NG checkout instead of the submodule:
```powershell
xmake f -y -m releasedbg --commonlib_path="C:/Users/newri/LibraryRepos/CommonLibSSE-NG"
xmake build -y
```

The path is saved locally by xmake. `COMMONLIBSSE_NG_PATH` can also supply its default.
Dependencies are installed automatically. This branch pins CommonLibSSE-NG 19.0.0,
CLibUtil 1.5.1 and VMAware 2.8.2.

The default runtime set supports SE, AE and VR. Use `releasedbg` for optimized code
with PDB symbols, or `debug` for a developer build. Xbyak support is always enabled
for the model demand tracker. The MSVC runtime is dynamic (`/MD`, `/MDd` in debug).

Build outputs are in `build/windows/x64/releasedbg/`, including
`CrashLogger_1.29.5.7z`. The archive contains `SKSE/Plugins/CrashLogger.dll`, its PDB
and `msdia140.dll`, plus `CrashLoggerDumpWriter.exe`. Files are also copied into `contrib/Distribution/PluginRelease/`
(`PluginDebug/` for debug builds).

If `SkyrimPluginTargets` is set to a semicolon-separated list of mod directories,
the DLL, PDB, DIA DLL and dump writer are copied to each directory's `SKSE/Plugins/` folder.
CommonLib's `XSE_TES5_MODS_PATH` / `XSE_TES5_GAME_PATH` install hooks are also supported.

Generate a Visual Studio project with `xmake project -k vsxmake`, or a compilation
database with `xmake project -k compile_commands`.

## Intentional crash testing

To test actual plugin PDB/source resolution, install the matching DLL **and PDB**,
set `[Debug] Enable Test Crash = true`, and restart Skyrim. Once the game is loaded,
run the following from 64-bit PowerShell (unsaved progress will be lost):

```powershell
& .\tools\force-test-crash.ps1 -SymbolTest
```

This explicitly invokes a diagnostic export which raises exception `0xE0424242`
through non-inlined `Crash::Diagnostics::capture_test_frame` and
`Crash::Diagnostics::request_test_crash` frames in `src/Crash/TestCrash.cpp`.
Check these frames for source lines and readable signatures. Toggle
`Verbose PDB Output` between runs to compare formatting. The diagnostic export
refuses to crash unless `Enable Test Crash` was enabled at startup; setting that
option alone does not crash the game. Disable it after testing.

Without `-SymbolTest`, the script creates a thread with an invalid entry point,
which tests the exception handler and dump writer but has no useful plugin stack.

For a real hardware access violation on the game task thread, use `-NativeTest`
instead (the same opt-in setting and matching DLL/PDB are required):

```powershell
& .\tools\force-test-crash.ps1 -NativeTest
```

The export queues an SKSE task, then the game executes a non-inlined chain:
`native_crash_task` -> `native_crash_middle` -> `native_crash_leaf`. The leaf writes
to a dedicated PAGE_NOACCESS allocation, causing a CPU write AV (`0xC0000005`),
without RaiseException or intentional stack corruption. Each frame has local stack
storage and post-call work to prevent tail calls. The log should unwind these three
frames and continue into SKSE/game task dispatch. This verifies ordinary native
unwinding, not recovery from stack overflow or an already overwritten stack.
Run without an attached debugger when checking CrashLogger's normal capture path.
The task runs only when Skyrim services its task queue; use it after loading a save.

## Module file hashes

The `MODULES` section includes each module's on-disk SHA-512 by default:

```text
PathsOfEmpyrean.dll 0x7FFE49B30000 | SHA512: <128 hexadecimal characters>
```

Compare it with `Get-FileHash -Algorithm SHA512 <path-to-dll>` to distinguish
different builds with the same name/version. This hashes the file, not the loaded
image (which may be relocated or patched). Unreadable files get an error marker;
the remaining module entries are still printed. Set `Module File Hashes = false`
in `[Debug]` of `CrashLogger.ini` to avoid the additional file reads.

## Readable PDB output

Call stacks use compact PDB details by default: source paths start at `src/`,
`source/` or `include/` when present (otherwise the final directory and filename),
and function signatures omit return types, static/virtual modifiers and the
duplicate decorated name. Argument types and namespaces remain available to
distinguish overloads. C++ module annotations are retained after undecoration.
Named `params:` details are hidden in compact mode.

For example:

```text
src/Utils/ArmorUtils.cpp:34 Utils::ArmorUtils::GetEquippedArmor(RE::Actor const *)
```

Set `Verbose PDB Output = true` in `[Debug]` of `CrashLogger.ini` to show full
source paths, return types, decorated names and named parameter details.
Each frame resolves source lines for its instruction address, avoiding repeated
copies of the same function with unrelated lines later in the function.

## Mini and full dumps

Binary dumps are optional. In `Data/SKSE/Plugins/CrashLogger.ini`, section `[Debug]`:

```ini
Crash Log Write Minidump = false
Thread Dump Write Minidump = false
Dump Mode = mini
Full Dump Include Mapped Memory = false
Max Minidumps = 1
```

Enable the first toggle for crashes, or the second for both the thread dump hotkey
(`Ctrl+Shift+F12`) and automatic freeze reports. Invalid modes fall back to `mini`.
Freeze detection is enabled by default. Set `Enable Freeze Detection = false` in
`[Debug]` to disable it. The default thresholds are 45 seconds when idle and
300 seconds when busy. The logger prunes `freezedump-`, `threaddump-` and
`crash-` files independently.

The crash watchdog allows up to 30 minutes for the full dump writer and gives
subsequent analysis a fresh 120 seconds. If another thread blocks the Windows
loader lock, the logger skips launching the writer and records why in the log.

* `mini` captures thread contexts/stacks, handles, process/thread information,
  module headers and executable code sections, plus the memory map. It also
  retains up to 24 MiB of module export/unwind data and up to 2 MiB of selected
  private object memory, without copying the full heap or full file mappings.
  Object selection follows registers and the top 2 KiB of the original crash
  stack through at most two pointer levels. Manual captures share the 2 MiB
  budget across threads, with at most 16 KiB per thread. Guarded, inaccessible
  and mapped-file object pointers are skipped. Code sections are outside these
  extra-memory budgets, so Mini size still depends on the loaded DLLs.
* `full` captures accessible process memory, including private allocations and
  DLL images. By default it excludes read-only `MEM_MAPPED` regions, such as large
  asset files. Writable and copy-on-write mappings remain included. Set
  `Full Dump Include Mapped Memory = true` to include read-only mappings too.
  Excluded mapped file contents must be obtained from the original files if needed.

A full dump can exceed Task Manager's RAM/working-set figure: committed private
memory can be paged out, and writable mappings are still included. Reserved,
uncommitted address space is not copied. The dump's `CommentStreamA` records the
committed private/mapped/image totals and the read-only mapped bytes excluded by
the full-mode policy, to help diagnose unexpectedly large files.

Install `CrashLoggerDumpWriter.exe` beside `CrashLogger.dll` in `SKSE/Plugins/`.
The helper writes from a separate process, using the original exception context
for crashes. An absent helper is reported as an error; there is no fallback to
writing from the crashed game thread. Dumps use a temporary `.partial` file and
are renamed only after a successful write. Failures log a Win32/HRESULT code.

The plugin resolves the open log's physical path before launching the writer.
This keeps a dump next to its log even when only the game redirects Documents.
If Windows cannot resolve the handle, the log records the error and the configured
path is used. Names include the process ID after the timestamp to separate clients
that crash in the same second. Retention recognizes both naming formats.

`Max Minidumps` applies after successful writes to each report type separately.
Set it to `0` to disable this dump-count cleanup. Removing old
text logs via `Max Crash Logs` still removes their associated dump files.

### Object and ExtraData investigation

`Enable Object Investigation = true` in `[Debug]` is enabled by default for crashes,
including when binary dumps are disabled. It uses read-only Windows memory queries;
it does not call game methods, acquire game/heap locks, or install allocation hooks.
The crash log's `OBJECT MEMORY INVESTIGATION` presents a compact overview: fault
memory protection, suspicious checks with object locations, recognized types grouped
by count (all recognized types), and reached collection limits. Types use readable names;
up to 24 findings are displayed with an explicit count of additional findings.
Raw words, memory region details, RTTI and vtable entries remain in the full report
stored in the dump's `CommentStreamA`. Without a binary dump only the overview is saved.
Routine dump-writing paths and success messages go to `CrashLogger.log`; dump-writing
errors remain visible in the crash log.
The selected memory ranges are supplied to the external writer before Mini is written.

The collector follows general-purpose registers and the top 2 KiB of the original
stack through at most three object windows. It records pointer paths, page state,
protection, allocation/region addresses, raw words, RTTI, vtable candidates and
whether their first three entries are executable. It also selects vtable/COL/type
descriptor bytes, so failed type recognition does not discard the raw evidence.

Recognized TESObjectREFR/Actor/Character/PlayerCharacter objects lead to their
embedded ExtraDataList. An untyped list can also be inferred from a recognized
Extra* head, explicitly marked as a candidate. SE/older AE/VR and AE 1.6.629+
layouts are handled separately. ExtraContainerChanges leads through InventoryChanges,
inventory entry lists and extraLists to individual item lists, even when an item's
list is too damaged to recognize by itself. Equipped or unreadable-presence entries
are prioritized. Lists are checked for unreadable headers/nodes/presence, cycles,
unexpected node RTTI and presence-bit mismatches for explicitly known node types.
Unknown types are not guessed and virtual GetType() is never called. A reverse
bitfield check runs only for a complete list with every node type recognized.

Collection has an 8 MiB additional range budget, 4096 generic pointer candidates,
a 1.5 second deadline checked between operations, and a 64 KiB report cap. Typed
traversal is limited to 4 inventories, 512 entries per inventory, 32 extraLists
links per entry, 64 ExtraDataLists globally and 128 nodes per ExtraDataList. The
report records incomplete traversals and reached limits. This is bounded evidence
collection, not a full heap snapshot; deadline checks cannot interrupt an individual
Windows call. Manual thread dumps keep the existing smaller generic collector.

All corruption annotations are suspicions: concurrent changes can produce inconsistent
snapshots, and readable memory/valid RTTI do not prove a live allocation. Proving that
memory was freed and reused requires prior allocation history, which is not collected.
The optional legacy `Enable Heap Analysis` remains disabled by default: it locks and
walks Windows heaps, cannot verify custom suballocations, and now distinguishes lookup
limits/failures from a found busy block. Large blocks alone are no longer flagged as
corruption.

Legacy heap annotations appear only when a busy Windows heap block was found,
showing the heap kind, block base and size. Unsuccessful lookups fall back to normal
pointer/module output. Configured lookup limits and lifetime/coverage caveats are
printed once below registers and stack, rather than repeated beside every address.

Run the Windows integration checks with:

```powershell
xmake build -y ReportFilesTests
xmake run ReportFilesTests
python tools/dumpwriter/test_dumpwriter.py --writer build/windows/x64/releasedbg/CrashLoggerDumpWriter.exe
```

## License
[GPL-3.0-or-later](COPYING) WITH [Modding Exception AND GPL-3.0 Linking Exception (with Corresponding Source)](EXCEPTIONS.md).
Specifically, the Modded Code is Skyrim (and its variants) and Modding Libraries include [SKSE](https://skse.silverlock.org/), Commonlib (and variants), and Windows.

Originally based on code under [MIT](LICENSE)

PDB requires `msdia140.dll` distributed under [Visual Studio C++ Redistributable](https://docs.microsoft.com/en-us/visualstudio/releases/2022/redistribution#dia-sdk)

[PDB Handler](src/Crash/PDB/PdbHandler.cpp) derived from StackOverflow code.

# Credits
 * [Ryan-rsm-McKenzie](https://github.com/Ryan-rsm-McKenzie) - Original code and CommonlibSSE
 * [CharmedBaryon](https://github.com/CharmedBaryon) - [CommonlibSSE-NG](https://github.com/CharmedBaryon/CommonLibSSE-NG) and [Sample Plugin Template](https://gitlab.com/colorglass/commonlibsse-sample-plugin)
