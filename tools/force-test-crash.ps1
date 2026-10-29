<#
.SYNOPSIS
Triggers an access violation in a running Skyrim process to test CrashLogger.
.EXAMPLE
pwsh -File .\tools\force-test-crash.ps1
.EXAMPLE
pwsh -File .\tools\force-test-crash.ps1 -ProcessId 12345
.EXAMPLE
pwsh -File .\tools\force-test-crash.ps1 -SymbolTest
.EXAMPLE
pwsh -File .\tools\force-test-crash.ps1 -NativeTest
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 2147483647)]
    [int]$ProcessId,
    [switch]$SymbolTest,
    [switch]$NativeTest
)

$ErrorActionPreference = 'Stop'
if ($SymbolTest -and $NativeTest) { throw 'Choose either -SymbolTest or -NativeTest.' }
if (-not [Environment]::Is64BitProcess) {
    throw 'Run this script from 64-bit PowerShell.'
}

$games = @(Get-Process -Name SkyrimSE, SkyrimVR -ErrorAction SilentlyContinue)
if ($PSBoundParameters.ContainsKey('ProcessId')) {
    $games = @($games | Where-Object Id -eq $ProcessId)
}
if ($games.Count -ne 1) {
    throw 'Expected exactly one running SkyrimSE/SkyrimVR process. Use -ProcessId if multiple games are running.'
}
$game = $games[0]

if (-not ('CrashLoggerTestV3.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace CrashLoggerTestV3 {
    public static class Native {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr process, uint flags, System.Text.StringBuilder path, ref uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateRemoteThread(IntPtr process, IntPtr attributes, UIntPtr stackSize,
            IntPtr startAddress, IntPtr parameter, uint flags, out uint threadId);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi, ExactSpelling = true)]
        static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("kernel32.dll")]
        static extern bool FreeLibrary(IntPtr module);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetExitCodeThread(IntPtr thread, out uint exitCode);

        public static uint Trigger(uint processId, bool symbolTest, bool nativeTest) {
            const uint rights = 0x0002 | 0x0400 | 0x0008 | 0x0020 | 0x0010;
            IntPtr process = OpenProcess(rights, false, processId);
            if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                // Recheck the actual opened process, guarding against PID reuse.
                var image = new System.Text.StringBuilder(32768);
                uint size = (uint)image.Capacity;
                if (!QueryFullProcessImageName(process, 0, image, ref size))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                string name = System.IO.Path.GetFileName(image.ToString());
                if (!name.Equals("SkyrimSE.exe", StringComparison.OrdinalIgnoreCase) &&
                    !name.Equals("SkyrimVR.exe", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("The target is not SkyrimSE.exe or SkyrimVR.exe.");
                IntPtr start = IntPtr.Zero;
                if (symbolTest || nativeTest) {
                    using (var target = System.Diagnostics.Process.GetProcessById((int)processId)) {
                        foreach (System.Diagnostics.ProcessModule module in target.Modules) {
                            if (!module.ModuleName.Equals("CrashLogger.dll", StringComparison.OrdinalIgnoreCase)) continue;
                            // Map the matching image only to read its export RVA. Never execute it locally.
                            IntPtr local = LoadLibraryEx(module.FileName, IntPtr.Zero, 1);
                            if (local == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                            try {
                                IntPtr entry = GetProcAddress(local, nativeTest ? "CrashLoggerTestNativeCrash" : "CrashLoggerTestCrash");
                                if (entry == IntPtr.Zero)
                                    throw new InvalidOperationException("Install the new CrashLogger DLL/PDB and restart Skyrim; the test export is missing.");
                                long offset = entry.ToInt64() - local.ToInt64();
                                if (offset < 0 || offset >= module.ModuleMemorySize)
                                    throw new InvalidOperationException("Unexpected diagnostic export address.");
                                start = new IntPtr(module.BaseAddress.ToInt64() + offset);
                            } finally { FreeLibrary(local); }
                            break;
                        }
                    }
                    if (start == IntPtr.Zero)
                        throw new InvalidOperationException("CrashLogger.dll is not loaded in Skyrim.");
                }
                uint threadId;
                // NativeTest export only queues the AV; the game's task queue executes it.
                IntPtr thread = CreateRemoteThread(process, IntPtr.Zero, UIntPtr.Zero,
                    start, IntPtr.Zero, 0, out threadId);
                if (thread == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    uint exitCode;
                    if ((symbolTest || nativeTest) && WaitForSingleObject(thread, 5000) == 0 &&
                        GetExitCodeThread(thread, out exitCode)) {
                        if (exitCode == 5)
                            throw new InvalidOperationException("Set Enable Test Crash = true in CrashLogger.ini and restart Skyrim.");
                        if (nativeTest && exitCode != 0)
                            throw new InvalidOperationException("Native crash request failed: Win32 code " + exitCode + ".");
                    }
                } finally { CloseHandle(thread); }
                return threadId;
            } finally {
                CloseHandle(process);
            }
        }
    }
}
'@
}

Write-Host "Triggering a test crash in $($game.ProcessName), PID $($game.Id), SymbolTest=$SymbolTest, NativeTest=$NativeTest. Unsaved progress will be lost."
$threadId = [CrashLoggerTestV3.Native]::Trigger([uint32]$game.Id, [bool]$SymbolTest, [bool]$NativeTest)
if ($NativeTest) {
    Write-Host "Request thread $threadId created. The native AV will run when Skyrim processes its task queue. Wait for the log/dump."
} else {
    Write-Host "Created test thread $threadId. Wait for CrashLogger to finish writing the log/dump."
}
