"""Windows integration test: inspect real dumps produced by the shipping helper."""

import argparse
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def inspect_dump(path):
    data = path.read_bytes()
    signature, _, count, directory = struct.unpack_from("<IIII", data)
    assert signature == 0x504D444D, "Invalid minidump signature"
    streams = {}
    for index in range(count):
        kind, size, offset = struct.unpack_from("<III", data, directory + index * 12)
        streams[kind] = data[offset:offset + size]
    ranges = []
    if 5 in streams:
        stream = streams[5]
        for index in range(struct.unpack_from("<I", stream)[0]):
            address, size = struct.unpack_from("<QI", stream, 4 + index * 16)
            ranges.append((address, address + size))
    if 9 in streams:
        stream = streams[9]
        for index in range(struct.unpack_from("<Q", stream)[0]):
            address, size = struct.unpack_from("<QQ", stream, 16 + index * 16)
            ranges.append((address, address + size))
    return streams, ranges, struct.unpack_from("<Q", data, 24)[0]


def contains(ranges, address):
    return any(start <= address < end for start, end in ranges)


def read_dump_memory(path, address, size):
    data = path.read_bytes()
    _, _, count, directory = struct.unpack_from("<IIII", data)
    for index in range(count):
        kind, _, offset = struct.unpack_from("<III", data, directory + index * 12)
        if kind == 5:
            for entry in range(struct.unpack_from("<I", data, offset)[0]):
                base, length, rva = struct.unpack_from("<QII", data, offset + 4 + entry * 16)
                if base <= address and address + size <= base + length:
                    return data[rva + address - base:rva + address - base + size]
        elif kind == 9:
            entries, rva = struct.unpack_from("<QQ", data, offset)
            for entry in range(entries):
                base, length = struct.unpack_from("<QQ", data, offset + 16 + entry * 16)
                if base <= address and address + size <= base + length:
                    return data[rva + address - base:rva + address - base + size]
                rva += length
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--writer", type=Path, required=True)
    args = parser.parse_args()
    writer = args.writer.resolve()
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.VirtualAlloc.argtypes = [c.c_void_p, c.c_size_t, w.DWORD, w.DWORD]
    kernel.VirtualAlloc.restype = c.c_void_p
    kernel.VirtualFree.argtypes = [c.c_void_p, c.c_size_t, w.DWORD]
    kernel.CreateFileMappingW.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, w.DWORD, w.DWORD, w.LPCWSTR]
    kernel.CreateFileMappingW.restype = w.HANDLE
    kernel.MapViewOfFile.argtypes = [w.HANDLE, w.DWORD, w.DWORD, w.DWORD, c.c_size_t]
    kernel.MapViewOfFile.restype = c.c_void_p
    kernel.UnmapViewOfFile.argtypes = [c.c_void_p]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.RtlCaptureContext.argtypes = [c.c_void_p]

    class ExceptionRecord(c.Structure):
        _fields_ = [("code", w.DWORD), ("flags", w.DWORD), ("record", c.c_void_p),
                    ("address", c.c_void_p), ("parameters", w.DWORD), ("info", c.c_size_t * 15)]

    class ExceptionPointers(c.Structure):
        _fields_ = [("record", c.c_void_p), ("context", c.c_void_p)]

    private_size = 8 * 1024 * 1024
    mapped_size = 32 * 1024 * 1024
    private = kernel.VirtualAlloc(None, private_size, 0x3000, 0x04)
    reserved = kernel.VirtualAlloc(None, 256 * 1024 * 1024, 0x2000, 0x04)
    inaccessible = kernel.VirtualAlloc(None, 1024 * 1024, 0x3000, 0x01)
    context = kernel.VirtualAlloc(None, 4096, 0x3000, 0x04)
    assert private and reserved and inaccessible and context
    c.memset(private, 0x5A, private_size)
    kernel.RtlCaptureContext(context)
    # A small object graph in a large allocation: Mini must retain these windows,
    # including the second-level target, without copying the whole allocation.
    object_address = private + 4 * 1024 * 1024
    child_address = private + 1024 * 1024
    object_marker = b"CrashLogger root object"
    child_marker = b"CrashLogger child object"
    c.memmove(object_address, object_marker, len(object_marker))
    c.memmove(child_address, child_marker, len(child_marker))
    c.c_uint64.from_address(object_address + 32).value = child_address
    c.c_uint64.from_address(context + 128).value = object_address  # AMD64 RCX

    # Check actual PE code, headers, export and unwind data in the resulting Mini.
    image_base = c.pythonapi._handle
    headers = c.string_at(image_base, 4096)
    pe = struct.unpack_from("<I", headers, 0x3C)[0]
    section_count = struct.unpack_from("<H", headers, pe + 6)[0]
    optional_size = struct.unpack_from("<H", headers, pe + 20)[0]
    table_rva, table_size = struct.unpack_from("<II", headers, pe + 24 + 112 + 3 * 8)
    export_rva = struct.unpack_from("<I", headers, pe + 24 + 112)[0]
    assert table_rva and table_size >= 12
    unwind_rva = struct.unpack("<III", c.string_at(image_base + table_rva, 12))[2] & ~1
    code_rva = None
    for section in range(section_count):
        entry = pe + 24 + optional_size + section * 40
        if struct.unpack_from("<I", headers, entry + 36)[0] & 0x20:
            code_rva = struct.unpack_from("<I", headers, entry + 12)[0]
            break
    assert code_rva is not None and unwind_rva
    record = ExceptionRecord(code=0xE0424242)
    pointers = ExceptionPointers(c.addressof(record), context)
    mappings = []
    views = []
    try:
        with tempfile.TemporaryDirectory(prefix="CrashLogger dump тест ") as folder:
            root = Path(folder)
            # Three file mappings: read-only assets, writable state, and private COW state.
            import msvcrt
            backing = (root / "assets.bin").open("w+b")
            try:
                backing.truncate(mapped_size)
                handle = msvcrt.get_osfhandle(backing.fileno())
                for protection, access in [(0x02, 0x04), (0x04, 0x02), (0x08, 0x01)]:
                    mapping = kernel.CreateFileMappingW(handle, None, protection, 0, mapped_size, None)
                    assert mapping, c.get_last_error()
                    mappings.append(mapping)
                    view = kernel.MapViewOfFile(mapping, access, 0, 0, 0)
                    assert view, c.get_last_error()
                    views.append(view)
                readonly, writable, copy_on_write = views
                c.memset(writable, 0x31, 4096)
                c.memset(copy_on_write, 0x32, 4096)

                def run(mode, include_mapped, destination, exception=0, investigation=None):
                    extra = [] if investigation is None else [str(investigation)]
                    return subprocess.run([str(writer), str(os.getpid()), str(kernel.GetCurrentThreadId()),
                                           str(exception), mode, str(int(include_mapped)), str(destination)] + extra,
                                          timeout=120, check=False)

                sizes = {}
                for mode, include in [("mini", False), ("full", False), ("full", True)]:
                    path = root / f"{mode}-{include}.dmp"
                    result = run(mode, include, path, c.addressof(pointers))
                    assert result.returncode == 0, f"{mode}: helper failed: 0x{result.returncode & 0xFFFFFFFF:08X}"
                    streams, ranges, flags = inspect_dump(path)
                    assert {3, 4, 6, 10, 16, 17} <= streams.keys(), streams.keys()
                    assert struct.unpack_from("<I", streams[6], 0)[0] == kernel.GetCurrentThreadId()
                    assert struct.unpack_from("<I", streams[6], 8)[0] == record.code
                    context_size, context_offset = struct.unpack_from("<II", streams[6], 160)
                    assert context_size >= 256
                    with path.open("rb") as dump:
                        dump.seek(context_offset)
                        dumped_context = dump.read(context_size)
                    # RSP and RIP from the original AMD64 exception context must survive cross-process writing.
                    assert dumped_context[152:160] == c.string_at(context + 152, 8)
                    assert dumped_context[248:256] == c.string_at(context + 248, 8)
                    assert struct.unpack_from("<I", streams[3])[0] > 0
                    assert struct.unpack_from("<I", streams[4])[0] > 0
                    assert not contains(ranges, reserved), "Uncommitted address space leaked into dump"
                    assert not contains(ranges, inaccessible), "Inaccessible memory leaked into dump"
                    assert contains(ranges, private + private_size - 1) == (mode == "full")
                    assert read_dump_memory(path, object_address, len(object_marker)) == object_marker
                    assert read_dump_memory(path, child_address, len(child_marker)) == child_marker
                    assert contains(ranges, readonly) == (mode == "full" and include)
                    if mode == "full":
                        assert contains(ranges, writable), "Writable mapping lost"
                        assert contains(ranges, copy_on_write), "COW mapping lost"
                        assert flags & 2 and 9 in streams
                    else:
                        assert not flags & 2 and 9 not in streams
                        assert flags & 0x2000 and flags & 0x80000 and flags & 0x100
                        assert read_dump_memory(path, image_base, 2) == b"MZ", "Module headers missing"
                        for rva in [code_rva, table_rva, unwind_rva, export_rva]:
                            assert contains(ranges, image_base + rva), f"PE code/export/unwind bytes missing at {rva:X}"
                        assert b"Mini object memory budget bytes: 2097152" in streams[10]
                    assert f"dump mode: {mode}".encode() in streams[10]
                    sizes[(mode, include)] = path.stat().st_size
                    print(f"PASS {mode}, include mapped={include}: {path.stat().st_size:,} bytes")

                assert sizes[("full", True)] - sizes[("full", False)] >= mapped_size
                assert sizes[("mini", False)] < sizes[("full", False)]

                # The DLL's investigation passes a bounded remote request to the helper.
                # Pick an otherwise unreachable region, so the normal graph cannot satisfy this check.
                class Range(c.Structure):
                    _fields_ = [("address", c.c_uint64), ("size", c.c_uint32), ("reserved", c.c_uint32)]

                class Request(c.Structure):
                    _fields_ = [("version", c.c_uint32), ("count", c.c_uint32),
                                ("ranges", c.c_uint64), ("report", c.c_uint64),
                                ("report_size", c.c_uint32), ("reserved", c.c_uint32)]

                evidence_address = private + 6 * 1024 * 1024
                evidence_marker = b"typed ExtraData evidence beyond normal graph"
                c.memmove(evidence_address, evidence_marker, len(evidence_marker))
                selected = Range(evidence_address, 256, 0)
                report = c.create_string_buffer(b"fixture pointer chain -> typed ExtraData list\n")
                request = Request(1, 1, c.addressof(selected), c.addressof(report), len(report.value), 0)
                enriched = root / "evidence.dmp"
                assert run("mini", False, enriched, c.addressof(pointers), c.addressof(request)).returncode == 0
                streams, ranges, _ = inspect_dump(enriched)
                assert report.value in streams[10], "Investigation report missing"
                assert read_dump_memory(enriched, evidence_address, len(evidence_marker)) == evidence_marker
                assert not contains(ranges, private + private_size - 1), "Evidence request expanded to whole allocation"
                # A corrupt/unsupported optional request must not discard the base dump.
                request.version = 999
                invalid_request = root / "invalid-request.dmp"
                assert run("mini", False, invalid_request, c.addressof(pointers), c.addressof(request)).returncode == 0
                assert b"invalid request" in inspect_dump(invalid_request)[0][10]
                request.version = 1
                selected.size = 8 * 1024 * 1024 + 1
                over_budget = root / "over-budget.dmp"
                assert run("mini", False, over_budget, c.addressof(pointers), c.addressof(request)).returncode == 0
                assert b"invalid range budget" in inspect_dump(over_budget)[0][10]
                print("PASS cross-process investigation report/ranges and invalid-request fallback")

                manual = root / "manual.dmp"
                assert run("mini", False, manual).returncode == 0
                assert 6 not in inspect_dump(manual)[0], "Manual dump should have no exception stream"
                invalid_mode = root / "invalid-mode.dmp"
                assert run("invalid", False, invalid_mode).returncode == 87
                assert not invalid_mode.exists()
                failed = root / "missing" / "failed.dmp"
                assert run("mini", False, failed).returncode != 0
                assert not failed.exists() and not list(failed.parent.glob(failed.name + ".*.partial"))

                # Invalid remote exception pointers fail after opening the file; preserve prior output.
                existing = root / "existing.dmp"
                existing.write_bytes(b"previous valid dump")
                assert run("mini", False, existing, 1).returncode != 0
                assert existing.read_bytes() == b"previous valid dump"
                assert not list(root.glob(existing.name + ".*.partial"))
                print("PASS manual dump, failure cleanup, and preservation of previous dump")
            finally:
                for view in views:
                    kernel.UnmapViewOfFile(view)
                for mapping in mappings:
                    kernel.CloseHandle(mapping)
                backing.close()
    finally:
        for address in [private, reserved, inaccessible, context]:
            kernel.VirtualFree(address, 0, 0x8000)


if __name__ == "__main__":
    main()
