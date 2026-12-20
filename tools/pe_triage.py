#!/usr/bin/env python3
"""
Static PE triage: hashes, headers, sections, imports, exports, resources.
Only reads the file with pefile, never runs it.

Usage: python3 -I pe_triage.py <sample> [--md]
"""
import argparse
import datetime as dt
import hashlib
import math
import sys

try:
    import pefile
except ImportError:
    sys.exit("pefile not installed: pip install pefile")

# Imports often abused by malware. A match is a hint, not proof.
SUSPICIOUS = {
    "process injection":   ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                            "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext",
                            "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "ResumeThread"],
    "execution":           ["CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
                            "ShellExecuteExW", "WinExec"],
    "persistence/registry": ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
                            "RegCreateKeyExW", "CreateServiceA", "CreateServiceW"],
    "keylogging/input":    ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
                            "GetKeyState", "GetForegroundWindow", "GetWindowTextW"],
    "clipboard/screen":    ["GetClipboardData", "OpenClipboard", "BitBlt", "GetDC"],
    "network":             ["InternetOpenA", "InternetOpenW", "InternetConnectW",
                            "HttpSendRequestA", "HttpSendRequestW", "URLDownloadToFileA",
                            "URLDownloadToFileW", "WSAStartup", "connect", "send", "recv",
                            "WinHttpOpen", "WinHttpSendRequest"],
    "credential access":   ["CryptUnprotectData", "CredEnumerateW", "CredReadW"],
    "anti-analysis":       ["IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                            "NtQueryInformationProcess", "OutputDebugStringA", "GetTickCount",
                            "QueryPerformanceCounter"],
    "dynamic resolution":  ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadDll"],
    "mutex":               ["CreateMutexA", "CreateMutexW", "OpenMutexA", "OpenMutexW"],
    "crypto":              ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA",
                            "CryptAcquireContextW", "BCryptEncrypt", "BCryptDecrypt"],
}
API_TO_CAT = {api: cat for cat, apis in SUSPICIOUS.items() for api in apis}

SECTION_FLAGS = [
    (0x00000020, "CODE"), (0x00000040, "INIT_DATA"), (0x00000080, "UNINIT_DATA"),
    (0x20000000, "EXEC"), (0x40000000, "READ"), (0x80000000, "WRITE"),
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def flags(characteristics: int) -> str:
    return " ".join(name for bit, name in SECTION_FLAGS if characteristics & bit)


def table(headers, rows, md):
    if md:
        out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
        out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    else:
        widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)] if rows else [len(h) for h in headers]
        fmt = "  ".join("{:<%d}" % w for w in widths)
        out = [fmt.format(*headers)] + [fmt.format(*[str(c) for c in r]) for r in rows]
    print("\n".join(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("--md", action="store_true", help="Markdown output")
    a = ap.parse_args()

    with open(a.sample, "rb") as f:
        raw = f.read()

    print("## Hashes")
    for name in ("md5", "sha1", "sha256"):
        print(f"- {name.upper()}: {hashlib.new(name, raw).hexdigest()}")
    print(f"- Size: {len(raw)} bytes")
    print(f"- Whole-file entropy: {entropy(raw):.3f}")

    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except pefile.PEFormatError as e:
        sys.exit(f"Not a valid PE file: {e}")

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    is64 = oh.Magic == 0x20B
    ts = dt.datetime.fromtimestamp(fh.TimeDateStamp, dt.timezone.utc)
    com_dir = oh.DATA_DIRECTORY[14]  # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
    is_dotnet = com_dir.VirtualAddress != 0 and com_dir.Size != 0

    print("\n## Headers")
    print(f"- Architecture: {'PE32+ (64-bit)' if is64 else 'PE32 (32-bit)'}  Machine=0x{fh.Machine:04x}")
    print(f"- Type: {'DLL' if fh.Characteristics & 0x2000 else 'EXE'}")
    print(f"- Subsystem: {pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, oh.Subsystem)}")
    print(f"- Compile timestamp (forgeable): {ts.isoformat()}")
    print(f"- Entry point RVA: 0x{oh.AddressOfEntryPoint:08x}")
    print(f"- Image base: 0x{oh.ImageBase:x}")
    print(f"- .NET assembly: {'YES (CLR header present)' if is_dotnet else 'no'}")
    try:
        print(f"- Imphash: {pe.get_imphash() or '(none)'}")
    except Exception:
        print("- Imphash: (error)")

    ep_section = None
    rows = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        e = entropy(s.get_data())
        if s.contains_rva(oh.AddressOfEntryPoint):
            ep_section = name
        notes = []
        if e > 7.2:
            notes.append("high entropy")
        if s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000:
            notes.append("W+X")
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0:
            notes.append("raw=0 (unpacked at runtime?)")
        elif s.SizeOfRawData and s.Misc_VirtualSize > 2 * s.SizeOfRawData:
            notes.append("virtual >> raw")
        rows.append([name, hex(s.VirtualAddress), hex(s.Misc_VirtualSize),
                     hex(s.SizeOfRawData), f"{e:.2f}", flags(s.Characteristics), ", ".join(notes)])
    print("\n## Sections")
    table(["Name", "VirtAddr", "VirtSize", "RawSize", "Entropy", "Flags", "Notes"], rows, a.md)
    print(f"\nEntry point is in section: {ep_section}")

    overlay = pe.get_overlay_data_start_offset()
    if overlay:
        print(f"Overlay: {len(raw) - overlay} bytes appended after the last section (entropy {entropy(raw[overlay:]):.2f})")

    print("\n## Imports")
    flagged = []
    total = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode(errors="replace")
        names = [(i.name.decode(errors="replace") if i.name else f"ord_{i.ordinal}") for i in entry.imports]
        total += len(names)
        print(f"- {dll} ({len(names)}): {', '.join(names[:40])}{' …' if len(names) > 40 else ''}")
        flagged += [(dll, n, API_TO_CAT[n]) for n in names if n in API_TO_CAT]
    print(f"Total imported functions: {total}")
    if is_dotnet:
        print(".NET sample: the native import table is minimal, real API calls are in the IL code.")
    if flagged:
        print("\n### Suspicious imports")
        table(["DLL", "Function", "Category hint"], flagged, a.md)

    print("\n## Exports")
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp:
        for s in exp.symbols:
            print(f"- {s.name.decode(errors='replace') if s.name else ''} (ordinal {s.ordinal})")
    else:
        print("(none)")

    print("\n## Resources")
    rrows = []
    res_root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for rtype in (res_root.entries if res_root else []):
        if not hasattr(rtype, "directory"):
            continue
        tname = str(rtype.name) if rtype.name else pefile.RESOURCE_TYPE.get(rtype.struct.Id, rtype.struct.Id)
        for rid in rtype.directory.entries:
            if not hasattr(rid, "directory"):
                continue
            for lang in rid.directory.entries:
                d = lang.data.struct
                blob = pe.get_data(d.OffsetToData, d.Size)
                magic = blob[:4].hex()
                rrows.append([tname, str(rid.name) if rid.name else rid.struct.Id, d.Size,
                              f"{entropy(blob):.2f}", magic + (" (embedded PE)" if blob[:2] == b"MZ" else "")])
    if rrows:
        table(["Type", "Name/ID", "Size", "Entropy", "First bytes"], rrows, a.md)
    else:
        print("(none)")


if __name__ == "__main__":
    main()
