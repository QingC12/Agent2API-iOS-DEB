#!/usr/bin/env python3
"""Verify that a bun binary has been iOS-patched by ccios_patch_bun.py.

Checks (all fail hard):
  * 64-bit little-endian arm64 Mach-O
  * LC_BUILD_VERSION platform == iOS (2), minos 15.0, sdk 17.0
  * only the 4 known system dylibs + @executable_path/libshim.dylib are linked
  * every required shimmed import points at the shim's library ordinal
"""
import struct
import sys

LC_LOAD_DYLIB = 0x0C
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_DYLD_CHAINED_FIXUPS = 0x80000034
PLATFORM_IOS = 2
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C

SHIM_PATH = "@executable_path/libshim.dylib"
REQUIRED_IMPORTS = [
    "_mmap",
    "___clear_cache",
    "_pthread_jit_write_protect_np",
    "_pthread_jit_write_protect_supported_np",
    "_sigaction",
    "_signal",
    "_mprotect",
]
KNOWN_DYLIBS = {
    "/usr/lib/libicucore.A.dylib",
    "/usr/lib/libresolv.9.dylib",
    "/usr/lib/libc++.1.dylib",
    "/usr/lib/libSystem.B.dylib",
    SHIM_PATH,
}


def main():
    path = sys.argv[1]
    d = open(path, "rb").read()
    magic, cpu = struct.unpack_from("<II", d, 0)
    assert magic == MH_MAGIC_64, "not a 64-bit LE Mach-O: %08x" % magic
    assert cpu == CPU_TYPE_ARM64, "not arm64: %08x" % cpu

    ncmds, sizeofcmds = struct.unpack_from("<II", d, 16)
    off = 32
    dylibs, build, fixups = [], None, None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", d, off)
        if cmd == LC_LOAD_DYLIB:
            noff = struct.unpack_from("<I", d, off + 8)[0]
            dylibs.append(d[off + noff:off + cmdsize].split(b"\0")[0].decode())
        elif cmd == LC_BUILD_VERSION:
            build = struct.unpack_from("<IIII", d, off + 8)
        elif cmd in (LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS):
            raise AssertionError("unexpected LC_VERSION_MIN_* load command (cmd=%#x)" % cmd)
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            fixups = struct.unpack_from("<II", d, off + 8)
        off += cmdsize

    print("linked dylibs: %d" % len(dylibs))
    for i, n in enumerate(dylibs, 1):
        print("  %d: %s" % (i, n))
    bad = [n for n in dylibs if n not in KNOWN_DYLIBS]
    assert not bad, "unexpected dylib(s): %s" % ", ".join(bad)
    assert SHIM_PATH in dylibs, "shim dylib not linked"
    shim_ord = dylibs.index(SHIM_PATH) + 1

    assert build is not None, "no LC_BUILD_VERSION"
    platform, minos, sdk, ntools = build
    print("LC_BUILD_VERSION platform=%d minos=%d.%d sdk=%d.%d ntools=%d"
          % (platform, minos >> 16, (minos >> 8) & 0xFF, sdk >> 16, (sdk >> 8) & 0xFF, ntools))
    assert platform == PLATFORM_IOS, "platform is not iOS: %d" % platform
    assert (minos >> 16, (minos >> 8) & 0xFF) == (15, 0), "minos is not 15.0"
    assert (sdk >> 16, (sdk >> 8) & 0xFF) == (17, 0), "sdk is not 17.0"

    assert fixups is not None, "no LC_DYLD_CHAINED_FIXUPS"
    dataoff, _ = fixups
    (_, _, imports_off, symbols_off, imports_count, imports_fmt, _) = struct.unpack_from("<7I", d, dataoff)
    assert imports_fmt == 1, "unsupported imports_format %d" % imports_fmt
    base, sym_base = dataoff + imports_off, dataoff + symbols_off
    seen = {}
    wanted = set(REQUIRED_IMPORTS)
    for i in range(imports_count):
        v = struct.unpack_from("<I", d, base + i * 4)[0]
        name_off = v >> 9
        end = d.index(b"\0", sym_base + name_off)
        name = d[sym_base + name_off:end].decode()
        if name in wanted:
            seen[name] = (v & 0xFF, (v >> 8) & 1)
    missing = [n for n in REQUIRED_IMPORTS if n not in seen]
    assert not missing, "missing shimmed imports: %s" % ", ".join(missing)
    wrong = [n for n, (ordv, weak) in seen.items() if ordv != shim_ord]
    assert not wrong, "imports not repointed to shim ordinal %d: %s" % (shim_ord, ", ".join(wrong))
    print("shimmed imports repointed to ordinal %d: %d/%d"
          % (shim_ord, len(seen), len(REQUIRED_IMPORTS)))
    print("VERIFY OK")


if __name__ == "__main__":
    main()
