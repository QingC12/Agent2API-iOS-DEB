#!/usr/bin/env python3
"""Build the roothide/rootless .deb carrying the patched Bun runtime for Agent2API.

Pure Python standard library: no dpkg-deb needed. Layout rules that dpkg requires
(learned the hard way on this device):
  * ar member names have NO trailing slash, headers end with "`\\n"
  * every parent directory is an explicit entry and all directories precede files
  * no /var/jb paths anywhere (roothide has a randomized jbroot)
  * Architecture MUST be iphoneos-arm64e on roothide: with iphoneos-arm64 dpkg
    unpacks under ./rootfs (the sealed system root) and dies with
    "error creating directory './rootfs/usr/local': Operation not permitted"
"""
import argparse
import gzip
import hashlib
import io
import os
import stat
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALL_DIR = "/usr/local/agent2api/bun"

CONTROL_TEMPLATE = """Package: com.agent2api.bun-ios
Name: Bun iOS runtime (Agent2API)
Version: {version}-{rev}
Architecture: iphoneos-arm64e
Section: Development
Maintainer: QingC12 <QingC12@users.noreply.github.com>
Author: QingC12
Depends: firmware (>= 15.0)
Installed-Size: {installed_kb}
Description: patched oven-sh/bun {version} darwin-arm64 with the CCForiOS JIT shim (Agent2API plugin host)
"""


def _info(arcname, mode, size):
    info = tarfile.TarInfo(arcname)
    info.mode = mode
    info.size = size
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    return info


def tar_gz(entries):
    """entries: list of (arcname, bytes|None, mode); None data = directory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for arcname, data, mode in entries:
            if data is None:
                info = _info(arcname, mode, 0)
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                tf.addfile(_info(arcname, mode, len(data)), io.BytesIO(data))
    return buf.getvalue()


def ar_member(name, data):
    hdr = (
        f"{name:<16}"
        f"{int(time.time()):<12}"
        f"{'0':<6}{'0':<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(hdr) == 60
    pad = b"\n" if len(data) % 2 else b""
    return hdr + data + pad


def build(build_dir, version, rev, out_dir):
    bun = open(os.path.join(build_dir, "bun"), "rb").read()
    shim = open(os.path.join(build_dir, "libshim.dylib"), "rb").read()
    ent = open(os.path.join(build_dir, "ent.xml"), "rb").read()
    postinst = open(os.path.join(HERE, "postinst"), "rb").read()

    for label, blob in (("bun", bun), ("libshim.dylib", shim)):
        if blob[:4] not in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            raise SystemExit(f"{label} is not a Mach-O arm64 binary: magic={blob[:4].hex()}")

    installed_kb = (len(bun) + len(shim) + len(ent) + 1023) // 1024
    control = CONTROL_TEMPLATE.format(version=version, rev=rev, installed_kb=installed_kb).encode()

    control_entries = [
        ("./control", control, 0o644),
        ("./postinst", postinst, 0o755),
    ]
    # Explicit dirs first (depth order), then files. Arcnames carry trailing '/' for dirs.
    data_entries = [
        ("./usr/", None, 0o755),
        ("./usr/local/", None, 0o755),
        ("./usr/local/agent2api/", None, 0o755),
        ("./usr/local/agent2api/bun/", None, 0o755),
        (f".{INSTALL_DIR}/bun", bun, 0o755),
        (f".{INSTALL_DIR}/libshim.dylib", shim, 0o755),
        (f".{INSTALL_DIR}/ent.xml", ent, 0o644),
    ]

    blob = (b"!<arch>\n"
            + ar_member("debian-binary", b"2.0\n")
            + ar_member("control.tar.gz", tar_gz(control_entries))
            + ar_member("data.tar.gz", tar_gz(data_entries)))

    os.makedirs(out_dir, exist_ok=True)
    deb_name = f"com.agent2api.bun-ios_{version}-{rev}_iphoneos-arm64e.deb"
    deb_path = os.path.join(out_dir, deb_name)
    with open(deb_path, "wb") as f:
        f.write(blob)
    sha = hashlib.sha256(blob).hexdigest()
    with open(os.path.join(out_dir, "SHA256SUMS.txt"), "w", newline="\n") as f:
        f.write(f"{sha}  {deb_name}\n")
        f.write(f"bun_raw_bytes  {len(bun)}\n")
        f.write(f"libshim_bytes  {len(shim)}\n")
    print(f"DEB: {os.path.abspath(deb_path)} ({len(blob)} bytes)")
    print(f"SHA256: {sha}")
    verify(deb_path)
    return deb_path


def verify(deb_path):
    """Re-open the DEB and assert the structural invariants dpkg needs."""
    b = open(deb_path, "rb").read()
    assert b[:8] == b"!<arch>\n"
    off, parts, names = 8, {}, []
    while off < len(b):
        hdr = b[off:off + 60]
        assert hdr[58:60] == b"`\n"
        name = hdr[:16].decode("ascii").strip()
        size = int(hdr[48:58].decode("ascii").strip())
        assert "/" not in name, f"ar member name must not contain '/': {name!r}"
        assert name not in parts, f"duplicate ar member: {name}"
        parts[name] = b[off + 60:off + 60 + size]
        names.append(name)
        off += 60 + size + (size % 2)
    assert names == ["debian-binary", "control.tar.gz", "data.tar.gz"], names
    assert parts["debian-binary"] == b"2.0\n"

    with tarfile.open(fileobj=io.BytesIO(parts["control.tar.gz"]), mode="r:gz") as tf:
        cnames = tf.getnames()
        assert "./control" in cnames and "./postinst" in cnames, cnames
        ctl = tf.extractfile("./control").read().decode()
        assert "Package: com.agent2api.bun-ios" in ctl
        assert "Architecture: iphoneos-arm64e" in ctl
        pi = tf.extractfile("./postinst").read()
        assert pi.startswith(b"#!/bin/sh")
        assert b"AGENT2API_BUN_PATH" in pi and b"BUN_JSC_useConcurrentJIT" in pi

    with tarfile.open(fileobj=io.BytesIO(parts["data.tar.gz"]), mode="r:gz") as tf:
        members = tf.getmembers()
        seen_file = False
        for m in members:
            if m.isfile():
                seen_file = True
            elif seen_file:
                raise AssertionError(f"directory entry after file: {m.name}")
            assert not m.name.startswith("./var/jb"), f"/var/jb entry forbidden: {m.name}"
        by = {m.name: m for m in members}
        for req in ("./usr", "./usr/local", "./usr/local/agent2api", "./usr/local/agent2api/bun"):
            assert by[req].isdir(), req
        for req in ("/usr/local/agent2api/bun/bun",
                    "/usr/local/agent2api/bun/libshim.dylib",
                    "/usr/local/agent2api/bun/ent.xml"):
            assert "." + req in by, req
    print("VERIFY OK (ar header, dirs-before-files, no /var/jb, control, postinst)")


def self_test():
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="bun-deb-test-")
    try:
        fake = b"\xcf\xfa\xed\xfe" + b"\x00" * 64
        open(os.path.join(tmp, "bun"), "wb").write(fake)
        open(os.path.join(tmp, "libshim.dylib"), "wb").write(fake)
        open(os.path.join(tmp, "ent.xml"), "wb").write(b"<plist/>")
        out = os.path.join(tmp, "out")
        build(tmp, "0.0.0", "1", out)
        assert os.path.isfile(os.path.join(out, "SHA256SUMS.txt"))
        print("SELF_TEST: PASS")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="directory holding bun, libshim.dylib, ent.xml")
    ap.add_argument("--version", default="1.5.0")
    ap.add_argument("--rev", default="1")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        self_test()
        return
    if not a.dir:
        raise SystemExit("--dir is required")
    build(a.dir, a.version, a.rev, a.out)


if __name__ == "__main__":
    main()
