#!/usr/bin/env python3
"""Build the OpenWrt 24 (.ipk) package for Free World lite.

OpenWrt .ipk files are gzip-compressed tar archives (not `ar`) that hold
`./debian-binary`, `./data.tar.gz` and `./control.tar.gz`.  Everything is
written here so the build needs no Linux tooling.

Usage:  python packaging/build-ipk.py [--arch ARCH] [output-dir]
"""
import argparse
import io
import os
import sys
import tarfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent

NAME = "vless-lite"
VER = "1.11.3-r1"
MTIME = int(time.time())

# Target architecture -> Go binary built for it (see README build commands).
ARCHES = {
    "mipsel_24kc": "vlessclient_mipsle",
    "aarch64_cortex-a53": "vlessclient_arm64",
}
DEFAULT_ARCH = "mipsel_24kc"


def package_files(arch):
    """Return (path inside the package, source file, mode) tuples."""
    binary = ARCHES[arch]
    return [
        ("usr/bin/vlessclient", SRC / binary, 0o755),
        ("usr/bin/vless-fw", SRC / "openwrt/usr/bin/vless-fw", 0o755),
        ("etc/init.d/vless", SRC / "openwrt/etc/init.d/vless", 0o755),
        ("usr/share/vless/vless.config", SRC / "openwrt/etc/config/vless", 0o644),
        ("usr/share/luci/menu.d/vless.json", SRC / "openwrt/usr/share/luci/menu.d/vless.json", 0o644),
        ("usr/share/ucode/luci/controller/admin/vless.uc",
         SRC / "openwrt/usr/share/ucode/luci/controller/admin/vless.uc", 0o644),
        ("usr/share/ucode/luci/template/vless/index.ut",
         SRC / "openwrt/usr/share/ucode/luci/template/vless/index.ut", 0o644),
        # Served by LuCI itself (port 80), not by the daemon, so the page's
        # tabs keep working even if the API port cannot be reached.
        ("www/luci-static/resources/vless/app.js", SRC / "app.js", 0o644),
    ]

DIRS = [
    "etc", "etc/init.d", "etc/vless", "etc/vless/lists",
    "usr", "usr/bin", "usr/share", "usr/share/vless",
    "usr/share/luci", "usr/share/luci/menu.d",
    "usr/share/ucode", "usr/share/ucode/luci",
    "usr/share/ucode/luci/controller", "usr/share/ucode/luci/controller/admin",
    "usr/share/ucode/luci/template", "usr/share/ucode/luci/template/vless",
    "www", "www/luci-static", "www/luci-static/resources",
    "www/luci-static/resources/vless",
]

TEXT_SUFFIXES = {".json", ".uc", ".ut", ".config", ".sh", ".js", ".md"}
TEXT_NAMES = {"vless", "vless-fw", "post-install", "pre-deinstall",
              "post-deinstall", "control"}


def read_text(path: Path) -> bytes:
    data = path.read_bytes()
    if path.name in TEXT_NAMES or path.suffix in TEXT_SUFFIXES:
        data = data.replace(b"\r\n", b"\n")
    return data


def tarinfo(name: str, mode: int, size: int = 0, kind=tarfile.REGTYPE) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.mode = mode
    ti.size = size
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.mtime = MTIME
    return ti


def add_dir(tf: tarfile.TarFile, name: str) -> None:
    entry = "./" if name == "" else "./" + name + "/"
    tf.addfile(tarinfo(entry, 0o755, kind=tarfile.DIRTYPE))


def add_file(tf: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
    tf.addfile(tarinfo("./" + name, mode, len(data)), io.BytesIO(data))


def make_data_tar(files) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        add_dir(tf, "")
        for d in DIRS:
            add_dir(tf, d)
        for name, src, mode in files:
            add_file(tf, name, read_text(src), mode)
    return buf.getvalue()


def make_control_tar(installed_size: int, arch: str) -> bytes:
    control = (
        f"Package: {NAME}\n"
        f"Version: {VER}\n"
        "Depends: libc, nftables, dnsmasq, luci-base, uclient-fetch\n"
        f"Source: {NAME}\n"
        f"SourceName: {NAME}\n"
        "License: MIT\n"
        "Section: net\n"
        "Priority: optional\n"
        "Maintainer: Free World lite\n"
        f"Architecture: {arch}\n"
        f"Installed-Size: {installed_size}\n"
        "Description: Free World lite - VLESS/VMess/Shadowsocks transparent proxy with LuCI\n"
    ).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        add_dir(tf, "")
        add_file(tf, "control", control, 0o644)
        add_file(tf, "postinst", read_text(HERE / "post-install"), 0o755)
        add_file(tf, "prerm", read_text(HERE / "pre-deinstall"), 0o755)
    return buf.getvalue()


def main() -> None:
    ap = argparse.ArgumentParser(description="Build a Free World lite .ipk package")
    ap.add_argument("out", nargs="?", default=str(SRC / "dist"),
                    help="output directory (default: dist/)")
    ap.add_argument("--arch", default=os.environ.get("PKG_ARCH", DEFAULT_ARCH),
                    choices=sorted(ARCHES),
                    help=f"OpenWrt package architecture (default: {DEFAULT_ARCH})")
    args = ap.parse_args()

    out = Path(args.out)
    arch = args.arch
    files = package_files(arch)
    for _, src, _ in files:
        if not src.is_file():
            ap.error(f"missing build input {src}; build the {ARCHES[arch]} Go binary first")

    out.mkdir(parents=True, exist_ok=True)
    installed_size = sum(os.path.getsize(src) for _, src, _ in files)

    data_tar = make_data_tar(files)
    control_tar = make_control_tar(installed_size, arch)

    # Outer container: a gzip tar with the three members OpenWrt's opkg expects.
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w:gz", compresslevel=9) as tf:
        add_file(tf, "debian-binary", b"2.0\n", 0o644)
        add_file(tf, "data.tar.gz", data_tar, 0o644)
        add_file(tf, "control.tar.gz", control_tar, 0o644)
    ipk = outer.getvalue()

    dest = out / f"{NAME}_{VER}_{arch}.ipk"
    dest.write_bytes(ipk)

    print(f"built {dest} ({len(ipk)} bytes)")
    print(f"  control.tar.gz {len(control_tar)} bytes")
    print(f"  data.tar.gz    {len(data_tar)} bytes")
    print(f"  installed-size {installed_size} bytes")


if __name__ == "__main__":
    main()
