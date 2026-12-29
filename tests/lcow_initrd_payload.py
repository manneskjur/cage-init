"""Small synthetic Windows LCOW initrd payloads for script tests.

Nothing here downloads or builds: the payload has the exact file set and a
gzip cpio initrd with the hcsshim guest essentials.
"""

from __future__ import annotations

import gzip
import io
import json
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from _lcow_initrd import (
    COMPONENTS,
    COMPONENTS_SCHEMA,
    CPIO_TRAILER,
    INITRD,
    KERNEL_RECORD,
    _align4,
)


@dataclass(frozen=True, slots=True)
class Entry:
    """One archive member: a directory, a regular file or a symbolic link."""

    mode: int
    data: bytes = b""

    @classmethod
    def directory(cls) -> Entry:
        return cls(stat.S_IFDIR | 0o755)

    @classmethod
    def file(cls, data: bytes, *, executable: bool) -> Entry:
        return cls(stat.S_IFREG | (0o755 if executable else 0o644), data)

    @classmethod
    def symlink(cls, target: str) -> Entry:
        return cls(stat.S_IFLNK | 0o777, target.encode("utf-8"))


def _header(name: bytes, entry: Entry, inode: int) -> bytes:
    fields = (
        inode,
        entry.mode,
        0,  # uid
        0,  # gid
        2 if stat.S_ISDIR(entry.mode) else 1,
        0,  # modification time
        len(entry.data),
        0,
        0,
        0,
        0,
        len(name),
        0,
    )
    return ("070701" + "".join(f"{field:08x}" for field in fields)).encode("ascii")


def cpio_newc(entries: Mapping[str, Entry], *, trailer: bool = True) -> bytes:
    """Serialise *entries* as root-owned cpio newc in path order, parents first."""
    stream = io.BytesIO()
    for inode, path in enumerate(sorted(entries), start=1):
        if not path or path.startswith("/") or ".." in path.split("/"):
            raise ValueError(f"unsafe initrd path: {path!r}")
        _write(stream, path, entries[path], inode)
    if trailer:
        _write(stream, CPIO_TRAILER, Entry(0), 0)
    return stream.getvalue()


def _write(stream: io.BytesIO, path: str, entry: Entry, inode: int) -> None:
    name = path.encode("utf-8") + b"\0"
    raw = _header(name, entry, inode) + name
    stream.write(raw + b"\0" * (_align4(len(raw)) - len(raw)))
    stream.write(entry.data + b"\0" * (_align4(len(entry.data)) - len(entry.data)))


def gzip_bytes(payload: bytes) -> bytes:
    """Deterministic gzip: no timestamp or file name, fixed compression level."""
    stream = io.BytesIO()
    with gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=9, mtime=0) as archive:
        archive.write(payload)
    return stream.getvalue()


def guest_entries() -> dict[str, Entry]:
    """The members a kernel without loadable modules needs from hcsshim's guest."""
    return {
        "bin": Entry.directory(),
        "run": Entry.directory(),
        "sbin": Entry.directory(),
        "sbin/mkfs.ext4": Entry.file(b"mkfs", executable=True),
        "sbin/runc": Entry.file(b"runc", executable=True),
        "init": Entry.file(b"hcsshim init", executable=True),
    }


KERNEL_RELEASE = {
    "repository": "manneskjur/cage-kernel",
    "version": "0.6.0",
    "sha256sums_sha256": "1" * 64,
    "manifest_sha256": "2" * 64,
}


def kernel_record(
    *, module_files: list[str] | None = None, release: Mapping[str, str] = KERNEL_RELEASE
) -> dict:
    return {
        "release": dict(release),
        "kernel_sha256": "3" * 64,
        "modules_sha256": "4" * 64,
        "module_files": [] if module_files is None else module_files,
    }


HCSSHIM = {
    "kind": "go-module",
    "module": "github.com/Microsoft/hcsshim",
    "version": "v0.15.0",
    "sum": "h1:hcsshim",
}
RUNC = "debian:runc=1.1.5+ds1-1+deb12u1"
RUNC_NOTICE = "metadata/notices/debian/runc_1.1.5+ds1-1+deb12u1/runc.copyright"
RECIPE = "metadata/recipe/BUILD.bazel"


def components_record(
    entries: Mapping[str, Entry],
    *,
    hcsshim: Mapping[str, str] = HCSSHIM,
    kernel_release: Mapping[str, str] = KERNEL_RELEASE,
) -> dict:
    """A `components.json` attributing every regular file of *entries*."""
    return {
        "schema_version": COMPONENTS_SCHEMA,
        "platform": "windows",
        "components": {
            "hcsshim": dict(hcsshim),
            "go": {"kind": "go", "version": "go1.26.11"},
            RUNC: {
                "kind": "debian",
                "source": "runc",
                "version": "1.1.5+ds1-1+deb12u1",
                "packages": ["runc"],
                "notices": [RUNC_NOTICE],
            },
            "cage-kernel": {
                "kind": "cage-kernel",
                **kernel_release,
                "source": {"name": "kernel", "version": "6.6.0"},
            },
        },
        "files": {
            name: [RUNC] if "runc" in name else ["go", "hcsshim"]
            for name, entry in entries.items()
            if stat.S_ISREG(entry.mode)
        },
        "recipe": [RECIPE],
    }


def make_payload(
    root: Path,
    *,
    initrd: Mapping[str, Entry] | None = None,
    record: dict | None = None,
    components: dict | None = None,
) -> Path:
    """Write a payload that passes verification unless a parameter breaks it."""
    entries = guest_entries() if initrd is None else initrd
    files = {
        INITRD: gzip_bytes(cpio_newc(entries)),
        f"metadata/{COMPONENTS}": json.dumps(
            components_record(entries) if components is None else components
        ).encode("utf-8"),
        RUNC_NOTICE: b"Files: *\nLicense: Apache-2.0\n",
        RECIPE: b"# the build\n",
        f"metadata/{KERNEL_RECORD}": json.dumps(
            kernel_record() if record is None else record
        ).encode("utf-8"),
    }
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root
