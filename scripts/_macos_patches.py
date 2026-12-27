"""Cage's vminitd patches: which, in what order, what they may touch, and proof they shipped.

The macOS initfs is built from the pinned `apple/containerization` revision with
these patches applied, in order and each exactly once, to a clean checkout
before upstream's `make init`. A patch may change only the guest agent
(`vminitd/Sources/`) and its upstream test suite (`Tests/VminitdCoreTests/`):
the host-side Containerization library Cage links stays upstream's.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from pathlib import Path

from _common import UNIT_ROOT, file_sha256, repo_path, run

PATCHES_DIR = UNIT_ROOT / "macos" / "patches"
#: Applied in this order, each exactly once.
PATCHES = (
    "vminitd-mount-idmap.patch",
    "vminitd-live-volume-root.patch",
    "vminitd-swift-6.4-entrypoint.patch",
)
PATCH_ALLOWED_PREFIXES = ("vminitd/Sources/", "Tests/VminitdCoreTests/")
#: A literal each marked patch compiles into `vminitd`, so a built initfs proves
#: it holds the patched agent, not one built from an unpatched checkout. The
#: entry point patch changes no behaviour a literal could witness; it is held
#: by the patch digests the build records instead.
PATCH_MARKERS = {
    "vminitd-mount-idmap.patch": b"ID-mapped mount staging",
    "vminitd-live-volume-root.patch": b"Cage live view",
}
#: The patches' own upstream-style Swift suites. They stage real mounts, so
#: `macos test-patch` runs them as root in a privileged Linux container.
PATCH_TEST_FILTER = "MountIDMappingTests|MountVolumeSubpathsTests|CageLiveVolumesTests"
#: What upstream's Linux dev image installs for the Swift build beyond its base
#: `swift` image (`images/linux-dev/Dockerfile`), and `strace` for the startup test.
PATCH_TEST_PACKAGES = ("libarchive-dev", "libbz2-dev", "liblzma-dev", "libssl-dev", "strace")
#: Where `macos test-patch` leaves the startup trace, in the checkout.
STARTUP_TRACE_FILE = ".local/vminitd-startup.trace"
#: Traces the built `vminitd` starting without `/proc`, as it does as PID 1, and
#: writes its system calls to `/tmp/startup.trace`. `--help` ends it after startup.
STARTUP_TRACE = """\
build="swift build --package-path vminitd --scratch-path /build/vminitd --product vminitd"
$build
unshare --mount --propagation private strace -f -qq -e trace=execve,mount,clone,clone3 \\
  -o /tmp/startup.trace \\
  sh -c 'umount -l /proc && exec "$0" --help' "$($build --show-bin-path)/vminitd" || true
"""


def patch_paths() -> tuple[Path, ...]:
    return tuple(PATCHES_DIR / name for name in PATCHES)


def patch_records() -> list[dict[str, str]]:
    """What a build records of the patches it applied: name and SHA-256, in order."""
    return [{"name": path.name, "sha256": file_sha256(path)} for path in patch_paths()]


def touched_paths(text: str) -> list[tuple[str, str]]:
    """`(old, new)` for every file a git patch changes."""
    return re.findall(r"^diff --git a/(\S+) b/(\S+)$", text, re.MULTILINE)


def added_lines(text: str) -> str:
    return "\n".join(
        line[1:]
        for line in text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )


def patch_problems() -> list[str]:
    """Why the unit's patch set is not one `macos create` may apply."""
    errors: list[str] = []
    on_disk = sorted(path.name for path in PATCHES_DIR.glob("*") if path.is_file())
    if on_disk != sorted(PATCHES):
        errors.append(
            f"{repo_path(PATCHES_DIR)} holds {on_disk}, but the patch list is {sorted(PATCHES)}"
        )
    if unknown := sorted(set(PATCH_MARKERS) - set(PATCHES)):
        errors.append(f"binary markers name patches that are not applied: {unknown}")
    for path in patch_paths():
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{repo_path(path)} is unreadable: {exc}")
            continue
        touched = touched_paths(text)
        if not touched:
            errors.append(f"{repo_path(path)} is not a git patch")
        for old, new in touched:
            for changed in (old, new):
                if not changed.startswith(PATCH_ALLOWED_PREFIXES):
                    errors.append(
                        f"{repo_path(path)} touches {changed}, outside "
                        f"{' and '.join(PATCH_ALLOWED_PREFIXES)}"
                    )
        marker = PATCH_MARKERS.get(path.name)
        if marker is not None and marker.decode() not in added_lines(text):
            errors.append(f"{repo_path(path)} adds no {marker.decode()!r}, its binary marker")
    return errors


def require_patches() -> None:
    if errors := patch_problems():
        raise SystemExit("cage-init's vminitd patches are unusable:\n" + "\n".join(errors))


def apply_patches(checkout: Path) -> None:
    """Apply every patch, in order and exactly once, to the clean *checkout*.

    The checkout must be exactly the pinned revision: a tree with any change
    could already hold a patch, or a stale one. Each patch must apply cleanly
    (`git apply --check`) and then reverse cleanly before the next is applied,
    so its whole result is present as written.
    """
    require_patches()
    status = run(
        # `.local/` is the build's own cache, which `prepare_checkout` keeps.
        ["git", "status", "--porcelain", "--untracked-files=all", "--", ".", ":(exclude).local"],
        cwd=checkout,
        capture=True,
    ).stdout
    if status.strip():
        raise SystemExit(
            f"refusing to patch {checkout}: it is not a clean checkout of the pinned "
            f"revision:\n{status}"
        )
    for path in patch_paths():
        run(["git", "apply", "--check", str(path)], cwd=checkout)
        run(["git", "apply", str(path)], cwd=checkout)
        # Before the next patch builds on it, so a later patch's edits to the
        # same lines cannot hide an incomplete one.
        run(["git", "apply", "--reverse", "--check", str(path)], cwd=checkout)


def marker_problems(found: Iterable[bytes], what: str) -> list[str]:
    """Why *what* lacks a patch's binary marker, given the markers *found* in it."""
    present = set(found)
    return [
        f"{what} lacks Cage's {name} (no {marker.decode()!r})"
        for name, marker in sorted(PATCH_MARKERS.items())
        if marker not in present
    ]


def markers_in_bytes(data: bytes) -> set[bytes]:
    return {marker for marker in PATCH_MARKERS.values() if marker in data}


def markers_in_file(path: Path, *, chunk_size: int = 1024 * 1024) -> set[bytes]:
    """Every marker *path*'s bytes hold, read in chunks that overlap by a marker's length.

    An ext4 image stores a small file's data in contiguous blocks, so a marker
    compiled into `vminitd` appears verbatim in the image; a marker split across
    discontiguous blocks would be missed, which refuses the image rather than
    accepting it.
    """
    overlap = max((len(marker) for marker in PATCH_MARKERS.values()), default=1) - 1
    found: set[bytes] = set()
    tail = b""
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(chunk_size), b""):
            window = tail + chunk
            found |= markers_in_bytes(window)
            tail = window[-overlap:] if overlap else b""
    return found


def startup_problems(trace: str) -> list[str]:
    """Why a traced start of `vminitd` could crash: it mounts `/proc` too late.

    Swift can trap in a thread that starts before `/proc` is mounted, so the
    mount must come before the first thread, whichever would win a race.
    """
    _, started, calls = trace.partition('vminitd", ["')
    if not started:
        return ["the trace does not show vminitd starting"]
    mounted = calls.find('"/proc", "proc"')
    if mounted == -1:
        return ["vminitd did not mount /proc"]
    if re.search(r"\bclone3?\(", calls[:mounted]):
        return ["vminitd started a thread before it mounted /proc"]
    return []


def test_script() -> str:
    """The script `macos test-patch` runs in the patched checkout, as root."""
    return (
        "set -euo pipefail; apt-get update -qq; "
        f"apt-get install -y -qq --no-install-recommends {' '.join(PATCH_TEST_PACKAGES)}; "
        f"swift test --scratch-path /build/scratch --filter {shlex.quote(PATCH_TEST_FILTER)}\n"
        f"{STARTUP_TRACE}"
        f"install -D -m 644 /tmp/startup.trace {STARTUP_TRACE_FILE}\n"
    )
