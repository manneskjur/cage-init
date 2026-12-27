"""Cage's vminitd patches: hygiene, application to the pinned revision, and proof in the initfs."""

from __future__ import annotations

import json
import os
import subprocess
import tarfile
from pathlib import Path

import _macos
import _macos_patches
import pytest
import sources_fixture

ENTRYPOINT_PATCH = """\
diff --git a/vminitd/Sources/vminitd/Application.swift b/vminitd/Sources/vminitd/Application.swift
--- a/vminitd/Sources/vminitd/Application.swift
+++ b/vminitd/Sources/vminitd/Application.swift
@@ -1 +1 @@
-old
+new
"""


def _git(root: Path, *argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *argv],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )


def _patch_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]) -> Path:
    directory = tmp_path / "patches"
    directory.mkdir()
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(_macos_patches, "PATCHES_DIR", directory)
    return directory


def _marked(marker: bytes) -> str:
    return (
        "diff --git a/vminitd/Sources/VminitdCore/Mount.swift "
        "b/vminitd/Sources/VminitdCore/Mount.swift\n"
        f'+    throw Error("{marker.decode()}: failed")\n'
    )


def _valid_patches() -> dict[str, str]:
    return {
        name: _marked(_macos_patches.PATCH_MARKERS[name])
        if name in _macos_patches.PATCH_MARKERS
        else ENTRYPOINT_PATCH
        for name in _macos_patches.PATCHES
    }


def test_the_units_patches_are_usable() -> None:
    assert _macos_patches.patch_problems() == []


def test_a_well_formed_patch_set_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_dir(tmp_path, monkeypatch, _valid_patches())
    assert _macos_patches.patch_problems() == []


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ("extra", "holds"),
        ("missing", "holds"),
        ("host library", "outside"),
        ("not a patch", "is not a git patch"),
        ("unmarked", "binary marker"),
        ("marker only in context", "binary marker"),
    ],
)
def test_a_patch_set_that_breaks_the_rules_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, error: str
) -> None:
    files = _valid_patches()
    marked = next(iter(_macos_patches.PATCH_MARKERS))
    marker = _macos_patches.PATCH_MARKERS[marked].decode()
    if change == "extra":
        files["stray.patch"] = ENTRYPOINT_PATCH
    elif change == "missing":
        del files[marked]
    elif change == "host library":
        files[marked] += (
            "diff --git a/Sources/Containerization/Mount.swift "
            "b/Sources/Containerization/Mount.swift\n"
        )
    elif change == "not a patch":
        files[marked] = f"+{marker}\n"
    elif change == "unmarked":
        files[marked] = ENTRYPOINT_PATCH
    else:
        files[marked] = ENTRYPOINT_PATCH + f" {marker}\n"
    _patch_dir(tmp_path, monkeypatch, files)
    problems = _macos_patches.patch_problems()
    assert any(error in problem for problem in problems), problems
    with pytest.raises(SystemExit, match="vminitd patches are unusable"):
        _macos_patches.require_patches()


def test_a_checkout_with_any_change_is_not_patched(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    (tmp_path / "README").write_text("upstream\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "upstream")
    (tmp_path / "stale.swift").write_text("// a previous build's patch\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="not a clean checkout"):
        _macos_patches.apply_patches(tmp_path)


_STARTED = '7 execve("/usr/bin/sh", ["sh", "-c", "exec \\"$0\\"", "/b/vminitd"], 0x1) = 0\n'
_STARTED += "7 clone(child_stack=NULL, flags=SIGCHLD) = 8\n"
_STARTED += '7 execve("/b/vminitd", ["/b/vminitd", "--help"], 0x1) = 0\n'
_MOUNT = '7 mount("proc", "/proc", "proc", 0, "") = 0\n'
_THREAD = "7 clone3({flags=CLONE_VM|CLONE_THREAD}, 88) = 9\n"


@pytest.mark.parametrize(
    ("trace", "error"),
    [
        (_STARTED + _MOUNT + _THREAD, None),
        (_STARTED + _THREAD + _MOUNT, "started a thread before"),
        (_STARTED + _THREAD.replace("clone3", "clone") + _MOUNT, "started a thread before"),
        (_STARTED + _THREAD, "did not mount /proc"),
        ("", "does not show vminitd starting"),
    ],
)
def test_proc_must_be_mounted_before_the_first_thread(trace: str, error: str | None) -> None:
    problems = _macos_patches.startup_problems(trace)
    assert (problems == []) if error is None else (error in problems[0])


def test_markers_are_found_across_read_boundaries(tmp_path: Path) -> None:
    marker = next(iter(_macos_patches.PATCH_MARKERS.values()))
    image = tmp_path / "initfs.ext4"
    for offset in range(len(marker) + 1):
        image.write_bytes(b"\0" * (16 - offset) + marker + b"\0" * 16)
        assert marker in _macos_patches.markers_in_file(image, chunk_size=16)
    image.write_bytes(b"\0" * 64)
    assert _macos_patches.marker_problems(
        _macos_patches.markers_in_file(image, chunk_size=16), "initfs.ext4"
    ) == [
        f"initfs.ext4 lacks Cage's {name} (no {value.decode()!r})"
        for name, value in sorted(_macos_patches.PATCH_MARKERS.items())
    ]


def _payload(tmp_path: Path) -> Path:
    pins = _macos.load_pins()
    found = {
        _macos.CONTAINERIZATION: {"kind": "git", "url": pins["url"], "commit": pins["revision"]},
        _macos.SWIFT_STATIC_SDK: {
            "kind": _macos.SWIFT_STATIC_SDK,
            "url": "https://example.invalid/sdk.artifactbundle.tar.gz",
            "sha256": "d" * 64,
            "swift_tag": "swift-6.3-RELEASE",
        },
    }
    return sources_fixture.macos_payload(
        tmp_path / "payload",
        pins,
        {
            "schema_version": _macos.COMPONENTS_SCHEMA,
            "platform": "macos",
            "components": found,
            "files": {_macos.INITFS_FILE: sorted(found)},
            "link_evidence": sources_fixture.sdk_link_evidence(
                sources_fixture.initfs_bytes(),
                sources_fixture.SDK_LIBRARIES,
                sources_fixture.SDK_LINKED,
            ),
        },
    )


def test_a_payload_records_and_proves_its_patches(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    pins = _macos.load_pins()
    assert _macos.payload_problems(payload, pins=pins) == []
    record = json.loads((payload / _macos.BUILD_RECORD).read_text(encoding="utf-8"))
    assert [patch["name"] for patch in record["patches"]] == list(_macos_patches.PATCHES)


def test_a_payload_built_with_other_patches_is_refused(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    pins = _macos.load_pins()
    record = _macos.build_record(pins)
    for patches in ([], record["patches"][::-1], [{**record["patches"][0], "sha256": "0" * 64}]):
        (payload / _macos.BUILD_RECORD).write_text(
            json.dumps({**record, "patches": patches}), encoding="utf-8"
        )
        assert any(
            "other vminitd patches" in problem
            for problem in _macos.payload_problems(payload, pins=pins)
        )


def test_an_initfs_without_the_patched_vminitd_is_refused(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    pins = _macos.load_pins()
    unpatched = sources_fixture.initfs_bytes(markers=False)
    (payload / _macos.INITFS_FILE).write_bytes(unpatched)
    problems = _macos.payload_problems(payload, pins=pins)
    assert any("lacks Cage's vminitd-mount-idmap.patch" in problem for problem in problems)
    with pytest.raises(SystemExit, match="not a releasable macOS initfs"):
        _macos.package_release(payload, tmp_path / "out")


def _pinned_vminitd_checkout(root: Path) -> Path:
    """The pinned revision's guest agent and its tests: the only paths a patch may touch."""
    pins = _macos.load_pins()
    if "TEST_SRCDIR" in os.environ:
        # Bazel checks the digest. Check the archive revision against the builder pin.
        runfiles = Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"]
        prefix = f"containerization-{pins['revision']}/"
        with tarfile.open(runfiles / os.environ["CONTAINERIZATION_ARCHIVE"]) as archive:
            paths = tuple(prefix + path for path in _macos_patches.PATCH_ALLOWED_PREFIXES)
            for member in archive:
                if member.name.startswith(paths):
                    archive.extract(member, root, filter="data")
        checkout = root / prefix
        _git(checkout, "init", "-q")
        _git(checkout, "add", "-A")
        _git(checkout, "commit", "-qm", pins["revision"])
        return checkout
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "remote", "add", "origin", pins["url"])
    _git(root, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", pins["revision"])
    _git(
        root,
        "sparse-checkout",
        "set",
        "--no-cone",
        *(f"/{prefix}" for prefix in _macos_patches.PATCH_ALLOWED_PREFIXES),
    )
    _git(root, "checkout", "-q", "--detach", "FETCH_HEAD")
    assert _git(root, "rev-parse", "HEAD").stdout.strip() == pins["revision"]
    return root


def test_the_patches_apply_exactly_once_to_the_pinned_revision(tmp_path: Path) -> None:
    """The pin moves only with its patches."""
    checkout = _pinned_vminitd_checkout(tmp_path / "containerization")
    _macos_patches.apply_patches(checkout)
    for path in _macos_patches.patch_paths():
        again = subprocess.run(
            ["git", "apply", "--check", str(path)],
            cwd=checkout,
            capture_output=True,
            check=False,
        )
        assert again.returncode != 0, f"{path.name} applies a second time"
    changed = _git(checkout, "status", "--porcelain", "--untracked-files=all").stdout
    for line in changed.splitlines():
        assert line[3:].startswith(_macos_patches.PATCH_ALLOWED_PREFIXES), line
