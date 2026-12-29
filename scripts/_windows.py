"""The Windows LCOW amd64 guest initrd, and its release payload.

The initrd is hcsshim's guest, the Debian programs it runs and the modules of the
cage-kernel release it boots with. It arrives as a directory that also holds the
records of what it was built from; this verifies and packages that directory.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from _common import LOCAL_ROOT, UNIT_ROOT, file_record, repo_path

PLATFORM = "windows"
ARCHITECTURE = "amd64"
RECIPE_DIR = UNIT_ROOT / PLATFORM
DEFAULT_ARTIFACT_DIR = LOCAL_ROOT / "cage-init" / PLATFORM / "lcow"
INITRD_ASSET = f"{PLATFORM}-{ARCHITECTURE}-lcow-initrd.img"


def _recipe_module(name: str) -> ModuleType:
    """A module of `windows/`, whose scripts also run on their own."""
    sys.path.insert(0, str(RECIPE_DIR))
    path = RECIPE_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"cage_init_{name.replace('-', '_')}", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {repo_path(path)}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def payload_problems(payload: Path) -> list[str]:
    """Why *payload* is not a complete initrd and its records; empty if it is."""
    if errors := _recipe_module("verify-lcow-initrd").verify(payload):
        return errors
    components = components_record(payload)["components"]
    release = kernel_record(payload)["release"]
    kernel = components.get("cage-kernel", {})
    if {key: kernel.get(key) for key in release} != release:
        return ["components.json and kernel.json name different cage-kernel releases"]
    if components.get("hcsshim", {}).get("kind") != "go-module":
        return ["components.json names no hcsshim release"]
    return []


def kernel_record(payload: Path) -> dict[str, Any]:
    """The verified payload's `metadata/kernel.json`."""
    return json.loads((payload / "metadata" / "kernel.json").read_text(encoding="utf-8"))


def components_record(payload: Path) -> dict[str, Any]:
    """The verified payload's `metadata/components.json`."""
    return json.loads((payload / "metadata" / "components.json").read_text(encoding="utf-8"))


def verify(args: argparse.Namespace) -> int:
    errors = payload_problems(args.artifact_dir.resolve(strict=False))
    for error in errors:
        print(f"windows lcow initrd: {error}")
    return 1 if errors else 0


# -- Release -----------------------------------------------------------------


def release_asset_names() -> tuple[str, ...]:
    return (INITRD_ASSET,)


def package_release(artifact_dir: Path, release_dir: Path) -> dict[str, object]:
    """Write the initrd release asset; return this platform's manifest entry."""
    payload = artifact_dir.resolve(strict=False)
    if errors := payload_problems(payload):
        raise SystemExit(
            f"{repo_path(payload)} is not a releasable LCOW initrd: {'; '.join(errors)}"
        )
    record = kernel_record(payload)
    components = components_record(payload)["components"]
    hcsshim = components["hcsshim"]
    initrd = release_dir / INITRD_ASSET
    shutil.copyfile(payload / "initrd.img", initrd)
    return {
        "architecture": ARCHITECTURE,
        "sources": {"hcsshim": {key: hcsshim[key] for key in ("module", "version", "sum")}},
        "kernel_release": record["release"],
        "kernel_sha256": record["kernel_sha256"],
        "modules_sha256": record["modules_sha256"],
        "initrd": {"name": initrd.name, **file_record(initrd)},
        "components": sorted(components),
    }


# -- Command line ------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """Add the `windows` command group."""
    group = subparsers.add_parser("windows", help="Windows LCOW amd64 guest initrd")
    commands = group.add_subparsers(dest="windows_command", required=True)
    verify_command = commands.add_parser("verify", help="verify a built initrd and its records")
    verify_command.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    verify_command.set_defaults(handler=verify)
