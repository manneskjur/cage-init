"""Release inputs are explicit even in a standalone tree without Git."""

from pathlib import Path

import _sources
import pytest


def test_only_declared_inputs_are_selected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_sources, "UNIT_ROOT", tmp_path)
    for name in _sources.BUILD_FILES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    (tmp_path / "scripts/scratch.py").touch()
    assert [path.relative_to(tmp_path).as_posix() for _, path in _sources._build_files()] == list(
        _sources.BUILD_FILES
    )


def test_missing_input_stops_packaging(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sources, "UNIT_ROOT", tmp_path)
    with pytest.raises(SystemExit, match="missing release input: " + _sources.BUILD_FILES[0]):
        list(_sources._build_files())


def test_linked_input_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sources, "UNIT_ROOT", tmp_path)
    path = tmp_path / _sources.BUILD_FILES[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    other = tmp_path / "private"
    other.touch()
    path.symlink_to(other)
    with pytest.raises(SystemExit, match="linked release input"):
        list(_sources._build_files())
