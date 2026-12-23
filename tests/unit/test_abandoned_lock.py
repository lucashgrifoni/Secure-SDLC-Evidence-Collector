"""A lock left by a killed process gives way to the next writer, and no other lock does."""

from __future__ import annotations

import errno
import logging
import multiprocessing
import os
import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from multiprocessing.process import BaseProcess
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.exporters import _atomic
from evidence_collector.exporters._atomic import write_all_or_nothing, write_atomic

_REPORTS = ("bundle.json", "report.md", "summary.html")


def _write_until_killed(directory: str, started: Any) -> None:
    """Move the old reports aside, as a write does half way, and stay there."""
    replace = os.replace

    def stop_after_the_first(source: Path, target: Path) -> None:
        replace(source, target)
        started.set()
        multiprocessing.Event().wait()

    os.replace = stop_after_the_first  # type: ignore[assignment]
    write_all_or_nothing({Path(directory) / name: "killed" for name in _REPORTS})


@contextmanager
def _writer(directory: Path) -> Iterator[BaseProcess]:
    context = multiprocessing.get_context("spawn")
    started = context.Event()
    process = context.Process(target=_write_until_killed, args=(str(directory), started))
    process.start()
    try:
        assert started.wait(30), "the writer did not start to write"
        yield process
    finally:
        process.kill()
        process.join(30)


def _write(directory: Path, content: str) -> None:
    write_all_or_nothing({directory / name: content for name in _REPORTS})


def _read(directory: Path) -> list[str]:
    return [(directory / name).read_text(encoding="utf-8") for name in _REPORTS]


def test_the_lock_of_a_killed_process_is_taken_over(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _write(tmp_path, "old")
    with _writer(tmp_path) as writer:
        assert (tmp_path / ".bundle.json.lock").exists()

    _write(tmp_path, "new")

    assert _read(tmp_path) == ["new"] * 3
    assert list(tmp_path.glob(".*.lock")) == []
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 3, "one for each file of the set"
    assert f"pid={writer.pid}" in warnings[0].getMessage()
    leftover = next(tmp_path.glob(".bundle.json~o*"))
    assert leftover.name in warnings[0].getMessage()
    assert leftover.read_text(encoding="utf-8") == "old", "the only copy of the last release"


def test_the_lock_of_a_live_process_is_refused(tmp_path: Path) -> None:
    _write(tmp_path, "old")
    with _writer(tmp_path) as writer:
        with pytest.raises(OSError, match="Another writer owns") as refused:
            write_atomic(tmp_path / "bundle.json", "new")

        assert f"pid={writer.pid}" in str(refused.value)
        assert (tmp_path / ".bundle.json.lock").exists()


_HERE = f"host={socket.gethostname()}"
_GUARDED = f"system-lock={sys.platform}"


@pytest.mark.parametrize(
    "owner",
    [
        ["pid=1", _HERE, "started=2026-12-22T10:00:00+00:00"],
        ["pid=1", "host=another-machine", _GUARDED],
        ["pid=1", _HERE, "system-lock=another-system"],
        [],
    ],
    ids=["older-version", "another-machine", "another-system", "empty"],
)
def test_a_lock_this_process_cannot_judge_is_refused(tmp_path: Path, owner: list[str]) -> None:
    """Nobody holds these for this system, and that says nothing about their writer."""
    lock = tmp_path / ".bundle.json.lock"
    content = "".join(f"{line}\n" for line in owner)
    lock.write_text(content, encoding="utf-8")

    with pytest.raises(OSError, match="Another writer owns"):
        write_atomic(tmp_path / "bundle.json", "new")

    assert lock.read_text(encoding="utf-8") == content
    assert [path.name for path in tmp_path.iterdir()] == [lock.name]


def test_the_refusal_shows_nothing_but_the_writer(tmp_path: Path) -> None:
    """The name of a lock can be a link to any file, and the error goes to the log."""
    lock = tmp_path / ".bundle.json.lock"
    lock.write_text("pid=12\naws_secret_access_key=x1y2\npid=not-a-pid\n", encoding="utf-8")

    with pytest.raises(OSError, match="Another writer owns") as refused:
        write_atomic(tmp_path / "bundle.json", "new")

    assert "(pid=12)" in str(refused.value)
    assert "x1y2" not in str(refused.value)
    assert "not-a-pid" not in str(refused.value)


def test_the_refusal_stays_short_for_a_large_file(tmp_path: Path) -> None:
    (tmp_path / ".bundle.json.lock").write_text("pid=12\n" * 500_000, encoding="utf-8")

    with pytest.raises(OSError, match="Another writer owns") as refused:
        write_atomic(tmp_path / "bundle.json", "new")

    assert str(refused.value).count("pid=12") == 1


@pytest.mark.skipif(sys.platform == "win32", reason="no such files on Windows")
@pytest.mark.parametrize("linked", [False, True], ids=["pipe", "link-to-a-pipe"])
def test_a_pipe_in_place_of_the_lock_does_not_stop_the_command(
    tmp_path: Path, linked: bool
) -> None:
    """Opening a pipe to read it waits for somebody to write."""
    lock = tmp_path / ".bundle.json.lock"
    pipe = tmp_path / "pipe" if linked else lock
    if sys.platform != "win32":
        os.mkfifo(pipe)
    if linked:
        lock.symlink_to(pipe)
    refused: list[str] = []

    def write() -> None:
        try:
            write_atomic(tmp_path / "bundle.json", "new")
        except OSError as exc:
            refused.append(str(exc))

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    writer.join(10)

    assert not writer.is_alive(), "still waiting for the pipe"
    assert "Another writer owns" in refused[0]


@pytest.mark.skipif(os.name == "nt", reason="a link needs a privilege on Windows")
def test_a_link_is_not_taken_over(tmp_path: Path) -> None:
    other = tmp_path / "other.txt"
    other.write_text(f"pid=1\n{_HERE}\n{_GUARDED}\n", encoding="utf-8")
    (tmp_path / ".bundle.json.lock").symlink_to(other)

    with pytest.raises(OSError, match="Another writer owns"):
        write_atomic(tmp_path / "bundle.json", "new")

    assert other.read_text(encoding="utf-8") == f"pid=1\n{_HERE}\n{_GUARDED}\n"


def _lock_while_writing(directory: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    seen: list[str] = []
    stage = _atomic._stage

    def record_lock(target: Path, content: str) -> Path:
        seen.append((directory / ".bundle.json.lock").read_text(encoding="utf-8"))
        return stage(target, content)

    monkeypatch.setattr(_atomic, "_stage", record_lock)
    write_atomic(directory / "bundle.json", "new")
    assert (directory / "bundle.json").read_text(encoding="utf-8") == "new"
    return seen[0]


def test_a_file_system_without_locks_is_still_written_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unsupported(_descriptor: int) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    monkeypatch.setattr(_atomic, "_system_lock", unsupported)

    owner = _lock_while_writing(tmp_path, monkeypatch)

    assert "pid=" in owner
    assert "system-lock" not in owner


@pytest.mark.parametrize("busy", [BlockingIOError, PermissionError], ids=["posix", "windows"])
def test_a_writer_that_looks_at_a_new_lock_does_not_take_its_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, busy: type[OSError]
) -> None:
    """It holds the lock for a moment, and an unmarked lock cannot be taken over later."""
    system_lock = _atomic._system_lock
    others = [busy(errno.EAGAIN, "held by another process")]

    def held_at_first(descriptor: int) -> None:
        if others:
            raise others.pop()
        system_lock(descriptor)

    monkeypatch.setattr(_atomic, "_system_lock", held_at_first)

    assert _GUARDED in _lock_while_writing(tmp_path, monkeypatch).splitlines()


def test_an_interruption_of_a_takeover_lets_the_next_write_do_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The process keeps running when its caller catches Ctrl-C, so it must let go of the lock."""

    def interrupted(_lock: Path, _owner: str) -> None:
        raise KeyboardInterrupt

    with _writer(tmp_path):
        pass
    with monkeypatch.context() as patch:
        patch.setattr(_atomic, "_report_abandoned", interrupted)
        with pytest.raises(KeyboardInterrupt):
            _write(tmp_path, "never written")

    _write(tmp_path, "new")

    assert _read(tmp_path) == ["new"] * 3
    assert list(tmp_path.glob(".*.lock")) == []


def test_an_interruption_while_the_mark_is_awaited_leaves_no_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl-C there left an empty lock, and nobody can take over a lock without a writer."""

    def held_by_another(_descriptor: int) -> None:
        raise BlockingIOError(errno.EAGAIN, "held by another process")

    def interrupted(_seconds: float) -> None:
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(_atomic, "_system_lock", held_by_another)
        patch.setattr(time, "sleep", interrupted)
        with pytest.raises(KeyboardInterrupt):
            write_atomic(tmp_path / "bundle.json", "never written")

    assert list(tmp_path.iterdir()) == []
    write_atomic(tmp_path / "bundle.json", "new")
