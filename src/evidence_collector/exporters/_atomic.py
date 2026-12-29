"""All-or-nothing writing for the report set.

`run` and `evaluate` write three files that describe one release:
`bundle.json`, `report.md` and `summary.html`. They used to be rendered and
written one after another with `Path.write_text`, which is neither atomic per
file nor coordinated across the set. Two consequences, both silent:

- An interruption between writes — Ctrl-C, a CI step timeout, the OOM killer,
  a full disk on the second file — left `bundle.json` from this run next to a
  `report.md` and `summary.html` from the *previous* one. Nothing in any of
  the three says which run it belongs to, so the human reading `report.md`
  reads last release's verdict under this release's name. A stale `ready` is
  the worst possible value for that field to hold.
- `write_text` truncates before it writes, so a crash mid-write leaves a
  half-written file where a complete one used to be. A truncated `bundle.json`
  at least fails to parse; a truncated `report.md` just quietly ends early.

Writing is therefore split in two phases. Everything is rendered into memory
first, so a template or serialisation error fails before any existing output
is touched. Then each payload is written to a temporary file in the *same*
directory (`os.replace` is only atomic within a filesystem), flushed and
fsynced, and only once all of them are safely on disk are the replaces
performed back to back.

That is as close to atomic as a multi-file commit gets without a journal: the
window where the set can be observed half-updated shrinks from "three renders
and three writes" to "three `os.replace` calls", and no individual file is
ever observed torn. A failure in the staging phase leaves every previous
output exactly as it was.

`statement --dsse-envelope` writes its Statement and DSSE envelope through the
same writer, for the same reason: the two must describe one bundle.
"""

from __future__ import annotations

import contextlib
import errno
import glob
import logging
import os
import re
import socket
import stat
import sys
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, cast

logger = logging.getLogger(__name__)

__all__ = ["ensure_directory", "long_paths_explained", "write_all_or_nothing", "write_atomic"]


# Writes a file that is not text, or that is too large to hold in memory.
Writer = Callable[[BinaryIO], object]

# Windows reports an exclusive create of a name whose previous owner is still
# being unlinked (delete-pending) as ERROR_ACCESS_DENIED, i.e. PermissionError,
# not EEXIST. A test patches this flag; `os.name` itself is not safe to patch.
_WINDOWS = os.name == "nt"
# The most characters Windows accepts in a full path when long paths are off. A
# folder has to leave room for a file name of 12 characters.
_WINDOWS_PATH_LIMIT = 259
_WINDOWS_FOLDER_LIMIT = _WINDOWS_PATH_LIMIT - 12
_LOCK_RETRIES = 5
_LOCK_RETRY_SECONDS = 0.05
# Without it Windows changes the line ends of what goes through a descriptor.
_BINARY = getattr(os, "O_BINARY", 0)
# In a lock file: its writer also holds a lock of this system on the file, which
# the system drops when the process ends, however it ends.
_SYSTEM_LOCK = f"system-lock={sys.platform}"

if sys.platform == "win32":
    import msvcrt

    def _system_lock(descriptor: int) -> None:
        # Far past the end, because Windows does not let others read a locked byte.
        os.lseek(descriptor, 1 << 30, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)

else:
    import fcntl

    def _system_lock(descriptor: int) -> None:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _hold(descriptor: int, attempts: int = 1) -> bool:
    """Take the system lock of an open file. False when another process has it."""
    for attempt in range(attempts):
        if attempt:
            time.sleep(_LOCK_RETRY_SECONDS)
        try:
            _system_lock(descriptor)
        except (BlockingIOError, PermissionError):
            continue
        except OSError:
            return False  # This filesystem has no such locks.
        return True
    return False


def _sign(descriptor: int, held: bool) -> None:
    owner = [
        f"pid={os.getpid()}",
        f"host={socket.gethostname()}",
        f"started={datetime.now(tz=UTC).isoformat()}",
        *([_SYSTEM_LOCK] if held else []),
    ]
    content = "".join(f"{line}\n" for line in owner).encode("utf-8")
    os.lseek(descriptor, 0, os.SEEK_SET)
    os.write(descriptor, content)
    # After the write: a lock that is taken over is never without an owner.
    os.ftruncate(descriptor, len(content))
    os.fsync(descriptor)


def _owner(lines: list[str]) -> str:
    """The writer a lock names. Nothing else in the file is worth repeating."""
    patterns = (r"pid=\d+", r"host=[\w.-]+", r"started=[\d:.T+-]+")
    found = (next((line for line in lines if re.fullmatch(p, line)), "") for p in patterns)
    return ", ".join(filter(None, found))


def _busy(lock: Path, owner: str = "") -> OSError:
    return OSError(
        errno.EBUSY,
        f"Another writer owns {lock}{f' ({owner})' if owner else ''}. If no "
        "sdlc-evidence process is still running, delete only that lock file and "
        "retry; never delete the output files or their .<name>~o backups",
    )


def _open_lock(lock: Path) -> int:
    """Open a lock that is there. Refuses a link, a pipe or a device of that name."""
    if not stat.S_ISREG(os.lstat(lock).st_mode):
        raise OSError(errno.EINVAL, "not a regular file", str(lock))
    # The flags cover a change between the two calls. Windows has neither.
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    return os.open(lock, os.O_RDWR | _BINARY | flags)


def _take_over(lock: Path) -> tuple[int | None, str]:
    """The descriptor of a lock whose writer has ended, now held by this process.

    None when that is not certain. A lock without the mark comes from a version
    that held none, and the system lock of another machine or another system may
    not be visible from here. The second value is the writer the lock names.
    """
    owner = ""
    try:
        descriptor = _open_lock(lock)
    except OSError:
        return None, owner
    taken = False
    try:
        with contextlib.suppress(OSError):
            held = _hold(descriptor)
            os.lseek(descriptor, 0, os.SEEK_SET)
            lines = os.read(descriptor, 4096).decode("utf-8", errors="replace").splitlines()
            owner = _owner(lines)
            known = {f"host={socket.gethostname()}", _SYSTEM_LOCK} <= set(lines)
            # Its writer may have deleted it, as every writer does at the end,
            # after this process opened it.
            if held and known and os.path.samestat(os.fstat(descriptor), os.lstat(lock)):
                _report_abandoned(lock, owner)
                taken = True
    finally:
        if not taken:
            os.close(descriptor)
    return (descriptor if taken else None), owner


def _report_abandoned(lock: Path, owner: str) -> None:
    name = lock.name.removesuffix(".lock")
    leftovers = sorted(path.name for path in lock.parent.glob(f"{glob.escape(name)}~[no]*"))
    logger.warning(
        "Taking over the lock that another process left on %s (%s).%s",
        lock.with_name(name.removeprefix(".")),
        owner,
        f" Files left there: {', '.join(leftovers)}. A ~o file is the previous output, "
        "and a ~n file can be deleted."
        if leftovers
        else "",
    )


def _refuses_new_files(directory: Path) -> bool:
    """True when a fresh, uniquely named file cannot be created in `directory`.

    Tells a delete-pending lock (only that name is refused) from a folder the
    user cannot write to (every name is refused); Windows reports both as
    PermissionError.
    """
    probe = directory / f".sdlc-evidence-probe-{uuid.uuid4().hex}"
    try:
        descriptor = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except PermissionError:
        return True
    except OSError:
        return False
    os.close(descriptor)
    _unlink_quietly(probe)
    return False


def _acquire(lock: Path) -> tuple[int, bool]:
    """Open the lock file for this process. True when it was taken over, and so is held."""
    for attempt in range(_LOCK_RETRIES):
        try:
            return os.open(lock, os.O_RDWR | os.O_CREAT | os.O_EXCL | _BINARY, 0o600), False
        except FileExistsError as exc:
            abandoned, owner = _take_over(lock)
            if abandoned is None:
                raise _busy(lock, owner) from exc
            return abandoned, True
        except PermissionError as exc:
            if not _WINDOWS:
                raise
            if attempt == _LOCK_RETRIES - 1:
                if _refuses_new_files(lock.parent):
                    raise PermissionError(
                        errno.EACCES,
                        f"cannot create files in {lock.parent}: permission denied. "
                        "Check the folder's permissions or pass another output folder",
                    ) from exc
                raise _busy(lock) from exc
            time.sleep(_LOCK_RETRY_SECONDS)
    raise AssertionError("unreachable")  # pragma: no cover


def ensure_directory(directory: Path) -> None:
    """Create `directory` and its parents, naming a file that stands in the way.

    A plain mkdir over a file raises FileExistsError or NotADirectoryError in
    the system language, naming only the path it was given.
    """
    try:
        with long_paths_explained("a folder in it", _WINDOWS_FOLDER_LIMIT):
            directory.mkdir(parents=True, exist_ok=True)
    except (FileExistsError, NotADirectoryError) as exc:
        blocker = next(
            (part for part in (directory, *directory.parents) if part.is_file()), directory
        )
        raise NotADirectoryError(
            errno.ENOTDIR,
            f"{blocker} is a file, not a folder. Pass a folder as the output directory",
        ) from exc


def _is_same_entry(first: Path, second: Path) -> bool:
    """Whether two paths lead to one file through one name in one folder.

    A hard link in another folder leads to the same file, and replacing it
    leaves the file as it was.
    """
    return (
        first.name.casefold() == second.name.casefold()
        and first.exists()
        and second.exists()
        and first.samefile(second)
        and first.parent.samefile(second.parent)
    )


def _refuse_inputs(targets: Iterable[Path], inputs: Sequence[Path]) -> None:
    """Refuse a target that is one of ``inputs``, the files the command read.

    The output is derived from them. Replacing one destroyed the evidence, or
    the bundle, that the output describes, and the command still exited 0.
    """
    read = [*inputs, *(path.resolve() for path in inputs if path.is_symlink())]
    for target in targets:
        if any(_is_same_entry(target, path) for path in read):
            raise FileExistsError(
                errno.EEXIST,
                f"{target} is a file this command read, and the output would replace it. "
                "Pass another output path",
            )


@contextmanager
def long_paths_explained(
    subject: str = "a file next to it", limit: int = _WINDOWS_PATH_LIMIT
) -> Iterator[None]:
    """Say that a path is too long where Windows says that it does not exist.

    The lock and the temporary file have longer names than the output, so an
    output within the limit can still fail.
    """
    try:
        yield
    except FileNotFoundError as exc:
        length = len(os.path.abspath(str(exc.filename or "")))
        if not _WINDOWS or length <= limit:
            raise
        raise OSError(
            errno.ENAMETOOLONG,
            f"The output path is too long for Windows: {subject} has {length} characters, and "
            f"the limit is {limit}. Use a shorter output path or turn on long paths in Windows",
            exc.filename,
        ) from exc


@contextmanager
def _output_locks(targets: list[Path]) -> Iterator[None]:
    """Reject overlapping writers of the same file before anything is staged.

    One advisory exclusive-create lock per target, `.{name}.lock` beside it, so
    writers of *different* files in one directory (`run`, `sarif` and `vex`
    sharing an --output-dir) never block each other, while two writers of the
    same file, or of overlapping report sets, still do. Locks are taken in
    sorted order and none is waited on, so overlapping sets cannot deadlock.
    The lock file stays open for as long as it is owned, which is how the next
    writer tells a lock in use from one that a killed process left behind.
    """
    acquired: list[tuple[Path, int]] = []
    try:
        locks = sorted({target.parent.resolve() / f".{target.name}.lock" for target in targets})
        for lock in locks:
            ensure_directory(lock.parent)
            descriptor, held = _acquire(lock)
            acquired.append((lock, descriptor))
            # Another writer may hold a new lock for a moment, to see whether it
            # is in use. The wait comes last, so Ctrl-C in it leaves no lock.
            _sign(descriptor, held or _hold(descriptor, attempts=_LOCK_RETRIES))
        yield
    finally:
        for lock, descriptor in reversed(acquired):
            _release(lock, descriptor)


def _release(lock: Path, descriptor: int) -> None:
    if not _WINDOWS:
        # Before the close, so that no other process finds a lock nobody holds.
        _unlink_quietly(lock)
        os.close(descriptor)
        return
    # Windows does not delete an open file, and another writer may have this one
    # open for a moment to look at it. If it takes the lock over instead, the
    # file is its own to delete.
    os.close(descriptor)
    for _ in range(_LOCK_RETRIES):
        try:
            lock.unlink(missing_ok=True)
            return
        except PermissionError:
            time.sleep(_LOCK_RETRY_SECONDS)


def _scratch(target: Path, kind: str) -> Path:
    """Return an unused scratch path beside `target`.

    Two constraints pull against each other here.

    Unique per *call*, not per process: the name was once `.{name}.{pid}.tmp`,
    so two exports to one directory from a single process — a library caller,
    a loop over releases — raced on identical paths and one replaced the
    other's staged file mid-flight, in one case leaving `summary.html` missing
    entirely.

    And short. Windows without `LongPathsEnabled` caps a path at 260
    characters, so every character the scratch name adds is a path length the
    caller can no longer use. A `.{name}.{kind}.{uuid4:12}.tmp` scheme cost
    22 characters over the target and broke `run` and `enrich` at a plausible
    CI path that had worked before — a regression paid for by uniqueness we
    did not need that much of. One marker character plus six hex digits is
    nine over the target, less than the eleven of the pid scheme it replaced,
    and the retry below removes the birthday risk that shortening introduces.
    """
    marker = kind[0]
    # Bounded rather than `while True`: `Path.exists()` swallows only a narrow
    # set of errnos, and a filesystem that answers "yes" to every probe would
    # otherwise spin forever inside a writer. Six hex digits over a handful of
    # files makes a collision vanishingly unlikely; after ten tries something
    # else is wrong and the caller deserves to hear about it rather than hang.
    for _ in range(10):
        candidate = target.with_name(f".{target.name}~{marker}{uuid.uuid4().hex[:6]}")
        if not candidate.exists():
            return candidate
    raise OSError(
        errno.EEXIST,
        "Could not find an unused temporary name next to the output file",
        str(target),
    )


def _unlink_quietly(path: Path) -> None:
    """Remove a scratch file, saying so out loud if it cannot be removed.

    This used to log at debug, which meant a backup that inherited whatever
    made the original un-removable stayed in the output directory forever,
    after an exit-0 run, with no warning anywhere. For an evidence tool that
    debris is not litter: each leftover is an unlabelled copy of a previous
    release's full bundle sitting beside the current one.
    """
    try:
        try:
            path.unlink(missing_ok=True)
        except PermissionError:
            if not _WINDOWS:
                raise
            # A backup keeps the read-only attribute of the output it was, and
            # Windows does not delete a read-only file.
            path.chmod(stat.S_IWRITE)
            path.unlink(missing_ok=True)
    except OSError as exc:  # pragma: no cover - depends on filesystem state
        logger.warning(
            "Could not remove the temporary file %s (%s). It holds a copy of a "
            "previous run's output and should be deleted by hand.",
            path,
            exc.strerror or exc,
        )


def _stage(target: Path, content: str | Writer) -> Path:
    """Write `content` next to `target` and return the temporary path.

    The callers unlink the scratch file when a write fails, but they can only
    do that once this function has *returned* its path. An interrupt or a full
    disk part-way through the write leaves a partial file none of them knows
    about, so it cleans up after itself.
    """
    temp = _scratch(target, "new")
    try:
        with temp.open("w", encoding="utf-8", newline="\n") as handle:
            if isinstance(content, str):
                handle.write(content)
            else:
                content(cast(BinaryIO, handle.buffer))
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        _unlink_quietly(temp)
        raise
    return temp


def write_atomic(target: Path, content: str | Writer, *, inputs: Sequence[Path] = ()) -> Path:
    """Replace `target` with `content`, or leave it entirely untouched.

    `inputs` are the files `content` was made from; `target` may not be one.
    """
    _refuse_inputs([target], inputs)
    with long_paths_explained(), _output_locks([target]):
        return _write_atomic_unlocked(target, content)


def _write_atomic_unlocked(target: Path, content: str | Writer) -> Path:
    # Same check as the set writer: without it the rename failed with a bare
    # "Access is denied" naming a scratch file the user never created.
    if target.is_dir():
        raise IsADirectoryError(errno.EISDIR, "Output path exists as a directory", str(target))
    ensure_directory(target.parent)
    temp = _stage(target, content)
    try:
        os.replace(temp, target)
    # BaseException for the same reason as `write_all_or_nothing`: an interrupt
    # between staging and the rename is not an OSError, and leaving the scratch
    # file behind puts an unlabelled copy of the payload next to the real
    # output. `enrich` writes `bundle.json` through here, so that copy would be
    # a full bundle sitting beside the bundle.
    except BaseException:
        _unlink_quietly(temp)
        raise
    return target


def write_all_or_nothing(payloads: dict[Path, str], *, inputs: Sequence[Path] = ()) -> list[Path]:
    """Write every payload, or leave every existing file exactly as it was.

    `inputs` are the files the payloads were made from; no target may be one.

    Three phases, so there is no point at which some targets hold new content
    and others hold old:

    1. stage every payload to its own scratch file and fsync it,
    2. move each existing target aside to a backup scratch file,
    3. move each staged file into place.

    A failure anywhere unwinds: backups are moved back, scratch files are
    removed, and the original exception propagates. Previously phase 3 was a
    bare loop with no handling at all, so a failure on the second of three
    replaces published the new `bundle.json` beside the previous run's
    `report.md` and `summary.html` — the exact half-updated state this module
    exists to prevent — and left the remaining scratch files behind.

    Phase 2 is also what makes a locked destination safe. On Windows
    `os.replace` fails when another process holds the target open (a browser
    previewing `summary.html`, a publish step, an AV scanner), and so does the
    move-aside, so the run fails with every previous output still intact and
    consistent instead of half-updating. `Path.write_text` used to succeed
    there, so this is a real behaviour change: a locked output file now fails
    the run. That is the honest trade — the alternative is a report set whose
    three files disagree about which release they describe, with nothing in
    them saying so.
    """
    _refuse_inputs(payloads, inputs)
    with long_paths_explained(), _output_locks(list(payloads)):
        return _write_set_unlocked(payloads)


def _write_set_unlocked(payloads: dict[Path, str]) -> list[Path]:
    if not payloads:
        return []

    # A target that already exists as a *directory* has to be rejected before
    # anything moves. Otherwise phase 2 happily renames the whole directory —
    # with the user's files inside it — to a scratch name and leaves it there.
    for target in payloads:
        if target.is_dir():
            raise IsADirectoryError(errno.EISDIR, "Output path exists as a directory", str(target))

    staged: dict[Path, Path] = {}
    backups: dict[Path, Path] = {}
    replaced: list[Path] = []
    try:
        for target, content in payloads.items():
            ensure_directory(target.parent)
            staged[target] = _stage(target, content)
        for target in staged:
            if target.exists():
                # Record where the file is going *before* moving it. Recording
                # afterwards leaves a window — one interrupt wide — in which the
                # target has already been renamed away and the unwind does not
                # know the backup exists, so it never puts it back. The restore
                # loop skips a backup that was never created, which is what an
                # interrupt in the other half of this window leaves behind.
                backup = _scratch(target, "old")
                backups[target] = backup
                os.replace(target, backup)
        for target, temp in staged.items():
            os.replace(temp, target)
            replaced.append(target)
    # BaseException, not OSError, and the reason is the failure this module
    # names first. Phase 2 moves every target aside before phase 3 puts any
    # back, so an interrupt inside that window leaves the output directory with
    # the report files MISSING — worse than the half-updated set this module
    # exists to prevent, and worse than the code it replaced, which always left
    # three complete files. KeyboardInterrupt and SystemExit are not OSErrors,
    # so `except OSError` stepped straight over Ctrl-C and the CI step timeout.
    except BaseException:
        for target in reversed(replaced):
            _unlink_quietly(target)
        for target, backup in backups.items():
            if not backup.exists():
                # The move-aside was recorded but never happened, so the target
                # is still where it belongs.
                continue
            try:
                os.replace(backup, target)
            except OSError:  # pragma: no cover - the filesystem is failing hard
                logger.error(
                    "Could not restore %s from %s after a failed write; the "
                    "previous content is still in the backup file.",
                    target,
                    backup,
                )
        for temp in staged.values():
            _unlink_quietly(temp)
        raise

    for backup in backups.values():
        _unlink_quietly(backup)
    return list(staged)
