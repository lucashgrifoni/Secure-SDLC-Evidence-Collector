"""Shared helpers for parsers.

The public API of this module is stable across parsers so normalizers can
build NormalizedEvidence consistently without knowing the source format.
"""

from __future__ import annotations

import codecs
import hashlib
import io
import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import IO, Any, TextIO

import yaml
from pydantic import ValidationError
from yaml.constructor import ConstructorError

from evidence_collector.text import load_json_text, well_formed

logger = logging.getLogger(__name__)

MAX_INPUT_BYTES = 25 * 1024 * 1024  # 25 MB; protects against accidental huge inputs

#: From this size on, reading an attestation or a waiver can be slow enough to
#: say so: the YAML reader is written in Python and works node by node.
LARGE_YAML_BYTES = 1024 * 1024

#: How much a YAML document may grow when its aliases are expanded, measured in
#: nodes plus scalar characters beyond what the document holds without them.
#: Ordinary anchors (shared defaults, a merge key reused per environment) add a
#: few hundred units; the classic billion-laughs file adds ten per level and
#: passes the limit at six levels while still under a kilobyte on disk.
MAX_YAML_ALIAS_EXPANSION = 1_000_000

#: How many places a base-60 integer (`1:30:00` has three) may have. PyYAML
#: before 6.0.5 reads one in time that grows with the square of its places
#: (CVE-2026-142207), and from 6.0.5 on it has this same limit.
_MAX_BASE_60_PLACES = 1000

#: How many unreadable line numbers a reason spells out.
_LINES_SHOWN = 5

#: CPython ends its long-integer error with advice for whoever runs the
#: interpreter, which nobody reading a report can follow.
_INTERPRETER_ADVICE = "; use sys.set_int_max_str_digits() to increase the limit"


class ParseError(ValueError):
    """Raised when a raw evidence file cannot be parsed into our schema."""


class UnrecognizedFormatError(ParseError):
    """The file is well formed but is not in the format the parser reads.

    The collector lists such a file as ignored. Any other ``ParseError`` is a
    supplied input that could not be used.
    """


def validation_detail(exc: ValidationError) -> str:
    """Describe a pydantic error on one line, without URLs or input dumps.

    ``str(ValidationError)`` spans several lines, quotes the rejected input
    and links to a documentation page named after the installed pydantic
    version. That text reached ``collection_errors`` and so the structural
    digest: the same broken waiver hashed differently under pydantic 2.13
    and 2.14. Generated titles such as ``list[function-after[...]]`` are
    dropped, and so is the ``Value error,`` prefix of a validator message.
    """
    title = exc.title if exc.title.isidentifier() else ""
    parts = []
    for error in exc.errors(include_url=False, include_input=False):
        loc = ".".join(str(part) for part in error["loc"])
        where = ".".join(part for part in (title, loc) if part)
        message = error["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {message}" if where else message)
    return "; ".join(parts)


def describe_failure(exc: BaseException) -> str:
    """One-line reason for a failed input: pydantic errors compacted."""
    if isinstance(exc, ValidationError):
        return validation_detail(exc)
    text = " ".join(str(exc).splitlines()).replace(_INTERPRETER_ADVICE, "").strip()
    return text or exc.__class__.__name__


@dataclass(frozen=True)
class ParsedArtifact:
    """A minimal, parser-friendly view of an on-disk evidence artifact.

    ``skipped`` says which parts of the file produced no evidence, one reason
    per entry. The collector records each of them as a collection error.
    """

    path: Path
    content_type: str
    size_bytes: int
    integrity_hash: str
    skipped: tuple[str, ...] = ()

    def with_skipped(self, reason: str | None) -> ParsedArtifact:
        """This artifact with one more skipped part, or itself for no reason."""
        return self if reason is None else replace(self, skipped=(*self.skipped, reason))


def ensure_file(path: str | Path) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_file():
        raise FileNotFoundError(f"File not found: {candidate}")
    size = candidate.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ParseError(
            f"File {candidate} is {size} bytes, exceeding the {MAX_INPUT_BYTES} byte safety cap."
        )
    return candidate


def _artifact(path: Path, content_type: str, content: bytes) -> ParsedArtifact:
    return ParsedArtifact(
        path=path,
        content_type=content_type,
        size_bytes=len(content),
        integrity_hash=f"sha256:{hashlib.sha256(content).hexdigest()}",
    )


def read_artifact(path: str | Path, content_type: str) -> tuple[ParsedArtifact, bytes]:
    """Read an evidence file, and describe exactly the bytes that were read.

    The caller parses the returned bytes instead of opening the file again, so
    the recorded hash is always of the content that produced the verdict.
    """
    resolved = ensure_file(path)
    with resolved.open("rb") as handle:
        content = handle.read(MAX_INPUT_BYTES + 1)
    if len(content) > MAX_INPUT_BYTES:
        raise ParseError(
            f"File {resolved} grew past the {MAX_INPUT_BYTES} byte safety cap while it was read."
        )
    return _artifact(resolved, content_type, content), content


def encoding_reason(content: bytes, path: Path, exc: UnicodeDecodeError) -> str:
    """Say why ``content`` is not UTF-8, naming UTF-16 when that is what it is."""
    if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return (
            f"File {path} is UTF-16, which `>` writes in Windows PowerShell. Save it as UTF-8, "
            "for example with `| Out-File -Encoding utf8`."
        )
    return f"Invalid text encoding in {path}: {exc}"


def _open_text(content: bytes, path: Path) -> TextIO:
    """``content`` as ``path.open("r", encoding="utf-8-sig")`` would give it."""
    stream = io.BytesIO(content)
    stream.name = str(path)  # YAML errors quote it
    return io.TextIOWrapper(stream, encoding="utf-8-sig")


def decode_text(content: bytes, path: Path) -> str:
    """Decode an evidence file: UTF-8, any newline style, optional byte order mark."""
    try:
        return _open_text(content, path).read()
    except UnicodeDecodeError as exc:
        raise ParseError(encoding_reason(content, path, exc)) from exc


def parse_json(text: str, path: Path) -> Any:
    """``load_json_text`` with every way it can fail raised as ``ParseError``.

    Deep nesting exhausts the stack (RecursionError), and an integer past
    CPython's 4300-digit limit (CVE-2020-10735) is a bare ValueError. Neither is
    a JSONDecodeError, and one escaping here would end the whole collection.
    """
    try:
        return load_json_text(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON in {path}: {exc}") from exc
    except RecursionError as exc:
        raise ParseError(f"JSON in {path} is nested too deeply to parse") from exc
    except ValueError as exc:
        raise ParseError(f"Invalid JSON value in {path}: {exc}") from exc


def json_object(content: bytes, path: Path) -> dict[str, Any]:
    data = parse_json(decode_text(content, path), path)
    if not isinstance(data, dict):
        raise ParseError(f"Expected top-level JSON object in {path}, got {type(data).__name__}")
    return data


def load_json(path: Path) -> dict[str, Any]:
    return json_object(path.read_bytes(), path)


def read_json_artifact(
    path: str | Path, content_type: str = "application/json"
) -> tuple[ParsedArtifact, dict[str, Any]]:
    """Read an evidence file that holds one JSON object."""
    artifact, content = read_artifact(path, content_type)
    return artifact, json_object(content, artifact.path)


def dict_list(value: Any) -> list[dict[str, Any]]:
    """``value`` when it is a list, with an empty object for each item that is not one."""
    if not isinstance(value, list):
        return []
    return [item if isinstance(item, dict) else {} for item in value]


@dataclass(frozen=True)
class JsonLines:
    """The records of a JSON Lines document, and the lines that hold none.

    ``unreadable`` has the 1-based numbers of the lines that are not a JSON
    object. Blank lines count as neither.
    """

    records: list[dict[str, Any]]
    unreadable: list[int]

    def unreadable_reason(self) -> str | None:
        """Say which lines were left out, or None when every line was read."""
        if not self.unreadable:
            return None
        shown = ", ".join(str(number) for number in self.unreadable[:_LINES_SHOWN])
        more = len(self.unreadable) - _LINES_SHOWN
        if more > 0:
            shown += f" and {more} more"
        total = len(self.records) + len(self.unreadable)
        noun = "line" if len(self.unreadable) == 1 else "lines"
        return (
            f"{len(self.unreadable)} of {total} lines could not be read as JSON records "
            f"({noun} {shown})"
        )


def split_json_lines(lines: Iterable[str]) -> JsonLines:
    """Read one JSON object per line and keep the numbers of the other lines.

    ``json.loads`` raises more than JSONDecodeError: deep nesting exhausts the
    stack (RecursionError), and an integer past CPython's 4300-digit limit is a
    bare ValueError. Such a line is as unreadable as one cut in half.
    """
    records: list[dict[str, Any]] = []
    unreadable: list[int] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = load_json_text(line)
        except (RecursionError, ValueError):
            record = None
        if isinstance(record, dict):
            records.append(record)
        else:
            unreadable.append(number)
    return JsonLines(records=records, unreadable=unreadable)


class YamlAliasExpansionError(yaml.YAMLError):
    """A YAML document whose aliases expand far beyond its size on disk."""


def _yaml_children(node: yaml.Node) -> list[yaml.Node]:
    if isinstance(node, yaml.SequenceNode):
        return list(node.value)
    if isinstance(node, yaml.MappingNode):
        return [part for pair in node.value for part in pair]
    return []


def _check_alias_expansion(root: yaml.Node) -> None:
    """Refuse a composed document whose aliases expand past the budget.

    `yaml.safe_load` resolves an alias to the very node its anchor names, so
    loading shares references and costs nothing. The cost lands downstream:
    attestation metadata is copied verbatim into the evidence record, and
    serializing the bundle writes every alias out in full. `MAX_INPUT_BYTES`
    only measures the file on disk, so a 421-byte billion-laughs attestation
    became a 34.6 MB bundle at six levels, and ~35 GB at nine.

    The check weighs the document twice over the composed node graph — once
    counting each node a single time, once with every alias expanded in place
    (memoized, so it stays linear in the number of distinct nodes) — and fails
    when the difference exceeds `MAX_YAML_ALIAS_EXPANSION`. Scalars weigh their
    length, so one large anchored string referenced many times counts too. A
    recursive alias expands without end and is refused outright.
    """
    expanded: dict[int, int] = {}
    on_path: set[int] = set()
    distinct = 0
    stack: list[tuple[yaml.Node, bool]] = [(root, False)]
    while stack:
        node, children_done = stack.pop()
        key = id(node)
        if children_done:
            on_path.discard(key)
            expanded[key] = 1 + sum(expanded[id(child)] for child in _yaml_children(node))
            continue
        if key in expanded:
            continue
        if key in on_path:
            raise YamlAliasExpansionError(
                "the document contains a recursive alias (an anchor that refers to itself)"
            )
        if isinstance(node, yaml.ScalarNode):
            weight = max(1, len(str(node.value)))
            distinct += weight
            expanded[key] = weight
            continue
        distinct += 1
        on_path.add(key)
        stack.append((node, True))
        stack.extend((child, False) for child in _yaml_children(node))
    growth = expanded[id(root)] - distinct
    if growth > MAX_YAML_ALIAS_EXPANSION:
        raise YamlAliasExpansionError(
            f"alias expansion would grow the document by {growth} units, past the "
            f"{MAX_YAML_ALIAS_EXPANSION} limit (a YAML alias bomb?)"
        )


def _merged_mappings(node: yaml.MappingNode, value: yaml.Node) -> list[yaml.MappingNode]:
    """The mappings that a merge key of `node` brings, in the order of the file."""
    is_list = isinstance(value, yaml.SequenceNode)
    sources: list[Any] = value.value if is_list else [value]
    for source in sources:
        if not isinstance(source, yaml.MappingNode):
            wanted = "a mapping" if is_list else "a mapping or list of mappings"
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"expected {wanted} for merging, but found {source.id}",
                source.start_mark,
            )
    return sources


class _BoundedSafeLoader(yaml.SafeLoader):
    """`yaml.SafeLoader` with bounds, which reads the same on every PyYAML release."""

    def compose_document(self) -> yaml.Node | None:
        node: yaml.Node | None = super().compose_document()
        if node is not None:
            _check_alias_expansion(node)
        return node

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        """Put the pairs that the merge keys bring before the own pairs of a mapping.

        The last pair of a repeated key wins, so the first mapping of a merge
        list goes in last. PyYAML 6.0.4 and 6.0.5 skip a pair they have already
        seen, and then `<<: [*base, *child]` gives the values of `child` when
        `child` merges `base` too. In 6.0.5 only the last of two merge keys counts.
        """
        merged: list[tuple[yaml.Node, yaml.Node]] = []
        own: list[tuple[yaml.Node, yaml.Node]] = []
        for key, value in node.value:
            if key.tag != "tag:yaml.org,2002:merge":
                own.append((key, value))
                continue
            for source in reversed(_merged_mappings(node, value)):
                self.flatten_mapping(source)
                merged.extend(source.value)
        node.value = merged + own
        super().flatten_mapping(node)

    def construct_scalar(self, node: yaml.ScalarNode | yaml.MappingNode) -> str:
        """Read the two escapes that JSON writes for an emoji as one character."""
        return well_formed(super().construct_scalar(node))

    def construct_yaml_int(self, node: yaml.ScalarNode) -> int:
        """Refuse an integer that is slow to read or that Python cannot write back."""
        if self.construct_scalar(node).count(":") >= _MAX_BASE_60_PLACES:
            raise ConstructorError(
                None,
                None,
                f"a base-60 integer has more than {_MAX_BASE_60_PLACES} places",
                node.start_mark,
            )
        value = super().construct_yaml_int(node)
        str(value)  # past 4300 digits this raises here, and not when the bundle is written
        return value


_BoundedSafeLoader.add_constructor("tag:yaml.org,2002:int", _BoundedSafeLoader.construct_yaml_int)


def safe_load_yaml(stream: str | bytes | IO[str] | IO[bytes]) -> Any:
    """`yaml.safe_load` with a bound on alias expansion and on integers.

    Every YAML read from operator-supplied input goes through here, so the
    bounds cannot be skipped by one call site. Raises `yaml.YAMLError`
    (`YamlAliasExpansionError` for the aliases), like `yaml.safe_load`.
    """
    return yaml.load(stream, Loader=_BoundedSafeLoader)  # noqa: S506 - SafeLoader subclass


def parse_yaml(content: bytes, path: Path) -> Any:
    """``safe_load_yaml`` with every way it can fail raised as ``ParseError``."""
    try:
        return safe_load_yaml(_open_text(content, path))
    except yaml.YAMLError as exc:
        raise ParseError(f"Invalid YAML in {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ParseError(encoding_reason(content, path, exc)) from exc
    except RecursionError as exc:
        raise ParseError(f"YAML in {path} is nested too deeply to parse") from exc
    except (ValueError, OverflowError) as exc:
        # SafeLoader builds datetimes and numbers itself, and an impossible
        # value (`24:00`, April 31, a `+25:00` offset, an int past CPython's
        # 4300-digit cap, a base-60 float of hundreds of places) raises a bare
        # error from the constructor rather than a YAMLError. Same escape as in
        # `parse_json`, same treatment.
        raise ParseError(f"Invalid YAML value in {path}: {exc}") from exc


def _yaml_mapping(content: bytes, path: Path) -> dict[str, Any]:
    if len(content) > LARGE_YAML_BYTES:
        logger.warning(
            "%s is %.1f MB. YAML of this size can take more than 10 seconds per megabyte to "
            "read, and an attestation's metadata is copied into the bundle",
            path.name,
            len(content) / (1024 * 1024),
        )
    data = parse_yaml(content, path)
    if not isinstance(data, dict):
        raise ParseError(
            f"Expected top-level mapping in {path}, got {type(data).__name__ if data else 'empty'}"
        )
    return data


def load_yaml_or_json(path: Path) -> dict[str, Any]:
    return _yaml_mapping(path.read_bytes(), path)


def read_yaml_artifact(
    path: str | Path, content_type: str
) -> tuple[ParsedArtifact, dict[str, Any]]:
    """Read an evidence file that holds one mapping, in YAML or JSON."""
    artifact, content = read_artifact(path, content_type)
    return artifact, _yaml_mapping(content, artifact.path)


def describe(path: Path, content_type: str) -> ParsedArtifact:
    """Describe a file that was read on its own. ``read_artifact`` reads it once."""
    return _artifact(path, content_type, path.read_bytes())
