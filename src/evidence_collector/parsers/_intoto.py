"""Shared in-toto Statement plumbing.

Distinct attestation *predicates* — SLSA build provenance, the in-toto
release predicate, and anything else the collector learns to read — travel
in the same handful of envelopes. Each parser cares about a different
``predicate``, but every one of them first has to answer the same question:
*where is the in-toto Statement inside this file?*

The shapes a Statement arrives in:

* **raw in-toto Statement** — ``{"_type": ".../Statement/v1",
  "predicateType": "...", "predicate": {…}}``;
* **DSSE envelope** — ``{"payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 Statement>", "signatures": [...]}``;
* **Sigstore bundle** — ``{"mediaType": ".../bundle…", "dsseEnvelope":
  {"payload": "<base64>", …}, "verificationMaterial": {…}}``;
* **JSONL** — one record per line, as ``gh attestation download`` writes.
  A single download can hold several predicates (provenance, SBOM, release),
  so callers must scan every record rather than trusting the first one.

Consistent with the project's scope (see ``docs/limitations.md``): this
module decodes, it never verifies. The DSSE signature and the Sigstore
verification material are read past, not checked — that is an upstream
concern.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from evidence_collector.parsers._common import (
    MAX_INPUT_BYTES,
    JsonLines,
    ParsedArtifact,
    ParseError,
    decode_text,
    read_artifact,
    split_json_lines,
)
from evidence_collector.text import load_json_text

# Given a ``predicateType`` string, decide whether this is the predicate the
# caller is looking for. Passed as a callable rather than a plain string so a
# parser can accept a family of versioned predicate types (``…/v0.1`` and
# ``…/v0.2``) without the shared code knowing the versioning rules.
PredicateMatcher = Callable[[str], bool]

# (record, statement, envelope kind) of one Statement found in a file.
FoundStatement = tuple[dict[str, Any], dict[str, Any], str]

# The verifier this tool names in the SVR it exports (VERIFIER_ID_BASE in
# exporters/intoto.py, followed by the version).
_OWN_VERIFIER = "https://github.com/lucashgrifoni/secure-sdlc-evidence-collector/"


def decode_b64_statement(value: Any) -> dict[str, Any] | None:
    """Return the JSON object base64-encoded in ``value``, or None.

    in-toto Statements travel base64-encoded under different key names —
    ``payload`` in a DSSE envelope, ``statement`` in a PEP 740 attestation
    object — so the decode itself is shared. Anything that is not valid
    base64, not valid JSON, or not a JSON object yields None rather than
    raising: the caller is usually scanning a multi-record document where
    one unreadable entry must not abort the whole scan.
    """
    if not isinstance(value, str):
        return None
    try:
        obj = load_json_text(base64.b64decode(value, validate=True))
    # A deeply nested payload exhausts the stack inside `json.loads`. This
    # runs during collector detection, so letting RecursionError out aborted
    # the run before any parser had a chance to reject the file.
    except (binascii.Error, ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def decode_dsse(envelope: dict[str, Any]) -> dict[str, Any] | None:
    """Return the Statement carried in a DSSE ``payload``, or None."""
    return decode_b64_statement(envelope.get("payload"))


def unwrap(data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Return ``(in-toto Statement, envelope-kind)`` from any supported shape.

    ``envelope-kind`` is recorded on the normalized evidence so a reviewer can
    tell a bare Statement from one that arrived signed, without re-reading the
    artifact.
    """
    bundle_envelope = data.get("dsseEnvelope")
    if isinstance(bundle_envelope, dict):
        return decode_dsse(bundle_envelope), "sigstore-bundle"
    if isinstance(data.get("payload"), str) and "payloadType" in data:
        return decode_dsse(data), "dsse"
    if "predicateType" in data:
        return data, "statement"
    return None, "unknown"


def json_records(text: str) -> JsonLines:
    """Every JSON object in ``text``: one document, or one per line of a JSONL."""
    # json.loads raises more than JSONDecodeError; see `parse_json`.
    try:
        whole = load_json_text(text)
    except (RecursionError, ValueError):
        whole = None
    if isinstance(whole, dict):
        return JsonLines(records=[whole], unreadable=[])
    # Only a newline separates records. `str.splitlines` also splits on
    # characters that are legal inside a JSON string, such as U+2028.
    return split_json_lines(text.split("\n"))


def is_own_output(statement: dict[str, Any]) -> bool:
    """Whether this tool wrote the Statement: its bundle, or its verdict.

    Both are conclusions drawn from evidence. Taken as evidence by the next run,
    a verdict would satisfy controls that ask for an attestation, even when the
    verdict was `not_ready`.
    """
    predicate = statement.get("predicate")
    # A signer wraps the file it gets, so the whole Statement can be the predicate.
    while isinstance(predicate, dict) and (inner := unwrap(predicate)[0]) is not None:
        predicate = inner.get("predicate")
    if not isinstance(predicate, dict):
        return False
    if {"bundle_id", "bundle_version"} <= predicate.keys():
        return True
    verifier = predicate.get("verifier")
    return isinstance(verifier, dict) and str(verifier.get("id")).startswith(_OWN_VERIFIER)


def source_commits(statement: dict[str, Any]) -> list[str]:
    """The git commits a SLSA provenance says the build consumed.

    They are in the v1 dependencies or the v0.2 materials. ``gitCommit`` is the
    in-toto digest name for one. Older generators, npm among them, wrote the
    commit as the ``sha1`` of a ``git+https`` source. Another predicate has none.
    """
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return []
    build_definition = predicate.get("buildDefinition")  # v1
    sources = (
        build_definition.get("resolvedDependencies")
        if isinstance(build_definition, dict)
        else predicate.get("materials")  # v0.2
    )
    commits: list[str] = []
    for source in sources if isinstance(sources, list) else []:
        digest = source.get("digest") if isinstance(source, dict) else None
        if not isinstance(digest, dict):
            continue
        commit = digest.get("gitCommit")
        if not commit and str(source.get("uri")).startswith("git+"):
            commit = digest.get("sha1")
        if isinstance(commit, str) and commit:
            commits.append(commit)
    return commits


def find_statements(
    records: list[dict[str, Any]],
    matches: PredicateMatcher,
) -> list[FoundStatement]:
    """Return ``(record, statement, envelope)`` for **every** record whose
    unwrapped Statement carries a ``predicateType`` accepted by ``matches``.

    A JSONL is the multi-attestation format: ``gh attestation download``
    writes one bundle per line and fetches up to 30 by default. Returning
    only the first match made every attestation after it disappear with no
    warning — and because the generic ingestor's matcher accepts every
    predicate no dedicated parser claims, an SVR, a failing test-result and
    an unknown predicate in one file all collapsed into a single "family"
    where exactly one survived.

    A Statement this tool wrote never matches; see :func:`is_own_output`.
    """
    found: list[FoundStatement] = []
    for record in records:
        statement, envelope = unwrap(record)
        if statement is None or is_own_output(statement):
            continue
        predicate_type = statement.get("predicateType")
        if isinstance(predicate_type, str) and matches(predicate_type):
            found.append((record, statement, envelope))
    return found


def _undecoded_reason(records: list[dict[str, Any]]) -> str | None:
    """Count the records that hold no Statement, or None when all of them do."""
    statements = [unwrap(record)[0] for record in records]
    missing = sum(not isinstance((item or {}).get("predicateType"), str) for item in statements)
    if not missing:
        return None
    return f"{missing} of {len(records)} records hold no in-toto Statement that could be read"


def read_statements(
    path: str | Path, matches: PredicateMatcher, *, wanted: str
) -> tuple[ParsedArtifact, list[FoundStatement]]:
    """Read ``path`` once and return every Statement ``matches`` accepts.

    ``wanted`` completes the error raised when there is none. The lines and
    records that could not be read are named in ``ParsedArtifact.skipped``.
    """
    artifact, content = read_artifact(path, "application/json")
    lines = json_records(decode_text(content, artifact.path))
    if not lines.records:
        raise ParseError(f"File {artifact.path} is not a JSON object or a JSONL of objects.")
    found = find_statements(lines.records, matches)
    if not found:
        raise ParseError(
            f"File {artifact.path} contains no {wanted} across {len(lines.records)} record(s)."
        )
    artifact = artifact.with_skipped(lines.unreadable_reason())
    return artifact.with_skipped(_undecoded_reason(lines.records)), found


class _FromFile(Protocol):
    artifact: ParsedArtifact


def name_incomplete[ParsedT: _FromFile](
    parsed: list[ParsedT], found: list[FoundStatement], missing: str
) -> list[ParsedT]:
    """Name the ``found`` records that ``parsed`` left out for a missing field.

    ``missing`` says which file and field. Raises when no record had it.
    """
    lacking = len(found) - len(parsed)
    if not parsed:
        raise ParseError(f"{missing} in all {len(found)} record(s).")
    if lacking:
        artifact = parsed[0].artifact.with_skipped(
            f"{missing} in {lacking} of {len(found)} record(s)."
        )
        for item in parsed:
            item.artifact = artifact
    return parsed


def find_statement(
    records: list[dict[str, Any]],
    matches: PredicateMatcher,
) -> FoundStatement | None:
    """Return the first matching ``(record, statement, envelope)``, or None.

    Kept for detection, where "is there at least one?" is the whole
    question. Ingestion must use :func:`find_statements` — taking only the
    first is how multi-attestation files silently lost records.
    """
    found = find_statements(records, matches)
    return found[0] if found else None


# One-slot memo keyed on (path, mtime, size), mirroring the collector's JSON
# peek. Detection asks the *same* file for one predicate after another —
# provenance, then release — and each question would otherwise re-read and
# re-deserialize the whole document. Keying on mtime and size means a file
# rewritten between two probes is never served a stale answer.
_LAST_RECORDS: dict[str, Any] = {"key": None, "value": None}


def _records_key(path: Path) -> tuple[str, int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return (str(path), stat.st_mtime_ns, stat.st_size)


def read_records(path: Path) -> list[dict[str, Any]] | None:
    """Return every JSON object in ``path``, or None when it cannot be read.

    Applies the input cap directly. This runs during *detection*, ahead of any
    parser, and it reads the whole file rather than going through the
    collector's memoized peek (which parses one JSON document and so cannot
    represent a JSONL) — without the cap an oversized artifact would be fully
    loaded here even though every other detection path refuses it.

    Never raises: an unreadable or undecodable file is simply "not an in-toto
    attestation", and the parser that eventually claims it reports the real
    reason via ParseError.
    """
    key = _records_key(path)
    if key is None:
        return None
    if _LAST_RECORDS["key"] == key:
        records: list[dict[str, Any]] | None = _LAST_RECORDS["value"]
        return records

    value: list[dict[str, Any]] | None = None
    if key[2] <= MAX_INPUT_BYTES:
        try:
            value = json_records(path.read_text(encoding="utf-8-sig")).records
        except (OSError, UnicodeDecodeError, RecursionError, ValueError):
            value = None
    _LAST_RECORDS["key"] = key
    _LAST_RECORDS["value"] = value
    return value


def count_own_outputs(path: Path) -> int:
    """How many Statements in ``path`` this tool wrote. They are never evidence."""
    statements = (unwrap(record)[0] for record in read_records(path) or [])
    return sum(statement is not None and is_own_output(statement) for statement in statements)


def file_has_statement(path: Path, matches: PredicateMatcher) -> bool:
    """True when ``path`` holds at least one Statement whose predicateType is
    accepted by ``matches``. Used by the local collector for detection; never
    raises on an unreadable file."""
    records = read_records(path)
    if records is None:
        return False
    return find_statement(records, matches) is not None


@dataclass(frozen=True)
class Subject:
    """One artifact of a Statement: its name and whatever digests were stated for it."""

    name: str
    digests: dict[str, str]


def _digests(entry: dict[str, Any]) -> dict[str, str]:
    """Return the stated ``digest`` map, keeping only string values.

    A non-string digest is dropped rather than coerced: carrying a malformed
    hash into the evidence would make it look like a real binding.
    """
    digest = entry.get("digest")
    if not isinstance(digest, dict):
        return {}
    return {
        algorithm: value
        for algorithm, value in digest.items()
        if isinstance(algorithm, str) and isinstance(value, str) and value
    }


def named_subjects(statement: dict[str, Any]) -> list[Subject]:
    """Return the entries of the ``subject`` array that have a name."""
    entries = statement.get("subject")
    if not isinstance(entries, list):
        return []
    return [
        Subject(name=entry["name"], digests=_digests(entry))
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"]
    ]


def first_subject_name(statement: dict[str, Any]) -> str | None:
    """Return the first non-empty ``subject[*].name``, or None."""
    subjects = named_subjects(statement)
    return subjects[0].name if subjects else None
