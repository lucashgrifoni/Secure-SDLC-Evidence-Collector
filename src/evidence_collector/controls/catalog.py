"""Control catalog loader.

Loads the initial set of Secure SDLC controls the MVP evaluates. The default
catalog is shipped as YAML alongside the package and can be replaced or
extended by passing an alternative path.
"""

from __future__ import annotations

import hashlib
import logging
from functools import cache
from importlib.resources import as_file, files
from pathlib import Path
from typing import Literal, cast

from pydantic import ConfigDict, TypeAdapter, ValidationError

from evidence_collector.domain.models import CatalogRef, ControlDefinition
from evidence_collector.parsers._common import (
    ParseError,
    parse_yaml,
    read_artifact,
    validation_detail,
)


def bundled_catalog_names() -> list[str]:
    """Return the sorted names of every catalog shipped with the package."""
    return sorted(
        entry.name
        for entry in files("evidence_collector.controls.data").iterdir()
        if entry.name.endswith((".yaml", ".yml"))
    )


logger = logging.getLogger(__name__)

DEFAULT_CATALOG_NAME = "catalog.yaml"


def _coerce_path(path: str | Path) -> Path:
    """Resolve ``path`` to a readable catalog file.

    A bare bundled name (``catalog-ai.yaml``, or ``catalog-ai`` without the
    extension) resolves to the packaged copy.
    The five shipped catalogs — AI, SSDF 1.2, FedRAMP 20x KSI, OSPS Baseline
    and the default — otherwise had no CLI surface at all: `--catalog
    catalog-ai.yaml` raised FileNotFoundError, and the only documented way in
    was an `importlib.resources` incantation that breaks under pipx, Windows
    and containers where the interpreter is `python3`. The filesystem is still
    consulted first for the name exactly as given.

    ``catalog.yaml`` is the likeliest name of a user's own file, so the bundled
    copy in its place is reported. The other names are the tool's own, so there
    it is a file in the working directory that is reported. A substituted
    control set is a substituted verdict.
    """
    candidate = Path(path).expanduser()
    name = candidate.name
    # Decided on the text as given: Path drops a leading `./`, which is exactly
    # the syntax of someone pointing at their own file.
    expects_bundled = (
        str(path) == name
        and name != DEFAULT_CATALOG_NAME
        and not {name, f"{name}.yaml"}.isdisjoint(bundled_catalog_names())
    )
    if candidate.is_file():
        if expects_bundled:
            logger.warning(
                "The control catalog is the file ./%s, not the bundled catalog of the same "
                "name. Pass ./%s if you mean the file, or rename it to use the bundled one.",
                name,
                name,
            )
        return candidate
    if not name:
        # `--catalog ""` or `--catalog .` named no file at all; refuse it
        # clearly instead of failing deep in the bundled-name lookup.
        available = ", ".join(bundled_catalog_names())
        raise FileNotFoundError(
            f"Control catalog path {str(path)!r} names no file. "
            f"Bundled catalogs available by name: {available}"
        )
    if candidate == Path(name):
        # `--help` promises "the bare name of a bundled catalog", but only the
        # `.yaml` spelling resolved: `--catalog catalog-ssdf-1.2` was refused.
        # Path.suffix cannot tell, since it reads `.2` as the extension there.
        spellings = (name,) if name.endswith((".yaml", ".yml")) else (name, f"{name}.yaml")
        for spelling in spellings:
            try:
                resolved = bundled_catalog_path(spelling)
            except FileNotFoundError:
                continue
            # Running from one directory up turned `--catalog catalog.yaml`
            # into "evaluate against the stock 13 controls", verdict `ready`,
            # exit 0. With `catalog-ssdf-1.2`, a file of that name and `.yaml`
            # may be the user's own catalog too.
            if expects_bundled and not Path(spelling).exists():
                return resolved
            logger.warning(
                "Control catalog %r was not found on disk; falling back to the "
                "BUNDLED catalog of the same name (%s). The verdict will be "
                "computed against the bundled control set, not yours. Pass an "
                "explicit path (./%s) if you meant a local file.",
                str(path),
                resolved,
                spelling,
            )
            return resolved
    available = ", ".join(bundled_catalog_names())
    raise FileNotFoundError(
        f"Control catalog not found at {candidate}. Bundled catalogs available by name: {available}"
    )


def _parse_catalog(content: bytes, source: Path) -> list[ControlDefinition]:
    """The controls in ``content``, or a ``ParseError`` that names ``source``."""
    raw = parse_yaml(content, source)
    if not isinstance(raw, dict) or "controls" not in raw:
        raise ParseError(f"Control catalog {source} must contain a top-level 'controls' list")

    entries = raw["controls"]
    if not isinstance(entries, list):
        raise ParseError(f"Control catalog {source} 'controls' must be a list")
    if not entries:
        # An empty catalog made the gate fail OPEN: zero controls means zero
        # gaps, so `build_summary` returned `ready` with coverage 0 and the
        # command exited 0. A truncated or half-written catalog therefore
        # passed every release silently. There is no honest verdict to give
        # for "nothing was checked", so refuse at the boundary.
        raise ParseError(
            f"Control catalog {source} has an empty 'controls' list. A catalog that "
            "defines no controls cannot evaluate a release: it would report `ready` "
            "because nothing was checked."
        )

    adapter = TypeAdapter(list[ControlDefinition], config=ConfigDict(title="controls"))
    try:
        controls = adapter.validate_python(entries)
    except ValidationError as exc:
        raise ParseError(f"Control catalog {source}: {validation_detail(exc)}") from exc

    seen: set[str] = set()
    duplicates: list[str] = []
    for control in controls:
        if control.control_id in seen:
            duplicates.append(control.control_id)
        seen.add(control.control_id)
    if duplicates:
        raise ParseError(f"Control catalog {source} has duplicate control_id entries: {duplicates}")

    return controls


def load_catalog(path: str | Path) -> list[ControlDefinition]:
    """Load and validate a control catalog from the given filesystem path."""
    resolved = _coerce_path(path)
    return _parse_catalog(_read_catalog(resolved), resolved)


def _read_catalog(path: Path) -> bytes:
    """The bytes of a catalog file, up to the limit every evidence file has."""
    return read_artifact(path, "application/yaml")[1]


@cache
def default_catalog() -> list[ControlDefinition]:
    """Return the control catalog bundled with the package (cached)."""
    resource = files("evidence_collector.controls.data").joinpath("catalog.yaml")
    with as_file(resource) as path:
        return _parse_catalog(Path(path).read_bytes(), Path(path))


def catalog_from_source(
    path: str | Path | None = None,
) -> list[ControlDefinition]:
    """Return the catalog at `path` or the packaged default when `path` is None."""
    if path is None:
        return cast("list[ControlDefinition]", list(default_catalog()))
    return load_catalog(path)


def catalog_with_provenance(
    path: str | Path | None = None,
) -> tuple[list[ControlDefinition], CatalogRef]:
    """Return the catalog plus a record of which catalog it is.

    Every verdict in a bundle is relative to a catalog, and `--catalog` lets an
    operator supply their own, so a bundle that does not say which one it used
    cannot be checked by whoever receives it. See :class:`CatalogRef`.

    The digest is over the file's bytes exactly as read, which is what makes it
    reproducible with `sha256sum`. It is deliberately not taken over the parsed
    model: two YAML files that differ only in key order or comments describe
    the same controls, and an auditor comparing against a published catalog is
    asking about the file.
    """
    if path is None:
        resource = files("evidence_collector.controls.data").joinpath(DEFAULT_CATALOG_NAME)
        with as_file(resource) as resolved:
            raw = Path(resolved).read_bytes()
        origin, name = "builtin", DEFAULT_CATALOG_NAME
    else:
        resolved = _coerce_path(path)
        raw = _read_catalog(resolved)
        # A packaged catalog stays `builtin` even when it is reached by path,
        # because what a reader needs to know is whether the controls are the
        # shipped ones — not how the operator spelled the argument.
        origin = "builtin" if _is_packaged_catalog(resolved) else "custom"
        # Filename only. Which directory the operator keeps it in is the kind
        # of detail `--artifact-root` exists to keep out of a published bundle.
        name = resolved.name

    controls = _parse_catalog(raw, Path(resolved))
    ref = CatalogRef(
        origin=cast(Literal["builtin", "custom"], origin),
        name=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        control_count=len(controls),
    )
    return controls, ref


def _is_packaged_catalog(candidate: Path) -> bool:
    """Whether `candidate` is one of the catalogs shipped inside the package."""
    try:
        resource = files("evidence_collector.controls.data").joinpath(candidate.name)
        with as_file(resource) as packaged:
            packaged_path = Path(packaged)
            if not packaged_path.is_file():
                return False
            return packaged_path.resolve() == candidate.resolve()
    except (OSError, ModuleNotFoundError, FileNotFoundError):
        return False


def bundled_catalog_path(name: str) -> Path:
    """Return the filesystem path of a YAML catalog shipped with the package.

    Lets callers pick a named catalog (``catalog-ssdf-1.2.yaml``) without
    hard-coding ``importlib.resources`` plumbing at every call site.
    Raises ``FileNotFoundError`` when the catalog is not bundled, which
    keeps the CLI failure mode aligned with ``load_catalog``.
    """
    resource = files("evidence_collector.controls.data").joinpath(name)
    with as_file(resource) as path:
        candidate = Path(path)
        if not candidate.is_file():
            raise FileNotFoundError(
                f"Bundled catalog '{name}' not found in evidence_collector.controls.data"
            )
        return candidate
