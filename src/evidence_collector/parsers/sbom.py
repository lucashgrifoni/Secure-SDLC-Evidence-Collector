"""SBOM parser for CycloneDX 1.x and SPDX JSON.

Both formats are supported by reading JSON and detecting the format via
well-known keys. The parser returns a normalized view of the SBOM without
attempting to fully model each specification.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from evidence_collector.parsers._common import (
    ParsedArtifact,
    ParseError,
    read_json_artifact,
)
from evidence_collector.parsers._sbom_presence import cisa_presence, g7_ai_presence

SbomFormat = Literal["cyclonedx", "spdx"]

_CVE_PATTERN = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.IGNORECASE)


@dataclass
class CycloneDxVulnerabilityAnalysis:
    """Inline VEX-shaped analysis carried by a CycloneDX vulnerability.

    CycloneDX 1.4+ allows embedding a ``vulnerabilities[*].analysis`` block
    that restates an exploitability decision (state, justification,
    response, detail). CycloneDX 1.7 makes this the canonical place to
    carry VEX so SBOM and VEX no longer need to travel as separate files.
    We surface the analysis as-is, without translating to OpenVEX here;
    the OpenVEX exporter does the mapping when it builds the document.
    """

    cve_id: str
    state: str | None = None
    justification: str | None = None
    responses: list[str] = field(default_factory=list)
    detail: str | None = None


@dataclass
class ParsedSbom:
    artifact: ParsedArtifact
    format: SbomFormat
    spec_version: str | None
    component_count: int
    subject_ref: str | None
    serial_number: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    lifecycle_phases: list[str] = field(default_factory=list)
    vulnerability_analyses: list[CycloneDxVulnerabilityAnalysis] = field(default_factory=list)
    cisa_minimum_elements: dict[str, bool] = field(default_factory=dict)
    cisa_2026_presence: dict[str, Any] = field(default_factory=dict)
    g7_ai_presence: dict[str, Any] = field(default_factory=dict)
    ml_model_count: int = 0
    dataset_count: int = 0
    crypto_asset_count: int = 0
    attestation_count: int = 0
    spdx_ai_package_count: int = 0
    spdx_dataset_count: int = 0
    spdx_security_assessment_count: int = 0
    # A VEX, a CBOM or a declaration. It has the format of an SBOM and lists no software.
    is_another_kind: bool = False
    raw: dict[str, Any] = field(default_factory=dict)


_SPDX3_CONTEXT_MARKER = "spdx.org/rdf/3"


def is_spdx3(data: dict[str, Any]) -> bool:
    """True when ``data`` is an SPDX 3.x JSON-LD document, detected via its
    ``@context``. SPDX 3.0 dropped the top-level ``spdxVersion`` / ``SPDXID``
    keys that 2.x used, so the context reference is the reliable marker."""
    context = data.get("@context")
    if isinstance(context, str):
        return _SPDX3_CONTEXT_MARKER in context
    if isinstance(context, list):
        return any(isinstance(c, str) and _SPDX3_CONTEXT_MARKER in c for c in context)
    return False


def _is_cyclonedx(data: dict[str, Any]) -> bool:
    """True for a CycloneDX document, and not for another file that has ``components``.

    OpenAPI and the exports of SonarQube and Nexus IQ have that key too. The format
    requires ``bomFormat``. Without it, ``specVersion`` has to say what the list is.
    """
    if data.get("bomFormat") == "CycloneDX":
        return True
    return "specVersion" in data and isinstance(data.get("components"), list)


def looks_like_sbom(data: Any) -> bool:
    """True for a CycloneDX or SPDX document, given its parsed JSON."""
    return isinstance(data, dict) and (
        _is_cyclonedx(data) or "spdxVersion" in data or is_spdx3(data)
    )


def is_another_kind_of_bom(data: dict[str, Any]) -> bool:
    """True for a VEX, a CBOM or a CycloneDX declaration that lists no software.

    CycloneDX and SPDX 3 write these and an SBOM in one format, and in-toto gives all of
    them one predicate type. SPDX 2 has none of them.
    """
    if is_spdx3(data):
        elements = _spdx3_elements(data)
        has_software = any(
            _type_contains(element, "software_") or _type_contains(element, "Package")
            for element in elements
        )
        has_other = _spdx3_profile_counts(elements).security_assessment_count > 0
    elif not _is_cyclonedx(data):
        return False
    else:
        types = [component.get("type") for component in _cyclonedx_components(data)]
        has_software = bool(data.get("services")) or any(
            name != "cryptographic-asset" for name in types
        )
        # The only asset of a CBOM can be the subject of the document.
        types.append((_subject_component(data) or {}).get("type"))
        has_other = "cryptographic-asset" in types or any(
            data.get(name) for name in ("vulnerabilities", "declarations")
        )
    return has_other and not has_software


def _detect_format(data: dict[str, Any], path: Path) -> SbomFormat:
    if _is_cyclonedx(data):
        return "cyclonedx"
    if "spdxVersion" in data or "SPDXID" in data or is_spdx3(data):
        return "spdx"
    raise ParseError(f"Unknown SBOM format in {path}")


# CycloneDX components nest: `component.components` is how the spec expresses
# containment, and it is what Syft and Trivy emit for a container image — the
# OS component holds its packages, the application component holds its
# libraries. Reading only the top level counted those two and missed every
# package inside them, so a 400-package image SBOM was recorded as
# `component_count: 2`. Worse, the CISA minimum-element checks ran over the
# same top-level slice and reported "every component has a supplier" after
# inspecting two of four hundred.
#
# The walk is iterative because an SBOM is untrusted input here and a recursive
# walk would raise RecursionError on a deeply nested file — which is not a
# ParseError, so it would escape the collector's handling entirely.
#
# The depth cap used to truncate silently, which is worse than either
# alternative. `docs/limitations.md` promises a component-level element is
# reported present only when *every* component carries it, and a walk that
# quietly stops at depth 65 turns that guarantee into a claim made from a
# sample: a 71-component SBOM whose deepest component had no supplier still
# reported `cisa_2025_conformant: true`, exit 0, no warning, no truncation
# flag anywhere. Exceeding the cap is now a parse error, so the file is
# reported as unreadable rather than half-inspected. The limit is far above
# anything a real toolchain emits — Syft and Trivy nest two or three deep.
_MAX_COMPONENT_DEPTH = 1000


def _flatten_components(
    components: Any, *, max_depth: int = _MAX_COMPONENT_DEPTH, path: str | Path | None = None
) -> list[Any]:
    """Return every component in `components`, including nested children.

    Raises `ParseError` if nesting goes deeper than `max_depth`, because
    silently returning a partial list would let every downstream check report
    conformance over components it never saw.
    """
    if not isinstance(components, list):
        return []
    flat: list[Any] = []
    stack: list[tuple[Any, int]] = [(c, 0) for c in reversed(components)]
    while stack:
        component, depth = stack.pop()
        if not isinstance(component, dict):
            continue
        flat.append(component)
        children = component.get("components")
        if not isinstance(children, list) or not children:
            continue
        if depth >= max_depth:
            where = f" in {path}" if path else ""
            raise ParseError(
                f"CycloneDX components{where} nest deeper than {max_depth} levels. "
                "Refusing to report on a partially inspected SBOM."
            )
        stack.extend((child, depth + 1) for child in reversed(children))
    return flat


def _subject_component(data: dict[str, Any]) -> dict[str, Any] | None:
    """Return `metadata.component`, the artifact the BOM describes."""
    metadata = data.get("metadata")
    if not isinstance(metadata, dict):
        return None
    subject = metadata.get("component")
    return subject if isinstance(subject, dict) else None


def _cyclonedx_components(data: dict[str, Any], *, path: str | Path | None = None) -> list[Any]:
    """Every component the BOM describes, wherever the spec allows one to live.

    `metadata.component` is a component like any other, and the spec lets it
    nest exactly like any other — so a BOM whose subject holds its packages
    kept them out of every count and every check. The subject was reached in
    two places but treated as a *leaf*, which is how an SBOM with a
    supplier-less, hash-less, licence-less component still reported full CISA
    conformance while its summary said "0 components".

    The subject itself is not counted here: it is the thing being described,
    not a component of itself. The CISA checks add it back deliberately, so
    that an application with no supplier is not masked by its own complete
    dependencies.
    """
    components = _flatten_components(data.get("components"), path=path)
    subject = _subject_component(data)
    if subject is not None and not any(existing == subject for existing in components):
        # `metadata.component` may also appear verbatim in `components[]` — a
        # spec-legal shape that BOM merge and aggregation tools emit. Walking
        # its subtree unconditionally then counted everything under it twice:
        # `component_count` went 3 to 5 on one file, and a CBOM's crypto asset
        # count doubled.
        #
        # The test is whether the subject is *already among the flattened
        # top-level components*. If it is, its whole subtree came with it, so
        # there is nothing left to add. Identity would be the natural check but
        # does not survive the JSON round-trip these dicts arrive through, and
        # a subject whose content equals a listed component is that component.
        components.extend(_flatten_components(subject.get("components"), path=path))
    return components


def _cyclonedx_component_count(data: dict[str, Any], *, path: str | Path | None = None) -> int:
    return len(_cyclonedx_components(data, path=path))


@dataclass
class CycloneDxObjectCounts:
    """Counts of CycloneDX 1.6/1.7 evidence-bearing objects in a BOM."""

    ml_model_count: int = 0
    dataset_count: int = 0
    crypto_asset_count: int = 0
    attestation_count: int = 0


def _cyclonedx_object_counts(
    data: dict[str, Any], *, path: str | Path | None = None
) -> CycloneDxObjectCounts:
    """Count CycloneDX 1.6/1.7 evidence-bearing objects.

    ML-BOM models (``type: machine-learning-model``) and datasets
    (``type: data``), CBOM cryptographic assets
    (``type: cryptographic-asset``), and the ``declarations.attestations``
    array. CycloneDX 1.7 promotes all of these into the SBOM itself; the
    collector surfaces their presence as SBOM evidence metadata only when
    non-zero, so a classic dependency SBOM is unaffected.
    """
    counts = CycloneDxObjectCounts()
    components: list[Any] = _cyclonedx_components(data, path=path)
    # A single-model ML-BOM or single-key CBOM often describes the asset as the
    # BOM subject in metadata.component with nothing under components[]; include
    # it so the subject is counted (mirrors the CISA component checks).
    subject = _subject_component(data)
    # Only when it is not already there. `_cyclonedx_components` drops a subject
    # that also appears verbatim in `components[]`, so re-inserting it
    # unconditionally counted it twice: a CBOM whose subject *is* the
    # cryptographic asset, listed in both places, reported `component_count: 1`
    # beside `crypto_asset_count: 2` - two numbers from one file disagreeing
    # about the same object.
    if subject is not None and not any(existing == subject for existing in components):
        components.insert(0, subject)
    for component in components:
        if not isinstance(component, dict):
            continue
        component_type = component.get("type")
        if component_type == "machine-learning-model":
            counts.ml_model_count += 1
        elif component_type == "data":
            counts.dataset_count += 1
        elif component_type == "cryptographic-asset":
            counts.crypto_asset_count += 1
    declarations = data.get("declarations")
    if isinstance(declarations, dict):
        attestations = declarations.get("attestations")
        if isinstance(attestations, list):
            counts.attestation_count = sum(1 for a in attestations if isinstance(a, dict))
    return counts


def _cyclonedx_subject(data: dict[str, Any]) -> str | None:
    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        return None
    component = metadata.get("component")
    if not isinstance(component, dict):
        return None
    purl = component.get("purl")
    if isinstance(purl, str) and purl:
        return purl
    name = component.get("name")
    version = component.get("version")
    if isinstance(name, str) and name:
        return f"{name}@{version}" if isinstance(version, str) and version else name
    return None


def _spdx_component_count(data: dict[str, Any]) -> int:
    packages = data.get("packages")
    if isinstance(packages, list):
        return sum(1 for p in packages if isinstance(p, dict))
    return 0


def _spdx_subject(data: dict[str, Any]) -> str | None:
    name = data.get("name")
    if isinstance(name, str) and name:
        return name
    return None


def _type_contains(element: dict[str, Any], needle: str) -> bool:
    element_type = element.get("type")
    return isinstance(element_type, str) and needle in element_type


def _spdx3_elements(data: dict[str, Any]) -> list[dict[str, Any]]:
    graph = data.get("@graph")
    if isinstance(graph, list):
        return [e for e in graph if isinstance(e, dict)]
    return [data] if isinstance(data.get("type"), str) else []


def _spdx3_spec_version(elements: list[dict[str, Any]]) -> str | None:
    for element in elements:
        if element.get("type") == "CreationInfo":
            version = element.get("specVersion")
            if isinstance(version, str) and version:
                return version
    return None


def _spdx3_package_count(elements: list[dict[str, Any]]) -> int:
    # AIPackage / DatasetPackage are Package subclasses, so a substring match
    # on "Package" counts software, AI, and dataset packages alike.
    return sum(1 for e in elements if _type_contains(e, "Package"))


def _spdx3_subject(elements: list[dict[str, Any]]) -> str | None:
    by_id: dict[str, dict[str, Any]] = {}
    for element in elements:
        spdx_id = element.get("spdxId")
        if isinstance(spdx_id, str):
            by_id[spdx_id] = element

    # Resolve the product via the Sbom/SpdxDocument rootElement reference. This
    # is order-independent, so the subject does not depend on whichever Package
    # happens to appear first in @graph. Fall back to the document's own name,
    # then (last resort) the first named package.
    for marker in ("Sbom", "SpdxDocument"):
        for element in elements:
            if not _type_contains(element, marker):
                continue
            for ref in _as_list(element.get("rootElement")):
                target = by_id.get(ref) if isinstance(ref, str) else None
                if target is not None:
                    name = target.get("name")
                    if isinstance(name, str) and name:
                        return name
            own_name = element.get("name")
            if isinstance(own_name, str) and own_name:
                return own_name
    for element in elements:
        name = element.get("name")
        if _type_contains(element, "Package") and isinstance(name, str) and name:
            return name
    return None


@dataclass
class Spdx3ProfileCounts:
    """Counts of SPDX 3.0 AI / Dataset / Security profile elements in a BOM."""

    ai_package_count: int = 0
    dataset_count: int = 0
    security_assessment_count: int = 0


def _spdx3_profile_counts(elements: list[dict[str, Any]]) -> Spdx3ProfileCounts:
    """Count SPDX 3.0 AI / Dataset / Security profile elements by ``@type``.

    Matched by substring so the count is robust to the exact profile prefix:
    ``AIPackage`` (AI profile), ``DatasetPackage`` (Dataset profile), and the
    ``security_`` vulnerability-assessment relationships (Security profile).
    """
    counts = Spdx3ProfileCounts()
    for element in elements:
        element_type = element.get("type")
        if not isinstance(element_type, str):
            continue
        if "AIPackage" in element_type:
            counts.ai_package_count += 1
        elif "DatasetPackage" in element_type:
            counts.dataset_count += 1
        elif element_type.startswith("security_") or "VulnAssessment" in element_type:
            counts.security_assessment_count += 1
    return counts


def _collect_cves_from_string(value: Any, sink: set[str]) -> None:
    """Append every CVE id found in ``value`` (if it is a string) to ``sink``."""
    if isinstance(value, str):
        for match in _CVE_PATTERN.findall(value):
            sink.add(match.upper())


def _collect_cves_from_references(references: Any, sink: set[str]) -> None:
    """Append every CVE id found across CycloneDX ``references[*].id`` entries."""
    if not isinstance(references, list):
        return
    for ref in references:
        if isinstance(ref, dict):
            _collect_cves_from_string(ref.get("id"), sink)


def _cyclonedx_cve_ids(data: dict[str, Any]) -> list[str]:
    """Extract distinct CVE IDs from a CycloneDX BOM's vulnerabilities block.

    CycloneDX 1.4+ allows embedding vulnerabilities directly in the SBOM
    (``vulnerabilities[*].id`` plus optional ``references[*].id`` for
    cross-references like CVE→GHSA mappings). We collect both.
    """
    found: set[str] = set()
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        _collect_cves_from_string(vuln.get("id"), found)
        _collect_cves_from_references(vuln.get("references"), found)
    return sorted(found)


def _cyclonedx_lifecycle_phases(data: dict[str, Any]) -> list[str]:
    """Extract ``metadata.lifecycles[*]`` phase identifiers from a CycloneDX BOM.

    CycloneDX 1.7 promotes lifecycle awareness into the SBOM. Each entry
    can be either a predefined phase (``phase``: "build", "operations",
    etc.) or a custom phase (``name`` + ``description``). We preserve the
    raw string from whichever field is populated so consumers can decide
    how to interpret custom phases.
    """
    metadata = data.get("metadata")
    if not isinstance(metadata, dict):
        return []
    lifecycles = metadata.get("lifecycles")
    if not isinstance(lifecycles, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for entry in lifecycles:
        if not isinstance(entry, dict):
            continue
        phase = entry.get("phase")
        if isinstance(phase, str) and phase.strip():
            key = phase.strip()
        else:
            name = entry.get("name")
            key = name.strip() if isinstance(name, str) and name.strip() else ""
        if key and key not in seen:
            out.append(key)
            seen.add(key)
    return out


def _cyclonedx_vulnerability_analyses(
    data: dict[str, Any],
) -> list[CycloneDxVulnerabilityAnalysis]:
    """Extract ``vulnerabilities[*].analysis`` inline VEX from a CycloneDX BOM.

    Returns one entry per CVE that carries an ``analysis`` block. The
    CycloneDX vocabulary is preserved as-is (state, justification,
    response); the OpenVEX exporter maps it to OpenVEX statements.
    """
    out: list[CycloneDxVulnerabilityAnalysis] = []
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return out
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        analysis = vuln.get("analysis")
        if not isinstance(analysis, dict):
            continue
        cve_id_raw = vuln.get("id")
        if not isinstance(cve_id_raw, str):
            continue
        match = _CVE_PATTERN.search(cve_id_raw)
        if match is None:
            continue
        responses_raw = analysis.get("response")
        responses: list[str] = []
        if isinstance(responses_raw, list):
            responses = [r for r in responses_raw if isinstance(r, str) and r]
        state = analysis.get("state") if isinstance(analysis.get("state"), str) else None
        justification = (
            analysis.get("justification")
            if isinstance(analysis.get("justification"), str)
            else None
        )
        detail = analysis.get("detail") if isinstance(analysis.get("detail"), str) else None
        out.append(
            CycloneDxVulnerabilityAnalysis(
                cve_id=match.group(0).upper(),
                state=state,
                justification=justification,
                responses=responses,
                detail=detail,
            )
        )
    return out


# CISA "2025 Minimum Elements for a Software Bill of Materials"
# (https://www.cisa.gov/resources-tools/resources/2025-minimum-elements-software-bill-materials-sbom)
# consolidates the 2021 NTIA baseline (author, timestamp, supplier,
# component name, version, unique identifier, dependency relationships) with
# the 2025 additions (component hash, license, tool name, generation context).
# The collector checks *presence* per the project's evidence-quality stance
# (docs/limitations.md §3): a component-level element is reported present only
# when every component carries it; a document-level element when the document
# carries it. This turns "an SBOM exists" into "the SBOM is shaped like a
# conformant one" — it does not validate the correctness of the values.
_CISA_2025_ELEMENT_KEYS: tuple[str, ...] = (
    "author",
    "timestamp",
    "supplier",
    "component_name",
    "version",
    "unique_identifier",
    "dependency_relationships",
    "hash",
    "license",
    "tool",
    "generation_context",
)

# SPDX relationshipType values that express an actual dependency / inclusion
# graph. A document-to-package ``DESCRIBES`` (or its inverse) is NOT a
# dependency relationship, so it must not satisfy CISA's dependency element.
_SPDX_DEPENDENCY_RELATIONSHIP_TYPES: frozenset[str] = frozenset(
    {
        "DEPENDS_ON",
        "DEPENDENCY_OF",
        "BUILD_DEPENDENCY_OF",
        "DEV_DEPENDENCY_OF",
        "OPTIONAL_DEPENDENCY_OF",
        "PROVIDED_DEPENDENCY_OF",
        "RUNTIME_DEPENDENCY_OF",
        "TEST_DEPENDENCY_OF",
        "CONTAINS",
        "CONTAINED_BY",
        "STATIC_LINK",
        "DYNAMIC_LINK",
        "PREREQUISITE_FOR",
        "HAS_PREREQUISITE",
    }
)


def _canonical(elements: dict[str, bool]) -> dict[str, bool]:
    """Return the element map in the canonical CISA key order; indexing each
    key also asserts both format builders emit the full element set."""
    return {key: elements[key] for key in _CISA_2025_ELEMENT_KEYS}


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _all_components_have(
    components: list[Any], predicate: Callable[[dict[str, Any]], bool]
) -> bool:
    real = [c for c in components if isinstance(c, dict)]
    return bool(real) and all(predicate(c) for c in real)


def _cyclonedx_cisa_elements(
    data: dict[str, Any], *, path: str | Path | None = None
) -> dict[str, bool]:
    metadata = _as_dict(data.get("metadata"))
    # Every component the BOM describes, at any nesting depth and wherever the
    # spec allows one to live. Checking only the top-level slice reported
    # conformance for a set the check never opened.
    components = _cyclonedx_components(data, path=path)
    # CISA's component-level elements apply to every component, including the
    # top-level subject in metadata.component. Without this an application
    # with no supplier/hash/license is masked by complete dependencies.
    subject = _subject_component(data)
    if subject is not None:
        components = [subject, *components]
    tools = metadata.get("tools")
    has_tool = (
        bool(tools)
        if isinstance(tools, list)
        else isinstance(tools, dict) and bool(tools.get("components") or tools.get("services"))
    )
    authors = metadata.get("authors")
    has_author = (isinstance(authors, list) and bool(authors)) or has_tool
    lifecycles = metadata.get("lifecycles")
    elements = {
        "author": bool(has_author),
        "timestamp": bool(metadata.get("timestamp")),
        "supplier": _all_components_have(
            components, lambda c: bool(c.get("supplier") or c.get("publisher") or c.get("author"))
        ),
        "component_name": _all_components_have(components, lambda c: bool(c.get("name"))),
        "version": _all_components_have(components, lambda c: bool(c.get("version"))),
        "unique_identifier": _all_components_have(
            components, lambda c: bool(c.get("purl") or c.get("cpe") or c.get("bom-ref"))
        ),
        "dependency_relationships": bool(
            isinstance(data.get("dependencies"), list) and data.get("dependencies")
        ),
        "hash": _all_components_have(components, lambda c: bool(c.get("hashes"))),
        "license": _all_components_have(components, lambda c: bool(c.get("licenses"))),
        "tool": bool(has_tool),
        "generation_context": bool(isinstance(lifecycles, list) and lifecycles),
    }
    return _canonical(elements)


def _spdx_cisa_elements(data: dict[str, Any]) -> dict[str, bool]:
    creation = _as_dict(data.get("creationInfo"))
    creators_list = _as_list(creation.get("creators"))
    has_tool = any(isinstance(c, str) and c.startswith("Tool:") for c in creators_list)
    has_author = (
        any(
            isinstance(c, str) and (c.startswith("Person:") or c.startswith("Organization:"))
            for c in creators_list
        )
        or has_tool
    )
    packages = _as_list(data.get("packages"))
    comment = creation.get("creatorComment")
    gen_context = isinstance(comment, str) and any(
        stage in comment.lower() for stage in ("source", "build", "binary")
    )
    elements = {
        "author": bool(has_author),
        "timestamp": bool(creation.get("created")),
        "supplier": _all_components_have(
            packages, lambda p: bool(p.get("supplier") or p.get("originator"))
        ),
        "component_name": _all_components_have(packages, lambda p: bool(p.get("name"))),
        "version": _all_components_have(packages, lambda p: bool(p.get("versionInfo"))),
        "unique_identifier": _all_components_have(
            packages, lambda p: bool(p.get("SPDXID") or p.get("externalRefs"))
        ),
        "dependency_relationships": any(
            isinstance(r, dict)
            and isinstance(r.get("relationshipType"), str)
            and r["relationshipType"].upper() in _SPDX_DEPENDENCY_RELATIONSHIP_TYPES
            for r in _as_list(data.get("relationships"))
        ),
        "hash": _all_components_have(packages, lambda p: bool(p.get("checksums"))),
        "license": _all_components_have(
            packages, lambda p: bool(p.get("licenseConcluded") or p.get("licenseDeclared"))
        ),
        "tool": bool(has_tool),
        "generation_context": bool(gen_context),
    }
    return _canonical(elements)


def parse_sbom(path: str | Path) -> ParsedSbom:
    return describe_sbom(*read_json_artifact(path))


def describe_sbom(artifact: ParsedArtifact, data: dict[str, Any]) -> ParsedSbom:
    """Describe the SBOM ``data``, which the file ``artifact`` is or carries."""
    path = artifact.path
    sbom_format = _detect_format(data, path)

    cve_ids: list[str] = []
    lifecycle_phases: list[str] = []
    vulnerability_analyses: list[CycloneDxVulnerabilityAnalysis] = []
    cisa_elements: dict[str, bool] = {}
    object_counts = CycloneDxObjectCounts()
    profile_counts = Spdx3ProfileCounts()
    if sbom_format == "cyclonedx":
        spec_version = data.get("specVersion")
        serial_number = data.get("serialNumber")
        component_count = _cyclonedx_component_count(data, path=path)
        subject_ref = _cyclonedx_subject(data)
        content_type = "application/vnd.cyclonedx+json"
        cve_ids = _cyclonedx_cve_ids(data)
        lifecycle_phases = _cyclonedx_lifecycle_phases(data)
        vulnerability_analyses = _cyclonedx_vulnerability_analyses(data)
        cisa_elements = _cyclonedx_cisa_elements(data, path=path)
        object_counts = _cyclonedx_object_counts(data, path=path)
    elif is_spdx3(data):
        # SPDX 3.0 is a @graph of typed elements, not the 2.x packages[] shape.
        # The 2.x CISA presence check does not apply, so cisa_elements stays {}.
        spdx3_graph = _spdx3_elements(data)
        spec_version = _spdx3_spec_version(spdx3_graph)
        serial_number = None
        component_count = _spdx3_package_count(spdx3_graph)
        subject_ref = _spdx3_subject(spdx3_graph)
        content_type = "application/spdx+json"
        profile_counts = _spdx3_profile_counts(spdx3_graph)
    else:
        spec_version = data.get("spdxVersion")
        serial_number = data.get("documentNamespace")
        component_count = _spdx_component_count(data)
        subject_ref = _spdx_subject(data)
        content_type = "application/spdx+json"
        cisa_elements = _spdx_cisa_elements(data)

    if sbom_format == "cyclonedx":
        presence_components = _cyclonedx_components(data, path=path)
        subject = _subject_component(data)
        if subject is not None and subject not in presence_components:
            presence_components.insert(0, subject)
    elif is_spdx3(data):
        presence_components = [e for e in _spdx3_elements(data) if _type_contains(e, "Package")]
    else:
        presence_components = [p for p in _as_list(data.get("packages")) if isinstance(p, dict)]
    cisa_2026 = cisa_presence(data, sbom_format, presence_components, spdx3=is_spdx3(data))
    g7_ai = g7_ai_presence(data, sbom_format, presence_components, cisa_2026, spdx3=is_spdx3(data))
    return ParsedSbom(
        artifact=replace(artifact, content_type=content_type),
        format=sbom_format,
        spec_version=str(spec_version) if spec_version else None,
        component_count=component_count,
        # A blank name names nothing.
        subject_ref=subject_ref if subject_ref and subject_ref.strip() else None,
        serial_number=str(serial_number) if serial_number else None,
        cve_ids=cve_ids,
        lifecycle_phases=lifecycle_phases,
        vulnerability_analyses=vulnerability_analyses,
        cisa_minimum_elements=cisa_elements,
        cisa_2026_presence=cisa_2026,
        g7_ai_presence=g7_ai,
        ml_model_count=object_counts.ml_model_count,
        dataset_count=object_counts.dataset_count,
        crypto_asset_count=object_counts.crypto_asset_count,
        attestation_count=object_counts.attestation_count,
        spdx_ai_package_count=profile_counts.ai_package_count,
        spdx_dataset_count=profile_counts.dataset_count,
        spdx_security_assessment_count=profile_counts.security_assessment_count,
        is_another_kind=is_another_kind_of_bom(data),
        raw=data,
    )
