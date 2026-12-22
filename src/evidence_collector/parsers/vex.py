"""Multi-format VEX parser (OpenVEX + CycloneDX VEX + CSAF). T6.7.

Reads a single VEX document on disk and returns a list of canonical
``VexStatement`` records that the OpenVEX exporter can merge with the
bundle-derived statements. Three shapes are detected by sniffing
discriminating top-level keys:

* **OpenVEX** — ``@context`` starts with ``https://openvex.dev/`` and
  ``statements`` is an array.
* **CycloneDX VEX** — a CycloneDX BOM (``bomFormat == "CycloneDX"``)
  whose ``vulnerabilities[*].analysis.state`` blocks restate
  exploitability decisions.
* **CSAF** — ``$schema`` references CSAF or a top-level ``document``
  with ``category == "csaf_vex"``. Statements come from
  ``vulnerabilities[*].product_status``.

SPDX VEX is deferred (low industry adoption) and not scheduled.

Normalization rules (canonical OpenVEX vocabulary):

* CycloneDX ``state`` → OpenVEX status via the same map used by the
  inline-analysis path in ``exporters.vex``.
* Each of the eight CSAF ``product_status`` keys → the OpenVEX status in
  ``_CSAF_PRODUCT_STATUS_TO_OPENVEX``.

The parser is pure: zero IO outside of ``ensure_file`` / ``load_json``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, unquote

from evidence_collector.parsers._common import (
    ParseError,
    ensure_file,
    load_json,
)

VexShape = Literal["openvex", "cyclonedx-vex", "csaf-vex"]

OPENVEX_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}

_CVE_PATTERN = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.IGNORECASE)


# CycloneDX ``analysis.state`` → OpenVEX status.
_CDX_STATE_TO_OPENVEX: dict[str, str] = {
    "exploitable": "affected",
    "in_triage": "under_investigation",
    "false_positive": "not_affected",
    "not_affected": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
}

# CSAF ``product_status`` keys → OpenVEX status.
_CSAF_PRODUCT_STATUS_TO_OPENVEX: dict[str, str] = {
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "known_not_affected": "not_affected",
    "first_fixed": "fixed",
    "fixed": "fixed",
    # A version that has the fix and that the vendor recommends (3.2.3.9),
    # unless another key says something else about it: see `_parse_csaf`.
    "recommended": "fixed",
    "under_investigation": "under_investigation",
}


@dataclass
class VexStatement:
    """Canonical, source-agnostic VEX statement."""

    cve_id: str
    status: str
    justification: str | None = None
    detail: str | None = None
    source_shape: VexShape | None = None
    source_path: str | None = None
    # Product identifiers the source statement names (purl, CPE, CycloneDX
    # ref or CSAF product id). The merger applies a statement only to the
    # release it names; an empty tuple means the source named no product.
    products: tuple[str, ...] = ()
    # Why the product is `not_affected`, and what to do when it is `affected`,
    # in the words of the source.
    impact_statement: str | None = None
    action_statement: str | None = None


def _detect_shape(data: dict[str, Any]) -> VexShape:
    context = data.get("@context")
    if isinstance(context, str) and "openvex.dev" in context:
        return "openvex"
    if data.get("bomFormat") == "CycloneDX":
        return "cyclonedx-vex"
    document = data.get("document")
    if (
        isinstance(document, dict)
        and isinstance(document.get("category"), str)
        and "csaf" in document["category"].lower()
    ):
        return "csaf-vex"
    schema = data.get("$schema")
    if isinstance(schema, str) and "csaf" in schema.lower():
        return "csaf-vex"
    raise ParseError(
        "VEX file did not match OpenVEX, CycloneDX VEX, or CSAF; "
        "set a discriminating top-level key."
    )


def _strings(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    return [v.strip() for v in values if isinstance(v, str) and v.strip()]


def _text(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _quoted(value: Any) -> str:
    """Text of the document as a message can carry it: short, with control characters escaped."""
    return repr(str(value)[:80])


def _cve_ids(vulnerability: Any) -> list[str]:
    """The CVE ids a statement is about.

    OpenVEX names the vulnerability in ``name``, CycloneDX in ``id`` and CSAF in
    ``cve``. When that name is not a CVE, the CVE ids are among the other names:
    ``aliases`` in OpenVEX (govulncheck writes them only there) and
    ``references`` in CycloneDX.
    """
    if not isinstance(vulnerability, dict):
        vulnerability = {"name": vulnerability}
    names = _strings([vulnerability.get(key) for key in ("name", "id", "cve")])
    aliases = _strings(vulnerability.get("aliases"))
    references = vulnerability.get("references")
    if isinstance(references, list):
        aliases += _strings([r.get("id") for r in references if isinstance(r, dict)])
    for candidates in (names, aliases):
        matches = [match for name in candidates if (match := _CVE_PATTERN.search(name))]
        if matches:
            return list(dict.fromkeys(match.group(0).upper() for match in matches))
    return []


def _no_cve_id(vulnerability: Any) -> str:
    """The rejection of a statement about ``vulnerability``, named as the source names it."""
    name = vulnerability
    if isinstance(vulnerability, dict):
        keys = ("name", "id", "title", "@id")
        name = next(iter(_strings([vulnerability.get(key) for key in keys])), "a vulnerability")
    return f"{_quoted(name)} has no CVE id"


def _openvex_products(entry: dict[str, Any]) -> tuple[str, ...]:
    products: list[str] = []
    raw = entry.get("products")
    for product in raw if isinstance(raw, list) else []:
        if isinstance(product, str) and product.strip():
            products.append(product.strip())
        elif isinstance(product, dict):
            ident = product.get("@id")
            if isinstance(ident, str) and ident.strip():
                products.append(ident.strip())
            identifiers = product.get("identifiers")
            if isinstance(identifiers, dict):
                products.extend(
                    v.strip() for v in identifiers.values() if isinstance(v, str) and v.strip()
                )
    return tuple(dict.fromkeys(products))


def _csaf_identities(data: dict[str, Any]) -> dict[str, list[str]]:
    """Map each CSAF product id to its purl / CPE from the product tree."""
    identities: dict[str, list[str]] = {}

    def visit(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item)
            return
        if not isinstance(node, dict):
            return
        # Branch leaves carry `product`; relationships carry the derived
        # product as a singular `full_product_name`.
        candidates = [
            value
            for value in (node.get("product"), node.get("full_product_name"))
            if isinstance(value, dict)
        ]
        names = node.get("full_product_names")
        if isinstance(names, list):
            candidates.extend(n for n in names if isinstance(n, dict))
        for candidate in candidates:
            pid = candidate.get("product_id")
            helper = candidate.get("product_identification_helper")
            if isinstance(pid, str) and isinstance(helper, dict):
                identities.setdefault(pid, []).extend(
                    v.strip()
                    for key in ("purl", "cpe")
                    for v in [helper.get(key)]
                    if isinstance(v, str) and v.strip()
                )
        visit(node.get("branches"))
        visit(node.get("relationships"))

    visit(data.get("product_tree"))
    return identities


def _parse_openvex(data: dict[str, Any], rejected: list[str]) -> list[VexStatement]:
    statements_raw = data.get("statements")
    if not isinstance(statements_raw, list):
        return []
    out: list[VexStatement] = []
    for entry in statements_raw:
        if not isinstance(entry, dict):
            rejected.append(_no_cve_id(entry))
            continue
        cve_ids = _cve_ids(entry.get("vulnerability"))
        status = entry.get("status")
        if not cve_ids:
            rejected.append(_no_cve_id(entry.get("vulnerability")))
        # A list or dict status is unhashable, so the type is checked first.
        elif not isinstance(status, str) or status not in OPENVEX_STATUSES:
            rejected.append(f"{', '.join(cve_ids)} has the unknown status {_quoted(status)}")
        else:
            out.extend(
                VexStatement(
                    cve_id=cve_id,
                    status=status,
                    justification=_text(entry.get("justification")),
                    impact_statement=_text(entry.get("impact_statement")),
                    action_statement=_text(entry.get("action_statement")),
                    detail=_text(entry.get("status_notes")),
                    products=_openvex_products(entry),
                )
                for cve_id in cve_ids
            )
    return out


# Which `versions[].status` values agree with each OpenVEX status. CycloneDX
# defaults a missing status to `affected`; `unknown` agrees with nothing but an
# open investigation.
_CDX_VERSION_STATUS_FOR: dict[str, frozenset[str]] = {
    "affected": frozenset({"affected"}),
    "not_affected": frozenset({"unaffected"}),
    "fixed": frozenset({"unaffected"}),
    "under_investigation": frozenset({"affected", "unaffected", "unknown"}),
}


def _cyclonedx_identities(data: dict[str, Any]) -> dict[str, list[str]]:
    """Map each component or service ``bom-ref`` to its purl / CPE.

    A versionless purl takes the component's own ``version``: resolved bare,
    it would stand for every version of the package.
    """
    identities: dict[str, list[str]] = {}

    def visit(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item)
            return
        if not isinstance(node, dict):
            return
        ref = node.get("bom-ref")
        if isinstance(ref, str) and ref.strip():
            names: list[str] = []
            purl = node.get("purl")
            if isinstance(purl, str) and purl.strip():
                purl = purl.strip()
                version = node.get("version")
                versionless = "@" not in purl.split("?", 1)[0].split("#", 1)[0]
                if versionless and isinstance(version, str) and version.strip():
                    purl = _constrain_purl(purl, {version.strip()})[0]
                names.append(purl)
            cpe = node.get("cpe")
            if isinstance(cpe, str) and cpe.strip():
                names.append(cpe.strip())
            identities.setdefault(ref.strip(), []).extend(names)
        visit(node.get("components"))
        visit(node.get("services"))

    metadata = data.get("metadata")
    if isinstance(metadata, dict):
        visit(metadata.get("component"))
    visit(data.get("components"))
    visit(data.get("services"))
    return identities


def _constrain_purl(purl: str, explicit: set[str]) -> list[str]:
    """The versions of ``purl`` that a ``versions`` array leaves in scope."""
    core = purl.split("?", 1)[0].split("#", 1)[0]
    if "@" in core:
        # A versioned purl keeps its meaning only when the constraint lists
        # that same version; otherwise the two disagree and nothing is named.
        return [purl] if unquote(core.rsplit("@", 1)[1]) in explicit else []
    base, sep, rest = purl.partition("?")
    if not sep:
        base, sep, rest = purl.partition("#")
    suffix = f"{sep}{rest}" if sep else ""
    # Encoded as a canonical purl version: `1.0+deb1` becomes `1.0%2Bdeb1`.
    return [f"{base}@{quote(version, safe='.-_~')}{suffix}" for version in sorted(explicit)]


def _cyclonedx_affected_refs(
    entry: dict[str, Any], status: str, identities: dict[str, list[str]]
) -> list[str]:
    """The product identifiers one CycloneDX ``affects`` entry names.

    A bom-ref is resolved to the purl / CPE of the component it points at,
    as CSAF product ids are. A versionless purl restricted by a ``versions``
    array stands only for those versions: each explicit ``version`` whose own
    status agrees with the analysis becomes ``purl@version``. A ``range`` is
    not evaluated, so it contributes nothing; read as the bare ref it would
    have covered every version of the package. With ``versions``, only purls
    are named: a bare bom-ref or a CPE would drop the constraint. A purl that
    already carries a version stays only when ``versions`` lists it.
    """
    ref = entry.get("ref")
    if not isinstance(ref, str) or not ref.strip():
        return []
    ref = ref.strip()
    names = [ref, *identities.get(ref, [])]
    versions = entry.get("versions")
    if not isinstance(versions, list) or not versions:
        return names
    # A version whose own status contradicts the analysis (`affected` under a
    # `not_affected` analysis) is left out rather than given the wrong verdict.
    agreeing = _CDX_VERSION_STATUS_FOR.get(status, frozenset())
    explicit = {
        item["version"].strip()
        for item in versions
        if isinstance(item, dict)
        and isinstance(item.get("version"), str)
        and item["version"].strip()
        and str(item.get("status") or "affected") in agreeing
    }
    return [
        constrained
        for name in names
        if name.startswith("pkg:")
        for constrained in _constrain_purl(name, explicit)
    ]


def _cyclonedx_action(vulnerability: dict[str, Any], analysis: dict[str, Any]) -> str | None:
    """What the source says to do: its advice, or else the response codes of the analysis."""
    advice = _text(vulnerability.get("recommendation")) or _text(vulnerability.get("workaround"))
    responses = _strings(analysis.get("response"))
    return advice or (f"CycloneDX response: {', '.join(responses)}" if responses else None)


def _parse_cyclonedx_vex(data: dict[str, Any], rejected: list[str]) -> list[VexStatement]:
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []
    out: list[VexStatement] = []
    identities = _cyclonedx_identities(data)
    for vuln in vulns:
        analysis = vuln.get("analysis") if isinstance(vuln, dict) else None
        # A vulnerability without an analysis state takes no position on anything.
        if not isinstance(analysis, dict) or analysis.get("state") is None:
            continue
        cve_ids = _cve_ids(vuln)
        if not cve_ids:
            rejected.append(_no_cve_id(vuln))
            continue
        state = analysis["state"]
        status = _CDX_STATE_TO_OPENVEX.get(state) if isinstance(state, str) else None
        if status is None:
            rejected.append(f"{', '.join(cve_ids)} has the unknown status {_quoted(state)}")
            continue
        detail = _text(analysis.get("detail"))
        affects = vuln.get("affects")
        refs = [
            ref
            for a in (affects if isinstance(affects, list) else [])
            if isinstance(a, dict)
            for ref in _cyclonedx_affected_refs(a, status, identities)
        ]
        out.extend(
            VexStatement(
                cve_id=cve_id,
                status=status,
                justification=_text(analysis.get("justification")),
                impact_statement=detail if status == "not_affected" else None,
                action_statement=_cyclonedx_action(vuln, analysis),
                detail=detail,
                products=tuple(dict.fromkeys(refs)),
            )
            for cve_id in cve_ids
        )
    return out


def _csaf_groups(data: dict[str, Any]) -> dict[str, list[str]]:
    """The product ids of each CSAF product group."""
    tree = data.get("product_tree")
    groups = tree.get("product_groups") if isinstance(tree, dict) else None
    return {
        group["group_id"]: _strings(group.get("product_ids"))
        for group in (groups if isinstance(groups, list) else [])
        if isinstance(group, dict) and isinstance(group.get("group_id"), str)
    }


def _csaf_texts(
    entries: Any, key: str, groups: dict[str, list[str]], category: str | None = None
) -> dict[str | None, str]:
    """The first ``key`` text of the flags, threats or remediations that names each product.

    An entry that names no product is about all of them. It is stored under
    ``None``, and nothing after it can be the first for any product.
    """
    texts: dict[str | None, str] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or (category and entry.get("category") != category):
            continue
        text = _text(entry.get(key))
        if text is None:
            continue
        if "product_ids" not in entry and "group_ids" not in entry:
            texts[None] = text
            break
        products = _strings(entry.get("product_ids"))
        for group in _strings(entry.get("group_ids")):
            products += groups.get(group, [])
        for product in products:
            texts.setdefault(product, text)
    return texts


def _text_for(product: str, texts: dict[str | None, str]) -> str | None:
    return texts.get(product, texts.get(None))


def _parse_csaf(data: dict[str, Any], rejected: list[str]) -> list[VexStatement]:
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []
    out: list[VexStatement] = []
    identities = _csaf_identities(data)
    groups = _csaf_groups(data)
    for vuln in vulns:
        cve_ids = _cve_ids(vuln)
        if not isinstance(vuln, dict) or not cve_ids:
            rejected.append(_no_cve_id(vuln))
            continue
        product_status = vuln.get("product_status")
        buckets = product_status if isinstance(product_status, dict) else {}
        named = {status: _strings(ids) for status, ids in buckets.items()}
        unknown = [status for status in named if status not in _CSAF_PRODUCT_STATUS_TO_OPENVEX]
        rejected.extend(
            f"{', '.join(cve_ids)} has the unknown status {_quoted(status)}" for status in unknown
        )
        if not any(named.values()):
            rejected.append(f"{', '.join(cve_ids)} names no product")
        # A vendor may recommend a version of any group, an affected one
        # included (6.1.6). That version keeps the status of its group.
        grouped = {pid for key, pids in named.items() if key != "recommended" for pid in pids}
        named["recommended"] = [p for p in named.get("recommended", []) if p not in grouped]

        flags = _csaf_texts(vuln.get("flags"), "label", groups)
        impacts = _csaf_texts(vuln.get("threats"), "details", groups, category="impact")
        actions = _csaf_texts(vuln.get("remediations"), "details", groups)
        details = _csaf_texts(vuln.get("threats"), "details", groups)
        # One statement for the products that share a status and its reason:
        # `known_affected: [a]` beside `first_affected: [b]` marks both affected.
        products: dict[tuple[str, str | None, str | None, str | None, str | None], list[str]] = {}
        for csaf_key, status in _CSAF_PRODUCT_STATUS_TO_OPENVEX.items():
            for pid in named.get(csaf_key, []):
                flag = impact = action = None
                if status == "not_affected":
                    flag = _text_for(pid, flags)
                    # Next to a flag, the impact is often only a severity.
                    impact = None if flag else _text_for(pid, impacts)
                elif status == "affected":
                    action = _text_for(pid, actions)
                reason = (status, flag, impact, action, _text_for(pid, details))
                products.setdefault(reason, []).append(pid)
        for (status, flag, impact, action, detail), pids in products.items():
            identifiers = pids + [name for pid in pids for name in identities.get(pid, [])]
            out.extend(
                VexStatement(
                    cve_id=cve_id,
                    status=status,
                    justification=flag,
                    impact_statement=impact,
                    action_statement=action,
                    detail=detail,
                    products=tuple(dict.fromkeys(identifiers)),
                )
                for cve_id in cve_ids
            )
    return out


def parse_vex(path: str | Path, rejected: list[str] | None = None) -> list[VexStatement]:
    """Parse a VEX document into the canonical list of statements.

    The detected shape and the source path are stamped on every
    statement so the merger can attribute the verdict back to its
    origin when emitting a merged OpenVEX document.

    ``rejected`` receives one line for each statement that cannot be used, and
    one when the document has no statement at all.
    """
    resolved = ensure_file(path)
    data = load_json(resolved)
    shape = _detect_shape(data)
    unusable: list[str] = []
    if shape == "openvex":
        statements = _parse_openvex(data, unusable)
    elif shape == "cyclonedx-vex":
        statements = _parse_cyclonedx_vex(data, unusable)
    else:
        statements = _parse_csaf(data, unusable)
    if not statements and not unusable:
        unusable.append("it has no VEX statement")
    if rejected is not None:
        rejected.extend(unusable)
    for stmt in statements:
        stmt.source_shape = shape
        stmt.source_path = str(resolved)
    return statements
