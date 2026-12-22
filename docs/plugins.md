# Plugin contract

The Secure SDLC Evidence Collector exposes two extension points so
third-party packages can register parsers and collectors **without
forking**.

> **Discovery only.** Registered plugins are found and listed by
> `sdlc-evidence plugins` and the `discover_*` functions below, but `run`,
> `collect`, `evaluate`, the GitHub Action, the reusable workflow and the
> GitLab component never call a plugin parser or collector. A plugin
> produces evidence only when your own code calls it and passes the result
> on; see [Registering a plugin](#registering-a-plugin).

## Why this exists

Adopters who use proprietary scanners (Veracode, Checkmarx One,
Fortify, Snyk Premium, in-house tools) need a way to turn those formats
into evidence. Hard-coding every possible parser into this
project would create churn for everyone; a plugin system pushes that
ownership outward.

## Discovery API

```python
from evidence_collector.plugins import discover_parsers, discover_collectors, list_plugins

parsers = discover_parsers()       # name → callable
collectors = discover_collectors() # name → class
list_plugins()                     # {"parsers": [...], "collectors": [...]}
```

## Extension points

### `evidence_collector.parsers`

Each entry must be a **callable** that:

- accepts a single positional argument: `str | pathlib.Path`
- returns a parsed-artifact dataclass containing at minimum:
  - `artifact: ParsedArtifact`  (see [`parsers/_common.py`](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/blob/main/src/evidence_collector/parsers/_common.py))
  - format-specific counters (e.g. `total`, `findings_count`)
- raises `evidence_collector.parsers._common.ParseError` for malformed
  input, never a generic `Exception`

`read_artifact(path, content_type)` from `_common.py` returns the
`ParsedArtifact` and the bytes of the file. It applies the 25 MB safety cap and
hashes the bytes it returns, so parse those bytes instead of opening the file
again. `read_json_artifact()` and `read_yaml_artifact()` do the same and return
the parsed document. `ensure_file()` and `describe()` remain for a parser that
reads the file on its own; the hash is then of a second read.

If part of the file cannot be used, return the artifact with the reason added:
`artifact.with_skipped("2 of 10 rows have no severity")`.

### `evidence_collector.collectors`

Each entry must be a **class** that:

- accepts keyword-only configuration in `__init__`
- exposes a public `collect()` method returning either:
  - `LocalCollectionReport` (preferred), or
  - any structure with `evidence: list[NormalizedEvidence]` and
    `errors: list[LocalCollectionError]` attributes
- never persists tokens, never logs them, never writes outside the
  caller-provided output directory

## Registering a plugin

In your package's `pyproject.toml`:

```toml
[project.entry-points."evidence_collector.parsers"]
fortify = "my_pkg.parsers.fortify:parse_fortify"
checkmarx = "my_pkg.parsers.checkmarx:parse_checkmarx"

[project.entry-points."evidence_collector.collectors"]
internal_audit_log = "my_pkg.collectors.audit:AuditCollector"
```

After `pip install my_pkg` the names show up in
`sdlc-evidence plugins`. Wiring discovered parsers into the run pipeline
is currently the caller's responsibility (call `discover_parsers()` and
dispatch explicitly). Auto-wiring into `LocalArtifactCollector` is
planned but not shipped in any release yet, the current 4.x line
included; it is the open follow-up to the plugin item (T4.1) in
[`MATURITY_ROADMAP.md`](./MATURITY_ROADMAP.md).

## Versioning the contract

The plugin contract is part of the public surface and follows SemVer:

- a **patch** release of this project will not break a working plugin,
- a **minor** release may add new entry-point groups but not change
  the existing ones,
- a **major** release may rename or remove a group; consumers will get
  a deprecation cycle of at least one minor release before that
  happens.

Plugins should pin their dependency on this project to a major-version
range, the one you build and test against (for the current line,
`secure-sdlc-evidence-collector>=4,<5`).
