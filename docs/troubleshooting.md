# Troubleshooting

What the collector prints when a run does not go as expected, and what to do
about it. The examples come from runs of `sdlc-evidence run` on the sample
release in the repository.

## What the exit code means

`run`, `evaluate` and `bundle` turn the verdict into an exit code:

| Code | Meaning |
|------|---------|
| `0` | `ready`, or `conditional` with the default `--fail-on not_ready` |
| `1` | `conditional`, when `--fail-on conditional` (or `ready`) is set |
| `2` | `not_ready` |
| `3` | the command could not run; nothing was produced, so do not read it as a verdict |

The full matrix, and the codes of the other commands, are in the CLI reference
section [Exit codes](cli-reference.md#exit-codes).

## A conditional release exits 0

With the default `--fail-on not_ready`, only `not_ready` fails. Remove the
Semgrep SARIF from the sample artifacts and the SAST controls go missing:

```text
 Release status         conditional
 Missing critical/high  SSDF-PW.7:sast_scan, SAMM-VERIF-ST-1:sast_scan
```

That run exits `0`. The same files with `--fail-on conditional` exit `1`. Pass
`--fail-on conditional` when a missing high control must stop the pipeline.

The CI surfaces set their own default: `not_ready` for the GitHub Action and
the reusable workflow, `conditional` for the GitLab CI/CD Catalog component.
The Action and the reusable workflow also accept `fail-on: none`, which
reports the verdict without failing; the CLI has no `none` value.

## The release is not_ready because attestations are missing

Scanner output alone does not make a release `ready`. Without an attestations
directory the sample release exits `2` and names four critical controls:

```text
 Release status         not_ready
 Missing critical/high  ORG-CODE-REVIEW:code_review,
                        ORG-RELEASE-APPROVAL:release_approval,
                        ORG-REL-ROLLBACK:rollback_plan,
                        SSDF-PS.2:artifact_signature
```

Code review, release approval, rollback plan and artifact signature come from
attestation files. Start from the templates in
[`examples/attestations/`](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/tree/main/examples/attestations)
and pass their directory with `--attestations-dir`. For code review on GitHub,
`--pull-request` with a number or `auto` reads the approvals instead.

If you copied the templates and the verdict is still `not_ready`, look at
their `status`. Every template ships with `status: unknown`, which satisfies
no control, and `report.md` says so for each one:

```text
Control ORG-CODE-REVIEW is not satisfied: required evidence att-... (unknown) of type code_review is present but did not satisfy it.
```

Set `status: passed` only for the practices that happened for this release.

## Collection warnings

A file the collector recognised but could not read does not stop the run. It
is listed under "Collection warnings", recorded in the bundle's
`collection_errors`, and the verdict covers whatever evidence was read. Some
examples:

- a JSON file cut short:

  ```text
  Collection warnings:
    - .../artifacts/broken.json: Invalid JSON in .../artifacts/broken.json: Expecting value: line 2 column 1 (char 12)
  ```

- an attestation with a misspelled key (`stauts:` instead of `status:`). The
  file is refused rather than read with the default status, and the control
  it fed shows as missing:

  ```text
    - .../attestations/rollback_plan.yaml: Attestation .../attestations/rollback_plan.yaml has unknown fields ['stauts']; put custom data under 'metadata'. Allowed fields are [...]
  ```

- a line cut short in a `.jsonl` of attestations. The other lines are
  collected:

  ```text
    - .../artifacts/attestations.jsonl: 1 of 3 lines could not be read as JSON records (line 2)
  ```

- a file saved as UTF-16, which is what `>` writes in Windows PowerShell:

  ```text
    - .../artifacts/scan.sarif: File .../artifacts/scan.sarif is UTF-16, which `>` writes in Windows PowerShell. Save it as UTF-8, for example with `| Out-File -Encoding utf8`.
  ```

An input directory that does not exist is a collection warning too
(`directory not found`), as long as another input was found. To stop a
pipeline on any of these, pass `--strict-inputs` (`strict-inputs: true` in the
GitHub Action): the command exits `3` and writes no bundle. To keep the bundle
and decide in a later step, read `collection_errors` in `bundle.json`; the
Action exposes the count as the `collection-errors` output.

## A file matched no parser

The collector decides what a file is from its content, not its name. A file
in `--artifacts-dir` that matches no supported format is skipped and listed
after the summary:

```text
1 file matched no parser and was not collected:
  - ...\artifacts\notes.txt
```

Check that the scanner wrote one of the formats listed in the
[README](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector#readme),
for example SARIF rather than a tool's own text output. An XML file that is not
a JUnit report is listed here, and so is what this tool itself writes: a bundle,
its reports and exports are not evidence for another run. Files in
`--attestations-dir` and `--exceptions-dir` must end in `.yaml`, `.yml` or
`.json`; other files there are listed too, except a README. The files that keep
an empty folder in git (`.gitkeep`, `.keep` and `.gitignore`) are never listed.

With `--strict-inputs` any file in this list stops the command, so keep notes
and logs out of the input directories.

## Made for another commit than the release

```text
Made for another commit than the release (abcdef1234567890):
  - artifacts/trivy.json: 1f1e10e1a204f7f5752ac0e964f04aacf09700f3
```

The file itself names the commit it describes, and it is not the one passed in
`--commit-sha`. Usual causes are a report left over from an earlier build, a
cached artifact, and a pull request where the scan ran on the merge commit and
`--commit-sha` is the head of the branch. The verdict does not change; see
[limitations §26](limitations.md).

## Exit 3: the command could not run

Exit `3` means no verdict was computed. The messages seen most often:

- no input at all:

  ```text
  no evidence source was given (--artifacts-dir, --attestations-dir, --exceptions-dir, --pull-request or --workflow-run); nothing was collected and no bundle was written
  ```

- every input directory missing:

  ```text
  none of the input directories exist (...); relative paths are read from the current directory; nothing was collected and no bundle was written
  ```

- an input that `--strict-inputs` does not accept. The lines above this one name
  each input:

  ```text
  --strict-inputs: 1 collection error, 2 files matched no parser; no bundle was written
  ```

- a required option missing, or a value the option does not accept:

  ```text
  Error: Missing option '--repository'.
  Error: Invalid value: --fail-on must be one of ['ready', 'conditional', 'not_ready']; got 'banana'.
  ```

- a pull request or a workflow run that GitHub did not return:

  ```text
  pull request 184 of acme/payments-api could not be read: GitHub answered 404 Not Found: check that it exists; a private repository needs a GITHUB_TOKEN that can read it
  ```

- a token that was cut or pasted with a line break in it:

  ```text
  GITHUB_TOKEN has a character that a token cannot have, such as a line break or a space
  ```

`--verbose` prints the traceback for a failure that is not a usage error.

## Windows shells

### PowerShell line continuation

PowerShell does not read a trailing backslash as a line continuation. A
command copied in the bash form fails before it starts:

```text
ParserError: ...
Line |
   2 |   --application payments-api \
     |     ~
     | Missing expression after unary operator '--'.
```

End each line with a backtick (`` ` ``) instead, as in the PowerShell examples
of [Getting started](getting-started.md), or put the whole command on one line.

### Git Bash rewrites container paths

Git Bash converts arguments that look like absolute Unix paths into Windows
paths before Docker sees them. `--artifacts-dir /workspace/artifacts` reaches
the container as a path under the Git installation, so the run finds no input
and exits `3`:

```text
none of the input directories exist (C:/Program Files/Git/workspace/artifacts); nothing was collected and no bundle was written
```

Prefix the `docker run` command with `MSYS_NO_PATHCONV=1`, or run it from
PowerShell. Relative paths such as `examples/sample_release/artifacts` are
not rewritten, so the pip-installed CLI runs from Git Bash as shown in
[Getting started](getting-started.md).
