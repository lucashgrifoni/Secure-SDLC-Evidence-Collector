# GitHub code scanning captures

`trivy.sarif` is what the GitHub API returned on 2026-12-22 for an analysis of
this repository. The `sca-trivy` job of `security-ci-cd.yml` uploaded it for a
pull request, with a report written by Trivy 0.70.0 that has no findings.

```sh
gh api -H "Accept: application/sarif+json" repos/lucashgrifoni/Secure-SDLC-Evidence-Collector/code-scanning/analyses/2463411150
```

GitHub keeps the scanner's results and adds `versionControlProvenance`, with the
repository, the ref and the commit of the analysis. Trivy itself does not write
that block. The ref here is `refs/pull/22/merge`, so the commit is the merge
commit of the pull request, not the head of its branch.
