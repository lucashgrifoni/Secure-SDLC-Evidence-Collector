# Trivy captures

The files are byte for byte what Trivy wrote.

## Secret scanner

Written by Trivy 0.74.0 on 2026-10-16, offline.

```sh
trivy fs --offline-scan --skip-db-update --scanners secret --format json -o clean.json empty
trivy fs --offline-scan --skip-db-update --scanners secret --format json -o secret.json leak
```

- `clean.json`: `empty` is an empty directory. Trivy wrote
  `SchemaVersion`, `Trivy`, `ReportID`, `CreatedAt`, `ArtifactName` and
  `ArtifactType`, and no `Results` key.
- `secret.json`: `leak/config.py` assigns the public jwt.io example token
  (see `../gitleaks/README.md`). Trivy reported one `jwt-token` secret with
  severity `MEDIUM` and masked the value in the report.

## A git repository

Written by Trivy 0.76.2 on 2026-12-22, offline.

```sh
trivy fs --offline-scan --skip-db-update --skip-check-update --scanners secret,misconfig --format json -o git-repository.json repo
```

- `git-repository.json`: `repo` is a git repository made for this capture. It
  has two commits by "Sample Author <sample@example.com>", one `Dockerfile` that
  runs as root, and `https://github.com/acme/payments-api.git` as its remote.
  Trivy wrote the commit it scanned in `Metadata.Commit`.
