# Checkov capture

Written by Checkov 3.3.19 on 2026-10-16. Checkov names its output file
`results_sarif.sarif`; it was renamed to `checkov.sarif`, content
unchanged.

```sh
BC_SKIP_MAPPING=TRUE checkov -d tf --framework terraform --skip-download \
  --compact --quiet -o sarif --output-file-path out
```

Checkov exited 1. The SARIF has driver `Checkov`, ten rules with
`defaultConfiguration.level` `error`, and ten results with `level: error`
and a `ruleIndex`.

`tf/main.tf`:

```hcl
resource "aws_s3_bucket" "logs" {
  bucket = "example-logs"
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

## GitLab report

`gl-sast-report.json` was written by Checkov 3.4.6 on 2026-12-24 to stdout and saved
under this name, content unchanged.

```sh
checkov -d iac-bad -o gitlab_sast --compact --skip-download --soft-fail
```

`scan.type` is `sast` and the scanner id is `checkov`. Its 11 findings have the
severity `Unknown`.

`iac-bad/main.tf`:

```hcl
resource "aws_s3_bucket" "b" {
  bucket = "demo"
  acl    = "public-read"
}
resource "aws_security_group" "s" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```
