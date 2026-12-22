# govulncheck capture

Written by govulncheck v1.11.0 with Go 1.25.14 in a `golang:1.25` container, on
2026-12-22, against the vulnerability database of 2026-12-16. The file is byte
for byte what govulncheck wrote. The vulnerability descriptions in it come from
the [Go vulnerability database](https://go.dev/security/vuln/database), which is
published under CC-BY 4.0.

## two-modules.openvex.json

```sh
govulncheck -format openvex ./...
```

The module has one `main.go`. It calls `language.ParseAcceptLanguage` from
`golang.org/x/text` v0.3.7 and reads one constant of `golang.org/x/net/http2`
v0.0.0-20220906165146-f3363e06e74c.

- 44 statements: 9 `affected` and 35 `not_affected`.
- `vulnerability.name` is a Go id such as `GO-2022-1059`. The CVE id is only in
  `vulnerability.aliases`.
- An `affected` statement has no `action_statement`, which OpenVEX requires.
- Every product is `Unknown Product`, because govulncheck does not know the
  release. Pass `--product "Unknown Product"` to apply the statements.
