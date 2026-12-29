# Attested SBOMs

What cosign wrote on 2026-12-29 about a file of 17 bytes, `app.bin`, with a local throwaway
key. Nothing was sent to a transparency log. The files are byte for byte what the tools
wrote.

## The SBOMs

Syft 1.57.2 wrote `sbom.cdx.json` and `sbom.spdx.json` for a folder `src` with a
`requirements.txt` that has `requests==2.32.5` and `urllib3==2.5.0`:

```sh
syft dir:src --source-name payments-api --source-version 2026.4.10 \
  -o cyclonedx-json=sbom.cdx.json -o spdx-json=sbom.spdx.json -o spdx-tag-value=sbom.spdx
```

## cosign 3.1.2, a Sigstore bundle

`sbom.cdx.sigstore.json`, `sbom.spdx.sigstore.json`, `vex.sigstore.json` and
`cbom.sigstore.json`. `signing-config.json` names no service, which keeps cosign offline.

```sh
cosign attest-blob --predicate sbom.cdx.json --type cyclonedx --key k.key \
  --signing-config signing-config.json --yes --bundle sbom.cdx.sigstore.json app.bin
```

The type is `spdxjson` for SPDX. The VEX and the CBOM are `VEX/vex.json` and
`CBOM/Algorithm/bom.json` of <https://github.com/CycloneDX/bom-examples> at `7d9172d00c88`,
signed with `--type cyclonedx`: cosign does not look at what the document is.

## cosign 2.6.2, a DSSE envelope and a bare Statement

`*.dsse.json` is what it prints, and `*.statement.json` what `--output-attestation` writes.

```sh
cosign attest-blob --predicate sbom.cdx.json --type cyclonedx --key k.key --tlog-upload=false \
  --yes --output-attestation sbom.cdx.statement.json app.bin > sbom.cdx.dsse.json
```

`tag-value.statement.json` was made with `--type spdx` and `sbom.spdx`. Its predicate is
the text of that file as a JSON string. cosign 3 refuses that input.

## A registry

`registry.jsonl` is one attestation a line, the first as a Sigstore bundle and the second as a
DSSE envelope. The subject of the first is the image index, and of the second the image for
linux/amd64.

```sh
cosign download attestation --platform=linux/amd64 \
  --predicate-type=https://spdx.dev/Document cgr.dev/chainguard/static:latest
```
