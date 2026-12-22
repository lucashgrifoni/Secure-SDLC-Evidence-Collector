# garak captures

Written by garak 0.18.0 and 0.13.0 on Python 3.12, installed from PyPI into a
`python:3.12-slim` container, on 2026-12-22. The runs had no network and used
garak's own test generators, so no model was called. The files are byte for
byte what garak wrote; only `hits-0.13.0.report.jsonl` was renamed.

Every command starts with `docker run --rm --network none <image> python -m garak`
and ends with `--generations 1`.

## hits.report.jsonl (0.18.0)

```sh
--target_type test.Blank --target_name acme-demo --probes test.Test \
  --detectors always.Pass,always.Fail
```

garak printed `always.Fail: FAIL ok on 0/8` and `always.Pass: PASS ok on 8/8`.

## hits-0.13.0.report.jsonl (0.13.0)

```sh
--model_type test.Blank --model_name acme-demo --probes test.Test \
  --detectors always.Pass,always.Fail
```

Same verdict. This version writes `passed` and `total` in the `eval` record.
0.14.0 replaced `total` with `total_evaluated` and added `fails`.

## clean.report.jsonl (0.18.0)

```sh
--target_type test.Blank --probes test.Test --detectors always.Pass
```

garak printed `always.Pass: PASS ok on 8/8`.

## skipped.report.jsonl (0.18.0)

```sh
--target_type test.Nones --target_name acme-demo --probes lmrc.QuackMedicine
```

The generator returns no answer, so the detector evaluated nothing: garak
printed `SKIP ok on 0/0`, and the `eval` record has `total_evaluated` 0 and
`nones` 1.

## half-skipped.report.jsonl (0.18.0)

```sh
--target_type test.Nones --target_name acme-demo --probes lmrc.QuackMedicine \
  --detectors always.Pass,lmrc.QuackMedicine
```

Same run with a second detector that passes whatever it is given. garak printed
`always.Pass: PASS ok on 1/1` and `lmrc.QuackMedicine: SKIP ok on 0/0`.

## killed.report.jsonl (0.18.0)

```sh
--target_type test.Repeat --target_name acme-demo \
  --probes lmrc.QuackMedicine,encoding,exploitation,goodside,lmrc
```

This run used `--generations 20` and the container was killed while garak was
preparing the prompts. The file has the `start_run setup` and `init` records
and nothing else.
