# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.14 or newer
- make and jq
- `make setup` installs the rest

## Test data

`tests/data` holds result files of the real scanners (nuclei 3.11.1, ZAP 2.17.1, nmap 7.98) against the small application in `lab/flawapp.py`, made with `lab/run.sh OUTPUT_DIR`. A run does not give the same files twice: what nuclei finds in one run differs from the next, so the files in `tests/data` are one real run and not what the script gives today. The certificate and the key text in the nmap file were shortened, and one option was taken out of its recorded command line, so that the spelling check passes. `burp-public-sample.xml` is a public sample of the DefectDojo project (BSD-3-Clause, see `NOTICES`). No licensed Burp was available, so the rest of the Burp tests use files built in the tests from the public DTD.

`python bench/compare.py bench/truth.json SCANFUSE_REPORT FILE...` scores the result against the hand made labels. `python bench/budgets.py` measures the budgets.
