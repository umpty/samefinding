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

`tests/data/names` holds the lists of the tools that the table is held against: the rule ids of ZAP 2.17.1 (`zap-full-scan.py -g`), the template ids of nuclei-templates (main, 29 December 2026, without the 32 ids whose names the spelling check refuses) and the issue types of PortSwigger. Refresh them when a row is added for a newer version of a tool.

`lab/measure.sh NAME IMAGE PORT PATH OUTPUT_DIR` scans a practice application with the real scanners, and `bench/scanfuse.sh REPORT FILE...` makes the scanfuse 1.5.0 report for the same files. `python bench/compare.py ARCHIVE...` counts the weaknesses that two tools saw and how samefinding and scanfuse put them together, for the archives in `bench/data`. `python bench/budgets.py` measures the budgets.

The test of the SARIF output fetches the official schema from a pinned commit of the OASIS repository (and checks its hash), so that a copy of it is not kept here. Offline it is skipped, in CI it must run.

`tests/data/sets` holds the scans of the reviewer's own small server (nuclei, ZAP, nmap, with the labels that were written before samefinding ran): `router` and `login`. `tests/test_sets.py` counts the weaknesses seen by two tools that are joined, in doubt, double without a word, or wrongly joined, and holds the count. The certificate in the nmap file was shortened for the spelling check.
