# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [security-tool.md](https://github.com/umpty/handbook/blob/main/blueprints/security-tool.md) and [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | python |
| Owner | ssl |

## Problem

A test of one site is done with more than one scanner, and each one writes its own file. The same weakness stands in each of them under another name: a template of nuclei, a rule of ZAP, a type of Burp. Somebody has to decide by hand that these three lines are one finding, and the tools that merge files compare titles and identifiers, so they leave the three lines apart or, worse, put different weaknesses into one line.

## Users

People who test web applications and servers with nuclei, ZAP, Burp and nmap and write the report themselves. They read JSON and know the tools.

## Prior art

Run on the files of `tests/data`: nuclei 3.11.1 and its templates of 28 December 2026, ZAP 2.17.1 (full scan) and nmap 7.98, each in a container against a small application of our own (`lab/`), 96 results.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| scanfuse 1.5.0 | Used, pip in a container, on the same four files | Eleven formats, offline, reports, comparison with an earlier run, careful documentation | Joins only equal titles: of 40 pairs of results of two tools that are the same weakness it joined 0. It also put the ten results of one nuclei template, each for another header, into one finding titled "HTTP Missing Security Headers" with one place: 48 pairs of different weaknesses joined in total on these files | Its documentation of what it does not join. Its readers are not used: the question here is the table, not the formats |
| DefectDojo 3.6 | Read: manual and issues 3958 and 12937 | More than a hundred formats, workflow, removes doubles | A server with a database and rules per tool. Not run: it needs more containers than the limit of this machine allows | Nothing |
| Faraday 5.26 | Read: manual | Works with a team | A server | Nothing |
| SysReptor, Dradis | Read: manuals | Reports | Doubles are removed by hand | Nothing |

## What makes this one worth using

1. It knows that two tools mean the same thing, and says why. On the 96 results of the lab, the 40 pairs of results of two tools that are the same weakness (labels written by hand, independent of the table, in `bench/truth.json`) are all joined, each with its reason. scanfuse joins none of them.
2. It joins nothing that is different. 0 of the pairs of different weaknesses on the lab files are joined, against 48 for scanfuse. Every member of the table is held against every member of every other row (3,994 pairs), and a unit test fails when one of them is joined. When the table or the place leaves a doubt, the pair is listed as "perhaps" with the reason.

`bench/compare.py` repeats the comparison. The truth is a hand made labelling of one small application, so it shows that the idea works and not how often.

## Stack

Python ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3: small checks and data). The standard library does everything: expat for XML, json, tomllib for the table. There are no dependencies. Rust was not needed: the budget below is met by streaming.

## Scope

- `merge` reads nuclei (JSON lines or an array), ZAP (XML and JSON), Burp (XML) and nmap (XML), numbers every result, joins results by the table, by the same CVE on the same service, and by repetition within one tool, and writes JSON lines or SARIF.
- `split` undoes a join and remembers it. `table` prints the table.
- A list of agreed hosts puts results outside it apart.

## Non goals

Scanning, reports with a layout, a server, a score of its own, a file for DefectDojo or scanfuse of its own (the SARIF output was read by scanfuse 1.5.0 when tried), formats other than the four, joining results of a tool for which the table has no row, guessing.

## Updates

`uv tool install git+https://github.com/umpty/samefinding@release` and `uv tool upgrade samefinding`, as in [updates.md](https://github.com/umpty/handbook/blob/main/updates.md). The tool stores one file, the splits, in the state directory. Its format has a version number. The table is part of the program and its version is in every output.

## Budgets

Measured on the busy machine of the owner (load average 65 to 75), so the times of the wall clock are not usable. They are to be repeated on a worker of GitHub.

| Budget | Target | Measured by |
|---|---|---|
| Start | under 200 ms of cpu | `bench/budgets.py`: 150 ms of cpu on average of 50 runs of `--version` |
| 100,000 results | under 60 s and 500 MB | `bench/budgets.py`: 15 s and 236 MB, input 15 MB, output 49 MB |
| A text of any size in one element | memory stays flat | `test_a_giant_text_node_costs_no_memory`: 48 MiB in one element, under 120 MB |

## Entry points

The result files come from scanners that read answers of the tested server, so everything in them is hostile. The program only reads.

| Input | Defended against |
|---|---|
| Arguments | Parsed by argparse, options are never matched by prefix. A file that is not a regular file (a pipe, a directory) is refused without opening it for reading, so nothing hangs |
| XML | expat directly. A declaration of an entity is refused, an external entity or a DTD is never fetched or read (a test listens on a local port and sees no connection), text per element is cut at 64 KiB, depth at 64, elements per record at 200,000, the file at 256 MiB. Records are handled one by one and dropped |
| JSON | Line by line or element by element with a limit of 8 MiB per record, nesting that breaks the parser is a skipped record, the ZAP document in JSON is read whole up to 64 MiB |
| Text in the files | Never used as a path or a command. In text for people it is written with escapes for control characters and invisible ones, in JSON as `\u` escapes. Query values, user names in URLs and fragments are dropped when the place is read |
| Evidence | Not kept by default: requests, responses and evidence are not even held in memory. `--with-evidence` keeps them. Output files are created `0600`, with a temporary name in the same directory and a link or rename at the end |
| Scope file | One entry per line, validated, ASCII only. A host that is not in it is set apart |
| Memory file | Read with a size limit, validated. A file that is not what the program wrote stops the run |
| Output directory | Nothing is overwritten without `--replace` |

## Deviations

- The blueprint of a security tool describes a scanner. This one does not touch a network, so there is no scheduler, no rate limit, no audit trail of requests and no identification. The scope guard works on the hosts named in the files instead, and nothing is joined or shown for a host outside it.
- The finding has no CVSS vector and no check identifier: it has the numbers of the results it came from, which are the proof.

## Done

- `make check` passes, `scripts/check-repo` passes, the README is followed in a clean container.
- Every result that is read is found again in the output by its number, also for hostile files and when part of the input cannot be read: the exit code is 3 then, and what was skipped is named.
- A test fails when one of the safety checks is taken out: the entity check, the size and depth limits, the scope, the evidence switch, the table, the place parts, the doubts and the memory of splits.
- The comparison with scanfuse is reproducible with `bench/compare.py`.
