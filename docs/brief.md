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

Run on the scans of `bench/data`: nuclei 3.11.1 with its templates of 28 and 29 December 2026, ZAP 2.17.1 (full scan) and nmap 7.98, each in a container against a small application of our own (`lab/`, 96 results), the same with a login form (`lab/shopapp.py`, 73), BodgeIt (45) and VulnerableApp (37), made with `lab/measure.sh`.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| scanfuse 1.5.0 | Used, pip in a container, on the same files | Eleven formats, offline, reports, comparison with an earlier run, careful documentation | Joins equal titles only, so it joined none of the 15 weaknesses that two tools saw in these files (kinds in the table below). It folds the results of one nuclei template that has one name per header (`http-missing-security-headers`, matcher names `strict-transport-security`, `x-frame-options` and others) into one finding with one place: 5 kinds of weakness in one finding in each of the two sets. The matcher name is not in its title, identifiers or places | Its documentation of what it does not join. Its readers are not used: the question here is the table, not the formats |
| DefectDojo 3.6 | Read: manual and issues 3958 and 12937 | More than a hundred formats, workflow, removes doubles | A server with a database and rules per tool. Not run: it needs more containers than the limit of this machine allows | Nothing |
| Faraday 5.26 | Read: manual | Works with a team | A server | Nothing |
| SysReptor, Dradis | Read: manuals | Reports | Doubles are removed by hand | Nothing |

## What makes this one worth using

1. It knows that two tools mean the same thing, and says why. On the scans of four applications (a small one of our own, the same with a login form, BodgeIt and VulnerableApp, scanned with nuclei, ZAP and nmap), 27 weaknesses were seen by two tools: samefinding put 25 into one finding each and listed the other 2 as a doubt, scanfuse 1.5.0 joined none. Counted by weakness (kind, page, parameter) with labels taken from the words of the titles and not from the table, in `bench/compare.py`; the sets are small and the numbers show that the idea works, not how often.
2. It aims at joining nothing that is different: a join needs a row in the table, the same page, the same kind of name and, for the rows where it matters, the same other parameters of the query and the same method; every doubt is listed as "perhaps" with its reason. On the same four sets no finding of samefinding holds two kinds of weakness. Two independent reviews found joins that broke this or joins that were lost by the repair (variants of ZAP rules, pages chosen in the query, methods on every row, rows that no longer joined); each is repaired with a test, and the real scans are kept as files with their expected result.

The comparison per kind is printed by `python bench/compare.py bench/data/*.tar.gz`:

| Kind of weakness | Seen by two tools | samefinding joined all | scanfuse joined all |
|---|---|---|---|
| cookie without Secure | 2 | 2 | 0 |
| cookie without HttpOnly | 2 | 2 | 0 |
| cookie without SameSite | 2 | 0 (2 doubts) | 0 |
| header missing: clickjacking | 4 | 4 | 0 |
| header missing: CSP | 4 | 4 | 0 |
| header missing: HSTS | 1 | 1 | 0 |
| header missing: nosniff | 4 | 4 | 0 |
| header missing: permissions policy | 4 | 4 | 0 |
| open redirect | 1 | 1 | 0 |
| SQL injection | 1 | 1 | 0 |
| reflected XSS | 2 | 2 | 0 |

scanfuse folds the results of one nuclei template that has one name per header (`http-missing-security-headers`, matcher names `strict-transport-security`, `x-frame-options` and others) into one finding with one place, in each of the four sets. The spider of ZAP reached only a few pages of BodgeIt and VulnerableApp (6 and 1 URLs), so no injection was seen there; the count of the first review (10 of 12 weaknesses on two applications, with another ZAP setting) was not repeated.

## Stack

Python ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3: small checks and data). The standard library does everything: expat for XML, json, tomllib for the table. There are no dependencies. Rust was not needed: the budget below is met by streaming.

## Scope

- `merge` reads nuclei (JSON lines or an array), ZAP (XML and JSON), Burp (XML) and nmap (XML), numbers every result, joins results by the table, by the same CVE on the same service, and by repetition within one tool, and writes JSON lines or SARIF.
- `split` undoes a join and remembers it. `table` prints the table.
- A list of agreed hosts puts results outside it apart.

## Non goals

Scanning, reports with a layout, a server, a score of its own, a file for DefectDojo or scanfuse of its own, formats other than the four, joining results of a tool for which the table has no row (except the same CVE on the same service), guessing.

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
- The table is held against saved lists of the tools, the SARIF output against the official schema, and a test goes through every row.
- The comparison with scanfuse is reproducible with `bench/compare.py` and `bench/scanfuse.sh`.
