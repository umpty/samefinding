<img src=".github/logo.svg" width="72" height="72" alt="">

# samefinding

Recognises the same finding in the result files of several security scanners and says why it is the same.

Not released yet.

It reads nuclei, ZAP, Burp and nmap files and nothing else: it opens no connection and starts no program. A table that people check says which template of nuclei, which rule (and which variant of it) of ZAP and which issue type of Burp are the same weakness. Two results are joined only when the table says so and the page, the parameter and the kind of the name agree. When the table or the place leaves a doubt, the pair is listed as "perhaps" with its reason, and not joined. A name that ZAP gives does not say whether it is a query parameter or a cookie. The name is kept and shown, and a GET result whose name is not in its own query is only joined as a doubt ("ZAP does not say whether this is a cookie or a parameter"). A variant of a rule that the table does not know keeps the tool's own title and is marked "not in the table" in the notes of the output, also when it stands alone. A result that is in no row of the table is not compared with other tools, and the output lists which ones those are, by tool and id.

## Install and update

```sh
uv tool install git+https://github.com/umpty/samefinding@release
uv tool upgrade samefinding
```

## Usage

```sh
samefinding merge nuclei.jsonl nuclei-dast.jsonl zap.xml nmap.xml -o out.jsonl
```

```
96 results from 4 files, 51 findings, 0 perhaps the same
F-3034d061  [critical]  SQL injection   https://shop.test:8443  param 'id'
      nuclei sqli-error-based, zap 40018
      same because: table row W-013 (SQL injection): nuclei sqli-error-based, zap 40018
      same because: same host shop.test and port 8443, same path /item, same parameter 'id'
      severities differ: nuclei critical, zap high; the highest, critical, is kept
...
20 results have no row in the table, so they are only joined with repeats of themselves (see: samefinding table)
```

That is the output on the files in `tests/data`, made by the real scanners against a small application of our own (`lab/`). It is one example and not a measurement. `out.jsonl` holds every finding with the number of every result in it, `out.jsonl.perhaps.txt` the pairs that may be the same.

The format of a file is found by looking at it. When that fails, or when you want to be sure, name the tool: `nuclei=scan.txt`. `-` reads standard input.

More:

```sh
samefinding merge a.xml b.jsonl -o out.sarif --format sarif
samefinding merge a.xml b.jsonl -o out.jsonl --scope agreed-hosts.txt
samefinding merge a.xml b.jsonl -o out.jsonl --with-evidence
samefinding split F-3034d061 out.jsonl -o out2.jsonl
samefinding table
```

- `--scope FILE` lists the hosts you may test, one per line: a name, an address, a network such as `198.51.100.0/24`, or `*.example.test`. Results for other hosts are not joined and are listed as outside the scope. A result without a host is outside too.
- Requests, responses and evidence are left out of the output, and so are the values of cookies, headers, parameters and path parameters: only names are kept, in one place when a file is read. `--with-evidence` keeps requests, responses and evidence in a file, never on standard output. Every file the tool writes is readable by its owner only, and an existing file is never overwritten without `--replace`.
- `split` undoes one join, writes a new file and remembers it: later runs keep those results apart. The memory is a file `samefinding/apart.json` in the state directory (`$XDG_STATE_HOME`, else `~/.local/state`, `~/Library/Application Support` on macOS, `%LOCALAPPDATA%` on Windows), or `--memory FILE`. `--no-memory` ignores it.
- `--table FILE` adds rows to the table. The format is in [docs/table.md](docs/table.md). The output format is in [docs/output.md](docs/output.md).
- `--max-file-mib N` is the largest input file (256 by default). A ZAP report in JSON is read whole up to 64 MiB, bigger ones must be given as XML.

Results of two moments (a port open in one file and closed in the other, vulnerable and then not) stay separate findings, and nothing links them.

Exit codes: 0 done, 1 failed, 2 wrong usage, 3 done but something could not be read. Everything that was not read is named on standard error and is in the output as a `skipped` record, also with `--quiet`.

## How well it joins

On the scans of four applications (a small one of our own, the same with a login form, BodgeIt and VulnerableApp: 251 results), 27 weaknesses were seen by two of nuclei, ZAP and nmap. samefinding put 25 of them into one finding each and listed the other 2 (a cookie without SameSite) as a doubt with its reason; scanfuse 1.5.0 joined none. No finding of samefinding held two kinds of weakness, and one finding of scanfuse in each set held five (the headers of one nuclei template, `http-missing-security-headers`). Those are small sets that I labelled by kind, page and parameter, and they hold headers, cookies and one injection each from a lab: they show that the idea works and not how often. The spider of ZAP reached only a few pages of BodgeIt and VulnerableApp, so no injection was seen there. [docs/brief.md](docs/brief.md) has the table per kind, and `bench/compare.py` repeats it. The scans are kept as files in `bench/data`, and `tests/test_golden.py` holds the expected result of each, so that a change that moves a finding shows at once.

## What the table covers

The table has 35 rows. 13 of them were seen joining two tools in a real run, and 22 stand on the lists and manuals of the tools only. `samefinding table` says which is which.

## What it does not do

It does not scan, make reports, run a server or score. Results of a tool for which the table has no row are not joined with another tool, except by the same CVE on the same service. Some of the table comes from lists and not from a real run: see [docs/table.md](docs/table.md).

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
