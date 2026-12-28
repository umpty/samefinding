<img src=".github/logo.svg" width="72" height="72" alt="">

# samefinding

Recognises the same finding in the result files of several security scanners and says why it is the same.

Not released yet.

It reads nuclei, ZAP, Burp and nmap files and nothing else: it opens no connection and starts no program. A table that people check says which template of nuclei, which rule of ZAP and which issue type of Burp are the same weakness. Two results are joined only when the table says so and the place is the same. When the table or the place leaves a doubt, the pair is listed as "perhaps" with its reason, and not joined.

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

That is the output on the files in `tests/data`, made by the real scanners against a small application of our own (`lab/`). `out.jsonl` holds every finding with the number of every result in it, `out.jsonl.perhaps.txt` the pairs that may be the same.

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
- Requests, responses and evidence are left out of the output. `--with-evidence` keeps them. Every file the tool writes is readable by its owner only, and an existing file is never overwritten without `--replace`.
- `split` undoes one join, writes a new file and remembers it: later runs keep those results apart. The memory is a file `samefinding/apart.json` in the state directory (`$XDG_STATE_HOME`, else `~/.local/state`, `~/Library/Application Support` on macOS, `%LOCALAPPDATA%` on Windows), or `--memory FILE`. `--no-memory` ignores it.
- `--table FILE` adds rows to the table. The format is in [docs/table.md](docs/table.md). The output format is in [docs/output.md](docs/output.md).
- `--max-file-mib N` is the largest input file (256 by default). A ZAP report in JSON is read whole up to 64 MiB, bigger ones must be given as XML.

Exit codes: 0 done, 1 failed, 2 wrong usage, 3 done but something could not be read. Everything that was not read is named on standard error and is in the output as a `skipped` record, also with `--quiet`.

## What it does not do

It does not scan, make reports, run a server or score. Results of a tool for which the table has no row are never joined with another tool. Some of the table comes from lists and not from a real run: see [docs/table.md](docs/table.md).

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
