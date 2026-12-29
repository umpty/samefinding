# Output

`merge -o FILE` writes one JSON object per line. Fields are added and never renamed or removed within a major version. All text is ASCII: other characters are written as `\uXXXX`.

A result is one line of a nuclei file, one instance of a ZAP alert (or the alert itself when it has none), one issue of Burp, one port of nmap (with its scripts) or one host script block. Its number is `FILE:N`: the number of the file on the command line and the line or ordinal of the result in it.

## Records

`run`, first line: `format`, `samefinding` (version), `table_version`, `files` (number, path, tool, bytes, sha256, results, skipped, complete), `results`, `findings`, `perhaps`, `skipped`, `outside_scope`, `no_place` (results without a host), `without_table_row`, `without_table_row_by_id` (tool, id and count of the most common ids that are in no row), `scope_given`, `evidence_kept`, `splits_remembered`, `notes`.

`finding`: `id` (stable for the same weakness at the same place, `F-` and hex), `title`, `row` (table row or null), `kind` (`table`, `cve`, `same-tool`, `single`, `split`), `place` (host, port, origin, path or paths, name), `severity` (`critical`, `high`, `medium`, `low`, `info` or `unknown`), `severity_by_tool`, `severity_differs`, `severity_unknown_from`, `same_because` (the reasons, in words), `refs` (the numbers of its results) and `results`. Each entry of `results` has `ref`, `tool`, `id`, `variant`, `title`, `severity`, `severity_raw`, `state`, `where`, `at`, `fingerprint`, `not_in_table` (true when the variant is not in the table), `systemic`, and `name`, `cves` and `evidence` when there are some. The highest severity of the tools counts, and the differences are kept in `severity_by_tool`. An unknown severity never lowers it.

`perhaps`: `a` and `b` (finding ids) and `reason`.

`outside_scope`: `refs`, `host`, `reason`. `skipped`: `ref`, `reason`, `counts_as_incomplete`.

Every result that was read is in at least one `finding` or in an `outside_scope` record. A result that names two cookies is in two findings, and a port of nmap with scripts is in several. Whatever was not read is in a `skipped` record: also the blocks of nmap outside a host, a host that timed out and a file that did not finish.

## Other files

`FILE.perhaps.txt`: the pairs of `perhaps` for people to read. `--format sarif` writes SARIF 2.1.0 with one result per finding. The location is the origin and the path, the parameter is a logical location, the message names both and the reasons. The run says in `invocations` whether everything was read, lists what was skipped, ignored on purpose and left outside the scope as notifications, and carries the doubts and the results outside the scope in its `properties`. The test suite checks the output against the official schema (`tests/data/sarif-schema-2.1.0.json`). Files are created readable by the owner only.
