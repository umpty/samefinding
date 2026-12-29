# The table of weaknesses

`src/samefinding/weaknesses.toml` says which results of different tools are the same weakness. `samefinding table` prints it. A row has an id, a name, a kind of place and its members:

```toml
[[row]]
id = "W-001"
name = "Cookie without Secure flag"
place = "cookie"
member = [
  { tool = "zap", id = "10011" },
  { tool = "nuclei", id = "cookies-without-secure" },
  { tool = "burp", id = "0x00500200" },
]
```

## Kinds of place

| Place | Two results are joined when |
|---|---|
| `origin` | host and port are equal: a setting of the server, such as a missing header |
| `cookie` | host, port and the name of the cookie are equal |
| `url` | host, port, path and the other parameters of the query are equal |
| `param` | host, port, path, the name of the attacked parameter and the other parameters of the query are equal |

What keeps results apart depends on the row. The row has `separate_by`: `method` (GET and POST) and `query` (the other parameters of the query). The default comes from the place: `param` both, `url` the query only, `origin` and `cookie` neither, so one login form does not undo the joining of headers and cookies.

A part that one of the two results does not give (no port, no cookie name, a name of the wrong kind) makes the pair a "perhaps", never a join. For a row that separates by query, the same holds when the other parameters differ in name or value (the values are compared as a hash and never written), and for a row that separates by method when both results give a method and the methods differ. Two pages of one script that are chosen by the query (`?page=orders` and `?page=users`) stay two findings. When both results say http or https and they differ, they are not joined. A name and an address are the same place only when the files themselves link them, and not when two names point at that address.

## Members

- `tool` is `nuclei`, `zap`, `burp` or `nmap`.
- `id` is the template id of nuclei, the plugin id of ZAP, the type number of Burp written as `0x` and eight hex digits, or the script id of nmap.
- `title` (ZAP) is the title of the alert. A report that has no alert reference finds its variant by the title. With another title the result is only a doubt.
- `variants` is a list of variants that all mean the row.
- `variant` narrows a member. For nuclei it is the matcher name: one template can report several things, and each is its own member. For ZAP it is the alert reference such as `90004-2`: one plugin can report several things. A member without `variant` covers only the results that have no variant. A result with a variant that no member names keeps its own title and is marked as not in the table (a note in the run record, and `not_in_table` on the result when only one row holds the id). When only one row holds the id it is also listed as a doubt against that row, never joined; when several rows hold the id (one nuclei template for many headers) no row is named at all. This does not apply when the variant is named in an `[[unknown]]` entry of the table: those variants are known to mean something else (the header is there but wrong, a weakness in a JSON response): they are in no row, and a report without alert references finds them by the `titles` of the entry.
- `strength = "perhaps"` with a `why` is a member that is only joined as a doubt.
- A row has `source = "run"` when two tools were seen joining it in a real run, and `documentation` (the default) when it only stands on the lists and manuals of the tools. `samefinding table` shows it.

A result that is in no row is never joined with a result of another tool, except by the CVE rule below. Two results of the same tool are joined when tool, id, variant, place and method are equal.

Besides the table there is one more rule: results that name one and the same CVE on the same host and port are joined, when none of them lists several CVEs, none says "not vulnerable" and none is only "likely".

## Where the members come from

- ZAP ids and names: `zap-full-scan.py -g` of ZAP 2.17.1 lists them, and the alerts of the scans in `tests/data` carry them.
- Nuclei ids and matcher names: the templates of the public repository, and the scans in `tests/data`.
- Burp type numbers: the public list of issue definitions of PortSwigger, checked against the issue titles. No licensed Burp was run. The rows that name Burp are therefore not tested against a real Burp file, and the way Burp writes the cookie or parameter into `location` (`/path [name cookie]`) is taken from its documentation and one public sample.

Adding a row is a change to this file and a look at both tools. `test_the_table_agrees_with_the_saved_lists_of_the_tools` holds every member against the lists saved in `tests/data/names` (the rules of ZAP 2.17.1, the templates of nuclei and the issue types of Burp), and `test_every_variant_a_tool_can_report_has_a_row_or_is_named_unknown` goes through every variant that `variants.json` lists for an id of the table (the alert pages of zaproxy.org and the matchers in the templates, made by `bench/names.py`). The test `test_two_hundred_look_alike_pairs_are_never_joined` checks that members of different rows are never joined by the program, which shows the program and not the table.
