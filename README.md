# tiresias

```
 ░▀█▀░▀█▀░█▀▄░█▀▀░█▀▀░▀█▀░█▀█░█▀▀
 ░░█░░░█░░█▀▄░█▀▀░▀▀█░░█░░█▀█░▀▀█
 ░░▀░░▀▀▀░▀░▀░▀▀▀░▀▀▀░▀▀▀░▀░▀░▀▀▀
 ══════ blind SQLi oracle ══════
   the shade Odysseus sought in the dark of Hades —
   sightless, yet his wits held and his tongue spoke true.
   divining the hidden, one yes/no at a time
   mysql • postgres • mssql • oracle • +RCE
```

A small, self-contained blind SQL injection data extractor with an optional
RCE/escalation module, for authorized security testing. It supports MySQL,
PostgreSQL, MS-SQL, and Oracle.

The name is a nod to Tiresias, the blind prophet. The tool works blind too: it
never sees the response body, only a yes/no signal, and rebuilds data one
character at a time.

## Warning

Authorized testing only. Run this against systems you own or have explicit
written permission to test. The RCE module can execute commands and write files
on the target. You are responsible for staying in scope.

## Why it exists

Sometimes you can't, or don't want to, run a large automated injection framework:
a locked-down environment, a fragile injection point, an oracle the automated
tools don't recognize, or a case where you'd rather understand the extraction than
black-box it. tiresias is a single readable Python file. You describe the HTTP
request once and mark where the payload goes. It drives a boolean, time, content,
status, or length oracle one question at a time, and reconstructs string data by
binary search on each character (about 8 requests per character). Where the
application echoes query output, a reflected UNION mode skips the binary search and
reads each value in a single request. Once extraction works, it can check privileges
and help escalate to code execution.

## Features

- Four database back-ends (MySQL, PostgreSQL, MS-SQL, Oracle), each with its own
  LENGTH/SUBSTR/ASCII fragments, time and boolean templates, and presets.
- Flexible injection point. Put the {PAYLOAD} marker anywhere: the URL query, a
  POST body field, or a header value such as a Cookie or X-Forwarded-For.
- Five oracle types: time (slow response), content (a marker string appears or
  disappears), HTTP status code, response length over a threshold, and reflected
  UNION (query output echoed back in the response).
- Two extraction engines: blind binary-search (about 8 requests per character, with
  live progress, per-character output, and an ETA) and, where output is reflected, a
  UNION mode that reads each value in a single request, auto-detecting the column
  count and which column is echoed.
- Calibration. It asks a known-true (1=1) and known-false (1=2) question first, so
  you catch a broken template or oracle before wasting hundreds of requests.
- Presets for the common targets: current user, version, databases, tables,
  columns, password hashes. Pick from a menu instead of retyping SQL.
- RCE/escalation module (the "pwn" command): check privileges, confirm, execute.
  It is off by default and confirmed at every step.
- Proxy support (Burp or SOCKS), request delay and retries, a debug mode that
  prints each payload and its signal, and colors that switch off automatically
  when output is piped or NO_COLOR is set.

## Database support

| Database   | length / char read       | time primitive              | RCE primitive and method                     |
|------------|--------------------------|-----------------------------|----------------------------------------------|
| PostgreSQL | LENGTH, ASCII(SUBSTR)    | pg_sleep()                  | COPY ... TO PROGRAM, fired and time-verified |
| MySQL      | LENGTH, ASCII(SUBSTRING) | SLEEP() via IF()            | INTO OUTFILE, generated UNION payload        |
| MS-SQL     | LEN, ASCII(SUBSTRING)    | WAITFOR DELAY (stacked)     | xp_cmdshell, fired and time-verified         |
| Oracle     | LENGTH, ASCII(SUBSTR)    | DBMS_PIPE.RECEIVE_MESSAGE() | DBMS_SCHEDULER or Java, generated PL/SQL     |

Oracle notes:

- Values are cast with CAST(... AS VARCHAR2(4000)) and read FROM dual.
- Time-based extraction uses DBMS_PIPE.RECEIVE_MESSAGE('a', N), which blocks for N
  seconds waiting for a message that never arrives. It is low-privilege and
  reliable; Oracle has no SLEEP().
- Multi-row presets use LISTAGG(), available on 11g R2 and later. On older servers
  use WM_CONCAT or extract row by row with ROWNUM.
- Oracle has no clean blind or stacked OS-command primitive, so the pwn module
  checks privileges (DBA, CREATE JOB) and generates a DBMS_SCHEDULER job for you to
  fire at a point where PL/SQL runs.

Status: the MySQL, PostgreSQL, and MS-SQL paths, extraction and RCE both, have been
exercised end to end against live targets. Oracle support is built from the dialect's
documented primitives but has not been tested against a live Oracle instance; treat
it as a starting point and verify it in your own environment.

## Requirements and installation

Python 3.8 or newer. requests is required; PySocks is only needed for SOCKS
proxies.

```
cd tiresias
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# or system-wide on Debian-based distros:
#   sudo apt install python3-requests
```

## Usage

Run it:

```
python3 tiresias.py
```

An interactive wizard asks, in order:

1. HTTP method (GET or POST).
2. URL. For GET injection include the {PAYLOAD} marker, for example
   http://target/view.php?id={PAYLOAD}
3. Extra headers (optional). A value may contain {PAYLOAD}, such as a Cookie or
   X-Forwarded-For.
4. POST body, if POST. Put {PAYLOAD} in the injectable field.
5. Whether to URL-encode the payload (usually yes for GET).
6. Back-end database: postgresql, mysql, mssql, or oracle.
7. Oracle type (time, content, status, length, or reflected UNION) and the injection
   template. A sensible default is filled in per database; edit it to match your
   breakout.
8. Request timeout, delay between requests, retries, debug mode, and proxy.

For a blind oracle it then calibrates with 1=1 vs 1=2 and runs a quick RCE-capability
probe. For reflected UNION it instead auto-detects the column count and the reflected
column, asks for a sentinel token, and verifies a round-trip. Either way you land at
the extraction prompt.

At the expr> prompt:

- a SQL expression: extract the scalar it returns, for example SELECT user FROM dual
- p: pick from the preset menu for the chosen database
- r: recalibrate the oracle (or, in reflected mode, re-run the UNION setup)
- pwn: enter the RCE/escalation module
- q: quit

Wrap multi-row data in GROUP_CONCAT, string_agg, STRING_AGG, or LISTAGG so the
expression returns a single value.

## Example

A time-based blind on a MySQL id parameter (startup banner trimmed):

```
HTTP method [1-2]: 1
URL: http://192.0.2.5/view.php?id={PAYLOAD}
   header>
URL-encode the payload before inserting? [Y/n]: y
Back-end DBMS [1-4]: 2
Oracle type [1-5]: 1
sleep seconds for TRUE [3]: 3

[*] Calibrating oracle: asking a known-TRUE (1=1) and known-FALSE (1=2)...
    1=1 -> True (3.02s)    1=2 -> False (0.07s)
[+] Oracle calibrated. ~1.55s/req average (TRUE 3.02s / FALSE 0.07s).

expr> p
preset [1-7]: 1
  using: SELECT current_user()
[+] length = 14.
[+] char   1/14 : r
[+] char   2/14 : ro
[+] char  14/14 : root@localhost

RESULT: root@localhost
```

Oracle, pulling the columns of a table with a preset:

```
Back-end DBMS [1-4]: 4
expr> p
preset [1-8]: 7
  table name: ACCOUNTS
  using: SELECT LISTAGG(column_name,',') WITHIN GROUP (ORDER BY column_name)
         FROM all_tab_columns WHERE table_name='ACCOUNTS'

RESULT: EMAIL,ID,PASSWORD,USERNAME
```

Reflected UNION on a MySQL POST parameter, where the app echoes query output (one
request per value, no binary search):

```
Oracle type [1-5]: 5
[*] detecting UNION column count (ORDER BY probe) ...
[+] detected 6 columns.
[+] column 5 is reflected.
[*] verifying with a known literal ...
[+] reflected extraction works (6 cols, col 5, sentinel 'zZ7tRsX').

expr> version()
RESULT: 8.0.29
```

## RCE and escalation

Type pwn at the expr> prompt. The module runs privilege checks first, reusing the
same blind oracle, then takes the path that fits the database. Every command or
write is off by default and confirmed.

- MS-SQL: if the login is sysadmin, it offers to enable xp_cmdshell via
  sp_configure, then runs commands and time-verifies they executed. Output does not
  return in a blind context, so use a callback or reverse shell.
- PostgreSQL: if superuser, COPY ... TO PROGRAM is fired and time-verified. Needs
  stacked-query support.
- MySQL: prints a ready-to-fire UNION SELECT ... INTO OUTFILE webshell payload,
  hex-encoded to avoid quote problems, auto-detecting the UNION column count.
- Oracle: reports DBA and CREATE JOB privileges, then generates a DBMS_SCHEDULER
  job like the one below.

```
BEGIN DBMS_SCHEDULER.CREATE_JOB(job_name=>'rx',job_type=>'EXECUTABLE',
      job_action=>'/bin/bash -c ''id>/tmp/o''',enabled=>TRUE); END;
```

Fire the Oracle payload where PL/SQL runs (a stacked point or an injectable
procedure). Nothing returns in a blind context, so run something that calls back
or writes a file you can observe.

## Tips

- Calibrate first. If 1=1 and 1=2 don't come back true and false, the template,
  quoting, or oracle is wrong. Fix that before extracting.
- Match the breakout. The default templates assume a single-quoted string context
  closed with a "-- -" comment. Edit the template if your context differs (numeric,
  double-quoted, a closing parenthesis, and so on).
- Time oracles are slow (about 8 requests per character, each waiting the sleep
  time). Prefer a content, status, or length oracle when one is available, and keep
  the sleep small but above the network jitter.
- Debug mode prints every payload with its true/false signal and timing. Use it
  when an extraction comes back as garbage.
- Proxy through Burp to see exactly what is sent. Add PySocks for SOCKS pivots.

## Files

- tiresias.py: the tool, a single file needing only the standard library and requests.
- requirements.txt: requests (required) and PySocks (optional).
- README.md: this file.

## License

Released into the public domain under The Unlicense (see LICENSE). Copy, modify,
reuse, or ship it however you like; no attribution required. Provided as is, with
no warranty, for authorized security testing and education only. The operator is
responsible for ensuring every target is in scope.
