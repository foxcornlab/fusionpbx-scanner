# `fusionpbx-scanner`

Detection-only triage for `CVE-2026-151154`: an unauthenticated `OS` command injection in the `FusionPBX` inbound fax hangup hook (`CVSS 3.1 9.8` / `CVSS 4.0 9.3`, `CWE-78`, published by `VulnCheck` on `14 Dec 2026`). An attacker with no account calls an inbound fax destination with a crafted caller `ID` name and runs commands as the `FreeSWITCH` service account.

## `the flaw`

`hangup_rx.lua` builds the `fax_to_email.php` command line and runs it with `os.execute`. The caller `ID` name comes from the `SIP` `From` display name, which any caller controls. At `5.6.5` the value passes through two helpers: `quote()` adds quotes only when the value contains whitespace or the quote character, and `shell_esc()` escapes backslashes and single quotes. Neither touches `;`, `$`, backticks, `|`, `&`, `(`, `)`, `<` or `>`. A whitespace-free name such as `foo;id;bar` therefore reaches the shell unquoted, and `/bin/sh -c` runs the injected command when the fax call hangs up.

Every release through `5.6.5` is affected, including `5.5.7` and `5.4.4`. The fix (`shell_quote()`, always quotes, escapes the quote character, strips `NUL` bytes) landed on the `master`, `5.6` and `5.5` branches on `1 Nov 2026` in commits `c6aa5c8`, `80a8990` and `4236f9b`. No release tag carries it: `5.6.5` (21 Sep 2026) is still the latest release, and the `5.4` line and earlier are unsupported with no backport. Exposure needs three things at once: an affected build, an inbound fax destination reachable over `SIP`, and a caller `ID` name that reaches `FreeSWITCH` unchanged (a trunk that rewrites the display name breaks the chain; a direct `SIP` path does not).

A public differential `PoC` lab models the quoting decision and prints the generated command. No in-the-wild exploitation is known and the `CVE` is not in `CISA KEV` as of `15 Dec 2026` (catalog `2026.12.11`, latest addition `11 Dec`). `EPSS` is `3.1%`; the record's `SSVC` assessment marks exploitation `none`, automatable `yes`, technical impact `total`.

## `what it does`

Grades the flaw against the signal that decides it: the hook code on disk first, the version second, fax exposure third. No calls, no `SIP INVITE`s, no crafted caller `ID`s, no login attempts.

- `--version` grades one deployment. `--fax-enabled` / `--fax-disabled` settle the exposure precondition; `--branch-updated` records an operator assertion that the branch was pulled past the fix commits.
- `--url` fingerprints a live panel with plain `GET`s (`/`, `/login.php`, `/core/login/login.php`). The version is extracted only when the page itself exposes it; `FusionPBX` normally keeps the version behind login (Status > System Status), so a detected panel with no exposed version grades `UNKNOWN` and says why instead of guessing. Panels with self-signed certificates are retried unverified once, and the output says so.
- `--local` grades an install tree: every `hangup_rx.lua` / `hangup_tx.lua` copy under the web root and the `FreeSWITCH` scripts directories is classified (`shell_quote()` = patched, `quote()` + `shell_esc()` feeding `os.execute` = vulnerable), and fax exposure is settled from dialplan evidence (`--dialplan-xml` or a `v_dialplans` export via `--dialplans-csv`). The code outranks the version string in both directions.
- `--logs` hunts `freeswitch.log` for `[fax] command:` lines whose `caller_id_name=` value is unquoted and carries shell metacharacters, plus raw `caller_id_name:` console lines. `--fax-files-csv` hunts a `v_fax_files` export the same way. Strong leads (`;`, `|`, `$(`, backticks, `>`, `<`, `&&`, `||`) are separated from weak ones (a lone `&` or `$`).
- `--inventory-json` grades a fleet. `--list` prints the table. `--json` for machine output. Exit `1` vulnerable or partial, `2` unknown, `0` patched or not exposed.

Verdicts: `VULNERABLE`, `PARTIAL` (some hook copy or call site still uses the vulnerable quoting), `NOT-EXPOSED` (vulnerable code, but no dialplan installs the fax hook), `PATCHED`, `UNKNOWN` (the evidence does not settle it, and the output says what would).

## `the traps`

- There is no fixed version number to upgrade to. `5.6.5` is both the latest release and affected; a `5.6` branch install pulled after `1 Nov 2026` reports the same lineage and is patched. Version grading alone cannot tell those apart, which is why `--local` reads `hangup_rx.lua` and lets `shell_quote()` overrule the version string. `--branch-updated` is an assertion, not evidence; the code check is the evidence.
- `FreeSWITCH` runs its own deployed copy of the scripts. Patching `/var/www/fusionpbx` without syncing the scripts directory and restarting `FreeSWITCH` leaves the vulnerable copy live. `--local` grades every copy it finds and names the stale one; the worst copy decides the verdict.
- `hangup_tx.lua` carries the same pre-fix helpers as dead code: the outbound hook builds no shell command, so it is not exploitable on its own, and the fix commits updated it anyway. The scanner reports it as `LEGACY` (an unpatched-tree marker) instead of inflating it to vulnerable or hiding it. `hangup_rx.lua` is the sink that decides the grade.
- Fax off is `NOT-EXPOSED`, not patched. Disabling inbound fax destinations closes the path today; the vulnerable hook is still on disk and the flaw returns the day fax is enabled. The dialplan evidence is what separates the two verdicts: the fax dialplan builder ships in every install, so its presence proves nothing; a dialplan that installs `hangup_rx.lua` is the exposure.
- The log hunt grades shapes, not guilt. A patched system logs `caller_id_name='...'` quoted, so the strong-lead pattern (unquoted, whitespace-free, metacharacters) only fires on the vulnerable quoting path. But a lone `&` is `AT&T` as easily as an attack, so `&`-only values grade weak, and a name with whitespace was quoted even by the vulnerable code. Read each lead before treating it as a compromise. A clean hunt is not proof of a clean history either: an attempt that failed before `os.execute` may leave only a call detail record.
- Remote mode cannot see the `SIP` side. A vulnerable version on the web panel says nothing about whether a fax destination answers untrusted callers, so remote findings carry that caveat in plain text. Local mode plus dialplan evidence is the tiebreaker.
- The two scores disagree in shape, not substance: `CVSS 3.1 9.8` and `CVSS 4.0 9.3`, both Critical, both from the `VulnCheck` record. The scanner grades ranges and code, not scores.

## `usage`

```bash
# grade one deployment
python3 fusionpbx_scanner.py --version 5.6.5 --fax-enabled

# branch install pulled past the fix commits (assertion; verify with --local)
python3 fusionpbx_scanner.py --version 5.6.5 --branch-updated

# live fingerprint (plain GETs, no login, no calls)
python3 fusionpbx_scanner.py --url https://pbx.example.com

# local install tree (reads the hook code, settles fax exposure)
python3 fusionpbx_scanner.py --local --local-root /var/www/fusionpbx \
  --dialplans-csv dialplans.csv

# hunt for attempts
python3 fusionpbx_scanner.py --logs /var/log/freeswitch/freeswitch.log \
  --fax-files-csv fax_files.csv

# fleet
python3 fusionpbx_scanner.py --inventory-json fleet.example.json --json

# table
python3 fusionpbx_scanner.py --list
```

Dialplan evidence, straight from the database:

```sql
SELECT dialplan_name, dialplan_xml FROM v_dialplans
WHERE dialplan_xml LIKE '%hangup_rx.lua%';
SELECT fax_date, fax_caller_id_name FROM v_fax_files
WHERE fax_caller_id_name ~ '[;|&$`()<>]' ORDER BY fax_date DESC LIMIT 50;
```

## `fixing it`

Update the branch your install tracks past the fix commit (`5.6` past `80a8990`, `5.5` past `4236f9b`), sync the scripts into the `FreeSWITCH` scripts directory, and restart `FreeSWITCH` so the `Lua` interpreter reloads the hooks. On a release-archive install with no git checkout, apply the `shell_quote()` change from commit `4236f9b` to `hangup_rx.lua` and `hangup_tx.lua` by hand. On `5.4` or earlier there is no backport: move to the `5.6` or `5.5` branch. Until patched, disable inbound fax destinations or restrict `SIP` access to the fax extension to trusted trunks, knowing a trusted trunk can still pass a crafted display name. Afterwards audit the host: the log hunt above, `v_fax_files` rows with metacharacters, files owned by the `FreeSWITCH` account, and trunk and extension credentials, since a compromised `PBX` is both an execution host and a listening post. Patching does not evict anyone.

## `caveats`

- Affected ranges and fix commits follow the `VulnCheck` record (`GHSA-gc7j-46j3-fpg8`) cross-checked against the upstream tags and branch code read directly on `15 Dec 2026`: `5.6.5` ships `quote()`/`shell_esc()` with the unquoted interpolation at the `fax_to_email.php` command assembly; the `5.6` branch ships `shell_quote()`.
- Remote version extraction only accepts version strings the page exposes next to a version marker or asset query. A panel that exposes nothing grades `UNKNOWN` remotely by design; that is the honest answer, and `--local` exists for it.
- The deployed-copy search covers the web root plus `--scripts-dir` locations (defaults `/usr/share/freeswitch/scripts`, `/etc/freeswitch/scripts`). A non-standard scripts path needs an explicit `--scripts-dir`, or `find / -name hangup_rx.lua` and grade each copy.
- `NOT-EXPOSED` from dialplan evidence means no dialplan in the evidence installs the hook. Evidence that omits a domain's dialplans can hide an exposure; export all domains.

## `tests`

```bash
python3 -m unittest discover -s tests -v
```

`45` tests: the version table (affected releases, the unsupported `5.4` line, branch-updated assertions, fax on/off, bare `5.6`, garbage input), hook classification (vulnerable, fixed, partial, legacy `tx`, unknown, missing), local-tree fixtures (fax confirmed, unconfirmed and absent; the deployed-copy trap; `rx` patched with legacy `tx`), caller-`ID` lead grading (strong payloads, the `AT&T` weak case, quoted benign values), log and `v_fax_files` hunts, mock-panel `--url` probes (version exposed both ways, version hidden, non-`FusionPBX` target), inventory mode and exit codes. The scanner was also run against the real upstream `hangup_rx.lua` / `hangup_tx.lua` from the `5.6.5` tag and the `5.6` branch: it flags the tag and clears the branch.

## `thanks to`

- `VulnCheck` for the advisory and the `CVE` record, and the `FusionPBX` project for the fix commits.
- The independent write-ups used to cross-check ranges, scores, exposure conditions, and hunt patterns.

## `disclaimer`

Detection only, for defensive use. This tool grades versions and posture you give it, reads install trees and logs you point it at, and fingerprints live panels with plain `GET`s. It never places a call, never sends a `SIP` request, never logs in, and never writes to the target. Do not point it at systems you do not own or have permission to test. Educational and authorised defensive use only.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
