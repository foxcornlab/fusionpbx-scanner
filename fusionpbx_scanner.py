#!/usr/bin/env python3
"""fusionpbx-scanner: detection-only triage for CVE-2026-151154.

FusionPBX through 5.6.5 passes the caller ID name of an inbound fax into a
shell command in hangup_rx.lua without quoting whitespace-free values, so a
crafted SIP From display name runs commands as the FreeSWITCH account
(CWE-78, CVSS 3.1 9.8 / CVSS 4.0 9.3, VulnCheck, 2026-12-14).

This tool never places a call, never sends a SIP INVITE, and never sends a
crafted caller ID. It grades versions, fingerprints the web panel with plain
GETs, reads the fax hook code on disk, and hunts FreeSWITCH logs and fax
records for the traces an attempt leaves behind.

Exit codes: 1 vulnerable or partial, 2 unknown, 0 patched / not exposed.
"""
import argparse
import csv
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

CVE = "CVE-2026-151154"
FIX_DATE = "2026-11-01"
FIX_COMMITS = {"master": "c6aa5c8", "5.6": "80a8990", "5.5": "4236f9b"}
LAST_VULN_RELEASE = (5, 6, 5)

HOOK_REL = Path("app/switch/resources/scripts/app/fax/resources/scripts")
HOOK_FILES = ("hangup_rx.lua", "hangup_tx.lua")
DEFAULT_SCRIPTS_DIRS = ("/usr/share/freeswitch/scripts", "/etc/freeswitch/scripts")

STRONG_META = ("$(", "`", ";", "&&", "||", "|", ">", "<")
WEAK_META = ("&", "$", "(", ")")


# --------------------------------------------------------------------------
# version grading
# --------------------------------------------------------------------------

def parse_version(text):
    """Return (tuple, bare) or (None, False). bare = no patch level given."""
    if not text:
        return None, False
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text).strip())
    if not m:
        return None, False
    major, minor, patch = m.group(1), m.group(2), m.group(3)
    if patch is None:
        return (int(major), int(minor), 0), True
    return (int(major), int(minor), int(patch)), False


def grade_version(text, fax_enabled=None, branch_updated=False):
    """Grade one FusionPBX version string. Returns a finding dict."""
    version, bare = parse_version(text)
    base = {"cve": CVE, "version_input": text, "version": None, "notes": []}
    if version is None:
        base.update(verdict="UNKNOWN")
        base["notes"].append("could not parse a version; read it from Status > "
                              "System Status in the web admin or `git describe --tags`")
        return base
    base["version"] = ".".join(str(p) for p in version)
    if bare and version[:2] == (5, 6):
        base.update(verdict="UNKNOWN")
        base["notes"].append("bare 5.6 proves nothing: every 5.6.x release through "
                              "5.6.5 is affected and no fixed 5.6.x release exists; "
                              "the patch level and the hook code decide it")
        return base
    if branch_updated:
        base.update(verdict="PATCHED")
        base["notes"].append("operator asserts a branch build updated after %s "
                              "(fix commits %s); the hook-code check in --local "
                              "mode is the authoritative confirmation"
                              % (FIX_DATE, ", ".join(FIX_COMMITS.values())))
        return base
    if version > LAST_VULN_RELEASE:
        base.update(verdict="PATCHED")
        base["notes"].append("newer than 5.6.5, the last affected release; any "
                              "release cut after the %s fix commits carries "
                              "shell_quote(). Confirm with --local if the tree "
                              "was hand-patched" % FIX_DATE)
        return base
    # version <= 5.6.5
    if fax_enabled is False:
        base.update(verdict="NOT-EXPOSED")
        base["notes"].append("in the affected range, but no inbound fax "
                              "destination is configured, so the hook never "
                              "runs. The vulnerable code is still on disk; "
                              "patch before enabling fax")
        return base
    base.update(verdict="VULNERABLE")
    if version[:2] <= (5, 4):
        base["notes"].append("5.4 and earlier are unsupported and have no "
                              "backport; upgrade to the 5.6 or 5.5 branch")
    else:
        branch = "5.6" if version[:2] == (5, 6) else "5.5"
        base["notes"].append("no fixed release tag exists; update the %s branch "
                              "past commit %s and restart FreeSWITCH, or apply "
                              "the shell_quote() change to hangup_rx.lua and "
                              "hangup_tx.lua" % (branch, FIX_COMMITS[branch]))
    if fax_enabled is None:
        base["notes"].append("exposure needs an inbound fax destination "
                              "reachable over SIP; confirm with --local and "
                              "dialplan evidence")
    return base


# --------------------------------------------------------------------------
# hook code classification
# --------------------------------------------------------------------------

def classify_hook(text):
    """Classify one hangup_*.lua file.

    PATCHED    shell_quote() in place and no old call sites feed a shell sink
    VULNERABLE quote()/shell_esc() feed an os.execute command
    PARTIAL    shell_quote() defined but old call sites remain
    LEGACY     pre-fix helpers present but the file builds no shell command
               (hangup_tx.lua at 5.6.5: the helpers are dead code there;
               the CVE sink is hangup_rx.lua). Marks an unpatched tree
               without being exploitable on its own.
    UNKNOWN    neither shape recognised
    """
    if text is None:
        return "MISSING", []
    notes = []
    has_shell_quote = "local function shell_quote" in text
    has_old = "local function quote" in text or "local function shell_esc" in text
    old_uses = len(re.findall(r"quote\(shell_esc\(", text))
    new_uses = len(re.findall(r"shell_quote\(", text))
    has_sink = "os.execute" in text
    if has_shell_quote and not has_old and old_uses == 0:
        if has_sink and new_uses == 0:
            return "PARTIAL", ["shell_quote() defined but the os.execute "
                                "command never calls it"]
        return "PATCHED", ["shell_quote() present, quote()/shell_esc() gone"]
    if has_old and old_uses > 0 and not has_shell_quote:
        return "VULNERABLE", ["quote()/shell_esc() present; whitespace-free "
                               "caller ID names reach os.execute unquoted"]
    if has_shell_quote and (has_old or old_uses > 0):
        notes.append("shell_quote() defined but %d old quote(shell_esc()) "
                     "call site(s) remain" % old_uses)
        return "PARTIAL", notes
    if has_old and not has_sink:
        return "LEGACY", ["pre-fix quote()/shell_esc() helpers present but "
                           "this file builds no shell command; it marks an "
                           "unpatched tree, the exploitable sink is "
                           "hangup_rx.lua"]
    if has_old and has_sink:
        return "PARTIAL", ["pre-fix helpers and an os.execute sink present "
                            "but no quote(shell_esc()) call site recognised; "
                            "read the command assembly by hand"]
    return "UNKNOWN", ["neither the vulnerable helpers nor shell_quote() "
                        "recognised; read the file by hand"]


def find_hook_files(root, scripts_dirs):
    """Yield (label, path) for every hook copy worth grading."""
    root = Path(root)
    for name in HOOK_FILES:
        yield "web-root", root / HOOK_REL / name
    for d in scripts_dirs or ():
        d = Path(d)
        for name in HOOK_FILES:
            p = d / "app" / "fax" / "resources" / "scripts" / name
            if p.exists():
                yield "deployed", p
            p2 = d / name
            if p2.exists():
                yield "deployed", p2


def fax_exposure(dialplan_xml=None, dialplans_csv=None):
    """True if a dialplan installs hangup_rx.lua, False if evidence shows
    none does, None when there is no evidence either way."""
    evidence = []
    if dialplan_xml:
        evidence.append(Path(dialplan_xml).read_text(errors="replace"))
    if dialplans_csv:
        evidence.append(Path(dialplans_csv).read_text(errors="replace"))
    if not evidence:
        return None
    blob = "\n".join(evidence)
    if "hangup_rx.lua" in blob:
        return True
    return False


def grade_local(root, scripts_dirs=None, dialplan_xml=None, dialplans_csv=None,
                fax_enabled=None):
    findings = []
    per_file = []
    worst = "PATCHED"
    rank = {"PATCHED": 0, "LEGACY": 1, "UNKNOWN": 1, "PARTIAL": 2,
            "VULNERABLE": 3}
    seen_any = False
    rx_patched = False
    for label, path in find_hook_files(root, scripts_dirs):
        if label == "web-root" or path.exists():
            text = path.read_text(errors="replace") if path.exists() else None
            status, notes = classify_hook(text)
            per_file.append({"copy": label, "path": str(path), "status": status,
                             "notes": notes})
            if status != "MISSING":
                seen_any = True
                if rank.get(status, 1) > rank.get(worst, 1):
                    worst = status
            if path.name == "hangup_rx.lua" and status == "PATCHED":
                rx_patched = True
    exposure = fax_enabled
    if exposure is None:
        exposure = fax_exposure(dialplan_xml, dialplans_csv)
    notes = []
    if not seen_any:
        verdict = "UNKNOWN"
        notes.append("no hangup_rx.lua / hangup_tx.lua found under %s; point "
                     "--local-root at the FusionPBX web root and --scripts-dir "
                     "at the FreeSWITCH scripts directory" % root)
    elif worst == "PATCHED" or (worst == "LEGACY" and rx_patched):
        verdict = "PATCHED"
        notes.append("hangup_rx.lua uses shell_quote() in every copy on disk")
        if worst == "LEGACY":
            notes.append("hangup_tx.lua still carries the pre-fix helpers as "
                         "dead code; it builds no shell command, but update "
                         "it with the branch so the tree matches the fix")
    elif worst in ("UNKNOWN", "LEGACY"):
        verdict = "UNKNOWN"
        notes.append("hook code not recognised; read the files listed below")
    elif worst == "PARTIAL":
        verdict = "PARTIAL"
        notes.append("some hook copy or call site still uses the vulnerable "
                     "quoting; FreeSWITCH runs the deployed copy, so patch "
                     "every copy and restart FreeSWITCH")
    else:  # VULNERABLE code
        if exposure is False:
            verdict = "NOT-EXPOSED"
            notes.append("vulnerable hook code on disk, but no dialplan "
                         "installs hangup_rx.lua, so inbound faxes never "
                         "reach it. Patch before enabling fax")
        else:
            verdict = "VULNERABLE"
            if exposure is True:
                notes.append("vulnerable hook code and a dialplan installs "
                             "hangup_rx.lua: an inbound fax with a crafted "
                             "caller ID name runs commands as the FreeSWITCH "
                             "account")
            else:
                notes.append("vulnerable hook code on disk; fax exposure "
                             "unconfirmed. Settle it with --dialplan-xml or "
                             "--dialplans-csv (SELECT dialplan_name FROM "
                             "v_dialplans WHERE dialplan_xml LIKE "
                             "'%hangup_rx.lua%')")
    deployed_vuln = any(f["copy"] == "deployed" and f["status"] in
                        ("VULNERABLE", "PARTIAL") for f in per_file)
    web_patched = any(f["copy"] == "web-root" and f["status"] == "PATCHED"
                      for f in per_file)
    if deployed_vuln and web_patched:
        notes.append("trap: the web root is patched but a deployed FreeSWITCH "
                     "scripts copy is not; the deployed copy is what runs")
    findings.append({"cve": CVE, "verdict": verdict, "notes": notes,
                     "hook_files": per_file})
    return findings


# --------------------------------------------------------------------------
# remote fingerprint
# --------------------------------------------------------------------------

def http_get(url, timeout=10):
    """GET with one unverified retry on certificate failure.
    Returns (status, body, tls_unverified)."""
    req = urllib.request.Request(url, headers={"User-Agent": "fusionpbx-scanner"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), False
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), False
    except ssl.SSLError:
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read().decode("utf-8", "replace"), True


def fingerprint(body):
    """Return (is_fusionpbx, version_or_None, markers)."""
    markers = []
    if re.search(r"fusionpbx", body, re.I):
        markers.append("FusionPBX branding")
    if "/themes/" in body and re.search(r"login", body, re.I):
        markers.append("theme assets with login page")
    if re.search(r'name=["\']username["\']', body) and \
            re.search(r'name=["\']password["\']', body) and markers:
        markers.append("login form")
    is_fpbx = bool(markers)
    version = None
    for pat in (r"version[^0-9<]{0,24}([45]\.\d+\.\d+)",
                r"[?&]v=([45]\.\d+\.\d+)",
                r"fusionpbx[^0-9<]{0,24}([45]\.\d+\.\d+)"):
        m = re.search(pat, body, re.I)
        if m:
            version = m.group(1)
            break
    return is_fpbx, version, markers


def grade_remote(base_url, fax_enabled=None, timeout=10, fetcher=None):
    fetcher = fetcher or http_get
    base = base_url.rstrip("/")
    notes = []
    detected, version = False, None
    for path in ("/", "/login.php", "/core/login/login.php"):
        try:
            status, body, unverified = fetcher(base + path, timeout=timeout)
        except Exception as e:  # connection refused, DNS, timeout
            notes.append("%s: %s" % (path, e))
            continue
        if unverified:
            notes.append("TLS certificate failed verification; retried "
                         "unverified once")
        is_fpbx, ver, markers = fingerprint(body)
        if is_fpbx:
            detected = True
            notes.append("%s fingerprints as FusionPBX (%s)"
                         % (path, ", ".join(markers)))
            if ver:
                version = ver
                break
    if not detected:
        return [{"cve": CVE, "verdict": "UNKNOWN", "url": base_url,
                 "notes": notes + ["no FusionPBX fingerprint on the pages "
                                    "tried; this settles nothing about the "
                                    "SIP side"]}]
    if version is None:
        return [{"cve": CVE, "verdict": "UNKNOWN", "url": base_url,
                 "notes": notes + ["FusionPBX detected but the version is not "
                                    "exposed before login (it lives under "
                                    "Status > System Status); grade it with "
                                    "--local or --version instead of guessing"]}]
    finding = grade_version(version, fax_enabled=fax_enabled)
    finding["url"] = base_url
    finding["notes"] = notes + finding["notes"] + [
        "remote grade only: fax reachability over SIP cannot be confirmed "
        "from the web panel; --local settles code and exposure"]
    return [finding]


# --------------------------------------------------------------------------
# log hunt
# --------------------------------------------------------------------------

def classify_caller_id(value, quoted):
    """STRONG, WEAK or None for one caller_id_name value."""
    if value is None:
        return None
    if quoted:
        # A patched system quotes everything. A breakout remnant inside the
        # quotes is the only suspicious shape left.
        if "';" in value or "'\\''" in value and ";" in value:
            return "WEAK"
        return None
    if any(tok in value for tok in STRONG_META):
        return "STRONG"
    if any(tok in value for tok in WEAK_META):
        return "WEAK"
    return None


def hunt_log_text(text):
    leads = []
    for lineno, line in enumerate(text.splitlines(), 1):
        m = re.search(r"caller_id_name=(\"[^\"]*\"|'[^']*'|[^\s]*)", line)
        if m and "[fax] command:" in line:
            raw = m.group(1)
            quoted = raw[:1] in ("'", '"')
            value = raw[1:-1] if quoted and len(raw) >= 2 else raw
            level = classify_caller_id(value, quoted)
            if level:
                leads.append({"line": lineno, "level": level,
                              "caller_id_name": value, "quoted": quoted,
                              "source": "freeswitch.log [fax] command"})
            continue
        m2 = re.search(r"caller_id_name:\s*(\S.*)$", line)
        if m2:
            value = m2.group(1).strip()
            # consoleLog prints the raw channel value; whitespace-free
            # metachar values are the payload shape.
            if not re.search(r"\s", value):
                level = classify_caller_id(value, quoted=False)
                if level:
                    leads.append({"line": lineno, "level": level,
                                  "caller_id_name": value, "quoted": False,
                                  "source": "freeswitch.log caller_id_name"})
    return leads


def hunt_fax_files_csv(path):
    leads = []
    with open(path, newline="", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader, 2):
            value = (row.get("fax_caller_id_name") or "").strip()
            if not value or re.search(r"\s", value):
                continue
            level = classify_caller_id(value, quoted=False)
            if level:
                leads.append({"line": i, "level": level,
                              "caller_id_name": value, "quoted": False,
                              "source": "v_fax_files export",
                              "fax_date": row.get("fax_date", "")})
    return leads


def grade_logs(log_path=None, fax_files_csv=None):
    leads = []
    if log_path:
        leads += hunt_log_text(Path(log_path).read_text(errors="replace"))
    if fax_files_csv:
        leads += hunt_fax_files_csv(fax_files_csv)
    strong = [l for l in leads if l["level"] == "STRONG"]
    notes = []
    if strong:
        verdict = "VULNERABLE"
        notes.append("%d strong lead(s): unquoted, whitespace-free caller ID "
                     "names carrying shell metacharacters reached the fax "
                     "command line. Treat the PBX as compromised until "
                     "cleared: patch the hook, rotate trunk and extension "
                     "credentials, and review the FreeSWITCH account's files"
                     % len(strong))
    elif leads:
        verdict = "UNKNOWN"
        notes.append("weak lead(s) only: a lone & or $ can be a legitimate "
                     "name (AT&T is the classic false positive). Check each "
                     "value before treating it as an attack")
    else:
        verdict = "PATCHED"
        notes.append("no caller ID leads in the evidence supplied. An attempt "
                     "that failed before os.execute may leave no trace beyond "
                     "the call detail record, so a clean hunt is not proof "
                     "of a clean history")
    return [{"cve": CVE, "verdict": verdict, "notes": notes, "leads": leads}]


# --------------------------------------------------------------------------
# reporting / CLI
# --------------------------------------------------------------------------

TABLE = """CVE-2026-151154  FusionPBX <= 5.6.5  fax caller ID OS command injection
  CVSS 3.1 9.8 / CVSS 4.0 9.3 (VulnCheck, CWE-78), published 2026-12-14
  affected   every release through 5.6.5 (5.6.5, 5.5.7, 5.4.4 and earlier)
  fixed      no release tag; 5.6 branch past 80a8990, 5.5 past 4236f9b,
             master past c6aa5c8 (all 2026-11-01), then restart FreeSWITCH
  exposure   inbound fax destination reachable over SIP, caller ID name
             reaching FreeSWITCH unchanged
  KEV        not listed (catalog 2026.12.11, checked 2026-12-15)
  code check hangup_rx.lua / hangup_tx.lua: shell_quote() = patched,
             quote() + shell_esc() = vulnerable"""


def exit_code(findings):
    verdicts = {f["verdict"] for f in findings}
    if verdicts & {"VULNERABLE", "PARTIAL"}:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


def print_findings(findings):
    for f in findings:
        label = f.get("name") or f.get("url") or f.get("version_input") or "local"
        print("%s  %s  %s" % (f["cve"], f["verdict"], label))
        for n in f.get("notes", []):
            print("  - %s" % n)
        for h in f.get("hook_files", []):
            print("  [%s] %s: %s" % (h["copy"], h["path"], h["status"]))
            for n in h["notes"]:
                print("      %s" % n)
        for lead in f.get("leads", []):
            print("  lead line %s (%s, %s): caller_id_name=%r"
                  % (lead["line"], lead["level"], lead["source"],
                     lead["caller_id_name"]))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--version", help="grade one FusionPBX version, e.g. 5.6.5")
    p.add_argument("--url", help="fingerprint a live FusionPBX web panel")
    p.add_argument("--local", action="store_true",
                   help="grade an install tree on disk")
    p.add_argument("--local-root", default="/var/www/fusionpbx")
    p.add_argument("--scripts-dir", action="append", default=None,
                   help="FreeSWITCH scripts dir holding deployed hook copies "
                        "(repeatable; default: %s)" % ", ".join(DEFAULT_SCRIPTS_DIRS))
    p.add_argument("--dialplan-xml", help="exported dialplan XML to settle fax exposure")
    p.add_argument("--dialplans-csv", help="v_dialplans export (dialplan_xml column)")
    p.add_argument("--logs", help="freeswitch.log to hunt for [fax] command traces")
    p.add_argument("--fax-files-csv", help="v_fax_files export to hunt")
    p.add_argument("--inventory-json", help="fleet file: [{name, version, fax_enabled, branch_updated}]")
    fax = p.add_mutually_exclusive_group()
    fax.add_argument("--fax-enabled", action="store_true", default=None)
    fax.add_argument("--fax-disabled", action="store_true", default=None)
    p.add_argument("--branch-updated", action="store_true",
                   help="assert a branch build updated after the fix commits")
    p.add_argument("--list", action="store_true", help="print the reference table")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    args = p.parse_args(argv)

    if args.list:
        print(TABLE)
        return 0
    fax_enabled = None
    if args.fax_enabled:
        fax_enabled = True
    elif args.fax_disabled:
        fax_enabled = False

    findings = []
    if args.version:
        findings.append(grade_version(args.version, fax_enabled=fax_enabled,
                                      branch_updated=args.branch_updated))
    if args.url:
        findings += grade_remote(args.url, fax_enabled=fax_enabled)
    if args.local:
        findings += grade_local(args.local_root,
                                scripts_dirs=args.scripts_dir or list(DEFAULT_SCRIPTS_DIRS),
                                dialplan_xml=args.dialplan_xml,
                                dialplans_csv=args.dialplans_csv,
                                fax_enabled=fax_enabled)
    if args.logs or args.fax_files_csv:
        findings += grade_logs(args.logs, args.fax_files_csv)
    if args.inventory_json:
        fleet = json.loads(Path(args.inventory_json).read_text())
        for entry in fleet:
            f = grade_version(entry.get("version", ""),
                              fax_enabled=entry.get("fax_enabled"),
                              branch_updated=bool(entry.get("branch_updated")))
            f["name"] = entry.get("name", "unnamed")
            findings.append(f)
    if not findings:
        p.print_help()
        return 2
    if args.json:
        print(json.dumps({"cve": CVE, "findings": findings}, indent=2))
    else:
        print_findings(findings)
    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
