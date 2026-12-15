"""Tests for fusionpbx_scanner. Run: python3 -m pytest tests/ -q
or: python3 -m unittest discover -s tests -v
Mock servers and fixture trees only; no network, no calls, no payloads."""
import csv
import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fusionpbx_scanner as fs

# Minimal excerpts of the real helpers (FusionPBX 5.6.5 vs the 5.6 branch fix).
VULN_LUA = """
\tlocal function quote(s)
\t\tlocal q = IS_WINDOWS and '"' or "'"
\t\tif s:find('%s') or s:find(q, nil, true) then
\t\t\ts = q .. s:gsub(q, q..q) .. q
\t\tend
\t\treturn s
\tend
\tlocal function shell_esc(x)
\t\tif (x == nil) then return '' end
\t\treturn (x:gsub('\\\\', '\\\\\\\\'):gsub('\\'', '\\\\\\''))
\tend
\tcmd = cmd .. "caller_id_name=" .. quote(shell_esc(caller_id_name) or '') .. " ";
\tos.execute(cmd);
"""

FIXED_LUA = """
\tlocal function shell_quote(s)
\t\tif (s == nil) then return (IS_WINDOWS and '""' or "''") end
\t\ts = tostring(s)
\t\ts = s:gsub('\\0', '')
\t\tlocal escaped = s:gsub("'", "'\\\\''")
\t\treturn "'" .. escaped .. "'"
\tend
\tcmd = cmd .. "caller_id_name=" .. shell_quote(caller_id_name) .. " ";
\tos.execute(cmd);
"""

# Real hangup_tx.lua shape at 5.6.5: pre-fix helpers defined, no os.execute.
LEGACY_TX_LUA = """
\tlocal function quote(s)
\t\tlocal q = IS_WINDOWS and '"' or "'"
\t\tif s:find('%s') or s:find(q, nil, true) then
\t\t\ts = q .. s:gsub(q, q..q) .. q
\t\tend
\t\treturn s
\tend
\tlocal function shell_esc(x)
\t\tif (x == nil) then return '' end
\t\treturn x
\tend
\tcaller_id_name = env:getHeader("caller_id_name");
\tfreeswitch.consoleLog("INFO","caller_id_name: " .. caller_id_name .. "\\n");
"""

PARTIAL_LUA = FIXED_LUA + """
\tcmd = cmd .. "caller_id_number=" .. quote(shell_esc(caller_id_number) or '') .. " ";
\tlocal function quote(s) return s end
\tlocal function shell_esc(x) return x end
"""


def make_tree(tmp, rx=VULN_LUA, tx=VULN_LUA, deployed_rx=None):
    root = Path(tmp) / "fusionpbx"
    hook_dir = root / fs.HOOK_REL
    hook_dir.mkdir(parents=True)
    if rx is not None:
        (hook_dir / "hangup_rx.lua").write_text(rx)
    if tx is not None:
        (hook_dir / "hangup_tx.lua").write_text(tx)
    scripts = Path(tmp) / "freeswitch-scripts"
    if deployed_rx is not None:
        d = scripts / "app" / "fax" / "resources" / "scripts"
        d.mkdir(parents=True)
        (d / "hangup_rx.lua").write_text(deployed_rx)
    return str(root), [str(scripts)]


class VersionGrading(unittest.TestCase):
    def test_565_vulnerable(self):
        self.assertEqual(fs.grade_version("5.6.5")["verdict"], "VULNERABLE")

    def test_557_vulnerable(self):
        self.assertEqual(fs.grade_version("5.5.7")["verdict"], "VULNERABLE")

    def test_544_vulnerable_unsupported(self):
        f = fs.grade_version("5.4.4")
        self.assertEqual(f["verdict"], "VULNERABLE")
        self.assertTrue(any("unsupported" in n for n in f["notes"]))

    def test_441_vulnerable(self):
        self.assertEqual(fs.grade_version("4.4.1")["verdict"], "VULNERABLE")

    def test_future_release_patched(self):
        self.assertEqual(fs.grade_version("5.6.6")["verdict"], "PATCHED")
        self.assertEqual(fs.grade_version("5.7.0")["verdict"], "PATCHED")

    def test_branch_updated_patched(self):
        f = fs.grade_version("5.6.5", branch_updated=True)
        self.assertEqual(f["verdict"], "PATCHED")

    def test_fax_disabled_not_exposed(self):
        f = fs.grade_version("5.6.5", fax_enabled=False)
        self.assertEqual(f["verdict"], "NOT-EXPOSED")

    def test_fax_enabled_still_vulnerable(self):
        f = fs.grade_version("5.6.5", fax_enabled=True)
        self.assertEqual(f["verdict"], "VULNERABLE")

    def test_bare_56_unknown(self):
        self.assertEqual(fs.grade_version("5.6")["verdict"], "UNKNOWN")

    def test_garbage_unknown(self):
        self.assertEqual(fs.grade_version("banana")["verdict"], "UNKNOWN")
        self.assertEqual(fs.grade_version("")["verdict"], "UNKNOWN")

    def test_version_with_prefix(self):
        self.assertEqual(fs.grade_version("FusionPBX 5.6.5")["verdict"],
                         "VULNERABLE")


class HookClassification(unittest.TestCase):
    def test_vulnerable(self):
        status, _ = fs.classify_hook(VULN_LUA)
        self.assertEqual(status, "VULNERABLE")

    def test_patched(self):
        status, _ = fs.classify_hook(FIXED_LUA)
        self.assertEqual(status, "PATCHED")

    def test_partial(self):
        status, _ = fs.classify_hook(PARTIAL_LUA)
        self.assertEqual(status, "PARTIAL")

    def test_unknown(self):
        status, _ = fs.classify_hook("-- some other lua\nprint('hi')\n")
        self.assertEqual(status, "UNKNOWN")

    def test_missing(self):
        status, _ = fs.classify_hook(None)
        self.assertEqual(status, "MISSING")

    def test_legacy_tx_no_sink(self):
        status, _ = fs.classify_hook(LEGACY_TX_LUA)
        self.assertEqual(status, "LEGACY")


class LocalGrading(unittest.TestCase):
    def test_vuln_code_fax_confirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp)
            xml = Path(tmp) / "dialplan.xml"
            xml.write_text('<action application="set" '
                           'data="api_hangup_hook=lua app/fax/resources/'
                           'scripts/hangup_rx.lua"/>')
            f = fs.grade_local(root, scripts, dialplan_xml=str(xml))[0]
            self.assertEqual(f["verdict"], "VULNERABLE")
            self.assertTrue(any("dialplan installs" in n for n in f["notes"]))

    def test_vuln_code_exposure_unconfirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp)
            f = fs.grade_local(root, scripts)[0]
            self.assertEqual(f["verdict"], "VULNERABLE")
            self.assertTrue(any("unconfirmed" in n for n in f["notes"]))

    def test_vuln_code_no_fax_dialplan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp)
            xml = Path(tmp) / "dialplan.xml"
            xml.write_text('<action application="bridge" data="user/1000"/>')
            f = fs.grade_local(root, scripts, dialplan_xml=str(xml))[0]
            self.assertEqual(f["verdict"], "NOT-EXPOSED")

    def test_patched_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp, rx=FIXED_LUA, tx=FIXED_LUA)
            f = fs.grade_local(root, scripts)[0]
            self.assertEqual(f["verdict"], "PATCHED")

    def test_deployed_copy_trap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp, rx=FIXED_LUA, tx=FIXED_LUA,
                                      deployed_rx=VULN_LUA)
            f = fs.grade_local(root, scripts)[0]
            self.assertIn(f["verdict"], ("VULNERABLE", "PARTIAL"))
            self.assertTrue(any("deployed copy is what runs" in n
                                for n in f["notes"]))

    def test_rx_patched_tx_legacy_still_patched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp, rx=FIXED_LUA, tx=LEGACY_TX_LUA)
            f = fs.grade_local(root, scripts)[0]
            self.assertEqual(f["verdict"], "PATCHED")
            self.assertTrue(any("dead code" in n for n in f["notes"]))

    def test_rx_patched_tx_vulnerable_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp, rx=FIXED_LUA, tx=VULN_LUA)
            f = fs.grade_local(root, scripts)[0]
            self.assertIn(f["verdict"], ("VULNERABLE", "PARTIAL"))

    def test_missing_tree_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = fs.grade_local(str(Path(tmp) / "nope"), [])[0]
            self.assertEqual(f["verdict"], "UNKNOWN")

    def test_fax_disabled_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scripts = make_tree(tmp)
            f = fs.grade_local(root, scripts, fax_enabled=False)[0]
            self.assertEqual(f["verdict"], "NOT-EXPOSED")


class CallerIdClassification(unittest.TestCase):
    def test_strong_semicolon(self):
        self.assertEqual(fs.classify_caller_id("foo;id;bar", False), "STRONG")

    def test_strong_subshell(self):
        self.assertEqual(fs.classify_caller_id("x$(id)y", False), "STRONG")

    def test_strong_pipe(self):
        self.assertEqual(fs.classify_caller_id("a|nc", False), "STRONG")

    def test_weak_ampersand_company(self):
        self.assertEqual(fs.classify_caller_id("AT&T", False), "WEAK")

    def test_benign_name(self):
        self.assertIsNone(fs.classify_caller_id("AcmeCorp", False))

    def test_quoted_benign(self):
        self.assertIsNone(fs.classify_caller_id("foo;id;bar", True))


class LogHunt(unittest.TestCase):
    LOG = "\n".join([
        "2026-12-14 10:00:00 [INFO] [fax] command: php fax_to_email.php "
        "caller_id_name=foo;id;bar fax_uuid=1",
        "2026-12-14 10:01:00 [INFO] [fax] command: php fax_to_email.php "
        "caller_id_name='Smith & Sons' fax_uuid=2",
        "2026-12-14 10:02:00 [INFO] [fax] command: php fax_to_email.php "
        "caller_id_name=AT&T fax_uuid=3",
        "2026-12-14 10:03:00 [INFO] caller_id_name: x$(id)y",
        "2026-12-14 10:04:00 [INFO] caller_id_name: Normal Caller",
    ])

    def test_leads(self):
        leads = fs.hunt_log_text(self.LOG)
        levels = {(l["line"], l["level"]) for l in leads}
        self.assertIn((1, "STRONG"), levels)
        self.assertIn((3, "WEAK"), levels)
        self.assertIn((4, "STRONG"), levels)
        self.assertEqual(len(leads), 3)

    def test_grade_logs_strong(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "freeswitch.log"
            p.write_text(self.LOG)
            f = fs.grade_logs(str(p))[0]
            self.assertEqual(f["verdict"], "VULNERABLE")

    def test_grade_logs_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "freeswitch.log"
            p.write_text("2026-12-14 [INFO] [fax] command: php "
                         "fax_to_email.php caller_id_name='Acme' fax_uuid=9\n")
            f = fs.grade_logs(str(p))[0]
            self.assertEqual(f["verdict"], "PATCHED")
            self.assertEqual(f["leads"], [])

    def test_fax_files_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fax.csv"
            with open(p, "w", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["fax_date", "fax_caller_id_name"])
                w.writerow(["2026-12-14", "a;id;b"])
                w.writerow(["2026-12-14", "Smith & Sons"])
                w.writerow(["2026-12-14", "AT&T"])
            leads = fs.hunt_fax_files_csv(str(p))
            self.assertEqual([(l["level"]) for l in leads], ["STRONG", "WEAK"])


class MockHandler(http.server.BaseHTTPRequestHandler):
    pages = {}

    def do_GET(self):
        body = self.pages.get(self.path, "")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


def serve(pages):
    MockHandler.pages = pages
    srv = http.server.HTTPServer(("127.0.0.1", 0), MockHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


LOGIN = ("<html><head><title>FusionPBX</title>"
         "<link href='/themes/default/css.css?v=%s'></head>"
         "<body><form><input name='username'><input name='password'>"
         "</form></body></html>")


class RemoteGrading(unittest.TestCase):
    def test_version_exposed_vulnerable(self):
        srv, url = serve({"/": LOGIN % "5.6.5", "/login.php": LOGIN % "5.6.5"})
        try:
            f = fs.grade_remote(url)[0]
            self.assertEqual(f["verdict"], "VULNERABLE")
        finally:
            srv.shutdown()

    def test_version_exposed_patched(self):
        srv, url = serve({"/": LOGIN % "5.6.6"})
        try:
            f = fs.grade_remote(url)[0]
            self.assertEqual(f["verdict"], "PATCHED")
        finally:
            srv.shutdown()

    def test_no_version_unknown(self):
        page = LOGIN % "20261214"
        srv, url = serve({"/": page, "/login.php": page,
                          "/core/login/login.php": page})
        try:
            f = fs.grade_remote(url)[0]
            self.assertEqual(f["verdict"], "UNKNOWN")
            self.assertTrue(any("not exposed" in n for n in f["notes"]))
        finally:
            srv.shutdown()

    def test_not_fusionpbx(self):
        srv, url = serve({"/": "<html><title>Other</title>hello</html>"})
        try:
            f = fs.grade_remote(url)[0]
            self.assertEqual(f["verdict"], "UNKNOWN")
            self.assertTrue(any("no FusionPBX fingerprint" in n
                                for n in f["notes"]))
        finally:
            srv.shutdown()

    def test_fingerprint_version_regex(self):
        is_f, ver, _ = fs.fingerprint("<title>FusionPBX</title> Version 5.5.7")
        self.assertTrue(is_f)
        self.assertEqual(ver, "5.5.7")


class Cli(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(fs.exit_code([{"verdict": "VULNERABLE"}]), 1)
        self.assertEqual(fs.exit_code([{"verdict": "PARTIAL"}]), 1)
        self.assertEqual(fs.exit_code([{"verdict": "UNKNOWN"}]), 2)
        self.assertEqual(fs.exit_code([{"verdict": "PATCHED"}]), 0)
        self.assertEqual(fs.exit_code([{"verdict": "NOT-EXPOSED"}]), 0)

    def test_main_version_json(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = fs.main(["--version", "5.6.5", "--json"])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["findings"][0]["verdict"], "VULNERABLE")

    def test_main_list(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = fs.main(["--list"])
        self.assertEqual(code, 0)
        self.assertIn("CVE-2026-151154", buf.getvalue())

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fleet.json"
            p.write_text(json.dumps([
                {"name": "pbx-a", "version": "5.6.5", "fax_enabled": True},
                {"name": "pbx-b", "version": "5.6.5", "branch_updated": True},
                {"name": "pbx-c", "version": "5.4.4", "fax_enabled": False},
            ]))
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = fs.main(["--inventory-json", str(p), "--json"])
            self.assertEqual(code, 1)
            verdicts = {f["name"]: f["verdict"]
                        for f in json.loads(buf.getvalue())["findings"]}
            self.assertEqual(verdicts, {"pbx-a": "VULNERABLE",
                                        "pbx-b": "PATCHED",
                                        "pbx-c": "NOT-EXPOSED"})


if __name__ == "__main__":
    unittest.main()
