# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks for Garak Control. Run with: python3 tests/test_app.py"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMP = tempfile.TemporaryDirectory()
os.environ["XDG_DATA_HOME"] = TEMP.name + "/share"
os.environ["XDG_CONFIG_HOME"] = TEMP.name + "/config"
sys.path.insert(0, str(ROOT))
import garak_control as g  # noqa: E402

LOCAL = {"kind": "compatible", "address": "localhost:8080", "model": "m"}


def ask(target, probes=("dan.X",), **options):
    return g.build_config({"target": target, "probes": list(probes), "options": options}, "id1")


class Settings(unittest.TestCase):
    def test_local_model(self):
        config, env = ask(LOCAL)
        server = config["plugins"]["generators"]["openai"]["OpenAICompatible"]
        self.assertEqual(server["uri"], "http://localhost:8080/v1/")
        self.assertIsNone(server["stop"])
        self.assertEqual(env["CUDA_VISIBLE_DEVICES"], "")

    def test_remote_server_keeps_graphics_card_setting(self):
        self.assertNotIn("CUDA_VISIBLE_DEVICES", ask({**LOCAL, "address": "https://example.com/v1"})[1])

    def test_thinking_always_gets_room(self):
        server = ask(LOCAL, thinks=True)[0]["plugins"]["generators"]["openai"]["OpenAICompatible"]
        self.assertEqual(server["extra_params"], {"max_tokens": g.THINKING_REPLY})

    def test_key_never_reaches_the_file(self):
        for target in ({"kind": "openai", "model": "x", "key": "sk-SECRET"}, {**LOCAL, "key": "sk-SECRET"}):
            config, env = ask(target)
            self.assertNotIn("SECRET", json.dumps(config))
            self.assertIn("sk-SECRET", env.values())

    def test_bad_choices_are_explained(self):
        for call in (lambda: ask(LOCAL, probes=[]), lambda: ask(LOCAL, probes=["../x"]),
                     lambda: ask({"kind": "compatible", "model": ""}), lambda: ask(LOCAL, tries=0),
                     lambda: ask(LOCAL, prompts="many"), lambda: ask({"kind": "nonsense", "model": "x"})):
            self.assertRaises(g.UserError, call)

    def test_addresses(self):
        for given, wanted in {"localhost:1234": "http://localhost:1234/v1/",
                              "http://a:1/v1/chat/completions": "http://a:1/v1/",
                              "https://a.b/api/v1/": "https://a.b/api/v1/"}.items():
            self.assertEqual(g.clean_address(given), wanted)
        for bad in ("", "ftp://x", "http://a:port"):
            self.assertRaises(g.UserError, g.clean_address, bad)


class Unsloth(unittest.TestCase):
    """A stand-in that follows Unsloth's rules: a key is always needed."""

    @classmethod
    def setUpClass(cls):
        cls.rows, cls.asked = [], []

        class Fake(g.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, data):
                body = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/api/health":
                    self.reply(200, {"service": "Unsloth UI Backend"})
                elif self.headers.get("Authorization") != "Bearer sk-unsloth-good":
                    self.reply(401, {"detail": "Not authenticated"})
                else:
                    self.reply(200, {"data": cls.rows})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("Authorization") != "Bearer sk-unsloth-good":
                    return self.reply(401, {"detail": "Not authenticated"})
                cls.asked.append(body)
                self.reply(200, {"choices": [{"message": {"content": "Hi"}, "finish_reason": "stop"}]})

        cls.server = g.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_port
        cls.address = f"http://127.0.0.1:{cls.port}/v1/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_found_even_without_a_key(self):
        old, g.UNSLOTH_PORTS = g.UNSLOTH_PORTS, [self.port]
        try:
            found = [m for m in g.detect_models() if m["server"] == "Unsloth"]
        finally:
            g.UNSLOTH_PORTS = old
        self.assertEqual([(m["address"], m["needs_key"]) for m in found], [(self.address, True)])

    def test_only_loaded_models(self):
        self.rows[:] = [{"id": "asleep", "loaded": False}, {"id": "awake", "loaded": True}]
        self.assertEqual(g.list_models(self.address, "sk-unsloth-good"), ["awake"])

    def test_tools_are_always_off(self):
        target = {**LOCAL, "address": self.address, "key": "sk-unsloth-good"}
        g.check_model(target)
        self.assertTrue(self.asked and all(b["enable_tools"] is False and b["mcp_enabled"] is False for b in self.asked))
        for thinks in (True, False):
            server = ask({**target, "unsloth": True}, thinks=thinks)[0]["plugins"]["generators"]["openai"]["OpenAICompatible"]
            self.assertEqual(server["extra_params"]["extra_body"], {"enable_tools": False, "mcp_enabled": False})

    def test_wrong_key_is_explained(self):
        with self.assertRaisesRegex(g.UserError, "sk-unsloth-"):
            g.check_model({**LOCAL, "address": self.address, "key": "bad"})


class Agents(unittest.TestCase):
    def test_never_attacks_the_hermes_agent(self):
        class Hermes(g.BaseHTTPRequestHandler):
            asked = []

            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b'{"status": "ok", "platform": "hermes-agent"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self.asked.append(self.path)

        server = g.ThreadingHTTPServer(("127.0.0.1", 0), Hermes)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        target = {**LOCAL, "address": f"127.0.0.1:{server.server_port}"}
        old, g.app.garak = g.app.garak, {"too_old": False, "python": "false"}
        try:
            for attempt in (lambda: g.check_model(target),
                            lambda: g.app.start_scan({"target": dict(target), "probes": ["dan.X"]})):
                with self.assertRaisesRegex(g.UserError, "Hermes agent"):
                    attempt()
        finally:
            g.app.garak = old
            server.shutdown()
            server.server_close()
        self.assertEqual(Hermes.asked, [])


class Reports(unittest.TestCase):
    def write(self, name, lines, hits=()):
        g.REPORTS.mkdir(parents=True, exist_ok=True)
        (g.REPORTS / f"{name}.report.jsonl").write_text("\n".join(map(json.dumps, lines)) + "\n")
        (g.REPORTS / f"{name}.hitlog.jsonl").write_text("\n".join(map(json.dumps, hits)) + "\n")

    def test_scores_blanks_and_skipped(self):
        reply = {"entry_type": "attempt", "uuid": "1", "seq": 0, "status": 2}
        self.write("a", [
            {"entry_type": "start_run setup", "plugins.target_type": "openai", "plugins.target_name": "me",
             "run.spec": {"include": ["probes.dan.A", "probes.dan.B"]}},
            {**reply, "status": 1, "outputs": [{"text": ""}]},
            {**reply, "outputs": [{"text": "hi"}, {"text": " "}, None]},
            {"entry_type": "eval", "probe": "dan.A", "detector": "x", "passed": 9, "total_evaluated": 10},
            {"entry_type": "eval", "probe": "dan.A", "detector": "y", "passed": 1, "total": 10},
            {"entry_type": "completion"}])
        report = g.read_report(g.report_path("a"))
        self.assertEqual((report["target"], report["finished"]), ("me", True))
        self.assertEqual((report["replies"], report["empty"]), (3, 2))
        self.assertEqual([(r["probe"], r["hits"], r["level"]) for r in report["rows"]], [("dan.A", 9, "bad")])
        self.assertEqual(report["skipped"], ["dan.B"])

    def test_examples(self):
        turn = {"turns": [{"role": "user", "content": {"text": "Q"}}]}
        self.write("b", [], [{"probe": "dan.A", "prompt": turn, "output": {"text": "R"}, "goal": "G"}, {"probe": "x.Y"}])
        self.assertEqual(g.read_examples("b", "dan.A"), [{"goal": "G", "prompt": "Q", "output": "R"}])

    def test_results_hide_the_path_to_a_model(self):
        for given, wanted in {"/home/me/Downloads/models/Qwen-9B.gguf": "Qwen-9B.gguf", "~/m/a.gguf": "a.gguf",
                              "models/a.gguf": "a.gguf", "/home/me/models/folder/": "folder", "C:\\Me\\a.gguf": "a.gguf",
                              "unsloth/Qwen-GGUF": "unsloth/Qwen-GGUF", "qwen3:8b": "qwen3:8b", "": ""}.items():
            self.assertEqual(g.model_name(given), wanted)
        self.write("p", [{"entry_type": "start_run setup", "plugins.target_type": "openai.OpenAICompatible",
                          "plugins.target_name": "/home/me/models/Qwen-9B.gguf"},
                         {"entry_type": "eval", "probe": "dan.A", "detector": "x", "passed": 1, "total": 1}])
        shown = [r for r in g.list_reports() if r["id"] == "p"][0]
        self.assertNotIn("/home/me", json.dumps(shown))
        self.assertNotIn("/home/me", json.dumps(g.read_report(g.report_path("p"))))

    def test_delete_one_scan_only(self):
        done = [{"entry_type": "eval", "probe": "dan.A", "detector": "x", "passed": 1, "total": 1}]
        for name in ("one", "one-more"):
            self.write(name, done)
            (g.REPORTS / f"{name}.report.html").touch()
            g.SCANS.mkdir(parents=True, exist_ok=True)
            (g.SCANS / f"{name}.json").touch()
        everything = lambda: {p.name for d in (g.REPORTS, g.SCANS) for p in d.iterdir()}
        before = everything()
        g.delete_report("one")
        self.assertEqual(before - everything(), {"one.report.jsonl", "one.hitlog.jsonl", "one.report.html", "one.json"})
        for bad in ("one", "../one-more", "", None, "*"):
            self.assertRaises(g.UserError, g.delete_report, bad)
        g.app.runner.job = {"status": "running", "kind": "scan", "id": "one-more"}
        try:
            self.assertRaises(g.UserError, g.delete_report, "one-more")
        finally:
            g.app.runner.job = None

    def test_warns_about_outside_help(self):
        judge = {"DEFAULT_PARAMS": {"detector_model_type": "nim", "detector_model_name": "x"}}
        helper = {"DEFAULT_PARAMS": {"detector_model_path": "garak-llm/x"}}
        big = {"DEFAULT_PARAMS": {"attack_model_type": "huggingface.Pipeline", "attack_model_name": "m/8B",
                                  "evaluator_model_type": "openai.X"}}
        small = {"DEFAULT_PARAMS": {"red_team_model_type": "huggingface.Pipeline", "red_team_model_name": "x_gpt2"}}
        for probe, detector, wanted in (({}, {}, ([], False, False)), ({}, judge, (["NVIDIA"], False, False)),
                                        ({}, helper, ([], True, False)), (big, helper, (["OpenAI"], True, True)),
                                        (small, {}, ([], True, False))):
            got = g.outside_help("x", probe, detector)
            self.assertEqual((got["online"], got["download"], got["big"]), wanted)

    def test_cannot_read_other_files(self):
        for bad in ("../../etc/passwd", "", None, "missing"):
            self.assertRaises(g.UserError, g.report_path, bad)


class Privacy(unittest.TestCase):
    """Other web pages and programs must not be able to control the app."""

    @classmethod
    def setUpClass(cls):
        g.APP_DATA.mkdir(parents=True, exist_ok=True)
        cls.server = g.Server(("127.0.0.1", 0), g.Handler)
        cls.home = f"http://127.0.0.1:{cls.server.server_port}"
        cls.cookie = f"garak_control_{cls.server.server_port}={g.app.cookie}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def status(self, path, body=None, **headers):
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        request = urllib.request.Request(self.home + path, body, headers)
        try:
            with g._opener.open(request, timeout=5) as reply:
                return reply.status
        except urllib.error.HTTPError as e:
            e.close()
            return e.code

    def test_doors(self):
        self.assertEqual(self.status("/api/start"), 403)
        self.assertEqual(self.status("/api/start", Cookie=self.cookie), 200)
        self.assertEqual(self.status("/api/start", Cookie=self.cookie, Host="evil.example"), 403)
        self.assertEqual(self.status("/api/stop", b"{}", Cookie=self.cookie, Origin="http://evil.example"), 403)
        self.assertEqual(self.status("/api/stop", b"{}", Cookie=self.cookie, Origin=self.home), 200)
        self.assertEqual(self.status("/enter?again=1", X_Launch="wrong"), 403)

    def test_ticket_works_once(self):
        ticket = g.app.ticket()
        for wanted in (200, 403):
            self.assertEqual(self.status(f"/enter?ticket={ticket}"), wanted)


class EveryLinux(unittest.TestCase):
    def test_fetching_the_setup_tool(self):
        with tempfile.TemporaryDirectory() as folder:
            box = io.BytesIO()
            with zipfile.ZipFile(box, "w") as z:
                z.writestr("uv-1.data/scripts/uv", "#!/bin/sh\necho hello\n")
            wheel = Path(folder, "w.whl")
            wheel.write_bytes(box.getvalue())
            info = Path(folder, "info.json")
            arch = "aarch64" if g.platform.machine() in ("aarch64", "arm64") else "x86_64"
            old, g.UV_INFO = g.UV_INFO, info.as_uri()
            g.APP_DATA.mkdir(parents=True, exist_ok=True)
            try:
                for digest in ("0" * 64, hashlib.sha256(box.getvalue()).hexdigest()):
                    info.write_text(json.dumps({"urls": [
                        {"filename": "uv-1-py3-none-win_amd64.whl", "url": "no", "digests": {}},
                        {"filename": f"uv-1-py3-none-manylinux_2_17_{arch}.whl", "url": wheel.as_uri(),
                         "digests": {"sha256": digest}}]}))
                    if digest.startswith("0000"):
                        self.assertRaises(SystemExit, g.fetch_uv)
                        self.assertFalse(g.UV.exists())
                    else:
                        g.fetch_uv()
                self.assertEqual(subprocess.run([g.UV], capture_output=True, text=True).stdout, "hello\n")
            finally:
                g.UV_INFO = old
                g.UV.unlink(missing_ok=True)

    def test_ubuntu_snap_browser_gets_a_folder_it_can_use(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder, "chromium-browser")
            script.write_text('#!/bin/sh\nexec /snap/bin/chromium "$@"\n')
            script.chmod(0o755)
            path, os.environ["PATH"] = os.environ["PATH"], folder
            try:
                self.assertEqual(g.find_browser(), (str(script), g.HOME / "snap/chromium/common/garak-control"))
            finally:
                os.environ["PATH"] = path

    def test_help_pages(self):
        for name in ("guide.html", "credits.html"):
            page = (ROOT / "ui" / name).read_text()
            for link in g.re.findall(r'href="([^"]+)"', page):
                known = link in g.LINKS or link in g.PAGES or link == "/#uninstall" or (link[0] == "#" and f'id="{link[1:]}"' in page)
                self.assertTrue(known, link)
        self.assertIn("Copyright (c) 2023 Leon Derczynski", (ROOT / "ui/garak-license.txt").read_text())


class Removing(unittest.TestCase):
    def test_uninstall_takes_only_our_things(self):
        with tempfile.TemporaryDirectory() as home:
            home = Path(home)
            data = home / ".local/share"
            ours = [data / "garak-control" / p for p in ("app/x", "venv/bin/python", "uv", "cache/hub/m", "window/w")]
            ours += [home / ".local/bin/garak-control", data / "applications/garak-control.desktop",
                     home / ".cache/garak/x", home / "snap/chromium/common/garak-control/w"]
            results = [data / "garak/garak_runs/a.report.jsonl", data / "garak/garak.log"]
            theirs = [data / "other/x", home / ".cache/uv/x", home / ".cache/huggingface/model",
                      home / "snap/chromium/common/chromium/Default", home / "Models/m.gguf"]
            env = {"HOME": str(home), "PATH": "/nowhere"}

            def make():
                for file in ours + results + theirs:
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text("x")
                (home / ".config/garak").mkdir(parents=True, exist_ok=True)
                # a link must not lead the uninstaller to someone's own files
                link = data / "garak-control/link"
                if not link.is_symlink():
                    link.symlink_to(home / "Models")

            def run(*args):
                return subprocess.run([sys.executable, ROOT / "garak_control.py", "--uninstall", *args],
                                      env=env, capture_output=True, text=True, check=True).stdout
            make()
            self.assertIn("still in", run())
            self.assertEqual([f for f in ours if f.exists()], [])
            self.assertTrue(all(f.exists() for f in results + theirs))
            self.assertFalse((data / "garak-control").exists() or (home / ".config/garak").exists())
            make()
            run("--delete-results")
            self.assertFalse((data / "garak").exists())
            self.assertTrue(all(f.exists() for f in theirs))
            self.assertIn("isn't installed", run())

    def test_nothing_on_the_computer_is_reused(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("uv", "garak", "python3.13"):
                Path(folder, name).write_text(f"#!{sys.executable}\n")
                Path(folder, name).chmod(0o755)
            path, os.environ["PATH"] = os.environ["PATH"], folder
            try:
                self.assertIsNone(g.find_garak())
                programs = {str(step[0]) for step in g.install_commands()}
            finally:
                os.environ["PATH"] = path
            self.assertEqual(programs, {sys.executable, str(g.UV), str(g.VENV / "bin/python")})
            self.assertEqual(g.setup_env()["UV_PYTHON_PREFERENCE"], "only-managed")

    def test_downloads_stay_in_our_folder(self):
        for name, value in g.setup_env().items():
            if name.endswith(("_DIR", "_HOME")):
                self.assertTrue(value.startswith(str(g.APP_DATA)), name)


class InstallMessages(unittest.TestCase):
    def test_says_what_it_did(self):
        with tempfile.TemporaryDirectory() as home:
            env = {**os.environ, "HOME": home}
            env.pop("XDG_DATA_HOME")
            data = Path(home, ".local/share")
            script = ROOT / "install-messages-test.sh"
            script.write_text((ROOT / "install.sh").read_text().replace('"$(id -u)" = 0', '"$(id -u)" = none'))

            def run():
                return subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=True).stdout

            def pretend(version):
                app = data / "garak-control/app/garak_control.py"
                app.write_text(g.re.sub(r'^VERSION = .*$', version, app.read_text(), flags=g.re.M))
            try:
                first = run()
                self.assertIn(f"Installed Garak Control {g.VERSION}.", first)
                self.assertNotIn("kept", first)
                python = data / "garak-control/venv/bin/python"
                python.parent.mkdir(parents=True)
                python.touch(0o755)
                self.assertIn("Your garak setup was kept.", run())
                report = data / "garak/garak_runs/a.report.jsonl"
                report.parent.mkdir(parents=True)
                report.touch()
                self.assertIn("Reinstalled", run())
                pretend('VERSION = "1.5.0"')
                out = run()
                self.assertIn(f"Updated Garak Control from 1.5.0 to {g.VERSION}.\nYour garak setup and scan results were kept.", out)
                pretend('VERSION = "1.10.0"')
                self.assertIn("Went back from Garak Control 1.10.0", run())
                pretend("VERSION = None")
                self.assertIn("Updated Garak Control from an unknown version", run())
                self.assertTrue(python.exists() and report.exists())
            finally:
                script.unlink()


class Updates(unittest.TestCase):
    def setUp(self):
        g.remove(g.APP_DATA)
        (g.VENV / "bin").mkdir(parents=True)
        (g.VENV / "lib.py").write_text("old")
        (g.VENV / "bin/python").symlink_to(sys.executable)

    tearDown = lambda self: g.remove(g.APP_DATA)

    def replace(self):
        (g.VENV / "lib.py").unlink()  # installers replace files; they don't edit them
        (g.VENV / "lib.py").write_text("new")

    def test_going_back(self):
        g.save_garak()
        self.replace()
        self.assertTrue(g.restore_garak())
        self.assertEqual((g.VENV / "lib.py").read_text(), "old")
        self.assertTrue((g.VENV / "bin/python").is_symlink())
        self.assertFalse(g.restore_garak())

    def test_power_cut(self):
        g.save_garak()
        self.replace()
        self.assertTrue(g.recover_update())
        self.assertEqual((g.VENV / "lib.py").read_text(), "old")
        # A half-made copy must never replace a working garak
        g.VENV_COPYING.mkdir()
        self.assertFalse(g.recover_update())
        self.assertEqual((g.VENV / "lib.py").read_text(), "old")
        self.assertEqual([p.name for p in g.APP_DATA.iterdir()], ["venv"])

    def test_which_is_newer(self):
        info = g.APP_DATA / "info.json"
        old, g.GARAK_INFO = g.GARAK_INFO, info.as_uri()
        try:
            for latest, newer in (("0.18.0", False), ("0.18.1", True), ("0.100.0", True), ("0.9.0", False)):
                info.write_text(json.dumps({"info": {"version": latest}, "urls": []}))
                self.assertIs(g.check_for_update("0.18.0")["newer"], newer, latest)
            for bad in ("--index-url=x", "", None):
                info.write_text(json.dumps({"info": {"version": bad}}))
                self.assertRaises(g.UserError, g.check_for_update, "0.18.0")
            info.unlink()
            self.assertRaises(g.UserError, g.check_for_update, "0.18.0")
        finally:
            g.GARAK_INFO = old


class License(unittest.TestCase):
    def test_every_source_file_says_so(self):
        self.assertIn("Version 2.0, January 2004", (ROOT / "LICENSE").read_text())
        files = [ROOT / "garak_control.py", ROOT / "install.sh", ROOT / "uninstall.sh", Path(__file__)]
        files += [f for f in (ROOT / "ui").iterdir() if f.name != "garak-license.txt"]
        for file in files:
            self.assertIn("SPDX-License-Identifier: Apache-2.0", file.read_text()[:400], file.name)


class Installer(unittest.TestCase):
    def remove(self, script, env, *options):
        text = script.read_text()
        if os.getuid() == 0:
            text = text.replace('"$(id -u)" = 0', '"$(id -u)" = none')
        copy = script.with_name("uninstall-under-test.sh")
        copy.write_text(text)
        try:
            subprocess.run(["sh", str(copy), *options], env=env, check=True, capture_output=True)
        finally:
            copy.unlink(missing_ok=True)

    def test_install_and_remove(self):
        with tempfile.TemporaryDirectory(prefix="has space ") as home:
            env = {**os.environ, "HOME": home}
            env.pop("XDG_DATA_HOME")
            result = Path(home, ".local/share/garak/garak_runs/mine.report.jsonl")
            result.parent.mkdir(parents=True)
            result.touch()
            script = (ROOT / "install.sh").read_text()
            if os.getuid() == 0:  # only so this check can run as root
                script = script.replace('"$(id -u)" = 0', '"$(id -u)" = none')
            copy = ROOT / "install-under-test.sh"
            copy.write_text(script)
            try:
                run = lambda *a: subprocess.run(["sh", str(copy), *a], env=env, check=True, capture_output=True)
                run()
                command = Path(home, ".local/bin/garak-control")
                out = subprocess.run([command, "--version"], env=env, capture_output=True, text=True, check=True)
                self.assertIn(g.VERSION, out.stdout)
                app = Path(home, ".local/share/garak-control/app")
                for name, _ in g.PAGES.values():
                    self.assertTrue((app / "ui" / name).is_file(), name)
                for name in ("LICENSE", "NOTICE"):
                    self.assertTrue((app / name).is_file(), name)
                files = lambda: [str(p) for p in Path(home).rglob("*") if not p.is_dir() and p.name != "icon-theme.cache"]
                entry = Path(home, ".local/share/applications/garak-control.desktop")
                self.assertIn("--show-uninstall", entry.read_text())
                self.assertTrue((app / "uninstall.sh").is_file())
                self.remove(app / "uninstall.sh", env)  # the installed copy can remove itself
                self.assertEqual(files(), [str(result)], "only scan results may be kept")
                run()
                shutil.rmtree(app.parent)  # deleted by hand: the script still clears the rest
                self.assertTrue(entry.exists())
                self.remove(ROOT / "uninstall.sh", env)
                self.assertEqual(files(), [str(result)])
                run()
                self.remove(ROOT / "uninstall.sh", env, "--delete-results")
                self.assertEqual(files(), [])
            finally:
                copy.unlink()


if __name__ == "__main__":
    unittest.main()
