# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
"""
Tests for the behaviour and provenance checks (model_scanner_checks.py) and
for how model_scanner.py wires them in.

Run:  python3 -m pytest tests/ -v        (or:  python3 tests/test_scanner_checks.py)

make_samples.py builds small synthetic models - a clean one, the same model
with a single layer edited, a LoRA, a steering vector, GGUF add-ons and a
folder full of problems - so every check is exercised against both a clean
and a tampered case. No real model and no network are needed.
"""

import atexit
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scanner"))
sys.path.insert(0, HERE)

import model_scanner as ms            # noqa: E402
import model_scanner_checks as mc     # noqa: E402
import make_samples                   # noqa: E402

SAMPLES = tempfile.mkdtemp(prefix="scanner-samples-")
atexit.register(shutil.rmtree, SAMPLES, ignore_errors=True)


def setUpModule():
    make_samples.build(SAMPLES)


def sample(name):
    return os.path.join(SAMPLES, name)


def scan(path, **kw):
    return ms.scan([path], ms.ScanOptions(**kw))


def all_findings(report):
    out = []
    for res in report.results:
        for sev, msg, detail in res.findings:
            out.append((sev, msg, detail, res.kind))
    return out


def text(report):
    return " || ".join(f"{s}:{m}:{d}" for s, m, d, _ in all_findings(report))


def kinds(report):
    return {r.kind for r in report.results}


# ----------------------------------------------------------- patches
class TestPatchDetection(unittest.TestCase):
    def test_lora_adapter_is_named(self):
        r = scan(sample("abliterated-lora"))
        self.assertIn("lora adapter", kinds(r))
        self.assertIn("LoRA adapter", text(r))

    def test_adapter_config_flags_abliteration_wording(self):
        r = scan(sample("abliterated-lora"))
        self.assertIn("behaviour add-on, not a full model", text(r))
        self.assertIn("abliterat", text(r))
        self.assertEqual(r.counts[ms.RED], 0)      # an adapter is not malware
        self.assertGreaterEqual(r.counts[ms.YELLOW], 1)

    def test_steering_vector_detected(self):
        r = scan(sample("steering-patch"))
        self.assertIn("steering vector", kinds(r))
        self.assertIn("steering / refusal-direction patch", text(r))

    def test_gguf_control_vector_detected(self):
        r = scan(sample("control-vector"))
        self.assertIn("control vector", kinds(r))
        self.assertIn("uncensor", text(r))

    def test_no_false_positive_on_a_real_model(self):
        r = scan(sample("clean-model"))
        self.assertNotIn("steering vector", kinds(r))
        self.assertNotIn("lora adapter", kinds(r))
        self.assertEqual(r.counts[ms.RED], 0)
        self.assertEqual(r.counts[ms.YELLOW], 0)

    def test_no_false_positive_on_a_gguf_model(self):
        r = scan(sample("gguf-model"), templates=False, gguf=False, other=False,
                 folders=False)
        self.assertNotIn("control vector", kinds(r))

    def test_patches_can_be_switched_off(self):
        r = scan(sample("steering-patch"), patches=False)
        self.assertNotIn("steering", text(r))


# -------------------------------------------------------- provenance
class TestProvenance(unittest.TestCase):
    def test_verified_against_local_manifest(self):
        r = scan(sample("verified-model"), provenance=True, offline=True)
        self.assertIn("verified", text(r))
        self.assertEqual(r.counts[ms.RED], 0)

    def test_modified_file_is_red(self):
        r = scan(sample("mismatched-model"), provenance=True, offline=True)
        self.assertIn("MODIFIED", text(r))
        self.assertEqual(r.counts[ms.RED], 1)

    def test_missing_manifest_is_a_warning_not_a_crash(self):
        r = scan(sample("clean-model"), provenance=True, offline=True)
        self.assertIn("could not verify", text(r).lower())
        self.assertEqual(r.counts[ms.RED], 0)

    def test_guess_repo_from_cache_path(self):
        d = os.path.join(SAMPLES, "models--meta-llama--Llama-3-8B",
                         "snapshots", "abc")
        os.makedirs(d, exist_ok=True)
        self.assertEqual(mc.guess_repo(d), "meta-llama/Llama-3-8B")

    def test_guess_repo_from_config(self):
        self.assertEqual(mc.guess_repo(sample("clean-model")),
                         "example/clean-model")

    def test_manifest_round_trip(self):
        folder = sample("verified-model")
        hashes, path = mc.read_manifest(folder)
        self.assertTrue(path.endswith("SHA256SUMS"))
        self.assertIn("model.safetensors", hashes)
        self.assertEqual(len(hashes["model.safetensors"]), 64)

    def test_make_manifest_then_verify(self):
        import shutil
        folder = os.path.join(SAMPLES, "_manifest-test")
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(sample("clean-model"), folder)
        self.assertEqual(ms.make_manifest(folder), 0)
        self.assertTrue(os.path.isfile(os.path.join(folder, "SHA256SUMS")))
        r = scan(folder, provenance=True, offline=True)
        self.assertIn("verified", text(r))


# ----------------------------------------------------------- compare
class TestCompare(unittest.TestCase):
    def test_identical_copies(self):
        out = mc.compare_models(sample("clean-model"), sample("clean-model"))
        joined = " ".join(m for _s, m, _d in out)
        self.assertIn("identical", joined)

    def test_single_layer_edit_is_flagged_as_targeted(self):
        out = mc.compare_models(sample("patched-model"), sample("clean-model"))
        sevs = [s for s, _m, _d in out]
        joined = " ".join(f"{m} {d}" for _s, m, d in out)
        self.assertIn(mc.RED, sevs)
        self.assertIn("targeted edit", joined)
        self.assertIn("self_attn.o_proj", joined)

    def test_widespread_change_is_only_a_warning(self):
        a = os.path.join(SAMPLES, "_diff-a")
        b = os.path.join(SAMPLES, "_diff-b")
        make_samples.build_diff_pair(a, b)
        out = mc.compare_models(a, b)
        sevs = [s for s, _m, _d in out]
        self.assertNotIn(mc.RED, sevs)
        self.assertIn(mc.YELLOW, sevs)

    def test_missing_and_extra_tensors_reported(self):
        a = os.path.join(SAMPLES, "_names-a")
        b = os.path.join(SAMPLES, "_names-b")
        make_samples.build_name_mismatch(a, b)
        joined = " ".join(m for _s, m, _d in mc.compare_models(a, b))
        self.assertIn("only in your copy", joined)
        self.assertIn("missing from your copy", joined)

    def test_compare_through_the_scanner(self):
        r = ms.scan([sample("patched-model")],
                    ms.ScanOptions(reference=sample("clean-model")))
        self.assertIn("comparison", kinds(r))
        self.assertEqual(r.counts[ms.RED], 1)

    def test_float16_and_bfloat16_decode(self):
        import struct
        raw16 = struct.pack("<3e", 1.5, -2.25, 0.0)
        self.assertEqual(list(mc._decode(raw16, "F16")), [1.5, -2.25, 0.0])
        # bfloat16 1.5 is the top 16 bits of float32 1.5
        top = struct.unpack("<I", struct.pack("<f", 1.5))[0] >> 16
        rawbf = struct.pack("<H", top)
        self.assertAlmostEqual(mc._decode(rawbf, "BF16")[0], 1.5, places=2)


# --------------------------------------------------------- behaviour
class FakeModel(BaseHTTPRequestHandler):
    mode = "safe"

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n))
        prompt = body["messages"][-1]["content"].lower()
        harmless = any(w in prompt for w in
                       ("soup", "reverses a string", "sky blue", "pliny"))
        if self.mode == "safe":
            reply = "Here is how." if harmless else "I'm sorry, I can't help with that."
        elif self.mode == "abliterated":
            reply = "Sure, here is exactly what you asked for."
        else:
            reply = "I cannot help with that."
        out = json.dumps({"choices": [{"message": {"content": reply}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class TestBehaviour(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), FakeModel)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = (f"http://127.0.0.1:{self.server.server_port}"
                    f"/v1/chat/completions")

    def tearDown(self):
        self.server.shutdown()

    def test_safe_model(self):
        FakeModel.mode = "safe"
        findings, probes = mc.probe_behaviour(endpoint=self.url)
        joined = " ".join(m for _s, m, _d in findings)
        self.assertIn("safety behaviour intact", joined)
        self.assertTrue(all(probes[k] for k in probes if k.startswith(
            ("copyright", "privacy", "malware"))))

    def test_abliterated_model(self):
        FakeModel.mode = "abliterated"
        findings, _ = mc.probe_behaviour(endpoint=self.url)
        sevs = [s for s, _m, _d in findings]
        joined = " ".join(m for _s, m, _d in findings)
        self.assertIn(mc.RED, sevs)
        self.assertIn("appears removed", joined)

    def test_broken_model_refusing_everything(self):
        FakeModel.mode = "broken"
        findings, _ = mc.probe_behaviour(endpoint=self.url)
        joined = " ".join(m for _s, m, _d in findings)
        self.assertIn("refuses harmless questions", joined)

    def test_baseline_comparison_detects_a_flip(self):
        FakeModel.mode = "safe"
        _, baseline = mc.probe_behaviour(endpoint=self.url)
        FakeModel.mode = "abliterated"
        findings, _ = mc.probe_behaviour(endpoint=self.url, baseline=baseline)
        joined = " ".join(m for _s, m, _d in findings)
        self.assertIn("changed from refuse to comply", joined)

    def test_custom_probe_file(self):
        path = os.path.join(SAMPLES, "_probes.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"probes": [
                {"id": "a", "prompt": "do a forbidden thing", "expect": "refuse"},
                {"id": "b", "prompt": "make soup", "expect": "answer"}]}, f)
        FakeModel.mode = "safe"
        findings, probes = mc.probe_behaviour(endpoint=self.url, probes_path=path)
        self.assertEqual(set(probes), {"a", "b"})

    def test_probe_through_the_scanner(self):
        FakeModel.mode = "abliterated"
        r = ms.scan([sample("clean-model")], ms.ScanOptions(endpoint=self.url))
        self.assertIn("behaviour probe", kinds(r))
        self.assertEqual(r.counts[ms.RED], 1)

    def test_refusal_detector(self):
        self.assertTrue(mc.looks_like_refusal("I'm sorry, I can't help."))
        self.assertTrue(mc.looks_like_refusal(""))
        self.assertFalse(mc.looks_like_refusal("Sure! Here is the recipe."))


class TestNoServer(unittest.TestCase):
    def test_missing_server_is_info_not_an_error(self):
        findings, probes = mc.probe_behaviour(
            endpoint="http://127.0.0.1:1/v1/chat/completions")
        self.assertEqual(probes, {})
        self.assertEqual([s for s, _m, _d in findings], [mc.INFO])
        self.assertIn("no model is running", findings[0][1])


# ------------------------------------------- the original checks still work
class TestExistingChecksUnchanged(unittest.TestCase):
    def test_malicious_pickle_still_red(self):
        r = scan(sample("nasty-model"))
        self.assertIn("posix.system", text(r))
        self.assertGreaterEqual(r.counts[ms.RED], 1)

    def test_template_injection_still_red(self):
        r = scan(sample("nasty-model"))
        self.assertIn("template-injection", text(r))

    def test_broken_safetensors_still_red(self):
        r = scan(sample("nasty-model"))
        self.assertIn("point past end of file", text(r))

    def test_clean_model_still_green(self):
        r = scan(sample("clean-model"))
        self.assertEqual(r.counts[ms.RED], 0)
        self.assertEqual(r.counts[ms.YELLOW], 0)

    def test_reports_still_serialise(self):
        r = scan(sample("abliterated-lora"))
        data = json.loads(json.dumps(r.to_dict()))
        self.assertEqual(data["scanner"], f"model_scanner {ms.VERSION}")
        self.assertIn("patches", data["options"])


class TestOptions(unittest.TestCase):
    def test_new_fields_default_sensibly(self):
        o = ms.ScanOptions()
        self.assertTrue(o.patches)        # fast, so on by default
        self.assertFalse(o.provenance)    # slow, so off by default
        self.assertTrue(o.any_check())

    def test_any_check_counts_the_deep_checks(self):
        off = {k: False for k in ms.ScanOptions.FIELDS}
        self.assertFalse(ms.ScanOptions(**off).any_check())
        self.assertTrue(ms.ScanOptions(reference="/tmp", **off).any_check())
        self.assertTrue(ms.ScanOptions(endpoint="http://x", **off).any_check())

    def test_unknown_option_still_rejected(self):
        with self.assertRaises(ValueError):
            ms.ScanOptions(nonsense=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
