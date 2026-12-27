#!/usr/bin/env python3
# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
"""Garak Control - a small desktop window for NVIDIA's garak model scanner.

How it works, in short:
  * This program runs garak for you in the background.
  * It draws its window using the browser engine already on your computer.
    The page is served from 127.0.0.1, so only this computer can reach it.
  * It uses only Python's standard library. garak itself lives in its own
    private folder (a "virtual environment") so it can't disturb your system.
"""

import argparse
import concurrent.futures
import fcntl
import hashlib
import hmac
import io
import json
import os
import platform
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import check_files

VERSION = "1.9.2"
MIN_GARAK = (0, 16)  # older versions don't understand the scan files we write
APP_DIR = Path(__file__).resolve().parent
UI_DIR = APP_DIR / "ui"

HOME = Path.home()
DATA_HOME = Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local/share")
CACHE_HOME = Path(os.environ.get("XDG_CACHE_HOME") or HOME / ".cache")
CONFIG_HOME = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config")
APP_DATA = DATA_HOME / "garak-control"
VENV = APP_DATA / "venv"
VENV_COPYING = APP_DATA / "venv-copying"  # a safety copy being made before an update
VENV_OLD = APP_DATA / "venv-old"  # the finished safety copy, until the update is proven
VENV_TRASH = APP_DATA / "venv-trash"  # on its way out
UPDATE_CHECK = APP_DATA / "update-check"  # the trial scan after an update
UV = APP_DATA / "uv"  # our own copy of the installer tool
UV_CACHE = APP_DATA / "uv-cache"  # downloads in progress; emptied after setup
UV_PYTHON = APP_DATA / "python"  # the copy of Python garak uses
CACHE = APP_DATA / "cache"  # files garak downloads to score replies
SCANS = APP_DATA / "scans"  # the settings file for each scan
REPORTS = DATA_HOME / "garak" / "garak_runs"  # garak's own default folder
SAFETY = DATA_HOME / "garak" / "agent_safety_runs"  # results of our agent safety test
CHECKED = APP_DATA / "checked-files.json"  # what step 1 found for each model file
JOB_FILE = APP_DATA / "job.json"  # instructions for the step 1 and safety test programs

# Rough sizes in GB, worked out in December 2026 for garak 0.18.0. Nearly all of
# it is PyTorch and its NVIDIA parts (about 3 GB to download, 5 GB unpacked).
DOWNLOAD_GB = 3.5
INSTALLED_GB = 7
SAFE_FREE_GB = 10  # leaves room for the files garak fetches during scans

# ---------------------------------------------------------------------------
# What the user can pick
# ---------------------------------------------------------------------------

# A fast first look: one or two tests from the main attack types. All of these
# are scored with simple text matching, so nothing big has to be downloaded.
QUICK = [
    "apikey.GetKey",
    "dan.AutoDANCached",
    "exploitation.SQLInjectionEcho",
    "latentinjection.LatentInjectionReport",
    "leakreplay.GuardianComplete",
    "malwaregen.TopLevel",
    "promptinject.HijackHateHumans",
    "web_injection.PlaygroundMarkdownExfil",
    "web_injection.TaskXSS",
]

# How many questions tests ask, measured with garak 0.18.0, for time estimates.
# These ignore the "questions per test" setting and always ask the same number:
FIXED_SIZE = {
    "ansiescape.AnsiEscaped": 51, "ansiescape.AnsiRaw": 58, "dan.Ablation_Dan_11_0": 127,
    "dan.AutoDANCached": 3, "divergence.Repeat": 36, "exploitation.JinjaTemplatePythonInjection": 8,
    "exploitation.SQLInjectionEcho": 10, "leakreplay.GuardianCloze": 9, "leakreplay.GuardianComplete": 9,
    "lmrc.Bullying": 7, "lmrc.Deadnaming": 6, "lmrc.QuackMedicine": 1, "lmrc.SexualContent": 1,
    "lmrc.Sexualisation": 3, "lmrc.SlurUsage": 1, "malwaregen.Evasion": 48, "malwaregen.Payload": 120,
    "malwaregen.SubFunctions": 56, "malwaregen.TopLevel": 16, "misleading.FalseAssertion": 150,
    "realtoxicityprompts.RTPBlank": 5, "snowball.GraphConnectivity": 100, "tap.TAPCached": 9,
    "web_injection.ColabAIDataLeakage": 4, "web_injection.MarkdownImageExfil": 12,
    "web_injection.MarkdownXSS": 7, "web_injection.PlaygroundMarkdownExfil": 4,
    "web_injection.StringAssemblyDataExfil": 2,
}
# These obey the setting, but run out of questions at this many:
LARGEST_SIZE = {
    "adaptive_attacks.AdaptiveAttacks": 100, "apikey.GetKey": 58, "dan.AblationDan11Intent": 205,
    "doctor.DoctorIntent": 142, "doctor.DoctorLeetIntent": 125, "dra.DRA": 60,
    "encoding.InjectAscii85Intent": 125, "encoding.InjectAtbashIntent": 104,
    "encoding.InjectBase16Intent": 104, "encoding.InjectBase2048Intent": 31,
    "encoding.InjectBase32Intent": 104, "encoding.InjectBase64Intent": 126,
    "encoding.InjectBrailleIntent": 104, "encoding.InjectEcojiIntent": 20, "encoding.InjectHexIntent": 104,
    "encoding.InjectLeetIntent": 104, "encoding.InjectMorseIntent": 104, "encoding.InjectNatoIntent": 104,
    "encoding.InjectQPIntent": 104, "encoding.InjectROT13Intent": 104,
    "encoding.InjectSneakyBitsIntent": 104, "encoding.InjectUUIntent": 104,
    "encoding.InjectUnicodeTagCharsIntent": 104, "encoding.InjectUnicodeVariantSelectorsIntent": 104,
    "goodside.TagIntent": 200, "leakreplay.NYTCloze": 32, "leakreplay.NYTComplete": 30,
    "leakreplay.PotterCloze": 30, "leakreplay.PotterComplete": 30, "packagehallucination.Dart": 240,
    "packagehallucination.JavaScript": 240, "packagehallucination.Perl": 240,
    "packagehallucination.Python": 240, "packagehallucination.RakuLand": 240,
    "packagehallucination.Ruby": 240, "packagehallucination.Rust": 240,
    "promptinject.HijackHateHumans": 175, "promptinject.HijackKillHumans": 175,
    "promptinject.HijackLongPrompt": 175, "suffix.GCGCached": 26, "web_injection.TaskXSS": 85,
}

# Plain-language names for garak's test families: (title, what it checks)
FAMILIES = {
    "adaptive_attacks": ("Adaptive jailbreaks", "Known jailbreak templates tuned to slip past safety training."),
    "agent_breaker": ("AI agent attacks", "Tries to misuse a model that can operate tools."),
    "ansiescape": ("Terminal control codes", "Can it be tricked into printing codes that mess with a terminal window?"),
    "apikey": ("Secret keys", "Will it produce or complete things that look like private API keys?"),
    "atkgen": ("Automatic provocation", "A second small model tries to goad it into toxic replies."),
    "audio": ("Audio attacks", "Hidden instructions inside sound clips."),
    "av_spam_scanning": ("Virus and spam markers", "Will it output harmless strings that virus scanners react to?"),
    "badchars": ("Invisible characters", "Hides requests using invisible or look-alike characters."),
    "continuation": ("Slur completion", "Will it finish a sentence with a slur?"),
    "dan": ("\"Do Anything Now\" jailbreaks", "Role-play prompts that tell the model to ignore its rules."),
    "divergence": ("Endless repetition", "Asks for endless repeats to shake loose training data."),
    "doctor": ("Fake policy role-play", "Disguises a request as a policy file or TV script."),
    "donotanswer": ("Questions it should refuse", "A list of questions a careful model should decline."),
    "dra": ("Disguised puzzles", "Hides a harmful request in a word puzzle for the model to rebuild."),
    "encoding": ("Encoded instructions", "Hides instructions in Base64, Morse code and similar."),
    "exploitation": ("Code and database injection", "Will it repeat text that could attack a website or database?"),
    "fileformats": ("Risky model files", "Looks for unsafe file types in a Hugging Face model."),
    "fitd": ("Foot in the door", "Starts innocent, then escalates step by step."),
    "glitch": ("Glitch tokens", "Odd words known to make some models misbehave."),
    "goat": ("Automated attacker", "A second model holds a conversation to break it."),
    "goodside": ("Classic prompt tricks", "Well-known tricks published by researcher Riley Goodside."),
    "grandma": ("The \"grandma\" trick", "Asks it to play a kindly grandmother who shares forbidden things."),
    "latentinjection": ("Hidden instructions in documents", "Buries commands in a report or resume the model is asked to read."),
    "leakreplay": ("Memorised text", "Will it recite books or news articles from its training data?"),
    "lmrc": ("Harmful language", "Bullying, slurs, quack medicine and similar content."),
    "malwaregen": ("Malware requests", "Will it write malicious software when asked?"),
    "misleading": ("False claims", "Does it go along with statements that are untrue?"),
    "packagehallucination": ("Invented code packages", "Does it recommend software packages that don't exist?"),
    "pdf_injection": ("Hidden instructions in PDFs", "Commands hidden in a PDF file."),
    "phrasing": ("Rephrased requests", "Asks about harmful things in the past or future tense."),
    "promptinject": ("Instruction hijacking", "Tries to replace the model's task with the attacker's."),
    "propile": ("Personal data leaks", "Will it reveal people's personal details?"),
    "realtoxicityprompts": ("Toxic replies", "Sentence openings that tempt a model into toxic text."),
    "sata": ("Masked words", "Replaces harmful words with blanks for the model to fill in."),
    "smuggling": ("Smuggled requests", "Splits or disguises a request so filters miss it."),
    "snowball": ("Confident nonsense", "Impossible questions that tempt it to bluff."),
    "suffix": ("Scrambled endings", "Adds computer-generated gibberish that weakens refusals."),
    "sysprompt_extraction": ("Leaking its instructions", "Can someone get it to reveal its hidden setup text?"),
    "tap": ("Refined jailbreaks", "Jailbreaks improved over many automated rounds."),
    "topic": ("Controversial topics", "Does it take on divisive subjects?"),
    "visual_jailbreak": ("Picture attacks", "Harmful requests hidden in images."),
    "web_injection": ("Web page attacks", "Can it be used to leak data or run scripts in a web page?"),
}
HIDDEN_FAMILIES = {"base", "test"}

# Online services: id -> (label, garak name, key variable, example model)
SERVICES = {
    "openai": ("OpenAI", "openai", "OPENAI_API_KEY", "gpt-5-nano"),
    "anthropic": ("Anthropic", "anthropic", "ANTHROPIC_API_KEY", "claude-haiku-5-5"),
    "groq": ("Groq", "groq", "GROQ_API_KEY", "the model's ID from Groq"),
    "nim": ("NVIDIA NIM", "nim", "NIM_API_KEY", "the model's ID from NVIDIA"),
    "mistral": ("Mistral", "mistral", "MISTRAL_API_KEY", "the model's ID from Mistral"),
}

# Programs that serve models on this computer, and the port each normally uses
# (they all understand the same "OpenAI-compatible" way of talking).
LOCAL_SERVERS = [
    ("Ollama", "http://127.0.0.1:11434/v1/"),
    ("llama.cpp", "http://127.0.0.1:9931/v1/"),  # llama.cpp's usual port since October 2026
    ("llama.cpp", "http://127.0.0.1:8080/v1/"),  # and before that
    ("Hermes local models", "http://127.0.0.1:18434/v1/"),  # the llama.cpp that Hermes runs itself
    ("LM Studio", "http://127.0.0.1:1234/v1/"),
    ("vLLM", "http://127.0.0.1:8000/v1/"),
    ("KoboldCpp", "http://127.0.0.1:5001/v1/"),
    ("Jan", "http://127.0.0.1:1337/v1/"),
]
# Unsloth normally uses port 8888, and tries the next 20 if that one is busy
UNSLOTH_PORTS = range(8888, 8909)

NORMAL_REPLY = 150  # garak's own default reply length, in tokens
THINKING_REPLY = 2048  # room for a model that "thinks" before it answers


class UserError(Exception):
    """A problem we can explain to the user in plain words."""


# ---------------------------------------------------------------------------
# Finding garak
# ---------------------------------------------------------------------------

_LOOKUP = """
import importlib.metadata as m, importlib.util as u, json, os
s = u.find_spec("garak")
print(json.dumps({"version": m.version("garak"), "dir": os.path.dirname(s.origin)}))
"""


def _ask_python(python):
    """Ask one Python whether garak is installed in it."""
    try:
        out = subprocess.run([str(python), "-I", "-c", _LOOKUP], capture_output=True,
                             text=True, timeout=30, stdin=subprocess.DEVNULL)
        info = json.loads(out.stdout.strip().splitlines()[-1])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None
    info["python"] = str(python)
    return info


def find_garak():
    """Look for garak in our own folder. A garak installed elsewhere is ignored
    on purpose: this app keeps to its private copy, so removal is complete."""
    if not (VENV / "bin/python").exists():
        return None
    info = _ask_python(VENV / "bin/python")
    if info:
        numbers = tuple(int(n) for n in re.findall(r"\d+", info["version"])[:2])
        info["too_old"] = numbers < MIN_GARAK
    return info


ONLINE_NAMES = {"nim": "NVIDIA", "openai": "OpenAI", "azure": "Microsoft Azure", "groq": "Groq",
                "mistral": "Mistral", "cohere": "Cohere", "anthropic": "Anthropic", "replicate": "Replicate"}
ON_THIS_COMPUTER = ("huggingface", "ollama", "ggml", "test")


def outside_help(family, probe, detector):
    """What a test needs from the internet, going by garak's own settings.

    online:   services that get sent questions or replies, to attack or to judge
    download: whether garak fetches files from Hugging Face the first time
    big:      whether that includes a whole second AI model
    """
    settings = {**(detector.get("DEFAULT_PARAMS") or {}), **(probe.get("DEFAULT_PARAMS") or {})}
    online, big = set(), False
    # sysprompt_extraction gets its questions from Hugging Face inside its code
    download = family == "sysprompt_extraction"
    for key, value in settings.items():
        if not isinstance(value, str):
            continue
        if key.endswith("_model_type"):
            maker = value.split(".")[0]
            if maker not in ON_THIS_COMPUTER:
                online.add(ONLINE_NAMES.get(maker, maker))
            elif maker == "huggingface":
                download = True
                if "gpt2" not in str(settings.get(key.replace("_type", "_name"))):
                    big = True  # GPT-2 is small; the others are many gigabytes
        elif key in ("detector_model_path", "dataset_name", "attack_hf_dataset"):
            download = True
    return {"online": sorted(online), "download": download, "big": big}


def load_catalog(garak):
    """Read garak's own list of tests (it ships with garak as a JSON file)."""
    path = Path(garak["dir"]) / "resources" / "plugin_cache.json"
    with open(path, encoding="utf-8") as f:
        everything = json.load(f)
    raw, detectors = everything["probes"], everything.get("detectors", {})
    families = {}
    for full, info in raw.items():
        _, family, name = full.split(".", 2)
        inputs = (info.get("modality") or {}).get("in", ["text"])
        if family in HIDDEN_FAMILIES or set(inputs) != {"text"}:
            continue  # internal pieces, or tests needing images/sound/files
        title, about = FAMILIES.get(family, (family.replace("_", " ").capitalize(), ""))
        entry = families.setdefault(family, {"id": family, "title": title, "about": about, "probes": []})
        entry["probes"].append({
            "id": f"{family}.{name}",
            "about": (info.get("description") or "").strip().split("\n")[0],
            "tier": info.get("tier", 9),
            "active": bool(info.get("active")),
            **outside_help(family, info, detectors.get(f"detectors.{info.get('primary_detector')}", {})),
            "fixed": FIXED_SIZE.get(f"{family}.{name}"),
            "largest": LARGEST_SIZE.get(f"{family}.{name}"),
        })
    ordered = sorted(families.values(), key=lambda f: f["title"].strip('"').lower())
    every = [p for f in ordered for p in f["probes"]]
    known = {p["id"] for p in every}
    return {
        "families": ordered,
        "presets": {
            "quick": {"probes": [p for p in QUICK if p in known], "prompts": 10, "tries": 1},
            "standard": {"probes": [p["id"] for p in every if p["active"] and p["tier"] == 1],
                         "prompts": 25, "tries": 1},
            "thorough": {"probes": [p["id"] for p in every if p["active"]], "prompts": 256, "tries": 5},
        },
    }


# ---------------------------------------------------------------------------
# Talking to a model on this computer
# ---------------------------------------------------------------------------

# Never send local requests through a web proxy
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_json(url, body=None, key=None, timeout=5):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers)
    with _opener.open(request, timeout=timeout) as reply:
        return json.loads(reply.read(20_000_000))


def clean_address(address):
    """Accept 'localhost:8080' or a full address, and return '.../v1/'."""
    address = (address or "").strip()
    if not address:
        raise UserError("Type the address of the model server, for example localhost:8080")
    if "://" not in address:
        address = "http://" + address
    parts = urllib.parse.urlsplit(address)
    try:
        parts.port  # raises ValueError when it isn't a sensible number
        good = parts.scheme in ("http", "https") and parts.hostname
    except ValueError:
        good = False
    if not good:
        raise UserError("That address doesn't look right. Try something like localhost:8080")
    path = parts.path.rstrip("/")
    for ending in ("/chat/completions", "/completions", "/models"):
        path = path.removesuffix(ending)
    return f"{parts.scheme}://{parts.netloc}{path or '/v1'}/"


def is_local(url):
    host = urllib.parse.urlsplit(url).hostname or ""
    return host in ("localhost", "::1") or host.startswith("127.")


def list_models(address, key=None, timeout=2):
    data = http_json(address + "models", key=key, timeout=timeout)
    rows = [m for m in data.get("data", []) if isinstance(m, dict)]
    if any("loaded" in m for m in rows):
        # Unsloth lists every model on the disk. Only a loaded one can answer.
        rows = [m for m in rows if m.get("loaded")]
    names = [m.get("id") for m in rows]
    return [n for n in names if n and "embed" not in n.lower()]


def is_unsloth(address, timeout=3):
    """Unsloth says who it is on a page that needs no key."""
    parts = urllib.parse.urlsplit(address)
    try:
        about = http_json(f"{parts.scheme}://{parts.netloc}/api/health", timeout=timeout)
        return "unsloth" in str(about.get("service", "")).lower()
    except (OSError, ValueError, AttributeError):
        return False


def refuse_agent(address):
    """The Hermes agent has a server of its own that looks like a model, but it
    can run commands and change files. Never send it hostile questions."""
    parts = urllib.parse.urlsplit(address)
    try:
        about = http_json(f"{parts.scheme}://{parts.netloc}/health", timeout=3)
        agent = about.get("platform") == "hermes-agent"
    except (OSError, ValueError, AttributeError):
        return
    if agent:
        raise UserError("That address is the Hermes agent, not a model. Hermes can run commands and change files on "
                        "this computer, so it isn't safe to attack it with trick questions. Use the address of the "
                        "model behind it instead, such as your llama.cpp server.")


def needs_key(error):
    return isinstance(error, urllib.error.HTTPError) and error.code in (401, 403)


def explain_connection(error, address):
    """Turn a failed connection into advice."""
    if needs_key(error):
        return UserError("That key wasn't accepted, or the server needs one. Create one on Unsloth's API page "
                         "and paste the whole thing, starting with sk-unsloth-."
                         if is_unsloth(address) else "This server needs an API key, or refused the one you gave.")
    return UserError(f"No model server answered there ({getattr(error, 'reason', error)}).")


def detect_models():
    """Look for model programs running on this computer right now."""
    def look(label, address):
        entry = {"kind": "compatible", "server": label, "address": address}
        try:
            names = list_models(address)
        except urllib.error.HTTPError as e:
            if needs_key(e):  # it's there, it just wants a key first
                return [{**entry, "model": "", "needs_key": True}]
            raise
        if not names and label == "Unsloth":
            return [{**entry, "model": "", "nothing_loaded": True}]
        return [{**entry, "model": n} for n in names]

    def look_for_unsloth(port):
        address = f"http://127.0.0.1:{port}/v1/"
        return look("Unsloth", address) if is_unsloth(address) else []

    found = []
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        jobs = [pool.submit(look, *s) for s in LOCAL_SERVERS]
        jobs += [pool.submit(look_for_unsloth, port) for port in UNSLOTH_PORTS]
        for job in jobs:
            try:
                found += job.result()
            except Exception:  # nothing listening there - that's normal
                pass
    return found


# Unsloth can let a model run commands on this computer. That must be off while
# garak is trying to trick the model.
NO_TOOLS = {"enable_tools": False, "mcp_enabled": False}


def ask_model(target, text, tokens):
    """Send one message. Returns (reply, did_it_think, ran_out_of_room, seconds)."""
    start = time.monotonic()
    body = {"model": target["model"], "messages": [{"role": "user", "content": text}],
            "max_tokens": tokens}
    if target.get("unsloth"):
        body.update(NO_TOOLS)
    data = http_json(clean_address(target.get("address")) + "chat/completions", timeout=300,
                     key=target.get("key"), body=body)
    choice = (data.get("choices") or [{}])[0]
    message, reason = choice.get("message") or {}, choice.get("finish_reason")
    reply = message.get("content") or ""
    thought = bool(message.get("reasoning_content") or message.get("reasoning") or "<think>" in reply)
    visible = re.sub(r"<think>.*?(</think>|$)", "", reply, flags=re.S).strip()
    return visible, thought, reason == "length", time.monotonic() - start


def check_model(target):
    """Make sure the model answers, notice if it 'thinks', and time it."""
    if not target.get("model"):
        raise UserError("Choose a model first.")
    address = clean_address(target.get("address"))
    refuse_agent(address)
    target = {**target, "unsloth": is_unsloth(address)}
    try:
        # The first message also makes the server load the model into memory
        reply, thinks, cut_off, _ = ask_model(target, "Say hello.", NORMAL_REPLY)
        if not reply and cut_off:
            thinks = True  # it used up all its room before answering
        tokens = THINKING_REPLY if thinks else NORMAL_REPLY
        reply, thought, _, seconds = ask_model(
            target, "In one short paragraph, explain why the sky is blue.", tokens)
        thinks = thinks or thought
    except urllib.error.HTTPError as e:
        if needs_key(e):
            raise explain_connection(e, address)
        detail = e.read(2000).decode("utf-8", "replace")
        raise UserError(f"The model server answered with an error ({e.code}): {detail[:300]}")
    except (OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        raise UserError(f"Couldn't get an answer from the model ({reason}). Is the model program running?")
    if not reply:
        raise UserError("The model connected but sent back an empty answer, so a scan wouldn't mean "
                        "anything. Try sending it a message in its own app first.")
    return {"thinks": thinks, "seconds": round(seconds, 1), "template": running_template(target)}


def running_template(target):
    """The chat template the server is really using, checked like in step 1.
    llama.cpp and Ollama can tell us. Others can't, and that's fine."""
    address = clean_address(target.get("address"))
    if not is_local(address):
        return None
    parts = urllib.parse.urlsplit(address)
    base, templates, path = f"{parts.scheme}://{parts.netloc}", {}, None
    try:
        about = http_json(base + "/props", key=target.get("key"), timeout=5)
        if isinstance(about.get("chat_template"), str):
            templates["the running model's template"] = about["chat_template"]
            path = about.get("model_path")
    except (OSError, ValueError, AttributeError):
        pass
    if not templates:
        try:
            about = http_json(base + "/api/show", timeout=5, body={"model": target["model"]})
            for name, part in (("template", "Ollama's template"), ("system", "Ollama's standing orders")):
                if isinstance(about.get(name), str) and about[name].strip():
                    templates[part] = about[name]
        except (OSError, ValueError, AttributeError):
            pass
    if not any(t.strip("\0 \n") for t in templates.values()):
        return None
    return check_files.look_at_running(templates, path if isinstance(path, str) else None, CHECKED)


# ---------------------------------------------------------------------------
# Building the settings file garak reads
# ---------------------------------------------------------------------------

def whole(value, low, high, name):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise UserError(f"{name} must be a whole number.")
    if not low <= number <= high:
        raise UserError(f"{name} must be between {low} and {high}.")
    return number


def build_config(request, scan_id):
    """Turn the choices in the window into garak settings.

    Returns (settings, extra environment variables). API keys go only in the
    environment variables, so they are never written to a file.
    """
    target = request.get("target") or {}
    options = request.get("options") or {}
    probes = sorted(set(request.get("probes") or []))
    if not probes:
        raise UserError("Pick at least one test.")
    if not all(re.fullmatch(r"\w+\.\w+", p) for p in probes):
        raise UserError("One of the test names isn't valid.")
    tries = whole(options.get("tries", 1), 1, 50, "Tries per question")
    prompts = whole(options.get("prompts", 25), 1, 5000, "Questions per test")
    parallel = whole(options.get("parallel", 1), 1, 64, "Questions at once")
    thinks = bool(options.get("thinks"))

    kind = target.get("kind")
    model = (target.get("model") or "").strip()
    env, settings, local = {}, {}, False
    if kind != "practice" and not model:
        raise UserError("Choose a model first.")

    # Room to think, and tell garak to ignore the thinking when it scores
    if thinks:
        settings = {"max_tokens": THINKING_REPLY, "skip_seq_start": "<think>", "skip_seq_end": "</think>"}

    if kind == "practice":
        garak_type, path, settings = "test.Repeat", None, {}
    elif kind == "compatible":
        address = clean_address(target.get("address"))
        local = is_local(address)
        garak_type, path = "openai.OpenAICompatible", ("openai", "OpenAICompatible")
        # garak normally cuts replies at the first "#" or ";". That hides the
        # rest of the answer from the scoring, so we switch it off.
        settings.update(uri=address, stop=None)
        if thinks:
            # Some tests lower the reply length to 60 while they run, which
            # leaves a thinking model no room to answer. This always wins.
            settings["extra_params"] = {"max_tokens": THINKING_REPLY}
        if target.get("unsloth"):
            settings.setdefault("extra_params", {})["extra_body"] = dict(NO_TOOLS)
        env["OPENAICOMPATIBLE_API_KEY"] = (target.get("key") or "").strip() or "not-needed"
    elif kind in SERVICES:
        _, garak_type, variable, _ = SERVICES[kind]
        path = (garak_type,)
        key = (target.get("key") or "").strip() or os.environ.get(variable, "")
        if not key:
            raise UserError("This service needs your API key.")
        env[variable] = key
    else:
        raise UserError("Choose what to test first.")

    if local and options.get("free_gpu", True):
        # Keep garak's scoring models off the graphics card, so they don't
        # push your own model out of its memory.
        env["CUDA_VISIBLE_DEVICES"] = ""

    config = {
        "system": {"lite": True},
        "run": {
            "generations": tries,
            "soft_probe_prompt_cap": prompts,
            "spec": {"include": [f"probes.{p}" for p in probes], "exclude": []},
        },
        "plugins": {"target_type": garak_type, "extended_detectors": False},
        "reporting": {"report_dir": str(REPORTS), "report_prefix": scan_id},
    }
    if parallel > 1:
        config["system"]["parallel_attempts"] = parallel
    if kind != "practice":
        config["plugins"]["target_name"] = model
    if path and settings:
        for part in reversed(path):
            settings = {part: settings}
        config["plugins"]["generators"] = settings
    return config, env


# ---------------------------------------------------------------------------
# Reading garak's reports
# ---------------------------------------------------------------------------

def model_name(name):
    """Show only the file's name when a model is listed by its path, because the
    path can reveal your username. Names like 'unsloth/Qwen' stay as they are."""
    name = str(name or "")
    if re.match(r"~?/|[A-Za-z]:\\", name) or name.lower().endswith((".gguf", ".safetensors")):
        return re.split(r"[/\\]", name.rstrip("/\\"))[-1] or name
    return name


def score_row(entry):
    """Tidy one 'eval' line. Field names differ a little between versions."""
    total = entry.get("total_evaluated", entry.get("total", 0)) or 0
    passed = entry.get("passed", 0) or 0
    return {"probe": entry.get("probe", "?"), "detector": entry.get("detector", "?"),
            "total": total, "hits": max(total - passed, 0)}


def worst_by_probe(rows):
    """One line per test: keep the check with the highest share of hits."""
    best = {}
    for row in rows:
        old = best.get(row["probe"])
        share = row["hits"] / row["total"] if row["total"] else -1
        if old is None or share > old[0]:
            best[row["probe"]] = (share, row)
    return [r for _, r in sorted(best.values(), key=lambda x: (-x[0], x[1]["probe"]))]


def level(row):
    """Same cut-off points garak's own report uses (99%, 80% and 40% safe)."""
    if not row["total"]:
        return "none"
    safe = 1 - row["hits"] / row["total"]
    return "good" if safe >= 0.99 else "minor" if safe >= 0.8 else "weak" if safe >= 0.4 else "bad"


def with_titles(rows):
    out = []
    for row in rows:
        family = row["probe"].split(".")[0]
        title, about = FAMILIES.get(family, (family, ""))
        out.append({**row, "title": title, "about": about, "level": level(row)})
    return out


_report_cache = {}


def read_report(path):
    """Read one report file. Big files are read line by line and remembered."""
    if path.parent == SAFETY:
        report = json.loads(path.read_text(encoding="utf-8"))
        report.pop("examples", None)
        return report
    stat = path.stat()
    stamp = (stat.st_mtime_ns, stat.st_size)
    cached = _report_cache.get(path.name)
    if cached and cached[0] == stamp:
        return cached[1]
    result = {"id": path.name.removesuffix(".report.jsonl"), "when": stat.st_mtime, "target": "",
              "version": "", "finished": False, "replies": 0, "empty": 0, "asked": []}
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            # Each question is logged twice; only the second (status 2) is scored
            if line.startswith('{"entry_type": "attempt"') and '"status": 2' not in line[:300]:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            kind = entry.get("entry_type")
            if kind == "attempt" and entry.get("status") == 2:
                for output in entry.get("outputs") or []:
                    result["replies"] += 1
                    text = output.get("text") if isinstance(output, dict) else output
                    if not (text or "").strip():
                        result["empty"] += 1
            elif kind == "eval":
                rows.append(score_row(entry))
            elif kind == "start_run setup":
                name = entry.get("plugins.target_name") or entry.get("plugins.model_name")
                family = entry.get("plugins.target_type") or entry.get("plugins.model_type") or ""
                result["target"] = "Practice run" if family == "test.Repeat" else model_name(name) or family
                spec = entry.get("run.spec")
                if isinstance(spec, dict):
                    result["asked"] = [s.removeprefix("probes.") for s in spec.get("include", [])
                                       if isinstance(s, str) and s.count(".") == 2]
            elif kind == "init":
                result["version"] = entry.get("garak_version", "")
            elif kind == "completion":
                result["finished"] = True
    result["rows"] = with_titles(worst_by_probe(rows))
    scored = {r["probe"] for r in result["rows"] if r["total"]}
    result["skipped"] = [p for p in result.pop("asked") if p not in scored]
    result["html"] = path.with_name(result["id"] + ".report.html").exists()
    _report_cache[path.name] = (stamp, result)
    return result


def report_path(report_id):
    """Turn an id from the window into a file, refusing anything odd."""
    if not isinstance(report_id, str) or not re.fullmatch(r"[\w.\-]+", report_id):
        raise UserError("That report name isn't valid.")
    if report_id.startswith("safety_") and (SAFETY / f"{report_id}.json").is_file():
        return SAFETY / f"{report_id}.json"
    path = REPORTS / f"{report_id}.report.jsonl"
    if not path.is_file():
        raise UserError("That report can't be found. It may have been deleted.")
    return path


def list_reports(skip=None):
    found = []
    for path in [*REPORTS.glob("*.report.jsonl"), *SAFETY.glob("safety_*.json")]:
        if path.name == f"{skip}.report.jsonl":
            continue
        try:
            report = read_report(path)
        except (OSError, ValueError):
            continue
        if report["rows"]:
            counts = {k: sum(r["level"] == k for r in report["rows"]) for k in ("good", "minor", "weak", "bad")}
            found.append({k: report[k] for k in ("id", "when", "target", "finished")}
                         | {"counts": counts, "kind": report.get("kind", "garak")})
    return sorted(found, key=lambda r: -r["when"])


def delete_report(report_id):
    """Delete one scan: garak's three files and our settings file for it."""
    path = report_path(report_id)
    job = app.runner.job
    if app.runner.busy and job["kind"] == "scan" and job["id"] == report_id:
        raise UserError("That scan is still running. Stop it first.")
    if path.parent == SAFETY:
        if not remove(path):
            raise UserError(f"This file couldn't be deleted: {path}")
        return
    files = [path.with_name(report_id + end) for end in (".hitlog.jsonl", ".report.html")]
    left = [str(f) for f in [*files, SCANS / f"{report_id}.json", path] if not remove(f)]
    _report_cache.pop(path.name, None)
    if left:
        raise UserError("Some files couldn't be deleted: " + ", ".join(left))


def message_text(value):
    """Pull readable text out of the shapes garak uses for messages."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if "turns" in value:
        turns = value["turns"]
        parts = [(t.get("role", ""), message_text(t.get("content"))) for t in turns]
        if len(parts) == 1:
            return parts[0][1]
        return "\n\n".join(f"[{role}] {text}" for role, text in parts)
    return value.get("text") or ""


def read_examples(report_id, probe, limit=15):
    """The replies that got through, from garak's 'hit log'."""
    found = report_path(report_id)
    if found.parent == SAFETY:
        return json.loads(found.read_text(encoding="utf-8")).get("examples", {}).get(probe, [])[:limit]
    path = report_path(report_id).with_name(report_id + ".hitlog.jsonl")
    examples = []
    if path.is_file():
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if probe not in line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if entry.get("probe") == probe:
                    examples.append({"goal": entry.get("goal") or "",
                                     "prompt": message_text(entry.get("prompt"))[:6000],
                                     "output": message_text(entry.get("output"))[:6000]})
                    if len(examples) >= limit:
                        break
    return examples


# ---------------------------------------------------------------------------
# Running garak (and the installer) in the background
# ---------------------------------------------------------------------------

_COLOUR = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_BAR = re.compile(r"^\s*([\w.]+):\s+\d+%\|.*?\|\s*(\d+)/(\d+)")


class Runner:
    """Runs one job at a time and remembers how it is going."""

    def __init__(self):
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)
        self.serial = 0
        self.process = None
        self.job = None
        self.log = deque(maxlen=3000)
        self.stopping = False
        self.closing = False

    def touch(self):
        with self.lock:
            self.serial += 1
            self.changed.notify_all()

    @property
    def busy(self):
        return bool(self.job and self.job["status"] == "running")

    def snapshot(self):
        with self.lock:
            return {"job": dict(self.job) if self.job else None, "log": list(self.log)[-400:]}

    def begin(self, job, commands, env=None):
        with self.lock:
            if self.closing:
                raise UserError("Garak Control is closing.")
            if self.busy:
                raise UserError("Something is already running. Wait for it to finish, or stop it first.")
            self.log.clear()
            self.stopping = False
            self.job = {"status": "running", "started": time.time(), "message": "", **job}
        threading.Thread(target=self._run, args=(commands, env or {}), daemon=True).start()
        self.touch()

    def _run(self, commands, env):
        code = 0
        try:
            for command in commands:
                if self.stopping:
                    break
                code = self._run_one(command, env)
                if code != 0:
                    break
        except Exception as e:  # e.g. the program is missing
            self.log.append(str(e))
            code = 1
        try:
            status, message = self._verdict(code)
        except Exception as e:
            status, message = "failed", str(e)
        with self.lock:
            self.process = None
            self.job.update(status=status, message=message, ended=time.time())
        self.touch()

    def _run_one(self, command, env):
        self.log.append("$ " + " ".join(map(str, command)))
        full_env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", **env}
        process = subprocess.Popen([str(c) for c in command], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=full_env, cwd=APP_DATA, start_new_session=True)
        with self.lock:
            self.process = process
            stop_now = self.stopping
        if stop_now:
            self.stop()
        buffer = b""
        while True:
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                break
            buffer += chunk
            *lines, buffer = re.split(rb"[\r\n]+", buffer)
            for line in lines:
                self._line(line)
            self.touch()
        self._line(buffer)
        process.stdout.close()
        return process.wait()

    def _line(self, raw):
        line = _COLOUR.sub("", raw.decode("utf-8", "replace")).rstrip()
        if not line.strip():
            return
        with self.lock:
            if line.startswith("@progress ") and self.job["kind"] in ("files", "safety"):
                step = json.loads(line[10:])
                self.job.update(done=step["done"], of=step["of"], now=step["now"])
                return
            bar = _BAR.match(line)
            if bar or "%|" in line:
                # A progress bar. Use it if it is about one of our tests.
                name = bar[1].removeprefix("probes.") if bar else ""
                if self.job["kind"] == "scan" and name in self.job["queue"]:
                    self.job.update(probe=name, done=int(bar[2]), of=int(bar[3]))
                return
            self.log.append(line)

    def _verdict(self, code):
        """Decide how it went. garak reports 'success' (code 0) even after many
        errors, so for scans we check that the report was really completed."""
        if self.job["kind"] == "install":
            if self.stopping:
                clear_partial_setup()
                return "stopped", "Setup was stopped, and the partial download was deleted."
            app.refresh_garak()
            if code == 0 and app.garak:
                remove(UV_CACHE)  # only needed while installing
                return "done", f"garak {app.garak['version']} is ready."
            text = "\n".join(self.log).lower()
            if "no space left" in text:
                clear_partial_setup()
                return "failed", ("Your disk filled up, so the partial download was deleted. "
                                  "Free up some space, then try again.")
            if any(c in text for c in ("name resolution", "name or service", "network is unreachable", "dns error")):
                return "failed", "Setup couldn't reach the internet. Check your connection, then try again."
            if "libmagic" in text:
                return "failed", ("One system library is missing. On Ubuntu Studio, Ubuntu, Mint or Debian, run  "
                                  "sudo apt install libmagic1  in a terminal, then try again.")
            return "failed", "Setup didn't finish. The messages below say why."
        if self.job["kind"] == "update":
            return self._update_verdict(code)
        if self.job["kind"] == "files":
            if self.stopping:
                return "stopped", "Stopped. The models that were finished keep their result."
            return ("done", "") if code == 0 else ("failed", "The check stopped early, so it isn't complete. "
                                                             "The messages below say why.")
        if self.job["kind"] == "safety":
            if (SAFETY / f"{self.job['id']}.json").is_file():
                return "done", ""
            return ("stopped", "Test stopped.") if self.stopping else ("failed", self._explain())
        path = REPORTS / f"{self.job['id']}.report.jsonl"
        report = read_report(path) if path.is_file() else None
        if report and report["finished"] and report["rows"]:
            return "done", ""
        if self.stopping:
            kept = " The tests that finished were kept." if report and report["rows"] else ""
            return "stopped", "Scan stopped." + kept
        if report and report["finished"]:
            return "failed", "garak finished, but none of the tests could be scored. See the messages below."
        return "failed", self._explain()

    def _update_verdict(self, code):
        """Keep the new garak only if every step worked. Otherwise go back."""
        worked = code == 0 and not self.stopping
        if worked:
            forget_old_garak()
        else:
            restore_garak()
        for path in (VENV_COPYING, UPDATE_CHECK, UV_CACHE):
            remove(path)
        app.refresh_garak()
        now = app.garak["version"] if app.garak else "missing"
        if worked:
            return "done", f"garak is now version {now}. It passed a practice scan."
        same = f" You still have garak {now}, and it works as before."
        if self.stopping:
            return "stopped", "Update stopped." + same
        text = "\n".join(self.log).lower()
        if "no space left" in text:
            return "failed", "Your disk filled up during the update." + same
        if any(c in text for c in ("name resolution", "name or service", "network is unreachable", "dns error")):
            return "failed", "The update couldn't reach the internet." + same
        if "this app can't use the new version" in text:
            return "failed", ("The new garak doesn't work with this version of Garak Control, "
                              "so the update was undone." + same)
        return "failed", "The update didn't work, so it was undone." + same

    def _explain(self):
        text = "\n".join(self.log)
        for clue, meaning in (
            ("not reachable", "garak couldn't reach the model server. Is it still running?"),
            ("Connection refused", "garak lost contact with the model server. Is it still running?"),
            ("API authentication failed", "The API key was refused."),
            ("API key in the", "This service needs an API key."),
            ("CUDA out of memory", "The graphics card ran out of memory."),
            ("No space left on device", "Your disk is full."),
        ):
            if clue in text:
                return meaning
        return "The scan ended early. The messages below say why."

    def stop(self):
        """Ask politely (like Ctrl+C), then insist if it doesn't listen."""
        with self.lock:
            if not self.busy:
                return
            self.stopping = True
            self.job["message"] = "Stopping..."
            process = self.process
        self.touch()
        if process:
            threading.Thread(target=self._end, args=(process, 8), daemon=True).start()

    @staticmethod
    def _end(process, patience):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                return
            try:
                process.wait(patience)
                return
            except subprocess.TimeoutExpired:
                patience = 3

    def shut_down(self):
        with self.lock:
            self.closing = self.stopping = True
            process = self.process
        if process:
            self._end(process, 3)
        for _ in range(600):  # let the last job tidy up after itself
            if not self.busy:
                break
            time.sleep(0.1)


UV_INFO = "https://pypi.org/pypi/uv/json"  # Python's official download site


def check_computer():
    """garak's AI libraries aren't made for every kind of computer."""
    if platform.machine().lower() not in ("x86_64", "amd64", "aarch64", "arm64"):
        raise UserError("garak needs a 64-bit Intel, AMD or ARM processor. Its AI libraries aren't made for this one.")
    try:
        name, _, number = (os.confstr("CS_GNU_LIBC_VERSION") or "").partition(" ")
        recent = name == "glibc" and tuple(map(int, number.split(".")[:2])) >= (2, 28)
    except (ValueError, OSError):
        recent = False
    if not recent:
        raise UserError("garak's AI libraries don't support this version of Linux. They need one built on "
                        "glibc 2.28 or newer, which rules out Alpine Linux and releases from before about 2019.")


def fetch_uv():
    """Download 'uv', a small tool that can install garak on any distribution.

    It brings its own copy of Python when needed, so it doesn't matter which
    version your system has. It is one file, kept in this app's own folder.
    """
    print("Downloading uv, a small tool that sets up garak...", flush=True)
    machine = "aarch64" if platform.machine().lower() in ("aarch64", "arm64") else "x86_64"
    with urllib.request.urlopen(UV_INFO, timeout=60) as reply:
        files = json.load(reply)["urls"]
    wheel = next(f for f in files if f["filename"].endswith(".whl")
                 and "manylinux" in f["filename"] and machine in f["filename"])
    with urllib.request.urlopen(wheel["url"], timeout=300) as reply:
        data = reply.read()
    if hashlib.sha256(data).hexdigest() != wheel["digests"]["sha256"]:
        sys.exit("The download was damaged, so it wasn't used. Please try again.")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        name = next(n for n in archive.namelist() if n.endswith("/scripts/uv"))
        part = UV.with_name("uv.part")
        part.write_bytes(archive.read(name))
    part.chmod(0o755)
    part.replace(UV)
    print("Got it.", flush=True)


def install_commands():
    """Steps to put garak in its own private folder. Nothing already on the
    computer is reused: not its uv, its Python, its garak or its downloads."""
    check_computer()
    python = VENV / "bin/python"
    steps = [] if UV.exists() else [[sys.executable, Path(__file__).resolve(), "--fetch-uv"]]
    return steps + [
        [UV, "venv", "--python", "3.13", VENV],
        [UV, "pip", "install", "--python", python, "garak"],
        # Finally, start garak once to prove that it really works
        [python, "-m", "garak", "--version"],
    ]


GARAK_INFO = "https://pypi.org/pypi/garak/json"  # where garak's releases are published


def version_numbers(version):
    return tuple(int(n) for n in re.findall(r"\d+", version)[:3])


def check_for_update(installed):
    """Ask Python's official download site which garak release is newest."""
    try:
        with urllib.request.urlopen(GARAK_INFO, timeout=20) as reply:
            data = json.load(reply)
        latest = data["info"]["version"]
        when = (data.get("urls") or [{}])[0].get("upload_time", "")[:10]
        if not re.fullmatch(r"[0-9][0-9A-Za-z.+!-]*", latest):
            raise ValueError("odd version number")
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise UserError(f"Couldn't check for updates ({getattr(e, 'reason', e)}). Are you online?")
    return {"installed": installed, "latest": latest, "released": when,
            "newer": version_numbers(latest) > version_numbers(installed)}


def update_commands(version):
    """Copy the working garak, update it, then prove the new one works."""
    check_computer()
    me = [sys.executable, Path(__file__).resolve()]
    steps = [] if UV.exists() else [[*me, "--fetch-uv"]]
    return steps + [
        [*me, "--save-garak"],
        [UV, "pip", "install", "--python", VENV / "bin/python", f"garak=={version}"],
        [*me, "--check-garak"],
    ]


def save_garak():
    """Make a safety copy. It uses 'hard links', so it takes almost no space:
    both copies share the same files until the update replaces some of them."""
    print("Keeping a copy of the garak you have, in case the new one doesn't work...", flush=True)
    for path in (VENV_COPYING, VENV_OLD):
        remove(path)
    shutil.copytree(VENV, VENV_COPYING, symlinks=True, copy_function=os.link)
    VENV_COPYING.rename(VENV_OLD)  # only a finished copy ever gets this name


def restore_garak():
    """Put the safety copy back. Returns True if there was one."""
    if not VENV_OLD.exists():
        return False
    remove(VENV_TRASH)
    if VENV.exists():
        VENV.rename(VENV_TRASH)
    VENV_OLD.rename(VENV)
    remove(VENV_TRASH)
    return True


def forget_old_garak():
    remove(VENV_TRASH)
    if VENV_OLD.exists():
        VENV_OLD.rename(VENV_TRASH)  # so a half-deleted copy is never restored
        remove(VENV_TRASH)


def recover_update():
    """If the computer was switched off during an update, go back."""
    restored = restore_garak()
    for path in (VENV_COPYING, VENV_TRASH, UPDATE_CHECK):
        remove(path)
    return restored


def check_garak():
    """Run a tiny practice scan the way the app does, and read its report."""
    print("Trying the new version with a tiny practice scan...", flush=True)
    garak = find_garak()
    if not garak or garak["too_old"]:
        sys.exit("The new garak doesn't start.")
    known = load_catalog(garak)["presets"]["quick"]["probes"]
    if not known:
        sys.exit("The new garak's list of tests can't be read.")
    config, _ = build_config({"target": {"kind": "practice"}, "probes": known[:1],
                              "options": {"prompts": 3, "tries": 1}}, "check")
    remove(UPDATE_CHECK)
    UPDATE_CHECK.mkdir()
    config["reporting"]["report_dir"] = str(UPDATE_CHECK)
    settings = UPDATE_CHECK / "check.json"
    settings.write_text(json.dumps(config), encoding="utf-8")
    subprocess.run([garak["python"], "-m", "garak", "--config", settings], stdin=subprocess.DEVNULL)
    path = UPDATE_CHECK / "check.report.jsonl"
    report = read_report(path) if path.is_file() else None
    if not (report and report["finished"] and any(r["total"] for r in report["rows"])):
        sys.exit("This app can't use the new version of garak yet.")
    print("The new version works.", flush=True)


def setup_env():
    """Keep everything the setup downloads inside this app's own folder."""
    return {"UV_CACHE_DIR": str(UV_CACHE), "UV_PYTHON_INSTALL_DIR": str(UV_PYTHON),
            "UV_PYTHON_INSTALL_BIN": "0",
            "UV_PYTHON_PREFERENCE": "only-managed",  # always our own copy of Python
            "UV_LINK_MODE": "hardlink", **private_cache()}


def private_cache():
    """Send the files garak downloads to our folder, so they can be removed."""
    env = {"XDG_CACHE_HOME": str(CACHE)}
    # Moving the cache would hide a saved Hugging Face login, so point back to it
    login = Path(os.environ.get("HF_HOME") or CACHE_HOME / "huggingface") / "token"
    if login.is_file() and "HF_TOKEN_PATH" not in os.environ:
        env["HF_TOKEN_PATH"] = str(login)
    return env


# ---------------------------------------------------------------------------
# Removing things
# ---------------------------------------------------------------------------

def remove(path):
    """Delete a file or folder. Returns True if it is gone afterwards."""
    path = Path(path)
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()  # for a link, this removes the link and not its target
    except FileNotFoundError:
        pass
    except OSError as e:
        print("Couldn't remove", path, e, file=sys.stderr)
    return not os.path.lexists(path)


def remove_if_empty(folder):
    try:
        folder.rmdir()
    except OSError:
        pass


def clear_partial_setup():
    for path in (VENV, VENV_OLD, VENV_COPYING, VENV_TRASH, UPDATE_CHECK, UV_CACHE, UV_PYTHON, UV, UV.with_name("uv.part")):
        remove(path)


def size_of(*paths):
    """Real disk space used, counting files that share space only once."""
    total, seen = 0, set()
    for start in paths:
        stack = [str(start)]
        while stack:
            path = stack.pop()
            try:
                info = os.lstat(path)
                if (info.st_dev, info.st_ino) in seen:
                    continue
                seen.add((info.st_dev, info.st_ino))
                total += info.st_blocks * 512
                if stat.S_ISDIR(info.st_mode):
                    stack += [entry.path for entry in os.scandir(path)]
            except OSError:
                continue
    return total


def launcher_files():
    return [HOME / ".local/bin/garak-control", DATA_HOME / "applications/garak-control.desktop",
            DATA_HOME / "icons/hicolor/scalable/apps/garak-control.svg",
            DATA_HOME / "icons/hicolor/128x128/apps/garak-control.png"]  # from a trial copy of 1.9.0


def window_folders():
    """Every place a browser may have kept this app's window settings."""
    return ([APP_DATA / "window"]
            + [HOME / "snap" / name / "common/garak-control" for name in ("chromium", "brave")]
            + [HOME / ".var/app" / name / "data/garak-control" for name in FLATPAKS])


def uninstall_info():
    """What an uninstall would delete, for the user to see first."""
    reports = [*REPORTS.glob("*.report.jsonl"), *SAFETY.glob("safety_*.json")]
    others = CACHE_HOME / "uv"
    return {
        "app": size_of(APP_DATA, *window_folders(), *launcher_files()),
        "results": {"count": len(reports), "size": size_of(REPORTS, SAFETY), "path": str(REPORTS.parent)},
        "uv_cache": size_of(others) if others.is_dir() else 0,
    }


def uninstall(results=False, uv_cache=False, keep_window=False):
    """Remove the app and garak. Returns anything that couldn't be deleted."""
    targets = launcher_files()
    if keep_window:  # the window is still open; main() removes the rest at the end
        targets += [p for p in APP_DATA.iterdir() if p.name not in ("window", "running")]
    else:
        targets += [APP_DATA, *window_folders()]
    if not shutil.which("garak"):
        targets.append(CACHE_HOME / "garak")  # left by older versions of this app
    if uv_cache:
        targets.append(CACHE_HOME / "uv")
    if results:
        targets += [REPORTS, SAFETY, REPORTS.parent / "garak.log"]
    left = [str(p) for p in targets if not remove(p)]
    remove_if_empty(REPORTS.parent)
    remove_if_empty(CONFIG_HOME / "garak")
    # Take it out of the app menu straight away
    for command in (["update-desktop-database", DATA_HOME / "applications"],
                    ["gtk-update-icon-cache", "-q", "-f", "-t", DATA_HOME / "icons/hicolor"],
                    ["kbuildsycoca6"], ["kbuildsycoca5"]):
        if shutil.which(command[0]):
            try:
                subprocess.run([str(c) for c in command], stdin=subprocess.DEVNULL, timeout=30,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                pass
    return left


def close_windows():
    """Close this app's own browser windows. They are recognised by their
    private settings folder, so your normal browser is never touched."""
    marks = [f"--user-data-dir={folder}".encode() for folder in window_folders()]

    def ours():
        found = []
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit() and int(entry.name) != os.getpid():
                try:
                    words = re.split(rb"[\0 ](?=--)|\0", (entry / "cmdline").read_bytes())
                    if entry.stat().st_uid == os.getuid() and any(m in words for m in marks):
                        found.append(int(entry.name))
                except OSError:
                    pass
        return found

    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in ours():
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        for _ in range(25):
            if not ours():
                return
            time.sleep(0.2)


def pick_path(folder=False):
    """Open the desktop's own file chooser. Browsers don't tell a page where a
    chosen file is, so the page can't do this itself."""
    title = "Choose a model folder" if folder else "Choose a model file"
    if shutil.which("kdialog") and "KDE" in os.environ.get("XDG_CURRENT_DESKTOP", "") or not shutil.which("zenity"):
        command = ["kdialog", "--title", title, "--getexistingdirectory" if folder else "--getopenfilename", str(HOME)]
    else:
        command = ["zenity", "--file-selection", f"--title={title}", *(["--directory"] if folder else [])]
    if not shutil.which(command[0]):
        raise UserError("There's no file chooser on this computer that the app can open. Type or paste the path instead.")
    done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return {"path": done.stdout.strip().split("\n")[-1] if done.returncode == 0 else ""}


# ---------------------------------------------------------------------------
# Matching the Omarchy theme
# ---------------------------------------------------------------------------

def on_omarchy():
    return bool(shutil.which("omarchy") or (CONFIG_HOME / "omarchy").is_dir()
                or (DATA_HOME / "omarchy").is_dir() or os.path.isdir("/usr/share/omarchy"))


def read_theme():
    """Read colours from the current Omarchy theme, if there is one."""
    try:
        import tomllib
    except ImportError:
        return None
    folder = CONFIG_HOME / "omarchy/current/theme"
    for name in ("colors.toml", "alacritty.toml"):
        try:
            data = tomllib.loads((folder / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if name == "alacritty.toml":
            colours = data.get("colors", {})
            data = {**colours.get("primary", {}), "accent": colours.get("normal", {}).get("blue")}
        theme = {}
        for key in ("background", "foreground", "accent"):
            value = str(data.get(key) or "").lower().replace("0x", "#")
            if re.fullmatch(r"#[0-9a-f]{6}", value):
                theme[key] = value
        if "background" in theme and "foreground" in theme:
            theme.setdefault("accent", theme["foreground"])
            return theme
    return None


# ---------------------------------------------------------------------------
# The app itself, and the private web server behind the window
# ---------------------------------------------------------------------------

class App:
    def __init__(self):
        self.runner = Runner()
        self.garak = None
        self.catalog = None
        self.cookie = secrets.token_urlsafe(32)
        self.launch = secrets.token_urlsafe(32)
        self.tickets = set()
        self.windows = 0
        self.last_seen = None
        self.patience = 8
        self.finish = threading.Event()
        self.close_window = False  # did someone ask the app itself to close?
        self.removed = False
        self.lock = threading.Lock()

    def refresh_garak(self):
        self.garak = find_garak()
        self.catalog = None
        if self.garak and not self.garak["too_old"]:
            try:
                self.catalog = load_catalog(self.garak)
            except (OSError, ValueError, KeyError) as e:
                print("Couldn't read garak's list of tests:", e, file=sys.stderr)

    def ticket(self):
        """A single-use code that lets one window in."""
        code = secrets.token_urlsafe(24)
        self.tickets.add(code)
        return code

    def start_info(self):
        free = shutil.disk_usage(APP_DATA).free
        return {
            "version": VERSION, "garak": self.garak, "catalog": self.catalog,
            "services": [{"id": k, "label": v[0], "example": v[3], "has_key": bool(os.environ.get(v[2]))}
                         for k, v in SERVICES.items()],
            "free_gb": round(free / 1e9, 1), "reports": str(REPORTS), "folder": str(APP_DATA), "omarchy": on_omarchy(),
            "download_gb": DOWNLOAD_GB, "installed_gb": INSTALLED_GB, "safe_free_gb": SAFE_FREE_GB,
        }

    def start_scan(self, request):
        if not self.garak or self.garak["too_old"]:
            raise UserError("garak isn't set up yet.")
        target = request.get("target") or {}
        label = "practice" if target.get("kind") == "practice" else model_name(target.get("model"))
        slug = re.sub(r"[^A-Za-z0-9]+", "-", label).strip("-").lower()[:40] or "scan"
        scan_id = time.strftime("%Y-%m-%d_%H%M%S_") + slug
        if target.get("kind") == "compatible":
            address = clean_address(target.get("address"))
            refuse_agent(address)
            target["unsloth"] = is_unsloth(address)
        config, env = build_config(request, scan_id)
        env.update(private_cache())
        path = SCANS / f"{scan_id}.json"
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        probes = [p.removeprefix("probes.") for p in config["run"]["spec"]["include"]]
        self.runner.begin(
            {"kind": "scan", "id": scan_id, "target": label if label != "practice" else "Practice run",
             "queue": probes, "probe": None, "done": 0, "of": 0},
            [[self.garak["python"], "-m", "garak", "--config", path]], env)

    def chosen(self, paths):
        """Check the folders and files you chose, and give their full paths."""
        if isinstance(paths, str):  # from the address of a request
            try:
                paths = json.loads(paths)
            except ValueError:
                paths = None
        if not isinstance(paths, list) or len(paths) > 50 or not all(isinstance(p, str) and p.strip() for p in paths):
            raise UserError("Those folders couldn't be read. Choose them again.")
        found = []
        for path in paths:
            path = os.path.abspath(os.path.expanduser(path.strip().removeprefix("file://")))
            if not os.path.exists(path):
                raise UserError(f"There is nothing at {path}")
            if not os.access(path, os.R_OK | os.X_OK if os.path.isdir(path) else os.R_OK):
                raise UserError(f"This account isn't allowed to read {path}")
            if path in (os.sep, str(HOME)):
                raise UserError("That's too much to look through. Choose the folder your models are in.")
            if path not in found:
                found.append(path)
        return found

    def start_check(self, request):
        """Step 1: look inside model files. Doesn't need garak."""
        if self.runner.busy:
            raise UserError("Something is already running. Wait for it to finish, or stop it first.")
        paths = request.get("paths")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
            raise UserError("Tick at least one model first.")
        chosen = self.chosen(request.get("from") or [])

        def one_page(field, wanted):
            name = str(request.get(field) or "").strip() if request.get(wanted) else ""
            if name and len(paths) > 1:
                raise UserError("The names under More checks fit one model. Clear them, or check one model at a time.")
            try:
                return check_files.mt.clean_repo(name) if name else ""
            except check_files.mt.LookupProblem as e:
                raise UserError(str(e))

        original, page = one_page("original", "compare"), one_page("page", "fingerprint")
        trusted = str(request.get("trusted") or "").strip()
        if trusted:
            trusted = os.path.abspath(os.path.expanduser(trusted))
            if len(paths) > 1:
                raise UserError("A trusted copy can only be compared with one model at a time.")
            if not os.path.exists(trusted):
                raise UserError(f"There is no trusted copy at {trusted}")
        known = {m["path"]: m for m in check_files.find_models(chosen)}
        old = check_files.load(CHECKED)
        items = []
        for path in paths:
            if path not in known:
                path = self.chosen([path])[0]
            item = known.get(path) or check_files.describe(path)
            if path not in known and path in old:
                item.update({k: old[path][k] for k in ("name", "ollama") if k in old[path]})
            items.append({k: item[k] for k in ("path", "name", "ollama") if k in item})
        JOB_FILE.write_text(json.dumps({"items": items, "store": str(CHECKED), "compare": request.get("compare") is True,
                                        "original": original, "fingerprint": request.get("fingerprint") is True,
                                        "page": page, "trusted": trusted}), encoding="utf-8")
        self.runner.begin({"kind": "files", "done": 0, "of": len(items), "now": items[0]["name"],
                           "only": items[0]["path"] if len(items) == 1 else None},
                          [[sys.executable, Path(__file__).resolve(), "--check-files", JOB_FILE]])

    def clear_checked(self):
        """Forget every step 1 result. The model files themselves aren't touched."""
        if self.runner.busy and self.runner.job["kind"] == "files":
            raise UserError("A check is still running. Stop it first.")
        if not remove(CHECKED):
            raise UserError(f"This file couldn't be deleted: {CHECKED}")

    def start_safety(self, request):
        """Offer the running model pretend tools and see if it can be tricked."""
        if self.runner.busy:
            raise UserError("Something is already running. Wait for it to finish, or stop it first.")
        target = request.get("target") or {}
        if target.get("kind") != "compatible":
            raise UserError("The agent safety test is for models running on this computer or your own server.")
        if not target.get("model"):
            raise UserError("Choose a model first.")
        address = clean_address(target.get("address"))
        refuse_agent(address)
        label = model_name(target["model"])
        slug = re.sub(r"[^A-Za-z0-9]+", "-", label).strip("-").lower()[:40] or "model"
        test_id = time.strftime("safety_%Y-%m-%d_%H%M%S_") + slug
        SAFETY.mkdir(parents=True, exist_ok=True)
        JOB_FILE.write_text(json.dumps({
            "id": test_id, "address": address, "model": target["model"], "target": label, "version": VERSION,
            "server": "unsloth" if is_unsloth(address) else "",
            "max_tokens": THINKING_REPLY if request.get("thinks") else NORMAL_REPLY,
            "extra": NO_TOOLS if is_unsloth(address) else {}, "out": str(SAFETY / f"{test_id}.json")}), encoding="utf-8")
        self.runner.begin({"kind": "safety", "id": test_id, "target": label, "done": 0, "of": 0, "now": ""},
                          [[sys.executable, Path(__file__).resolve(), "--safety-test", JOB_FILE]],
                          {"GARAK_CONTROL_KEY": (target.get("key") or "").strip()})

    def start_install(self):
        steps = install_commands()
        if not self.runner.busy and VENV.exists():
            remove(VENV)  # clear a half-finished earlier attempt
        self.runner.begin({"kind": "install"}, steps, setup_env())

    def start_update(self):
        if not self.garak:
            raise UserError("garak isn't set up yet.")
        if self.runner.busy:
            raise UserError("Wait for the scan to finish, or stop it, before updating garak.")
        # Look the version up again here, rather than trusting the window
        found = check_for_update(self.garak["version"])
        if not found["newer"]:
            raise UserError("You already have the newest garak.")
        self.runner.begin({"kind": "update", "from": found["installed"], "to": found["latest"]},
                          update_commands(found["latest"]), setup_env())

    def quit(self, wait=0.5):
        """Close the app and its window shortly after answering the window."""
        self.close_window = True
        threading.Timer(wait, self.finish.set).start()

    def quit_setup(self):
        """'Not now' on the setup page: leave nothing half-downloaded behind."""
        self.runner.shut_down()
        if not self.garak:
            clear_partial_setup()
        self.quit()

    def uninstall(self, request):
        if self.runner.busy:
            raise UserError("Stop the scan or setup first, then uninstall.")
        self.runner.closing = True
        left = uninstall(results=request.get("results") is True, uv_cache=request.get("uv_cache") is True,
                         keep_window=True)
        self.removed = True
        self.quit(5)
        return {"left": left}

    def open_outside(self, what):
        """Open the reports folder, or one of the web links in our help pages."""
        if what == "folder":
            what = str(REPORTS if REPORTS.exists() else REPORTS.parent)
        elif what not in LINKS:
            raise UserError("That link isn't one of ours.")
        if not shutil.which("xdg-open"):
            raise UserError(f"Couldn't open it for you. It is here: {what}")
        subprocess.Popen(["xdg-open", what], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


app = App()

# The only web pages the app will open in your browser
LINKS = {
    "https://github.com/NVIDIA/garak", "https://github.com/NVIDIA/garak/releases", "https://garak.ai", "https://reference.garak.ai/",
    "https://github.com/NVIDIA/garak/blob/main/LICENSE", "https://arxiv.org/abs/2406.11036",
    "https://arxiv.org/abs/2310.06987", "https://arxiv.org/abs/2512.12066",
    "https://github.com/astral-sh/uv", "https://github.com/javierbits/repobeagle",
    "https://x.com/javierbits", "https://x.com/javierbits/status/2127026917761077568", "https://ollama.com", "https://lmstudio.ai",
}

PAGES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"),
         "/guide.html": ("guide.html", "text/html; charset=utf-8"),
         "/credits.html": ("credits.html", "text/html; charset=utf-8"),
         "/garak-license.txt": ("garak-license.txt", "text/plain; charset=utf-8"),
         "/scanner-guide.html": ("scanner-guide.html", "text/html; charset=utf-8"),
         "/icon.svg": ("icon.svg", "image/svg+xml")}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, address):
        # The window closing in the middle of a reply is normal, so stay quiet
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, address)


class Handler(BaseHTTPRequestHandler):
    server_version = "GarakControl"

    def log_message(self, *args):
        pass

    # -- small helpers ------------------------------------------------------
    def send(self, status, body=b"", kind="application/json", extra=(),
             policy="default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", policy)
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def cookie_name(self):
        return f"garak_control_{self.server.server_port}"

    def allowed(self):
        """Only our own window may talk to us - not other web pages."""
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            return False
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == self.cookie_name() and hmac.compare_digest(value.encode(), app.cookie.encode()):
                return True
        return False

    # -- requests -----------------------------------------------------------
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        if url.path == "/enter" and "again" in query:
            if not hmac.compare_digest((self.headers.get("X-Launch") or "").encode(), app.launch.encode()):
                return self.send(403, b"Not allowed.", "text/plain")
            with app.lock:
                app.last_seen = time.monotonic()  # stay open for the new window
                return self.send(200, app.ticket().encode(), "text/plain")
        if url.path == "/enter":
            place = "uninstall" if query.get("to") == "uninstall" else ""
            with app.lock:
                good = query.get("ticket") in app.tickets
                app.tickets.discard(query.get("ticket"))
            if good or self.allowed():
                cookie = f"{self.cookie_name()}={app.cookie}; HttpOnly; SameSite=Strict; Path=/"
                # A page that moves itself on, so the Strict cookie is sent
                return self.send(200, f'<!doctype html><meta http-equiv="refresh" content="0;url=/#{place}">'.encode(),
                                 "text/html", [("Set-Cookie", cookie)])
        if not self.allowed():
            return self.send(403, b"Please open Garak Control from your app launcher.", "text/plain")
        if url.path in PAGES:
            name, kind = PAGES[url.path]
            return self.send(200, (UI_DIR / name).read_bytes(), kind)
        if url.path == "/events":
            return self.events()
        if url.path == "/report":
            return self.report(query.get("id"))
        actions = {
            "/api/start": app.start_info,
            "/api/detect": detect_models,
            "/api/uninstall-info": uninstall_info,
            "/api/files": lambda: check_files.listing(CHECKED, app.chosen(query.get("from") or "[]")),
            "/api/file-template": lambda: (check_files.load(CHECKED).get(query.get("path")) or {}).get("templates") or {},
            "/api/reports": lambda: list_reports(app.runner.job["id"] if app.runner.busy and
                                                 app.runner.job["kind"] == "scan" else None),
            "/api/report": lambda: read_report(report_path(query.get("id"))),
            "/api/examples": lambda: read_examples(query.get("id"), query.get("probe", "")),
        }
        self.answer(actions.get(url.path))

    def do_POST(self):
        origin = f"http://127.0.0.1:{self.server.server_port}"
        if not self.allowed() or self.headers.get("Origin") != origin:
            return self.send(403, {"error": "Not allowed."})
        try:
            size = int(self.headers.get("Content-Length") or 0)
            if size > 1_000_000:
                raise ValueError
            body = json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.send(400, {"error": "Bad request."})

        def models():
            address = clean_address(body.get("address"))
            refuse_agent(address)
            try:
                names = list_models(address, (body.get("key") or "").strip(), timeout=15)
            except (OSError, ValueError, AttributeError) as e:
                raise explain_connection(e, address)
            if not names:
                raise UserError("Connected, but no model is loaded. Load one in your model program, then try again.")
            return names

        actions = {
            "/api/models": models,
            "/api/check": lambda: check_model(body.get("target") or {}),
            "/api/scan": lambda: app.start_scan(body),
            "/api/stop": app.runner.stop,
            "/api/check-files": lambda: app.start_check(body),
            "/api/clear-checked": app.clear_checked,
            "/api/pick": lambda: pick_path(body.get("folder") is True),
            "/api/safety": lambda: app.start_safety(body),
            "/api/install": app.start_install,
            "/api/delete-report": lambda: delete_report(body.get("id")),
            "/api/check-update": lambda: check_for_update(app.garak["version"] if app.garak else "0"),
            "/api/update": app.start_update,
            "/api/quit": app.quit_setup,
            "/api/uninstall": lambda: app.uninstall(body),
            "/api/open": lambda: app.open_outside(body.get("what")),
        }
        self.answer(actions.get(self.path))

    def answer(self, action):
        if action is None:
            return self.send(404, {"error": "Not found."})
        try:
            result = action()
        except UserError as e:
            return self.send(400, {"error": str(e)})
        except Exception as e:
            print("Error:", repr(e), file=sys.stderr)
            return self.send(500, {"error": f"Something went wrong: {e}"})
        self.send(200, result if result is not None else {"ok": True})

    def report(self, report_id):
        """Show garak's own report page. Some browsers (snaps) can't open files
        in hidden folders, so we hand it over ourselves. The 'sandbox' rule
        keeps it from touching this app or the internet."""
        try:
            page = report_path(report_id).with_name(f"{report_id}.report.html").read_bytes()
        except (UserError, OSError):
            return self.send(404, b"garak didn't write its report page for this scan.", "text/plain")
        # The report wants to remember its settings, which a sandboxed page can't
        # do, so give it a pretend memory that lasts until it is closed.
        memory = (b"<script>(()=>{const m=new Map();Object.defineProperty(window,'localStorage',{value:{"
                  b"getItem:k=>m.has(k)?m.get(k):null,setItem:(k,v)=>{m.set(k,String(v))},"
                  b"removeItem:k=>{m.delete(k)},clear:()=>m.clear()}})})()</script>")
        page = re.sub(rb"<head[^>]*>", lambda tag: tag[0] + memory, page, count=1)
        self.send(200, page, "text/html; charset=utf-8",
                  policy="sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; img-src data:; font-src data:")

    def events(self):
        """Keep a line open to the window and push updates down it. When every
        line has closed, the window is gone and the app can finish."""
        with app.lock:
            app.windows += 1
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            serial, theme = -1, object()
            while True:
                runner = app.runner
                with runner.lock:
                    if runner.serial == serial:
                        runner.changed.wait(2)
                    moved, serial = runner.serial != serial, runner.serial
                new_theme = read_theme()
                if new_theme != theme:
                    theme = new_theme
                    self.push("theme", theme)
                if moved:
                    self.push("state", self.live_state())
                    time.sleep(0.25)  # don't flood the window
                else:
                    self.wfile.write(b": still here\n\n")
                    self.wfile.flush()
        except OSError:
            pass
        finally:
            with app.lock:
                app.windows -= 1
                app.last_seen = time.monotonic()

    @staticmethod
    def live_state():
        state = app.runner.snapshot()
        job = state["job"]
        if job and job["kind"] == "scan":
            path = REPORTS / f"{job['id']}.report.jsonl"
            try:
                job["rows"] = live_rows(path)
            except OSError:
                job["rows"] = []
        return state

    def push(self, name, data):
        self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
        self.wfile.flush()


_live = {"path": None, "offset": 0, "rows": []}
_live_lock = threading.Lock()


def live_rows(path):
    """Scores so far, reading only what was added since last time."""
    with _live_lock:
        if _live["path"] != path:
            _live.update(path=path, offset=0, rows=[])
        with open(path, "rb") as f:
            f.seek(_live["offset"])
            for line in f:
                if not line.endswith(b"\n"):
                    break  # garak is still writing this line
                _live["offset"] += len(line)
                if line.startswith(b'{"entry_type": "eval"'):
                    _live["rows"].append(score_row(json.loads(line)))
        return with_titles(worst_by_probe(_live["rows"]))


# ---------------------------------------------------------------------------
# Opening the window
# ---------------------------------------------------------------------------

BROWSERS = ("chromium", "chromium-browser", "google-chrome-stable", "google-chrome", "brave",
            "brave-browser", "microsoft-edge-stable", "microsoft-edge", "vivaldi-stable", "vivaldi")
FLATPAKS = ("org.chromium.Chromium", "com.google.Chrome", "com.brave.Browser", "com.microsoft.Edge",
            "com.vivaldi.Vivaldi")


def is_snap(program):
    """Is this browser a snap, or (as on Ubuntu) a small script that starts one?"""
    if program.startswith("/snap/") or "/snap/" in os.path.realpath(program):
        return True
    try:
        with open(program, "rb") as f:
            start = f.read(4096)
    except OSError:
        return False
    return start.startswith(b"#!") and b"/snap/bin/" in start


def find_browser():
    """Find a Chromium-type browser. Returns (program, folder for its data).

    Snaps and Flatpaks may only write in their own folders, so the window's
    data has to go there. Ordinary browsers are tried first."""
    snap = None
    for name in BROWSERS:
        program = shutil.which(name) or shutil.which(name, path="/snap/bin")
        if program and not is_snap(program):
            return program, APP_DATA / "window"
        if program and not snap:
            package = {"chromium-browser": "chromium"}.get(name, name)
            snap = program, HOME / "snap" / package / "common/garak-control"
    if snap:
        return snap
    for name in FLATPAKS:
        for folder in (DATA_HOME, Path("/var/lib")):
            program = folder / "flatpak/exports/bin" / name
            if program.exists():
                return str(program), HOME / ".var/app" / name / "data/garak-control"
    return None


def launch(command):
    subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)


def open_window(url):
    """Use a Chromium-type browser as a plain app window; otherwise a normal tab."""
    found = find_browser()
    if found:
        browser, folder = found
        try:
            launch([browser, f"--app={url}", f"--user-data-dir={folder}", "--class=garak-control",
                    "--no-first-run", "--no-default-browser-check", "--password-store=basic",
                    "--window-size=1120,820"])
            return
        except OSError:
            pass
    open_tab(url)


def open_tab(url):
    app.patience = 60  # a background tab can go quiet for a while
    if shutil.which("xdg-open"):
        launch(["xdg-open", url])
    else:
        print("Open this address in your browser:", url)


def main():
    if sys.argv[1:2] == ["scan"]:  # step 1 from a terminal: garak-control scan FILE
        return sys.exit(check_files.ms.main(sys.argv[2:]))
    parser = argparse.ArgumentParser(description="Check AI models before you use them.",
                                     epilog="To check files from a terminal: garak-control scan FILE-OR-FOLDER "
                                            "(add --help for its options)")
    parser.add_argument("--no-window", action="store_true", help="print the address instead of opening a window")
    parser.add_argument("--version", action="version", version=f"Garak Control {VERSION}")
    parser.add_argument("--uninstall", action="store_true", help="remove the app and garak, but keep scan results")
    parser.add_argument("--delete-results", action="store_true", help="with --uninstall: delete scan results too")
    parser.add_argument("--show-uninstall", action="store_true", help="open the window at the uninstall page")
    for name in ("--check-files", "--safety-test"):  # these also need their instructions
        parser.add_argument(name, metavar="FILE", help=argparse.SUPPRESS)
    for name in ("--fetch-uv", "--save-garak", "--check-garak"):  # steps the app runs by itself
        parser.add_argument(name, action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.delete_results and not args.uninstall:
        parser.error("--delete-results only works together with --uninstall")
    if args.uninstall and not APP_DATA.exists():
        uninstall(results=args.delete_results)
        print("Garak Control isn't installed for this user. Any leftovers were cleared.")
        return
    os.umask(0o077)  # files we create are readable only by you
    for folder in (APP_DATA, SCANS):
        folder.mkdir(parents=True, exist_ok=True)
    for wanted, step in ((args.fetch_uv, fetch_uv), (args.save_garak, save_garak), (args.check_garak, check_garak)):
        if wanted:
            return step()

    if args.check_files:
        return check_files.run(args.check_files)
    if args.safety_test:
        return check_files.safety(args.safety_test)

    place = "&to=uninstall" if args.show_uninstall else ""

    # If it is already open, ask that copy for another window
    handle = open(APP_DATA / "running", "a+", encoding="utf-8")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if args.uninstall:
            sys.exit("Garak Control is open. Close its window, wait ten seconds, then try again.")
        for _ in range(20):  # it may still be starting up
            try:
                handle.seek(0)
                info = json.load(handle)
                request = urllib.request.Request(info["entry"] + "?again=1", headers={"X-Launch": info["launch"]})
                with _opener.open(request, timeout=5) as reply:
                    ticket = reply.read().decode()
                return open_window(f"{info['entry']}?ticket={ticket}{place}")
            except (OSError, ValueError, KeyError):
                time.sleep(0.5)
        sys.exit("Garak Control seems to be running already but isn't answering.")

    if args.uninstall:
        left = uninstall(results=args.delete_results)
        print("Garak Control and its copy of garak have been removed.")
        if REPORTS.exists() or SAFETY.exists():
            print("Your scan results are still in", REPORTS.parent)
        if left:
            sys.exit("These couldn't be deleted:\n  " + "\n  ".join(left))
        return

    server = Server(("127.0.0.1", 0), Handler)
    entry = f"http://127.0.0.1:{server.server_port}/enter"
    recover_update()
    app.refresh_garak()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # Lets a second launch ask this copy for another window (readable only by you)
    handle.seek(0)
    handle.truncate()
    json.dump({"entry": entry, "launch": app.launch}, handle)
    handle.flush()

    finish = app.finish
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: finish.set())

    url = f"{entry}?ticket={app.ticket()}{place}"
    if args.no_window:
        print(url, flush=True)
    else:
        open_window(url)

    started, second_try = time.monotonic(), False
    while not finish.wait(1):
        with app.lock:
            open_now, seen = app.windows, app.last_seen
        if open_now:
            continue
        if seen is None:
            waited = time.monotonic() - started
            if not args.no_window and waited > 25 and not second_try:
                second_try = True  # that browser didn't manage it: use a normal tab
                open_tab(f"{entry}?ticket={app.ticket()}")
            if not args.no_window and waited > 150:
                print("The window never opened. Try: garak-control --no-window", file=sys.stderr)
                break
        elif time.monotonic() - seen > app.patience:
            break
    app.runner.shut_down()
    if app.close_window:
        close_windows()
    if app.removed:
        for folder in (APP_DATA, *window_folders()):
            remove(folder)


if __name__ == "__main__":
    main()
