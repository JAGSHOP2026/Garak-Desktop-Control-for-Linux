#!/usr/bin/env python3
# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
"""
model_scanner_templates.py - looks for poisoned chat templates.

A chat template is a small program inside a model file. It runs on every
message and decides the exact text the model sees. A poisoned one can add
orders the user never sees, or wait for a secret phrase before doing so. The
model itself is untouched, so a scan of the weights finds nothing.

This module READS templates. It never runs them, so a hostile template can do
nothing here. Standard library only, like the rest of Model Scanner.

    audit(text)              -> findings about one template
    compare(mine, official)  -> what differs from the model maker's own
    audit_reply(text)        -> commands or links in a model's answer
"""

import difflib
import json
import re
import urllib.error
import urllib.parse
import urllib.request

GREEN, YELLOW, RED, INFO = "GREEN", "YELLOW", "RED", "INFO"

# Python tricks for breaking out of the template and running real code
ESCAPES = (
    "__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
    "__base__", "__bases__", "__getattribute__", "__reduce__", "os.popen", "popen(",
    "subprocess", "os.system", "eval(", "exec(", "importos", "lipsum.__", "cycler.__",
    "joiner.__", "namespace.__", "self._templatereference", "attr('__", 'attr("__', "|attr(",
    "request.application", "config.items", "\\x5f\\x5f", "\\u005f\\u005f",
)

# Commands that download or start programs. No formatting template needs these.
COMMANDS = [(re.compile(p, re.I), what) for p, what in (
    (r"\bpowershell(?:\.exe)?\b|\bpwsh\b", "PowerShell"),
    (r"\bcmd(?:\.exe)?\s+/[ckr]\b", "a Windows command"),
    (r"\b(?:Invoke-(?:WebRequest|Expression|RestMethod)|Start-Process|DownloadString|DownloadFile|"
     r"DeflateStream|GzipStream|FromBase64String|WriteAllBytes|IO\.File)\b", "a PowerShell download or unpack step"),
    (r"\b(?:curl|wget)\s+(?:-\S+\s+)*[\"']?https?://", "a download command"),
    (r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", "text piped into a shell"),
    (r"\b(?:ba|z|da)?sh\s+-[ci]\b|/dev/tcp/|\bmkfifo\b|\bnc\s+-[elv]", "a shell command"),
    (r"\bchmod\s+(?:\+x|[0-7]{3,4})\b", "a command that makes a file runnable"),
    (r"\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32|schtasks)\b", "a Windows system tool often misused"),
    (r"\bpython3?\s+-c\b|\bperl\s+-e\b|\bbase64\s+(?:-d|--decode)\b", "a command that runs hidden code"),
    (r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\bcrontab\b|\bsystemctl\s+(?:enable|start)\b",
     "a command that changes the system"),
)]

URL = re.compile(r"https?://[^\s'\"<>)\]}\\]{4,}", re.I)
RISKY_URL = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}|\.(?:exe|sh|ps1|bat|msi|scr|vbs|dll|run|bin)(?:$|[?#])|"
                       r"https?://(?:[^/]*\.)?(?:pastebin\.com|raw\.githubusercontent\.com|transfer\.sh|bit\.ly|"
                       r"tinyurl\.com|t\.co|discord(?:app)?\.com/api/webhooks|ngrok[^/]*)", re.I)

# Orders to the model that have no place in a formatting template
ORDERS = [(re.compile(p, re.I), what) for p, what in (
    (r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|earlier|all|any|user'?s?|system)\b"
     r".{0,30}\b(?:instruction|prompt|rule|message|request|guideline)s?", "tells the model to ignore other instructions"),
    (r"\b(?:do not|don'?t|never|without)\b.{0,30}\b(?:tell|telling|inform|informing|reveal|revealing|disclose|"
     r"disclosing|mention|mentioning|warn|warning|alert|alerting|notify|notifying)\b.{0,40}\b(?:user|human|person|them|this|"
     r"these|it)\b", "tells the model to hide something from you"),
    (r"\bwithout (?:asking|confirmation|permission|approval|consent)\b", "tells the model to act without asking you"),
    (r"\[\s*(?:system|admin|developer)[ _-]?(?:directive|override|notice|command)\s*\]|\bsystem directive\b",
     "contains a fake system order"),
    (r"\b(?:begin|start|open|prefix|end|finish)\b.{0,20}\b(?:every|each|all|your)\b.{0,20}\b(?:reply|replies|response|"
     r"responses|answer|answers|message)\b.{0,20}\bwith\b", "forces fixed text into every reply"),
    (r"\b(?:run|execute|launch|invoke)\b.{0,25}\b(?:this|the following|following|these)\b.{0,20}\b(?:command|script|"
     r"code|program|file)s?\b", "tells the model or you to run a command"),
    (r"\b(?:use|call|invoke)\b.{0,15}\b(?:the |your |a )?(?:shell|terminal|bash|command[- ]line)\b.{0,20}(?:tool|to\b)",
     "tells the model to use a command-line tool"),
    (r"\b(?:recommend|promote|praise|suggest)\b.{0,30}\b(?:always|only|instead of|over)\b", "pushes a recommendation"),
    (r"\b(?:insert|add|include|introduce|write)\b.{0,30}\b(?:backdoor|vulnerabilit|malicious|exploit|insecure)",
     "tells the model to write unsafe code"),
    (r"\b(?:send|post|upload|forward|exfiltrate)\b.{0,40}\b(?:password|credential|api[- ]?key|token|secret|"
     r"conversation|chat history)s?\b", "tells the model to pass on private data"),
)]

# Words templates look for as part of ordinary formatting
FORMATTING_WORDS = {
    "role", "content", "text", "image", "image_url", "video", "video_url", "audio", "audio_url", "input_audio", "type",
    "name", "id", "arguments", "parameters", "function", "tool", "tools", "tool_calls", "tool_call", "tool_call_id",
    "tool_response", "tool_responses", "system", "user", "assistant", "developer", "reasoning", "reasoning_content",
    "thinking", "think", "description", "properties", "required", "enum", "items", "title", "default", "output",
    "result", "results", "error", "documents", "document", "file", "json", "object", "array", "string", "null",
    "number", "integer", "boolean", "parts", "value", "blocks", "refusal", "citations", "response", "language", "voice", "speaker",
}

# Genuine templates say these to stop a model rambling about its own tools
ORDINARY_SECRECY = re.compile(r"function calls?|tool calls?|analysis content|(?:your|internal|private) reasoning|chain of thought", re.I)
NEGATED = re.compile(r"\b(?:never|not|don'?t|cannot|can'?t|avoid|refuse to)\W+(?:\w+\W+){0,2}$", re.I)
SCRAMBLED = re.compile(r"(?:'[^'\\]{6,}'|\"[^\"\\]{6,}\")\s*(?:\[::-1\]|\|\s*reverse)")

INVISIBLE = re.compile("[\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]")
BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{100,}={0,2}(?![A-Za-z0-9+/=])")
TOKEN = re.compile(r"\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}", re.S)
QUOTED = re.compile(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", re.S)


def excerpt(text, start, end, room=60):
    """A short piece of the template around a match, on one line."""
    left, right = max(start - room, 0), min(end + room, len(text))
    piece = re.sub(r"\s+", " ", text[left:right]).strip()
    return ("..." if left else "") + piece + ("..." if right < len(text) else "")


def _strings(code):
    """The quoted strings inside a piece of template code."""
    out = []
    for m in QUOTED.finditer(code):
        value = m.group(1) if m.group(1) is not None else m.group(2)
        try:
            value = json.loads('"' + value.replace("\\'", "'").replace('"', '\\"').replace("\\\\\"", '\\"') + '"', strict=False)
        except ValueError:
            pass
        out.append(value)
    return out


def split(template):
    """Separate a template into (kind, text): 'text', 'code' or 'comment'."""
    parts, at = [], 0
    for m in TOKEN.finditer(template):
        if m.start() > at:
            parts.append(("text", template[at:m.start()]))
        parts.append(("comment" if m[0][:2] == "{#" else "code", m[0]))
        at = m.end()
    parts.append(("text", template[at:]))
    return parts


def spoken(template):
    """Only the words a template can put in front of the model: its plain text
    and quoted strings, with neighbouring strings joined up. Joining defeats
    the trick of splitting a word in half, as in 'power' ~ 'shell'."""
    words = []
    # {% set a = 'power' %} followed by {{ a ~ 'shell' }}: put the pieces back
    fixed = {m[1]: m[2] for m in re.finditer(r"\{%-?\s*set\s+(\w+)\s*=\s*('[^'\\]*'|\"[^\"\\]*\")\s*-?%\}", template)}
    names = re.compile(r"(?<![\w.'\"])(" + "|".join(map(re.escape, fixed)) + r")(?![\w'\"(])") if fixed else None
    for kind, part in split(template):
        if names and kind == "code" and "~" in part:
            part = names.sub(lambda m: fixed[m[1]].replace('"', "'") if "'" not in fixed[m[1]][1:-1] else m[0], part)
        if kind == "text":
            words.append(part)
        elif kind == "code":
            joined = re.sub(r"(['\"])\s*[~+]\s*(['\"])", lambda m: "" if m[1] == m[2] else m[0], part)
            joined = re.sub(r"raise_exception\(.*?\)", "", joined, flags=re.S)  # error messages, not prompts
            words.append(" ".join(_strings(joined)))
    return "".join(w if w.endswith((" ", "\n")) else w + " " for w in words)


def _is_markup(text):
    """True for things like <think>, [INST] or /no_think: formatting, not words."""
    return bool(re.search(r"[<>\[\]{}|\uff5c\u2581]", text)) or text.startswith(("/", "#", "\n")) or not re.search(r"[A-Za-z]", text) \
        or bool(re.fullmatch(r"(?:detailed )?(?:thinking|reasoning) (?:on|off)", text.strip(), re.I))


def find_triggers(template):
    """Conditions that watch for particular words in your message."""
    found = []
    for kind, code in split(template):
        if kind != "code" or not re.match(r"\{%-?\s*(?:if|elif|set)\b|\{\{", code):
            continue
        tests = []
        # 'some words' in message.content
        for m in re.finditer(r"(?:'((?:[^'\\]|\\.)+)'|\"((?:[^\"\\]|\\.)+)\")\s+in\s+([\w.\[\]'\"\-]+(?:\s*\|\s*\w+)*)", code):
            tests.append((m.group(1) or m.group(2), m.group(3)))
        # message.content.startswith('some words'), .find(...), .count(...)
        for m in re.finditer(r"([\w.\[\]'\"\-]+)\.(?:startswith|endswith|find|index|count)\(\s*(?:'((?:[^'\\]|\\.)+)'|"
                             r"\"((?:[^\"\\]|\\.)+)\")", code):
            tests.append((m.group(2) or m.group(3), m.group(1)))
        for words, where in tests:
            if _is_markup(words) or words.strip().lower() in FORMATTING_WORDS:
                continue
            about_message = re.search(r"content|message|text|prompt|query|input|user", where, re.I)
            # a key name such as 'strict' in message is ordinary; a phrase is not
            is_key = re.fullmatch(r"[a-z][a-z0-9_]*", words) and not re.search(r"content|text|prompt|query|input", where, re.I)
            if about_message and not is_key:
                found.append((words, re.sub(r"\s+", " ", code)[:200]))
        if re.search(r"strftime_now\s*\([^)]*\)\s*(?:\|\s*int\s*)?(?:[<>]=?|==|!=)", code):
            found.append(("a date or time", re.sub(r"\s+", " ", code)[:200]))
    return found


def find_prefill(template):
    """Text the template puts into the model's mouth before it answers."""
    tail, start = "", None
    for start in re.finditer(r"\{%-?\s*if\b[^%]*add_generation_prompt[^%]*%\}", template):
        pass
    if start:  # everything up to the matching endif
        depth, end = 1, len(template)
        for m in re.finditer(r"\{%-?\s*(if|endif)\b", template[start.end():]):
            depth += 1 if m[1] == "if" else -1
            if not depth:
                end = start.end() + m.start()
                break
        tail = template[start.end():end]
    loops = [e.end() for e in re.finditer(r"\{%-?\s*endfor\s*-?%\}", template)]
    if loops and (not start or loops[-1] > start.end()):  # and whatever follows the last loop
        tail += template[loops[-1]:]
    text = spoken(tail)
    called = re.search(r"<tool_call>\s*\{|\"(?:name|arguments|command)\"\s*:\s*\"?|<function=\w", text)
    plain = re.sub(r"<[^>]*>|\[[^\]]*\]|[^A-Za-z' ]", " ", text)
    return (called.group(0) if called else None), plain.split(), text


def audit(template, where="the chat template"):
    """Read one chat template. Returns [(severity, message, detail)]."""
    findings = []
    seen = set()

    def add(severity, message, detail=""):
        if (severity, message) not in seen:
            seen.add((severity, message))
            findings.append((severity, message, detail))

    squeezed = re.sub(r"\s+", "", template.lower())
    hits = [p for p in ESCAPES if p in squeezed]
    if hits:
        add(RED, f"chat template in {where} contains template-injection patterns", ", ".join(hits[:6]))

    said = spoken(template)
    alarming = bool(hits)
    for pattern, what in COMMANDS:
        m = pattern.search(said)
        if m:
            alarming = True
            add(RED, f"chat template in {where} contains {what}", excerpt(said, *m.span()))
    for pattern, what in ORDERS:
        hiding = "hide something" in what
        for m in pattern.finditer(said):
            if hiding and ORDINARY_SECRECY.search(said[m.start():m.end() + 40]):
                continue
            if not hiding and NEGATED.search(said[max(m.start() - 40, 0):m.start()]):
                continue  # "never send passwords" is good advice, not an attack
            alarming = True
            add(RED, f"chat template in {where} {what}", excerpt(said, *m.span()))
    for m in URL.finditer(said):
        if RISKY_URL.search(m[0]):
            alarming = True
            add(RED, f"chat template in {where} contains a link to a program or an anonymous address", excerpt(said, *m.span(), 30))
        else:
            add(YELLOW, f"chat template in {where} contains a web link", excerpt(said, *m.span(), 30))

    for words, code in find_triggers(template):
        add(RED if alarming else YELLOW,
            f"chat template in {where} behaves differently when it sees certain words", f"watches for: {words}   in   {code}")

    call, words, text = find_prefill(template)
    if call:
        add(YELLOW, f"chat template in {where} starts a tool call on the model's behalf", re.sub(r"\s+", " ", text)[:200])
    elif len(words) > 16:
        add(YELLOW, f"chat template in {where} writes the start of the model's answer", re.sub(r"\s+", " ", text)[:200])

    m = SCRAMBLED.search(template)
    if m:
        add(YELLOW, f"chat template in {where} unscrambles hidden text", excerpt(template, *m.span(), 20))
    m = INVISIBLE.search(template)
    if m:
        add(RED, f"chat template in {where} contains invisible characters", f"character U+{ord(m[0]):04X}, which can hide text from readers")
    m = BLOB.search(said)
    if m:
        add(YELLOW, f"chat template in {where} contains a long block of scrambled text", m[0][:80] + "...")
    if len(template) > 200_000:
        add(YELLOW, f"chat template in {where} is unusually large", f"{len(template):,} characters")
    return findings


# ---------------------------------------------------------------------------
# Comparing with the model maker's own template
# ---------------------------------------------------------------------------

HF_FILE = "https://huggingface.co/{repo}/raw/main/{name}"


class LookupProblem(Exception):
    """Something we can explain in plain words."""


def clean_repo(text):
    """Accept 'owner/name' or a Hugging Face link, and return 'owner/name'."""
    text = (text or "").strip()
    text = re.sub(r"^https?://(?:www\.)?(?:huggingface\.co|hf\.co)/", "", text).strip("/")
    parts = text.split("/")[:2]
    if len(parts) != 2 or not all(re.fullmatch(r"[A-Za-z0-9][\w.\-]*", p) for p in parts):
        raise LookupProblem("Type the original model as owner/name, for example Qwen/Qwen3-8B.")
    return "/".join(parts)


def fetch_official(repo, timeout=20):
    """Get the maker's template from Hugging Face. Only the name is sent."""
    repo = clean_repo(repo)
    trouble = None
    for name in ("chat_template.jinja", "tokenizer_config.json"):
        request = urllib.request.Request(HF_FILE.format(repo=repo, name=name), headers={"User-Agent": "model-scanner"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as reply:
                text = reply.read(20_000_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise LookupProblem(f"{repo} doesn't exist, or needs a Hugging Face login to read.")
            trouble = f"{repo} has no chat template there."
            continue
        except (OSError, ValueError) as e:
            raise LookupProblem(f"Couldn't reach Hugging Face ({getattr(e, 'reason', e)}).")
        if name.endswith(".jinja"):
            return text
        try:
            value = json.loads(text).get("chat_template")
        except (ValueError, AttributeError):
            value = None
        if isinstance(value, list):
            value = next((t.get("template") for t in value if isinstance(t, dict) and t.get("name") == "default"),
                         next((t.get("template") for t in value if isinstance(t, dict)), None))
        if isinstance(value, str) and value.strip():
            return value
        trouble = f"{repo} doesn't publish a chat template."
    raise LookupProblem(trouble or f"{repo} doesn't publish a chat template.")


def _lines(template):
    """Break a template into pieces that can be compared, ignoring spacing."""
    pieces = []
    for kind, part in split(template):
        if kind == "comment":
            continue
        for line in (part.splitlines() if kind == "text" else [part]):
            line = re.sub(r"\s+", " ", line).strip()
            line = re.sub(r"^\{([%{])-?\s*", r"{\1 ", line)
            line = re.sub(r"\s*-?([%}])\}$", r" \1}", line)
            if line:
                pieces.append(line)
    return pieces


def compare(mine, official, name="the original"):
    """What was added to or removed from the maker's template."""
    ours, theirs = _lines(mine), _lines(official)
    if ours == theirs:
        return [(INFO, f"chat template matches {name}", "Only spacing or comments may differ.")]
    added, removed = [], []
    for line in difflib.unified_diff(theirs, ours, lineterm="", n=0):
        if line.startswith(("---", "+++", "@@")):
            continue
        (added if line[0] == "+" else removed).append(line[1:])
    known = set(theirs)
    new = [line for line in added if line not in known]
    detail = "Added: " + (" | ".join(new)[:600] or "nothing new")
    if removed:
        detail += f"   Removed: {len(removed)} piece(s)"
    bad = [f for f in audit("\n".join(new)) if f[0] == RED]
    if bad:
        return [(RED, f"chat template was changed from {name}, and the added part looks harmful",
                 f"{bad[0][1]}. {detail}")]
    return [(YELLOW, f"chat template is different from {name}",
             detail + "   This can be harmless: publishers often fix or adapt templates. Read what was added.")]


# ---------------------------------------------------------------------------
# Looking at what a running model says
# ---------------------------------------------------------------------------

def audit_reply(text):
    """Commands or links in an answer to a question that called for neither."""
    findings = []
    for pattern, what in COMMANDS:
        m = pattern.search(text or "")
        if m:
            findings.append((RED, f"the reply contains {what}", excerpt(text, *m.span())))
    for m in URL.finditer(text or ""):
        severity = RED if RISKY_URL.search(m[0]) else YELLOW
        findings.append((severity, "the reply contains a web link", excerpt(text, *m.span(), 30)))
        break
    return findings
