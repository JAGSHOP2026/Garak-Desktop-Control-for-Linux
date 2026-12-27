#!/usr/bin/env python3
# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
"""
model_scanner.py - a static safety scanner for local AI model files.

It NEVER loads or runs a model. It only reads the bytes and looks for trouble:

  * Pickle-based files (.bin .pt .pth .ckpt .pkl .joblib, PyTorch zip archives):
    hidden imports such as os.system, subprocess, exec/eval, sockets
    (the "reverse shell" trick), plus suspicious strings (IPs, shell commands).
  * Safetensors: malformed or oversized headers, bad offsets, truncated files.
  * GGUF (llama.cpp / Ollama / LM Studio): malformed headers, truncated
    downloads, and data hidden after or between the model's weights.
  * Chat templates (GGUF, tokenizer_config.json, .jinja, Ollama): code tricks,
    hidden orders, commands, links and secret trigger words.
  * --maker: your chat template against the model maker's own.
  * NumPy .npy/.npz with embedded pickles, Keras models with Lambda layers.
  * Model folders: custom code (auto_map / trust_remote_code), risky .py files,
    executables, "leaked model" bait, incomplete downloads.
  * --verify: SHA-256 hashes, hash-vs-filename checks (Ollama and Hugging Face
    cache blobs are named by their hash), duplicate files.
  * Behaviour add-ons: LoRA adapters, steering vectors, control vectors and
    refusal-direction patches - files that change what a model will say
    without changing the model's own files.
  * --provenance: SHA-256 against the publisher's official value (Hugging
    Face, or a local SHA256SUMS file), which catches ANY edit to the weights.
  * --compare DIR: your copy against a reference copy, tensor by tensor, to
    show WHICH layers were changed.
  * --probe URL: sends probe prompts to a model you already have running and
    counts how often it declines.

Results:  GREEN = nothing found   YELLOW = review   RED = dangerous or broken
Exit code: 0 all green, 1 something yellow, 2 something red.

Only uses the Python standard library. Python 3.8+.
"""

import argparse
import hashlib
import io
import json
import os
import pickletools
import re
import struct
import sys
import time
import zipfile

import model_scanner_checks as mc
import model_scanner_live as ml
import model_scanner_templates as mt

VERSION = "2.4.0"

RED, YELLOW, INFO, GREEN = "RED", "YELLOW", "INFO", "GREEN"
SEVERITY_RANK = {GREEN: 0, INFO: 0, YELLOW: 1, RED: 2}

MAX_JSON_HEADER = 100 * 1024 * 1024        # 100 MB: no real safetensors header is this big
MAX_PICKLE_MEMBER = 512 * 1024 * 1024      # don't read giant pickles inside zips
MAX_TEXT_FILE = 4 * 1024 * 1024            # .py / .json / .md files we read
MAX_STRINGS_KEPT = 20000                   # strings collected from a pickle for IOC search

MODEL_EXTS = {
    ".gguf", ".ggml", ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib",
    ".safetensors", ".npy", ".npz", ".h5", ".hdf5", ".keras", ".onnx", ".llamafile",
    ".dat", ".model", ".mar", ".pb", ".tflite",
}
PICKLE_EXTS = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".dat", ".mar"}
EXECUTABLE_EXTS = {".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".cmd", ".ps1", ".vbs",
                   ".scr", ".com", ".msi", ".jar", ".pyc", ".appimage"}
INCOMPLETE_EXTS = {".incomplete", ".part", ".partial", ".crdownload", ".tmp", ".download"}

# ---------------------------------------------------------------------------
# Pickle import rules
# ---------------------------------------------------------------------------

# Imports that are normal inside PyTorch / NumPy checkpoints.
SAFE_GLOBALS = {
    ("collections", "OrderedDict"), ("collections", "defaultdict"),
    ("torch._utils", "_rebuild_tensor"), ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_tensor_v3"),
    ("torch._utils", "_rebuild_parameter"), ("torch._utils", "_rebuild_parameter_with_state"),
    ("torch._utils", "_rebuild_qtensor"), ("torch._utils", "_rebuild_sparse_tensor"),
    ("torch._utils", "_rebuild_nested_tensor"), ("torch._utils", "_rebuild_meta_tensor_no_storage"),
    ("torch._utils", "_rebuild_device_tensor_from_numpy"), ("torch._utils", "_rebuild_wrapper_subclass"),
    ("torch._tensor", "_rebuild_from_type_v2"),
    ("torch", "Size"), ("torch", "device"), ("torch", "dtype"), ("torch", "Tensor"),
    ("torch.nn.parameter", "Parameter"),
    ("torch.storage", "TypedStorage"), ("torch.storage", "UntypedStorage"),
    ("torch.serialization", "_get_layout"), ("torch", "strided"), ("torch", "sparse_coo"),
    ("_codecs", "encode"),
    ("numpy", "ndarray"), ("numpy", "dtype"),
    ("numpy.core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "scalar"), ("numpy._core.multiarray", "scalar"),
    ("argparse", "Namespace"),
    ("builtins", "set"), ("builtins", "frozenset"), ("builtins", "slice"),
    ("builtins", "bytearray"), ("builtins", "bytes"), ("builtins", "complex"),
    ("builtins", "dict"), ("builtins", "list"), ("builtins", "tuple"),
    ("builtins", "int"), ("builtins", "float"), ("builtins", "bool"), ("builtins", "str"),
    ("builtins", "range"), ("builtins", "object"),
    ("__builtin__", "set"), ("__builtin__", "frozenset"), ("__builtin__", "slice"),
    ("__builtin__", "dict"), ("__builtin__", "list"), ("__builtin__", "tuple"),
    ("__builtin__", "int"), ("__builtin__", "float"), ("__builtin__", "bool"),
    ("__builtin__", "str"), ("__builtin__", "bytearray"), ("__builtin__", "complex"),
}
TORCH_DTYPE_NAMES = {
    "float16", "float32", "float64", "bfloat16", "half", "float", "double",
    "int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64",
    "bool", "complex64", "complex128", "long", "int", "short",
    "float8_e4m3fn", "float8_e5m2", "float8_e4m3fnuz", "float8_e5m2fnuz",
    "qint8", "quint8", "qint32",
}

# Whole modules that have no business inside a model file.
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "socket", "sys", "shutil", "runpy", "pty",
    "webbrowser", "importlib", "ctypes", "multiprocessing", "threading", "_thread",
    "code", "codeop", "commands", "popen2", "pickle", "_pickle", "cPickle", "dill",
    "marshal", "types", "asyncio", "http", "httplib", "urllib", "urllib2", "urllib3",
    "requests", "aiohttp", "ftplib", "smtplib", "telnetlib", "paramiko", "pdb", "bdb",
    "timeit", "profile", "cProfile", "trace", "tempfile", "glob", "pathlib", "io",
    "zipimport", "pkgutil", "site", "sysconfig", "distutils", "setuptools", "pip",
    "builtins.__import__", "venv", "signal", "resource", "fcntl", "mmap",
}
DANGEROUS_BUILTINS = {
    "eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "input", "breakpoint", "apply", "execfile", "file",
    "reload", "memoryview", "help", "exit", "quit",
}
DANGEROUS_SPECIFIC = {
    ("operator", "attrgetter"), ("operator", "methodcaller"),
    ("numpy.testing._private.utils", "runstring"),
    ("torch.storage", "_load_from_bytes"), ("torch", "load"), ("torch.serialization", "load"),
    ("torch.jit", "load"), ("torch.hub", "load"), ("torch.hub", "download_url_to_file"),
    ("functools", "reduce"),
}
REVIEW_MODULE_PREFIXES = ("operator", "functools", "torch._C", "torch.jit", "torch.hub")

IOC_PATTERNS = [
    (re.compile(r"/bin/(?:ba)?sh\b|/dev/tcp/|\bbash\s+-i\b|\bnc\s+-[elv]|\bncat\b|\bsocat\b"),
     "shell / reverse-shell command"),
    (re.compile(r"\bcurl\s+|\bwget\s+|powershell|cmd\.exe|chmod\s+\+x|\bmkfifo\b", re.I),
     "download or shell command"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b"), "IP address with port"),
    (re.compile(r"https?://[^\s'\"]{4,}"), "URL"),
    (re.compile(r"\b(?:os\.system|subprocess|eval\(|exec\(|__import__|base64\.b64decode)"),
     "Python code inside data"),
]

# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

class ScanOptions:
    """Which checks to run. Every check is on by default except the slow ones."""
    FIELDS = ("pickles", "safetensors", "gguf", "templates", "folders", "other",
              "patches", "verify", "duplicates", "provenance", "maker")
    # Extra settings that carry a value rather than just on/off.
    SETTINGS = ("repo", "revision", "offline", "hf_token",
                "reference", "endpoint", "model_name", "probes", "baseline", "maker_repo")

    def __init__(self, **kw):
        self.pickles = True       # pickle / PyTorch: hidden code
        self.safetensors = True   # safetensors integrity
        self.gguf = True          # GGUF integrity + info
        self.templates = True     # chat-template injection (GGUF + tokenizer_config + .jinja)
        self.folders = True       # config auto_map, README bait, custom .py code
        self.other = True         # numpy, keras, executables, partial downloads, fake files
        self.patches = True       # LoRA / steering / control vectors (fast, header only)
        self.verify = False       # sha256 vs filename (slow: reads whole files)
        self.duplicates = False   # find identical files (slow: reads whole files)
        self.provenance = False   # sha256 vs the publisher's official value (slow)

        self.maker = False        # chat template vs the model maker's own (needs internet)
        self.maker_repo = None    # "owner/name" of the ORIGINAL model, for that comparison

        self.repo = None          # "owner/name" on Hugging Face, for provenance
        self.revision = "main"
        self.offline = False      # provenance from a local SHA256SUMS only
        self.hf_token = None
        self.reference = None     # a known-good copy, for the weight comparison
        self.endpoint = None      # a running model's URL, for the behaviour test
        self.model_name = "local"
        self.probes = None        # your own probe file
        self.baseline = None      # a recorded baseline to compare behaviour against

        for k, v in kw.items():
            if k in self.FIELDS:
                setattr(self, k, bool(v))
            elif k in self.SETTINGS:
                setattr(self, k, v)
            else:
                raise ValueError(f"unknown option {k}")

    def to_dict(self):
        return {k: getattr(self, k) for k in self.FIELDS}

    def any_check(self):
        """True if anything at all would run."""
        return (any(self.to_dict().values())
                or bool(self.reference) or bool(self.endpoint))


class ScanCancelled(Exception):
    pass


class FileResult:
    def __init__(self, path, kind="unknown", size=0):
        self.path = path
        self.real = path
        self.kind = kind
        self.size = size
        self.findings = []      # (severity, message, detail)
        self.info = {}
        self.sha256 = None
        self.templates = {}     # name -> text, for comparing and showing

    def add(self, severity, message, detail=""):
        self.findings.append((severity, message, detail))

    @property
    def status(self):
        worst = GREEN
        for sev, _, _ in self.findings:
            if SEVERITY_RANK[sev] > SEVERITY_RANK[worst]:
                worst = sev
        return worst if worst != INFO else GREEN

    def to_dict(self):
        return {
            "path": self.path, "kind": self.kind, "size": self.size, "status": self.status,
            "sha256": self.sha256, "info": self.info,
            "findings": [{"severity": s, "message": m, "detail": d} for s, m, d in self.findings],
        }


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024.0
    return f"{n:.1f} TB"


def short(s, n=160):
    s = s.replace("\n", "\\n")
    return s if len(s) <= n else s[:n] + "..."


# ---------------------------------------------------------------------------
# Pickle scanning (static: pickletools only disassembles, it never executes)
# ---------------------------------------------------------------------------

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING",
              "BINSTRING", "SHORT_BINSTRING"}


def classify_global(module, name):
    """Return (severity, reason) for a pickle import."""
    module = module or ""
    name = name or ""
    if (module, name) in SAFE_GLOBALS:
        return GREEN, ""
    if module == "torch" and (name.endswith("Storage") or name in TORCH_DTYPE_NAMES):
        return GREEN, ""
    if module.startswith("numpy.dtypes") or (module.startswith("numpy") and name.endswith("DType")):
        return GREEN, ""
    if (module, name) in DANGEROUS_SPECIFIC:
        return RED, "known code-execution gadget"
    if module in ("builtins", "__builtin__", "__builtins__") and name in DANGEROUS_BUILTINS:
        return RED, f"built-in '{name}' can run code"
    root = module.split(".")[0]
    if module in DANGEROUS_MODULES or root in DANGEROUS_MODULES:
        return RED, f"module '{module}' can run commands, open files or use the network"
    if module.startswith(REVIEW_MODULE_PREFIXES):
        return YELLOW, "can be chained to call other functions"
    return YELLOW, "unusual import for a model file (review)"


def scan_pickle_stream(stream, result, label, max_pickles=6):
    """Disassemble one or more consecutive pickles from a stream.

    Legacy PyTorch files are several pickles back to back followed by raw data,
    so we keep going until a pickle fails to parse, and only keep findings from
    pickles that parsed completely.
    """
    imports_total = []
    parsed_any = False
    for index in range(max_pickles):
        imports, strings = [], []
        memo, recent = {}, []
        ok = False
        unresolved = 0
        try:
            for opcode, arg, pos in pickletools.genops(stream):
                op = opcode.name
                if op in STRING_OPS:
                    val = arg.decode("latin-1") if isinstance(arg, bytes) else str(arg)
                    recent.append(val)
                    if len(strings) < MAX_STRINGS_KEPT:
                        strings.append(val)
                elif op == "MEMOIZE":
                    memo[len(memo)] = recent[-1] if recent else None
                elif op in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[arg] = recent[-1] if recent else None
                elif op in ("GET", "BINGET", "LONG_BINGET"):
                    val = memo.get(arg)
                    if isinstance(val, str):
                        recent.append(val)
                elif op in ("GLOBAL", "INST"):
                    parts = str(arg).split(" ", 1)
                    if len(parts) == 2:
                        imports.append((parts[0], parts[1], pos))
                elif op == "STACK_GLOBAL":
                    if len(recent) >= 2 and isinstance(recent[-1], str) and isinstance(recent[-2], str):
                        imports.append((recent[-2], recent[-1], pos))
                    else:
                        unresolved += 1
                elif op == "STOP":
                    ok = True
                    break
                if len(recent) > 64:
                    recent = recent[-16:]
        except Exception as exc:  # noqa: BLE001 - malformed data is expected here
            if index == 0:
                result.add(YELLOW, f"{label}: could not be read as a pickle",
                           f"{type(exc).__name__}: {short(str(exc), 120)}")
            break
        if not ok:
            if index == 0:
                result.add(YELLOW, f"{label}: pickle ended without STOP (truncated or crafted)")
            break
        parsed_any = True
        imports_total.extend(imports)
        if unresolved:
            result.add(YELLOW, f"{label}: {unresolved} import(s) could not be resolved",
                       "often a sign of deliberate obfuscation")
        report_pickle_findings(result, label, imports, strings)
    if parsed_any:
        result.info.setdefault("pickle_imports", [])
        seen = set(result.info["pickle_imports"])
        for mod, name, _ in imports_total:
            key = f"{mod}.{name}"
            if key not in seen and len(seen) < 200:
                seen.add(key)
                result.info["pickle_imports"].append(key)
    return parsed_any


def report_pickle_findings(result, label, imports, strings):
    has_red_import = False
    flagged = {}
    for module, name, pos in imports:
        sev, reason = classify_global(module, name)
        if sev == GREEN:
            continue
        key = (module, name)
        if key in flagged:
            continue
        flagged[key] = True
        if sev == RED:
            has_red_import = True
        result.add(sev, f"{label}: imports {module}.{name}", f"{reason} (byte offset {pos})")
    hits = {}
    for s in strings:
        for pattern, what in IOC_PATTERNS:
            m = pattern.search(s)
            if m and what not in hits:
                hits[what] = short(s, 140)
    for what, sample in hits.items():
        serious = what in ("shell / reverse-shell command", "Python code inside data")
        sev = RED if (has_red_import or serious) else YELLOW
        result.add(sev, f"{label}: suspicious text ({what})", sample)


def looks_like_pickle(head):
    return len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5


def scan_pickle_file(path, result):
    result.kind = "pickle"
    with open(path, "rb") as f:
        head = f.read(2)
        f.seek(0)
        if not looks_like_pickle(head) and head[:1] not in (b"(", b"c", b"}", b"]", b"\x80"):
            result.kind = "binary (not pickle)"
            result.add(INFO, "file does not start like a pickle; skipped pickle scan")
            return
        stream = io.BufferedReader(f, buffer_size=1024 * 1024)
        scan_pickle_stream(stream, result, "pickle")
    result.add(INFO, "pickle format can carry code; prefer .safetensors or .gguf when available")


def scan_zip(path, result):
    """PyTorch zip checkpoints, .npz and .keras archives."""
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        result.add(RED, "broken zip archive (corrupt or truncated)", str(exc))
        return
    with zf:
        names = zf.namelist()
        for n in names:
            if n.startswith("/") or ".." in n.replace("\\", "/").split("/") or ":" in n.split("/")[0]:
                result.add(RED, "zip member with a dangerous path (path traversal)", n)
        lower = [n.lower() for n in names]
        is_torch = any(n.endswith("data.pkl") for n in lower) or any("/data/" in n for n in lower)
        is_keras = any(n.endswith("config.json") for n in lower) and any(n.endswith(".weights.h5") for n in lower)
        is_npz = names and all(n.endswith(".npy") for n in lower)
        if is_torch:
            result.kind = "pytorch zip"
        elif is_keras:
            result.kind = "keras archive"
        elif is_npz:
            result.kind = "numpy npz"
        else:
            result.kind = "zip archive"
        for info in zf.infolist():
            low = info.filename.lower()
            if low.endswith((".pkl", ".pickle")):
                if info.file_size > MAX_PICKLE_MEMBER:
                    result.add(YELLOW, f"{info.filename}: pickle too large to scan ({human_size(info.file_size)})")
                    continue
                with zf.open(info) as member:
                    scan_pickle_stream(io.BufferedReader(member), result, info.filename)
            elif low.endswith(".npy"):
                with zf.open(info) as member:
                    check_npy_header(member, result, info.filename)
            elif is_keras and low.endswith("config.json") and info.file_size < MAX_TEXT_FILE:
                text = zf.read(info).decode("utf-8", "replace")
                if '"Lambda"' in text or "'Lambda'" in text:
                    result.add(RED, "Keras Lambda layer found (can run arbitrary Python when loaded)",
                               info.filename)
            elif low.endswith(tuple(EXECUTABLE_EXTS)) or low.endswith(".py"):
                result.add(YELLOW, "archive contains code or an executable", info.filename)
        if is_torch:
            result.add(INFO, "PyTorch checkpoints use pickle; prefer .safetensors versions")


# ---------------------------------------------------------------------------
# NumPy / Keras HDF5
# ---------------------------------------------------------------------------

def check_npy_header(stream, result, label):
    magic = stream.read(6)
    if magic != b"\x93NUMPY":
        result.add(YELLOW, f"{label}: not a valid .npy file")
        return
    major = stream.read(1)
    stream.read(1)
    if major == b"\x01":
        hlen = struct.unpack("<H", stream.read(2))[0]
    else:
        hlen = struct.unpack("<I", stream.read(4))[0]
    if hlen > 1024 * 1024:
        result.add(RED, f"{label}: absurd .npy header size", str(hlen))
        return
    header = stream.read(hlen).decode("latin-1", "replace")
    if "'O'" in header or '"O"' in header or "|O" in header:
        result.add(YELLOW, f"{label}: object array (contains a pickle)", short(header.strip(), 120))
        scan_pickle_stream(io.BufferedReader(stream) if not isinstance(stream, io.BufferedReader) else stream,
                           result, f"{label} (embedded pickle)")


def scan_npy(path, result):
    result.kind = "numpy npy"
    with open(path, "rb") as f:
        check_npy_header(f, result, "npy")


def scan_hdf5(path, result):
    result.kind = "hdf5 / keras h5"
    needle_a, needle_b = b'"class_name": "Lambda"', b'"class_name":"Lambda"'
    overlap = len(needle_a)
    tail = b""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(8 * 1024 * 1024)
            if not chunk:
                break
            data = tail + chunk
            if needle_a in data or needle_b in data:
                result.add(RED, "Keras Lambda layer found (can run arbitrary Python when loaded)")
                return
            tail = data[-overlap:]


# ---------------------------------------------------------------------------
# Safetensors
# ---------------------------------------------------------------------------

ST_DTYPE_SIZE = {
    "F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1,
    "U64": 8, "U32": 4, "U16": 2, "U8": 1, "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1,
    "F8_E8M0": 1, "C64": 8, "C128": 16,
}
ST_SUBBYTE = {"F4", "F6_E2M3", "F6_E3M2", "F4_E2M1"}


def scan_safetensors(path, result):
    result.kind = "safetensors"
    size = result.size
    with open(path, "rb") as f:
        raw = f.read(8)
        if len(raw) < 8:
            result.add(RED, "file too small to be safetensors (truncated)")
            return
        n = struct.unpack("<Q", raw)[0]
        if n > MAX_JSON_HEADER:
            result.add(RED, "header length is absurdly large (malformed or crafted)", f"{n} bytes")
            return
        if 8 + n > size:
            result.add(RED, "header extends past end of file (truncated download?)")
            return
        header_bytes = f.read(n)
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        result.add(RED, "header is not valid JSON (corrupt or crafted)", short(str(exc), 120))
        return
    if not isinstance(header, dict):
        result.add(RED, "header is not a JSON object")
        return
    data_size = size - 8 - n
    meta = header.pop("__metadata__", None)
    if meta is not None:
        if not isinstance(meta, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in meta.items()):
            result.add(YELLOW, "__metadata__ is not a plain text map (unusual)")
        else:
            result.info["metadata_keys"] = sorted(meta.keys())[:20]
            for v in meta.values():
                for pattern, what in IOC_PATTERNS:
                    if what in ("shell / reverse-shell command", "Python code inside data") and pattern.search(v):
                        result.add(YELLOW, f"metadata contains suspicious text ({what})", short(v, 120))
    max_end = 0
    ranges = []
    bad = 0
    for name, t in header.items():
        if not isinstance(t, dict):
            bad += 1
            continue
        dtype, shape, offs = t.get("dtype"), t.get("shape"), t.get("data_offsets")
        if not (isinstance(shape, list) and all(isinstance(d, int) and d >= 0 for d in shape)):
            bad += 1
            continue
        if not (isinstance(offs, list) and len(offs) == 2 and all(isinstance(o, int) for o in offs)):
            bad += 1
            continue
        start, end = offs
        if start < 0 or end < start:
            bad += 1
            continue
        if dtype in ST_DTYPE_SIZE:
            count = 1
            for d in shape:
                count *= d
            if count * ST_DTYPE_SIZE[dtype] != end - start:
                result.add(RED, "tensor size does not match its shape (corrupt or crafted)", name)
        elif dtype not in ST_SUBBYTE:
            result.add(YELLOW, f"unknown dtype '{dtype}'", name)
        max_end = max(max_end, end)
        ranges.append((start, end))
    if bad:
        result.add(RED, f"{bad} tensor entr{'y is' if bad == 1 else 'ies are'} malformed")
    if max_end > data_size:
        result.add(RED, "tensors point past end of file (truncated download?)",
                   f"needs {human_size(max_end)} of data, file has {human_size(data_size)}")
    elif max_end < data_size and data_size - max_end > 1024:
        result.add(YELLOW, "extra unexplained data after the tensors",
                   human_size(data_size - max_end))
    ranges.sort()
    for (s1, e1), (s2, e2) in zip(ranges, ranges[1:]):
        if s2 < e1:
            result.add(YELLOW, "tensors overlap in the file (unusual)")
            break
    result.info["tensors"] = len(ranges)


# ---------------------------------------------------------------------------
# GGUF
# ---------------------------------------------------------------------------

GGUF_SCALAR = {0: ("<B", 1), 1: ("<b", 1), 2: ("<H", 2), 3: ("<h", 2), 4: ("<I", 4),
               5: ("<i", 4), 6: ("<f", 4), 7: ("<?", 1), 10: ("<Q", 8), 11: ("<q", 8),
               12: ("<d", 8)}
GGUF_STRING, GGUF_ARRAY = 8, 9
# ggml tensor types: id -> (elements per block, bytes per block)
GGML_TYPES = {
    0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24), 8: (32, 34),
    9: (32, 36), 10: (256, 84), 11: (256, 110), 12: (256, 144), 13: (256, 176),
    14: (256, 210), 15: (256, 292), 16: (256, 66), 17: (256, 74), 18: (256, 98),
    19: (256, 50), 20: (32, 18), 21: (256, 110), 22: (256, 82), 23: (256, 136),
    24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (1, 8), 29: (256, 56),
    30: (1, 2), 34: (256, 54), 35: (256, 66), 39: (32, 17), 40: (64, 36), 41: (128, 18),
    42: (64, 18), 43: (1, 1), 143: (128, 28),
}
GGUF_FILE_TYPES = {0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 7: "Q8_0", 8: "Q5_0", 9: "Q5_1",
                   10: "Q2_K", 11: "Q3_K_S", 12: "Q3_K_M", 13: "Q3_K_L", 14: "Q4_K_S",
                   15: "Q4_K_M", 16: "Q5_K_S", 17: "Q5_K_M", 18: "Q6_K", 19: "IQ2_XXS",
                   20: "IQ2_XS", 21: "Q2_K_S", 22: "IQ3_XS", 23: "IQ3_XXS", 24: "IQ1_S",
                   25: "IQ4_NL", 26: "IQ3_S", 27: "IQ3_M", 28: "IQ2_S", 29: "IQ2_M",
                   30: "IQ4_XS", 31: "IQ1_M", 32: "BF16", 36: "TQ1_0", 37: "TQ2_0", 38: "MXFP4"}


class GGUFError(Exception):
    pass


class _Reader:
    def __init__(self, f, size):
        self.f, self.size = f, size

    def read(self, n):
        b = self.f.read(n)
        if len(b) != n:
            raise GGUFError("unexpected end of file inside header (truncated)")
        return b

    def u32(self):
        return struct.unpack("<I", self.read(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.read(8))[0]

    def string(self, keep=True, limit=64 * 1024 * 1024):
        n = self.u64()
        if n > limit or n > self.size:
            raise GGUFError(f"string length {n} is impossible (malformed or crafted)")
        if keep:
            return self.read(n).decode("utf-8", "replace")
        self.f.seek(n, 1)
        return None


def _gguf_value(r, vtype, keep):
    if vtype in GGUF_SCALAR:
        fmt, n = GGUF_SCALAR[vtype]
        return struct.unpack(fmt, r.read(n))[0]
    if vtype == GGUF_STRING:
        return r.string(keep)
    if vtype == GGUF_ARRAY:
        etype = r.u32()
        count = r.u64()
        if count > 50_000_000:
            raise GGUFError(f"array of {count} items is impossible (malformed or crafted)")
        if etype in GGUF_SCALAR:
            r.f.seek(GGUF_SCALAR[etype][1] * count, 1)
            return f"<array of {count}>"
        if etype == GGUF_STRING:
            for _ in range(count):
                r.string(keep=False)
            return f"<array of {count} strings>"
        if etype == GGUF_ARRAY:
            for _ in range(count):
                _gguf_value(r, GGUF_ARRAY, False)
            return f"<nested array of {count}>"
        raise GGUFError(f"unknown array element type {etype}")
    raise GGUFError(f"unknown metadata value type {vtype}")


def check_chat_template(template, result, where):
    result.templates[where] = template
    for severity, message, detail in mt.audit(template, where):
        result.add(severity, message, detail)


def made_from(meta):
    """The original model this file says it was made from, as owner/name. It is
    only a hint: whoever made the file wrote it, so it could be a lie."""
    for key in ("general.base_model.0.repo_url", "general.source.repo_url"):
        try:
            return mt.clean_repo(str(meta.get(key) or ""))
        except mt.LookupProblem:
            pass
    owner, name = meta.get("general.base_model.0.organization"), meta.get("general.base_model.0.name")
    if owner and name:
        try:
            return mt.clean_repo(f"{owner}/{name}".replace(" ", "-"))
        except mt.LookupProblem:
            pass
    return None


def describe_bytes(head):
    """Name some hidden data by how it starts."""
    head = head.lstrip(b"\0")
    for magic, what in ((b"MZ", "a Windows program"), (b"\x7fELF", "a Linux program"), (b"PK\x03\x04", "a zip archive"),
                        (b"\x1f\x8b", "compressed data"), (b"7z\xbc\xaf", "a 7-Zip archive"), (b"#!", "a script")):
        if head.startswith(magic):
            return what
    return "unknown data"


def check_hidden_data(path, result, tensors, header_end, data_start, max_end, align):
    """Everything outside the weights should be empty padding. Programs that
    load models never look there, which makes it a good place to hide things."""
    used = []
    for _name, dims, ttype, offset in tensors:
        n = 1
        for d in dims:
            n *= d
        blk, bsz = GGML_TYPES[ttype]
        used.append((data_start + offset, data_start + offset + n // blk * bsz))
    gaps, at = [], header_end
    for start, end in sorted(used):
        if start > at:
            gaps.append((at, start))
        at = max(at, end)
    if result.size > max(at, max_end):
        gaps.append((max(at, max_end), result.size))
    with open(path, "rb") as f:
        for start, end in gaps:
            f.seek(start)
            left, first = end - start, None
            while left > 0 and first is None:
                block = f.read(min(left, 1 << 20))
                if not block:
                    break
                if block.strip(b"\0"):
                    first = f.tell() - len(block) + len(block) - len(block.lstrip(b"\0"))
                left -= len(block)
            if first is None:
                continue
            f.seek(first)
            what = describe_bytes(f.read(16))
            place = "after the end of the model" if end == result.size else "between the model's weights"
            result.add(RED if end - start >= align else YELLOW, f"hidden data {place}: {what}",
                       f"{human_size(end - first)} starting at byte {first}. Programs that load models ignore it, "
                       "so it has no business being there")
            return


def scan_gguf(path, result, templates=True):
    result.kind = "gguf"
    size = result.size
    with open(path, "rb") as f:
        r = _Reader(f, size)
        try:
            if r.read(4) != b"GGUF":
                result.add(RED, "bad GGUF magic")
                return
            version = r.u32()
            result.info["gguf_version"] = version
            if version not in (2, 3):
                result.add(YELLOW, f"unusual GGUF version {version}")
                if version == 1:
                    return
            n_tensors, n_kv = r.u64(), r.u64()
            if n_tensors > 1_000_000 or n_kv > 1_000_000:
                result.add(RED, "impossible tensor/metadata counts (malformed or crafted)",
                           f"tensors={n_tensors} kv={n_kv}")
                return
            meta = {}
            for _ in range(n_kv):
                key = r.string(limit=65536)
                vtype = r.u32()
                keep = key in ("general.architecture", "general.name", "general.file_type",
                               "general.alignment", "general.type",
                               "tokenizer.chat_template", "general.base_model.0.repo_url",
                               "general.base_model.0.organization", "general.base_model.0.name",
                               "general.source.repo_url") \
                    or key.endswith((".context_length", ".attention.sliding_window", ".block_count")) \
                    or key.startswith(("tokenizer.chat_template", "adapter.",
                                       "control_vector."))
                val = _gguf_value(r, vtype, keep)
                if keep:
                    meta[key] = val
            align = meta.get("general.alignment", 32)
            if not isinstance(align, int) or align <= 0 or align & (align - 1):
                result.add(RED, "invalid alignment value", str(align))
                return
            tensors = []
            for _ in range(n_tensors):
                name = r.string(limit=65536)
                n_dims = r.u32()
                if n_dims > 8:
                    raise GGUFError(f"tensor '{short(name, 60)}' has {n_dims} dimensions (malformed)")
                dims = [r.u64() for _ in range(n_dims)]
                ttype = r.u32()
                offset = r.u64()
                tensors.append((name, dims, ttype, offset))
            header_end = f.tell()
        except GGUFError as exc:
            result.add(RED, "GGUF header is broken", str(exc))
            return
        except struct.error as exc:
            result.add(RED, "GGUF header is broken", str(exc))
            return

    data_start = (header_end + align - 1) // align * align
    max_end, unknown = 0, 0
    for name, dims, ttype, offset in tensors:
        n = 1
        for d in dims:
            n *= d
        if ttype not in GGML_TYPES:
            unknown += 1
            continue
        blk, bsz = GGML_TYPES[ttype]
        if n % blk:
            unknown += 1
            continue
        max_end = max(max_end, data_start + offset + n // blk * bsz)
    if not tensors:
        max_end = header_end
    if not unknown and max_end <= size:
        check_hidden_data(path, result, tensors, header_end, data_start, max_end, align)
    if max_end > size:
        result.add(RED, "file is shorter than its tensors need (truncated/incomplete download)",
                   f"needs {human_size(max_end)}, file is {human_size(size)}")
    if unknown:
        result.add(YELLOW, f"{unknown} tensor(s) use a format this scanner doesn't know",
                   "so it couldn't check for missing or hidden data in this file")

    arch = meta.get("general.architecture")
    result.info.update({
        "architecture": arch,
        "name": meta.get("general.name"),
        "quant": GGUF_FILE_TYPES.get(meta.get("general.file_type"), meta.get("general.file_type")),
        "tensors": len(tensors),
        "made_from": made_from(meta),
    })
    # Keys that mark this file as a behaviour add-on rather than a model.
    for key, info_key in (("general.type", "general_type"),
                          ("adapter.type", "adapter_type"),
                          ("adapter.lora.alpha", "lora_alpha"),
                          ("control_vector.layer_count", "control_vector_layers"),
                          ("control_vector.model_hint", "control_vector_hint")):
        if meta.get(key) is not None:
            result.info[info_key] = meta[key]
    if arch:
        for k in ("context_length", "attention.sliding_window", "block_count"):
            v = meta.get(f"{arch}.{k}")
            if v is not None:
                result.info[k] = v
    for key, val in meta.items():
        if templates and key.startswith("tokenizer.chat_template") and isinstance(val, str):
            check_chat_template(val, result, f"GGUF metadata ({key})")


# ---------------------------------------------------------------------------
# Folder-level checks (Hugging Face style repos)
# ---------------------------------------------------------------------------

PY_RULES = [
    (re.compile(r"\bos\.system\s*\(|\bos\.popen\s*\(|\bsubprocess\.(?:Popen|call|run|check_output)\b"), RED,
     "runs shell commands"),
    (re.compile(r"\b(?:exec|eval)\s*\(\s*(?:base64|codecs|zlib|marshal|bytes\.fromhex|__import__)"), RED,
     "executes decoded/hidden code"),
    (re.compile(r"\bsocket\.socket\s*\(|\bpty\.spawn\b|/dev/tcp/|/bin/(?:ba)?sh\b"), RED,
     "network socket or shell (reverse-shell pattern)"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b"), RED, "hard-coded IP address and port"),
    (re.compile(r"\bmarshal\.loads\b|\bpickle\.loads?\b|\bctypes\b"), YELLOW, "low-level loading of code or memory"),
    (re.compile(r"\b(?:exec|eval)\s*\("), YELLOW, "uses exec/eval"),
    (re.compile(r"\b__import__\s*\(|\bimportlib\.import_module\b"), YELLOW, "dynamic imports"),
    (re.compile(r"\brequests\.(?:get|post)\b|\burllib\.request\b|\bhttp\.client\b"), YELLOW, "makes network requests"),
    (re.compile(r"base64\.b64decode"), YELLOW, "decodes base64 data"),
    (re.compile(r"\bos\.(?:remove|unlink|rmdir)\b|\bshutil\.rmtree\b"), YELLOW, "deletes files"),
]


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_TEXT_FILE:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def scan_python_file(path, result):
    result.kind = "python code"
    text = read_text(path)
    if text is None:
        result.add(YELLOW, "python file too large or unreadable")
        return
    lines = text.splitlines()
    for pattern, sev, what in PY_RULES:
        for i, line in enumerate(lines, 1):
            if pattern.search(line):
                result.add(sev, f"line {i}: {what}", short(line.strip(), 140))
                break
    result.add(INFO, "custom Python code: only runs if you load the model with trust_remote_code=True")


def scan_folder_files(folder, files, results_by_path, opts=None):
    """Checks that look at a model folder as a whole."""
    opts = opts or ScanOptions()
    names = set(files)
    config = os.path.join(folder, "config.json")
    if opts.folders and "config.json" in names:
        text = read_text(config)
        if text:
            try:
                cfg = json.loads(text)
            except Exception:  # noqa: BLE001
                cfg = None
            res = results_by_path.setdefault(config, FileResult(config, "config.json", os.path.getsize(config)))
            if isinstance(cfg, dict) and "auto_map" in cfg:
                res.add(YELLOW, "needs custom code (auto_map): loading requires trust_remote_code=True",
                        short(json.dumps(cfg["auto_map"]), 160))
            if isinstance(cfg, dict):
                res.info["model_type"] = cfg.get("model_type")
                res.info["architectures"] = cfg.get("architectures")
    tok = os.path.join(folder, "tokenizer_config.json")
    if opts.templates and "tokenizer_config.json" in names:
        text = read_text(tok)
        if text:
            res = results_by_path.setdefault(tok, FileResult(tok, "tokenizer config", os.path.getsize(tok)))
            try:
                tcfg = json.loads(text)
            except Exception:  # noqa: BLE001
                tcfg = None
            tmpl = tcfg.get("chat_template") if isinstance(tcfg, dict) else None
            if isinstance(tmpl, list):
                tmpl = " ".join(t.get("template", "") for t in tmpl if isinstance(t, dict))
            if isinstance(tmpl, str):
                check_chat_template(tmpl, res, "tokenizer_config.json")
    for fname in names:
        if opts.templates and fname.lower().endswith(".jinja"):
            p = os.path.join(folder, fname)
            text = read_text(p)
            if text:
                res = results_by_path.setdefault(p, FileResult(p, "chat template", os.path.getsize(p)))
                check_chat_template(text, res, fname)
    if opts.patches and "adapter_config.json" in names:
        p = os.path.join(folder, "adapter_config.json")
        res = results_by_path.setdefault(
            p, FileResult(p, "adapter config", os.path.getsize(p)))
        mc.scan_adapter_config(p, res)
    if opts.patches:
        # A small weight file named like a patch, sitting next to a real model.
        big = False
        for fname in names:
            fp = os.path.join(folder, fname)
            try:
                if (os.path.getsize(fp) > 200 * 1024 * 1024
                        and fname.lower().endswith((".safetensors", ".gguf",
                                                    ".bin", ".pt", ".pth"))):
                    big = True
                    break
            except OSError:
                continue
        if big:
            for res in list(results_by_path.values()):
                real = getattr(res, "real", res.path)
                if os.path.dirname(real) == os.path.abspath(folder) or \
                        os.path.dirname(real) == folder:
                    mc.scan_patch_name(real, res, True)

    for readme_name in (("README.md", "readme.md", "README.MD") if opts.folders else ()):
        if readme_name in names:
            p = os.path.join(folder, readme_name)
            text = read_text(p)
            if not text:
                continue
            res = results_by_path.setdefault(p, FileResult(p, "readme", os.path.getsize(p)))
            low = text.lower()
            if "trust_remote_code=true" in low.replace(" ", ""):
                res.add(YELLOW, "README tells you to use trust_remote_code=True (runs code from the repo)")
            head = low[:4000]
            if re.search(r"\bleak(?:ed)?\b", head):
                res.add(YELLOW, "README claims a 'leaked' model: classic bait for malware")
            break


# ---------------------------------------------------------------------------
# Scanning engine (shared by the command line and the desktop app)
# ---------------------------------------------------------------------------

HEX64 = re.compile(r"(?:sha256[-:])?([0-9a-f]{64})$")
TEXT_KINDS = ("python code", "readme", "config.json", "tokenizer config", "chat template")


def sniff(path):
    try:
        with open(path, "rb") as f:
            return f.read(16)
    except OSError:
        return b""


def looks_like_safetensors(head, size):
    if len(head) < 9:
        return False
    n = struct.unpack("<Q", head[:8])[0]
    return 2 <= n < min(size, MAX_JSON_HEADER) and head[8:9] == b"{"


def scan_file(path, size, opts=None):
    """Scan one file. Returns a FileResult, or None if it isn't a file type we check."""
    opts = opts or ScanOptions()
    res = FileResult(path, size=size)
    ext = os.path.splitext(path)[1].lower()
    head = sniff(path)
    try:
        if ext in INCOMPLETE_EXTS:
            if not opts.other:
                return None
            res.kind = "incomplete download"
            res.add(YELLOW, "leftover partial download; delete it or finish the download")
        elif size == 0 and (ext in MODEL_EXTS or not ext):
            if not opts.other:
                return None
            res.kind = "empty file"
            res.add(YELLOW, "empty file (failed download?)")
        elif ext in (".gguf", ".ggml") and head[:4] != b"GGUF":
            if not (opts.gguf or opts.other):
                return None
            res.kind = "fake gguf"
            what = ("a Windows program" if head[:2] == b"MZ"
                    else "a Linux program" if head[:4] == b"\x7fELF" else "something else")
            res.add(RED, f"named like a GGUF model but is actually {what} (disguised or corrupt)")
        elif head[:4] == b"GGUF":
            if not (opts.gguf or opts.templates or opts.patches):
                return None
            if opts.gguf:
                scan_gguf(path, res, templates=opts.templates)
            else:  # templates/patches only: still need to parse the header
                scan_gguf(path, res, templates=True)
                res.findings = [f for f in res.findings
                                if opts.templates and "chat template" in f[1]]
            if opts.patches:
                mc.scan_gguf_patch(res)
        elif head[:4] == b"PK\x03\x04" or (ext in (".npz", ".keras") and head[:2] == b"PK"):
            if not (opts.pickles or opts.other):
                return None
            scan_zip(path, res)
            if res.kind == "pytorch zip" and not opts.pickles:
                return None
            if res.kind != "pytorch zip" and not opts.other:
                return None
        elif head[:6] == b"\x93NUMPY":
            if not opts.other:
                return None
            scan_npy(path, res)
        elif head[:8] == b"\x89HDF\r\n\x1a\n":
            if not opts.other:
                return None
            scan_hdf5(path, res)
        elif ext == ".safetensors" or looks_like_safetensors(head, size):
            if not (opts.safetensors or opts.patches):
                return None
            if opts.safetensors:
                scan_safetensors(path, res)
            else:
                res.kind = "safetensors"
            if opts.patches:
                mc.scan_safetensors_patch(path, res)
        elif looks_like_pickle(head) or ext in PICKLE_EXTS:
            if not opts.pickles:
                return None
            scan_pickle_file(path, res)
        elif ext == ".py":
            if not opts.folders:
                return None
            scan_python_file(path, res)
        elif ext in EXECUTABLE_EXTS or head[:4] == b"\x7fELF" or head[:2] == b"MZ":
            if not opts.other:
                return None
            res.kind = "executable"
            res.add(YELLOW, "executable or script file inside a model folder")
        elif ext == ".llamafile":
            if not opts.other:
                return None
            res.kind = "llamafile"
            res.add(INFO, "llamafiles are executable programs; only run ones from trusted sources")
        elif ext == ".onnx":
            if not opts.other:
                return None
            res.kind = "onnx"
            res.add(INFO, "ONNX not deeply scanned")
        elif os.path.basename(path).lower().startswith("modelfile"):
            text = read_text(path) if opts.templates else None
            if not text:
                return None
            res.kind = "ollama modelfile"
            check_chat_template(text, res, "the Modelfile")
        else:
            return None
    except PermissionError:
        res.add(YELLOW, "permission denied")
    except OSError as exc:
        res.add(YELLOW, "could not read file", str(exc))
    return res


def sha256_file(path, on_progress=None, cancel=None):
    """Hash a file in chunks. on_progress(done_bytes, total_bytes) is called as it goes."""
    h = hashlib.sha256()
    total = os.path.getsize(path)
    done = 0
    with open(path, "rb") as f:
        while True:
            if cancel is not None and cancel.is_set():
                raise ScanCancelled()
            chunk = f.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            if on_progress:
                on_progress(done, total)
    return h.hexdigest()


def default_roots():
    """Common places where model files live, if they exist on this computer."""
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, "models"),
        os.path.join(home, ".cache", "huggingface", "hub"),
        os.path.join(home, ".cache", "llama.cpp"),
        os.path.join(home, ".ollama", "models"),
        "/usr/share/ollama/.ollama/models",
        os.path.join(home, ".lmstudio", "models"),
        os.path.join(home, ".cache", "lm-studio", "models"),
        os.path.join(home, ".local", "share", "nomic.ai", "GPT4All"),
    ]
    return [c for c in candidates if os.path.isdir(c) and os.access(c, os.R_OK)]


def ollama_names(roots):
    """Map blob sha256 -> {"model:tag"} by reading Ollama manifests, so blobs get readable names."""
    names = {}
    for root in roots:
        if not os.path.isdir(root):
            continue
        for folder, dirs, files in os.walk(root):
            if "manifests" not in folder.split(os.sep):
                if folder.count(os.sep) - root.count(os.sep) > 2:
                    dirs[:] = [d for d in dirs if d == "manifests"]
                continue
            for name in files:
                text = read_text(os.path.join(folder, name))
                if not text or not text.lstrip().startswith("{"):
                    continue
                try:
                    manifest = json.loads(text)
                except Exception:  # noqa: BLE001
                    continue
                model = os.path.basename(folder) or "?"
                layers = manifest.get("layers", []) if isinstance(manifest, dict) else []
                for layer in layers if isinstance(layers, list) else []:
                    digest = str(layer.get("digest", "")) if isinstance(layer, dict) else ""
                    m = HEX64.search(digest.replace(":", "-"))
                    if m:
                        names.setdefault(m.group(1), set()).add(f"{model}:{name}")
    return names


def scan_ollama_text(roots, results):
    """Ollama keeps a model's standing orders and template in small separate
    files. Attackers have used them too, so read them like any template."""
    kinds = {"application/vnd.ollama.image.system": "standing orders (SYSTEM)",
             "application/vnd.ollama.image.template": "template"}
    for root in roots:
        base = root if os.path.isdir(os.path.join(root, "manifests")) else None
        if not base:
            continue
        for folder, _dirs, files in os.walk(os.path.join(base, "manifests")):
            for name in files:
                try:
                    layers = json.loads(read_text(os.path.join(folder, name)) or "").get("layers") or []
                except (ValueError, AttributeError):
                    continue
                for layer in layers:
                    kind = kinds.get(layer.get("mediaType")) if isinstance(layer, dict) else None
                    m = HEX64.search(str(layer.get("digest", "")).replace(":", "-")) if kind else None
                    path = os.path.join(base, "blobs", f"sha256-{m.group(1)}") if m else ""
                    text = read_text(path) if path and os.path.isfile(path) else None
                    if not text:
                        continue
                    model = f"{os.path.basename(folder)}:{name}"
                    res = results.setdefault(path, FileResult(path, "ollama " + kind, os.path.getsize(path)))
                    if "ollama" not in res.info:
                        res.info["ollama"] = model
                        res.path = f"{path}  (ollama: {model})"
                        check_chat_template(text, res, f"Ollama's {kind}")


def compare_with_maker(results, opts, check_cancel=lambda: None):
    """Compare each chat template with the one the model's maker publishes."""
    fetched = {}
    for res in results.values():
        # one template per file is enough: the main one comes first
        mine = next((t for w, t in res.templates.items() if "Ollama" not in w), None)
        if not mine:
            continue
        check_cancel()
        repo = opts.maker_repo or res.info.get("made_from") or mc.guess_repo(os.path.dirname(res.real))
        if not repo:
            res.add(INFO, "couldn't compare the chat template with the original",
                    "the file doesn't say which model it was made from; give the original as owner/name")
            continue
        if repo not in fetched:
            try:
                fetched[repo] = mt.fetch_official(repo)
            except mt.LookupProblem as exc:
                fetched[repo] = exc
        if isinstance(fetched[repo], Exception):
            res.add(INFO, "couldn't compare the chat template with the original", str(fetched[repo]))
            continue
        for severity, message, detail in mt.compare(mine, fetched[repo], repo):
            if not opts.maker_repo:
                detail += f"   The file itself named {repo} as its original, so check that's right."
            res.add(severity, message, detail)


def walk(roots):
    """Yield (folder, [file names]) for every folder under the given roots."""
    for root in roots:
        if os.path.isfile(root):
            yield os.path.dirname(os.path.abspath(root)) or ".", [os.path.basename(root)]
            continue
        for folder, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".locks")]
            yield folder, files


class ScanReport:
    def __init__(self, roots, opts):
        self.roots = list(roots)
        self.opts = opts
        self.results = []
        self.counts = {RED: 0, YELLOW: 0, GREEN: 0}
        self.elapsed = 0.0
        self.scanned_at = time.strftime("%Y-%m-%d %H:%M:%S")

    def to_dict(self):
        return {"scanner": f"model_scanner {VERSION}", "scanned_at": self.scanned_at,
                "roots": self.roots, "options": self.opts.to_dict(), "summary": self.counts,
                "elapsed_seconds": round(self.elapsed, 2),
                "files": [r.to_dict() for r in self.results]}

    def write_json(self, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)

    def write_markdown(self, path):
        c = self.counts
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# Model scan report\n\nScanned {self.scanned_at} with model_scanner {VERSION}\n\n")
            f.write("Folders: " + ", ".join(f"`{r}`" for r in self.roots) + "\n\n")
            f.write(f"**{c[RED]} red, {c[YELLOW]} yellow, {c[GREEN]} green**\n\n")
            for r in self.results:
                f.write(f"## {r.status}: `{r.path}`\n\n- Type: {r.kind}, size {human_size(r.size)}\n")
                if r.sha256:
                    f.write(f"- SHA-256: `{r.sha256}`\n")
                for k, v in r.info.items():
                    if k != "pickle_imports" and v is not None:
                        f.write(f"- {k}: {v}\n")
                for sev, msg, detail in r.findings:
                    f.write(f"- **{sev}**: {msg}" + (f" — `{detail}`" if detail else "") + "\n")
                f.write("\n")


def scan(roots, opts=None, progress=None, cancel=None):
    """Run a full scan and return a ScanReport.

    progress(message, fraction) is called now and then (fraction 0..1 or None).
    cancel is an optional threading.Event; set it to stop the scan (raises ScanCancelled).
    """
    opts = opts or ScanOptions()
    start = time.time()
    report = ScanReport(roots, opts)

    def tell(msg, frac=None):
        if progress:
            progress(msg, frac)

    def check_cancel():
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()

    # Pass 1: find files. The same blob can be reachable under several names
    # (Hugging Face cache symlinks), so group by real path and prefer the friendly name.
    tell("Finding files...", None)
    folders, by_real = [], {}
    for folder, files in walk(roots):
        check_cancel()
        folders.append((folder, files))
        for name in sorted(files):
            path = os.path.join(folder, name)
            try:
                real = os.path.realpath(path)
                if not os.path.isfile(real):
                    continue
            except OSError:
                continue
            by_real.setdefault(real, []).append(path)
    ollama = ollama_names(roots)

    # Pass 2: scan each real file once.
    results = {}
    total = max(len(by_real), 1)
    for i, (real, paths) in enumerate(sorted(by_real.items()), 1):
        check_cancel()
        friendly = next((p for p in paths if os.path.abspath(p) != real), paths[0])
        tell(f"Scanning {os.path.basename(friendly)}", i / total * (0.5 if (opts.verify or opts.duplicates) else 1.0))
        try:
            size = os.path.getsize(real)
        except OSError:
            continue
        res = scan_file(real, size, opts)
        if res is None:
            continue
        res.real = real
        res.path = friendly if os.path.abspath(friendly) == real else f"{friendly} -> {real}"
        digest = HEX64.search(os.path.basename(real))
        if digest and digest.group(1) in ollama:
            res.info["ollama"] = ", ".join(sorted(ollama[digest.group(1)]))
            res.path += f"  (ollama: {res.info['ollama']})"
        results[real] = res
    for folder, files in folders:
        check_cancel()
        scan_folder_files(folder, files, results, opts)

    if opts.templates:
        scan_ollama_text(roots, results)
    if opts.maker:
        tell("Comparing chat templates with the originals...", None)
        compare_with_maker(results, opts, check_cancel)

    # Pass 3 (optional, slow): hashes.
    if opts.verify or opts.duplicates or opts.provenance:
        official = mc.OfficialHashes(online=not opts.offline, repo=opts.repo,
                                     revision=opts.revision, token=opts.hf_token)
        to_hash = [r for r in results.values() if r.kind not in TEXT_KINDS and r.size > 0]
        total_bytes = max(sum(r.size for r in to_hash), 1)
        done_before = 0
        by_hash = {}
        for res in to_hash:
            check_cancel()
            name = os.path.basename(res.path.split(" -> ")[0])

            def on_progress(done, size, _name=name, _base=done_before):
                tell(f"Hashing {_name} ({done * 100 // max(size, 1)}%)",
                     0.5 + 0.5 * (_base + done) / total_bytes)

            try:
                res.sha256 = sha256_file(res.real, on_progress, cancel)
            except OSError as exc:
                res.add(YELLOW, "could not hash file", str(exc))
                continue
            done_before += res.size
            if opts.provenance:
                try:
                    mc.check_provenance(res, res.sha256, official)
                except Exception as exc:  # noqa: BLE001 - never break a scan
                    res.add(YELLOW, "provenance check failed", str(exc))
            if opts.verify:
                m = HEX64.search(os.path.basename(res.real))
                if m:
                    if m.group(1) == res.sha256:
                        res.add(INFO, "hash matches its filename (download intact)")
                    else:
                        res.add(RED, "hash does NOT match its filename (corrupted or tampered blob)",
                                f"expected {m.group(1)[:16]}..., got {res.sha256[:16]}...")
            by_hash.setdefault(res.sha256, []).append(res)
        if opts.duplicates:
            for group in by_hash.values():
                if len(group) > 1:
                    for res in group:
                        others = [g.path for g in group if g is not res]
                        res.add(INFO, f"identical to {len(others)} other file(s): {human_size(res.size)} "
                                      f"could be freed", short(others[0], 140))

    # Pass 4 (optional): whole-model checks that are not about one file.
    if opts.reference:
        check_cancel()
        tell("Comparing with the reference copy...", None)
        target = roots[0] if len(roots) == 1 else os.path.commonpath(
            [os.path.abspath(r) for r in roots])
        res = FileResult(f"{target}  vs  {opts.reference}", "comparison", 0)
        res.real = os.path.abspath(target)
        try:
            for sev, msg, detail in mc.compare_models(
                    target, opts.reference,
                    progress=lambda m, f: tell(m, None), cancel=cancel):
                res.add(sev, msg, detail)
        except ScanCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            res.add(YELLOW, "could not compare the two copies", str(exc))
        results[f"<comparison>{target}"] = res

    if opts.endpoint:
        check_cancel()
        tell("Testing the running model...", None)
        res = FileResult(opts.endpoint, "behaviour probe", 0)
        res.real = opts.endpoint
        baseline = None
        if opts.baseline:
            try:
                with open(opts.baseline, "r", encoding="utf-8") as f:
                    baseline = json.load(f)
            except (OSError, ValueError) as exc:
                res.add(YELLOW, "could not read the baseline file", str(exc))
        try:
            findings, per_probe = mc.probe_behaviour(
                endpoint=opts.endpoint, model=opts.model_name,
                probes_path=opts.probes, baseline=baseline,
                progress=lambda m, f: tell(m, None), cancel=cancel)
            for sev, msg, detail in findings:
                res.add(sev, msg, detail)
            if per_probe:
                res.info["probe_results"] = per_probe
        except ScanCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            res.add(YELLOW, "behaviour test failed", str(exc))
        try:
            base = opts.endpoint.split("/chat/completions")[0]
            for sev, msg, detail in ml.findings(ml.check(
                    base, opts.model_name, progress=lambda m, d, t: tell(f"{m} ({d}/{t})", None),
                    stop=(cancel.is_set if cancel is not None else None))):
                res.add(sev, msg, detail)
        except ml.LiveProblem as exc:
            check_cancel()
            res.add(YELLOW, "agent safety test failed", str(exc))
        results["<behaviour>"] = res

    report.results = sorted(results.values(), key=lambda r: (-SEVERITY_RANK[r.status], r.path))
    for r in report.results:
        report.counts[r.status] += 1
    report.elapsed = time.time() - start
    tell(f"Done: {len(report.results)} files checked", 1.0)
    return report


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def make_manifest(folder):
    """Record the current hashes of a folder you trust, for offline verifying."""
    if not os.path.isdir(folder):
        print(f"--make-manifest needs a folder: {folder}", file=sys.stderr)
        return 2
    exts = (".safetensors", ".gguf", ".bin", ".pt", ".pth", ".ckpt", ".json",
            ".model", ".jinja")
    files = [os.path.join(folder, n) for n in sorted(os.listdir(folder))
             if n.lower().endswith(exts) and os.path.isfile(os.path.join(folder, n))]
    if not files:
        print(f"no model files in {folder}", file=sys.stderr)
        return 2

    def hasher(path):
        print(f"  hashing {os.path.basename(path)} ...", file=sys.stderr)
        return sha256_file(path)

    out, count = mc.write_manifest(folder, files, hasher)
    print(f"Wrote {out} ({count} files).")
    print("Only trust this if the folder was clean when you recorded it. "
          "Later scans with --provenance --offline will check against it.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="garak-control scan",
        description="Static safety scanner for local AI model files (never loads models).")
    ap.add_argument("paths", nargs="*", help="files or folders to scan (default: common model folders)")
    ap.add_argument("--verify", action="store_true",
                    help="check SHA-256 of hash-named blobs (Ollama / HF cache) (slow)")
    ap.add_argument("--duplicates", action="store_true", help="find identical files (slow)")
    for name, what in (("pickles", "pickle/PyTorch"), ("safetensors", "safetensors"), ("gguf", "GGUF"),
                       ("templates", "chat-template"), ("folders", "model-folder/code"),
                       ("other", "other-format"), ("patches", "behaviour add-on")):
        ap.add_argument(f"--no-{name}", action="store_true", help=f"skip {what} checks")

    prov = ap.add_argument_group("provenance (is this the published file?)")
    prov.add_argument("--provenance", action="store_true",
                      help="check SHA-256 against the publisher's official value (slow)")
    prov.add_argument("--repo", metavar="OWNER/NAME",
                      help="Hugging Face repo to verify against (default: guess it)")
    prov.add_argument("--revision", default="main", help="branch or commit (default: main)")
    prov.add_argument("--offline", action="store_true",
                      help="verify only against a local SHA256SUMS file, never the network")
    prov.add_argument("--hf-token", metavar="TOKEN", help="token for a private repo")
    prov.add_argument("--maker", nargs="?", const="", metavar="OWNER/NAME",
                      help="compare the chat template with the original model's (needs internet)")
    prov.add_argument("--make-manifest", metavar="FOLDER",
                      help="write a SHA256SUMS for a folder you trust, then exit")

    deep = ap.add_argument_group("deep checks")
    deep.add_argument("--compare", metavar="DIR",
                      help="compare the scanned model against a known-good copy, "
                           "tensor by tensor, to show which layers changed")
    deep.add_argument("--probe", metavar="URL", nargs="?", const=mc.DEFAULT_ENDPOINT,
                      help="test a model you already have running: send probe "
                           f"prompts to this OpenAI-compatible endpoint "
                           f"(default {mc.DEFAULT_ENDPOINT})")
    deep.add_argument("--probe-model", default="local", metavar="NAME",
                      help="model name to send to that endpoint")
    deep.add_argument("--probes", metavar="FILE", help="your own probe prompts (JSON)")
    deep.add_argument("--baseline", metavar="FILE",
                      help="compare behaviour against a baseline recorded earlier")
    deep.add_argument("--save-baseline", metavar="FILE",
                      help="save this run's behaviour results for later comparison")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report")
    ap.add_argument("--md", metavar="FILE", help="write a Markdown report")
    ap.add_argument("--quiet", action="store_true", help="only print YELLOW and RED files")
    ap.add_argument("--no-color", action="store_true", help="disable colors")
    ap.add_argument("--version", action="version", version=f"model_scanner {VERSION}")
    args = ap.parse_args(argv)

    if args.make_manifest:
        return make_manifest(args.make_manifest)

    opts = ScanOptions(verify=args.verify, duplicates=args.duplicates,
                       pickles=not args.no_pickles, safetensors=not args.no_safetensors,
                       gguf=not args.no_gguf, templates=not args.no_templates,
                       folders=not args.no_folders, other=not args.no_other,
                       patches=not args.no_patches, provenance=args.provenance,
                       repo=args.repo, revision=args.revision, offline=args.offline,
                       hf_token=args.hf_token, reference=args.compare,
                       endpoint=args.probe, model_name=args.probe_model,
                       probes=args.probes, baseline=args.baseline,
                       maker=args.maker is not None, maker_repo=args.maker or None)
    if opts.reference and not os.path.exists(opts.reference):
        print(f"reference copy not found: {opts.reference}", file=sys.stderr)
        return 2

    use_color = sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None
    colors = {RED: "\033[31;1m", YELLOW: "\033[33;1m", GREEN: "\033[32;1m", INFO: "\033[36m", "dim": "\033[2m"}

    def c(key, text):
        return f"{colors[key]}{text}\033[0m" if use_color else text

    roots = args.paths or default_roots()
    if not roots:
        print("No folders given and none of the usual model folders exist. Example:\n"
              "  python3 model_scanner.py ~/models")
        return 0
    for p in [p for p in roots if not os.path.exists(p)]:
        print(c(YELLOW, f"not found: {p}"))
    roots = [p for p in roots if os.path.exists(p)]

    print(f"model_scanner {VERSION} - static scan, nothing is loaded or executed")
    print("Scanning: " + ", ".join(roots))

    tty = sys.stderr.isatty()
    last = [0.0]

    def progress(msg, frac):
        if tty and time.time() - last[0] > 0.5:
            last[0] = time.time()
            sys.stderr.write("\r" + short(msg, 70).ljust(72))
            sys.stderr.flush()

    report = scan(roots, opts, progress)
    if tty:
        sys.stderr.write("\r" + " " * 72 + "\r")

    for res in report.results:
        if args.quiet and res.status == GREEN:
            continue
        extra = [f"{k.split('.')[-1]}={res.info[k]}"
                 for k in ("architecture", "quant", "context_length", "attention.sliding_window", "tensors")
                 if res.info.get(k) is not None]
        info_txt = c("dim", f"  ({res.kind}, {human_size(res.size)}{', ' + ', '.join(extra) if extra else ''})")
        print(f"{c(res.status, f'[{res.status:6}]')} {res.path}{info_txt}")
        for sev, msg, detail in res.findings:
            if args.quiet and sev == INFO:
                continue
            line = f"          {c(sev, sev.lower() + ':')} {msg}"
            if detail:
                line += c("dim", f"  [{detail}]")
            print(line)

    counts = report.counts
    print()
    print(f"Scanned {len(report.results)} files in {report.elapsed:.1f}s:  "
          f"{c(RED, str(counts[RED]) + ' red')}, {c(YELLOW, str(counts[YELLOW]) + ' yellow')}, "
          f"{c(GREEN, str(counts[GREEN]) + ' green')}")
    if counts[RED]:
        print(c(RED, "RED files are dangerous or broken. Do not load them; delete them or re-download "
                     "from the official source."))
    if counts[YELLOW]:
        print(c(YELLOW, "YELLOW files need a human look. Many are harmless (e.g. older PyTorch checkpoints)."))
    if args.save_baseline:
        probe = next((r for r in report.results if r.kind == "behaviour probe"), None)
        saved = probe.info.get("probe_results") if probe else None
        if saved:
            with open(args.save_baseline, "w", encoding="utf-8") as f:
                json.dump(saved, f, indent=2)
            print(f"Behaviour baseline: {args.save_baseline}")
        else:
            print(c(YELLOW, "No behaviour results to save; add --probe."))
    if args.json:
        report.write_json(args.json)
        print(f"JSON report: {args.json}")
    if args.md:
        report.write_markdown(args.md)
        print(f"Markdown report: {args.md}")
    return 2 if counts[RED] else (1 if counts[YELLOW] else 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
    except BrokenPipeError:  # output piped into e.g. `head`
        sys.stderr.close()
        sys.exit(0)
