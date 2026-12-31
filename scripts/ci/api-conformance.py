#!/usr/bin/env python3
"""Differential test of PulseVM's native /v1 API against a Leap 5.0.3 nodeos.

Every request in the corpus (crates/pulsevm/tests/fixtures/conformance/corpus.jsonl)
goes to both nodes. The answers are normalized and classified with the same rules and
class names as the cutover repo's conformance tool (tools/conformance/lib.mjs at
9ec8323), which produced the rehearsal reports the corpus comes from:

  identical, equal-after-normalization, B-501-expected, B-partial-expected,
  error-shape-diff, DIFF, transport-error   (equal-on-retry, allowed and unstable exist
  in the order below but are never produced here: both sides hold frozen state)

The result is a ratchet against expected_differences.json, not a pass/fail on parity:
a request fails the run when its class is worse than the one recorded there (a request
that is not listed must be identical). Requests that got better are printed, and the
run writes a proposed baseline so the file is tightened by a deliberate commit.
Rig-scope entries gate (C28): a rig request moving to a worse class fails the run even
while its entry is still marked "provisional" from the archived-report seed, and the
total rig results in a failing class must stay within the committed baseline count
(COMMITTED_RIG_UNEXPECTED below, cross-checked against the baseline file by
self-test). Only non-rig provisional entries warn.

Chain-specific values in the corpus are {{PLACEHOLDERS}} filled from the Leap node at
run time (blocks, block ids, eosio's key). Failed-transaction bodies are packed at run
time from tx_template with a live expiration and TAPOS from Leap's LIB, as the original
tool does. Nothing is signed: every transaction is unsigned or carries a malformed
signature, and none can land.

  api-conformance.py run --a URL --b URL [--a-host-header 0.0.0.0:8888]
                         [--report out.json] [--write-baseline proposed.json]
                         [--scope stateless|rig] [--only get_info,get_block]
  api-conformance.py seed --from-report report-native.json [--out expected_differences.json]
  api-conformance.py self-test

Exit codes: 0 no regression, 1 regression (or a stale baseline), 2 setup or usage error.
Standard library only. Read stdin/out/err as text.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
FIXTURES = os.path.join(REPO, "crates", "pulsevm", "tests", "fixtures", "conformance")
DEFAULT_CORPUS = os.path.join(FIXTURES, "corpus.jsonl")
DEFAULT_BASELINE = os.path.join(FIXTURES, "expected_differences.json")
DEFAULT_SELFTEST = os.path.join(FIXTURES, "selftest_cases.json")
DEFAULT_DOC = os.path.join(REPO, "docs", "http-api-compatibility.md")

CLASSES = ["identical", "equal-after-normalization", "equal-on-retry", "B-501-expected", "B-partial-expected",
           "allowed", "unstable", "error-shape-diff", "DIFF", "transport-error"]
FAILING = {"error-shape-diff", "DIFF", "transport-error"}
# Ratchet order. Passing classes sit below the failing ones; within a tier a higher
# number is worse (a documented 501 is worse than a real answer, a DIFF is worse than
# two errors that disagree, no answer at all is worst).
RANK = {"identical": 0, "equal-after-normalization": 1, "equal-on-retry": 1, "B-501-expected": 2,
        "B-partial-expected": 2, "allowed": 2, "unstable": 3, "error-shape-diff": 4, "DIFF": 5,
        "transport-error": 6}
# C28 budget: rig-scope baseline entries in a failing class, as committed.
# Update in the same commit that installs a regenerated baseline
# (scripts/ci/regen-conformance-corpus.sh prints the new count).
COMMITTED_RIG_UNEXPECTED = 147
KNOWN_FIELDS = {"id", "method", "path", "headers", "body", "tags", "volatile", "live", "ignore", "unordered", "mask",
                "note", "expect_b", "dynamic", "tx_template", "cors", "scope"}
PLACEHOLDERS = {"A_HEAD", "BLOCK_RECENT", "BLOCK_RECENT_ID", "BLOCK_RECENT_ID_UPPER", "BLOCK_DEEP", "BLOCK_DEEP_ID",
                "BLOCK_FUTURE", "EOSIO_KEY_EOS", "EOSIO_KEY_PUB_K1"}


class SetupError(Exception):
    pass


# ---- JSON values the way JavaScript sees them ----------------------------------------------------------------
def _parse_float(s):
    # JSON.parse gives one number type: 1.0 and 1 are the same value and print as "1".
    f = float(s)
    return int(f) if f.is_integer() and abs(f) < 2 ** 53 else f


def jparse(text):
    return json.loads(text, parse_float=_parse_float)


def canon(v):
    if isinstance(v, list):
        return [canon(x) for x in v]
    if isinstance(v, dict):
        return {k: canon(v[k]) for k in sorted(v)}
    return v


def jstr(v):
    return json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def equal(a, b):
    return jstr(canon(a)) == jstr(canon(b))


def js_string(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (dict, list)):
        return "[object Object]" if isinstance(v, dict) else ",".join(js_string(x) for x in v)
    return str(v)


def shape_of(v):
    if v is None:
        return "<null>"
    if isinstance(v, list):
        uniq = sorted({jstr(shape_of(x)) for x in v})
        return [json.loads(s) for s in uniq]
    if isinstance(v, dict):
        return {k: shape_of(v[k]) for k in sorted(v)}
    if isinstance(v, bool):
        return "<boolean>"
    if isinstance(v, (int, float)):
        return "<number>"
    return "<string>"


# ---- JSON path patterns: dot-separated, * = one key or index, ** = the subtree, $ = root ---------------------
def split_path(p):
    if p in ("", "$"):
        return []
    p = re.sub(r"\[(\*|\d+)\]", r".\1", str(p))
    p = re.sub(r"^\$\.?", "", p)
    return [s for s in p.split(".") if s != ""]


def _keys(cur, s):
    if isinstance(cur, dict):
        return list(cur.keys()) if s == "*" else ([s] if s in cur else [])
    if isinstance(cur, list):
        if s == "*":
            return list(range(len(cur)))
        return [int(s)] if s.isdigit() and int(s) < len(cur) else []
    return []


def visit(root, segs, fn, parent=None, key=None):
    if not segs:
        fn(parent, key, root if parent is None else parent[key])
        return
    s, rest = segs[0], segs[1:]
    cur = root if parent is None else parent[key]
    if s == "**":
        fn(parent, key, cur)
        return
    if not isinstance(cur, (dict, list)):
        return
    for k in _keys(cur, s):
        if isinstance(cur, dict) and k not in cur:
            continue
        visit(root, rest, fn, cur, k)


ISO_TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z?", re.ASCII)
SRC = re.compile(r"[\w./-]+\.(?:cpp|hpp|cc|h|rs):\d+", re.ASCII)
LONGNUM = re.compile(r"\b\d{6,}\b", re.ASCII)


def mask_message(s):
    s = js_string(s)
    return LONGNUM.sub("<n>", SRC.sub("<src>", ISO_TS.sub("<time>", s)))


def normalize_error(body):
    if not isinstance(body, dict):
        return body
    out = dict(body)
    e = out.get("error")
    if isinstance(e, dict):
        ne = {}
        for k in ("code", "name"):
            if k in e:
                ne[k] = e[k]
        if "what" in e:
            ne["what"] = e["what"] if e["what"] is None else mask_message(e["what"])
        if isinstance(e.get("details"), list):
            ne["details"] = [{"message": mask_message("null" if d is None else (
                d.get("message") if isinstance(d, dict) and "message" in d else "undefined"))} for d in e["details"]]
        out["error"] = ne
    if isinstance(out.get("message"), str):
        out["message"] = mask_message(out["message"])
    return out


def spec_of(req):
    return {k: req.get(k) or [] for k in ("volatile", "live", "ignore", "unordered", "mask")}


def normalize(value, spec, status=200, frozen=True):
    wrap = {"$": json.loads(json.dumps(value))}

    def at(p):
        return ["$"] + split_path(p)

    def ignore(parent, key, _val):
        if parent is not None and key != "$":
            if isinstance(parent, list):
                parent[key] = "<ignored>"
            else:
                parent.pop(key, None)

    def by_shape(parent, key, val):
        if parent is not None:
            parent[key] = shape_of(val)

    def mask(parent, key, val):
        if parent is not None and isinstance(val, str):
            parent[key] = mask_message(val)

    def unordered(parent, key, val):
        if parent is not None and isinstance(val, list):
            parent[key] = sorted((canon(x) for x in val), key=jstr)

    for p in spec["ignore"]:
        visit(wrap, at(p), ignore)
    for p in spec["volatile"] + ([] if frozen else spec["live"]):
        visit(wrap, at(p), by_shape)
    for p in spec["mask"]:
        visit(wrap, at(p), mask)
    for p in spec["unordered"]:
        visit(wrap, at(p), unordered)
    v = wrap["$"]
    if status >= 400:
        v = normalize_error(v)
    return canon(v)


def _brief(v):
    if isinstance(v, str) and len(v) > 120:
        return "<string len=%d sha256=%s>" % (len(v), hashlib.sha256(v.encode()).hexdigest()[:16])
    if isinstance(v, (dict, list)):
        s = jstr(v)
        return "<%s %s…>" % ("array" if isinstance(v, list) else "object", s[:160]) if len(s) > 200 else v
    return v


def _jtype(v):
    if v is None:
        return "null"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    return "string"


def json_diff(a, b, path="", out=None, limit=20):
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    ta, tb = _jtype(a), _jtype(b)
    if ta != tb:
        out.append({"path": path or "$", "a": _brief(a), "b": _brief(b), "kind": "type"})
        return out
    if ta == "array":
        if len(a) != len(b):
            out.append({"path": path or "$", "a": "length %d" % len(a), "b": "length %d" % len(b), "kind": "length"})
        for i in range(min(len(a), len(b))):
            if len(out) >= limit:
                break
            json_diff(a[i], b[i], "%s[%d]" % (path, i), out, limit)
        return out
    if ta == "object":
        for k in sorted(set(a) | set(b)):
            if len(out) >= limit:
                break
            p = "%s.%s" % (path, k) if path else k
            if k not in b:
                out.append({"path": p, "a": _brief(a[k]), "b": "<absent>", "kind": "missing-in-b"})
            elif k not in a:
                out.append({"path": p, "a": "<absent>", "b": _brief(b[k]), "kind": "extra-in-b"})
            else:
                json_diff(a[k], b[k], p, out, limit)
        return out
    if a != b:
        out.append({"path": path or "$", "a": _brief(a), "b": _brief(b), "kind": "value"})
    return out


# ---- which routes PulseVM documents as 501 / 404 -------------------------------------------------------------
def parse_coverage(md):
    """Endpoint -> {b501, b404, partial} from the route table in docs/http-api-compatibility.md.

    Read at run time on purpose: a route that leaves the 501 table turns its 501 into a DIFF.
    """
    out, inside = {}, False
    for line in md.splitlines():
        if line.startswith("## "):
            inside = line.strip() == "## Supported chain methods"
            continue
        m = re.match(r"^\|\s*(.+?)\s*\|\s*(\d{3})\b", line) if inside else None
        if not m:
            continue
        for name in re.findall(r"`([a-z0-9_]+)`", m.group(1)):
            out[name] = {"b501": m.group(2) == "501", "b404": m.group(2) == "404", "partial": False}
    if not any(c["b501"] for c in out.values()):
        raise SetupError("no 501 routes found in the coverage doc; its route table moved or changed format")
    return out


# ---- classification (tools/conformance/lib.mjs classify) ------------------------------------------------------
def _list(v):
    return [x.strip() for x in str(v or "").lower().split(",") if x.strip()]


def cors_verdict(req, r):
    h = r.get("headers") or {}
    rh = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
    origin = rh.get("origin", "")
    acao = h.get("access-control-allow-origin")
    origin_ok = acao == "*" or (acao is not None and acao == origin)
    if req.get("cors") != "preflight":
        return {"origin_allowed": origin_ok}
    want_m = str(rh.get("access-control-request-method") or "POST").upper()
    want_h = _list(rh.get("access-control-request-headers"))
    methods, headers = _list(h.get("access-control-allow-methods")), _list(h.get("access-control-allow-headers"))
    return {
        "preflight_ok": 200 <= r["status"] < 300,
        "origin_allowed": origin_ok,
        "method_allowed": want_m in ("GET", "HEAD", "POST") or "*" in methods or want_m.lower() in methods,
        "headers_allowed": all("*" in headers or x in headers for x in want_h),
    }


def classify(req, a, b, cov, frozen=True):
    if a.get("error") or b.get("error"):
        note = "; ".join(x for x in (a.get("error") and "A: " + a["error"], b.get("error") and "B: " + b["error"]) if x)
        return {"cls": "transport-error", "note": note}
    if req.get("cors") == "preflight":
        va, vb = cors_verdict(req, a), cors_verdict(req, b)
        if equal(va, vb):
            return {"cls": "identical" if a["status"] == b["status"] else "equal-after-normalization"}
        return {"cls": "DIFF", "diff": json_diff(va, vb), "note": "a browser would treat these two answers differently"}
    same_headers = not req.get("cors") or equal(cors_verdict(req, a), cors_verdict(req, b))
    if a["status"] == b["status"] and a["text"] == b["text"] and same_headers:
        return {"cls": "identical"}
    cov = cov or {}
    if b["status"] == 501 and (cov.get("b501") or req.get("expect_b") == "501") and a["status"] != 501:
        msg = b["json"].get("message") if isinstance(b.get("json"), dict) else None
        return {"cls": "B-501-expected", "note": "B: %s" % (msg or "HTTP 501")}
    if b["status"] == 404 and cov.get("b404") and a["status"] != 404:
        return {"cls": "B-501-expected", "note": "B answers 404 by design (docs/http-api-compatibility.md)"}
    spec = spec_of(req)

    def norm(r):
        if not r.get("has_json"):
            return {"__text": mask_message(r["text"])}
        return normalize(r["json"], spec, r["status"], frozen)

    na, nb = norm(a), norm(b)
    if req.get("cors"):
        na, nb = {"__body": na, "__cors": cors_verdict(req, a)}, {"__body": nb, "__cors": cors_verdict(req, b)}
    if a["status"] == b["status"] and equal(na, nb):
        return {"cls": "equal-after-normalization"}
    if a["status"] == b["status"]:
        diff = json_diff(na, nb)
    else:
        diff = [{"path": "(status)", "a": a["status"], "b": b["status"], "kind": "status"}] + json_diff(na, nb, "", [], 10)
    edge = (b.get("headers") or {}).get("x-pulse-edge", "")
    if cov.get("partial") and re.search(r"partial|wasm-unavailable", edge) and a["status"] == b["status"]:
        return {"cls": "B-partial-expected", "diff": diff, "note": "x-pulse-edge: " + edge}
    if a["status"] >= 400 and b["status"] >= 400:
        return {"cls": "error-shape-diff", "diff": diff}
    return {"cls": "DIFF", "diff": diff}


# ---- Antelope encoding: names, transactions, key spellings ----------------------------------------------------
def name_to_u64(s):
    def sym(c):
        if "a" <= c <= "z":
            return ord(c) - 97 + 6
        if "1" <= c <= "5":
            return ord(c) - 49 + 1
        if c == ".":
            return 0
        raise ValueError("invalid name character %r in %r" % (c, s))
    if len(s) > 13:
        raise ValueError("name too long: %r" % s)
    v = 0
    for i in range(13):
        c = sym(s[i]) if i < len(s) else 0
        v |= ((c & 0x1F) << (64 - 5 * (i + 1))) if i < 12 else (c & 0x0F)
    return v


def _varuint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _action(a):
    out = name_to_u64(a["account"]).to_bytes(8, "little") + name_to_u64(a["name"]).to_bytes(8, "little")
    auth = a.get("authorization") or []
    out += _varuint(len(auth))
    for p in auth:
        out += name_to_u64(p["actor"]).to_bytes(8, "little") + name_to_u64(p["permission"]).to_bytes(8, "little")
    data = bytes.fromhex(a.get("data") or "")
    return out + _varuint(len(data)) + data


def pack_transaction(tx):
    exp = datetime.strptime(tx["expiration"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    out = int(exp.timestamp()).to_bytes(4, "little")
    out += (tx["ref_block_num"] & 0xFFFF).to_bytes(2, "little") + (tx["ref_block_prefix"] & 0xFFFFFFFF).to_bytes(4, "little")
    out += _varuint(tx.get("max_net_usage_words", 0)) + bytes([tx.get("max_cpu_usage_ms", 0)]) + _varuint(tx.get("delay_sec", 0))
    for field in ("context_free_actions", "actions"):
        acts = tx.get(field) or []
        out += _varuint(len(acts)) + b"".join(_action(a) for a in acts)
    if tx.get("transaction_extensions"):
        raise ValueError("transaction extensions are not packed by this tool")
    return out + _varuint(0)


def build_tx(t, st, now=None):
    """tools/conformance buildTx: live expiration, TAPOS from A's LIB, unsigned unless the template says otherwise."""
    now = time.time() if now is None else now
    expiration = datetime.fromtimestamp(int(now) + (t.get("expire_in") or 600), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    prefix = int.from_bytes(bytes.fromhex(st["lib_id"][16:24]), "little")
    if t.get("ref") == "bad-prefix":
        prefix ^= 0xFFFFFFFF
    tx = {"expiration": expiration, "ref_block_num": st["lib"] & 0xFFFF, "ref_block_prefix": prefix,
          "max_net_usage_words": 0, "max_cpu_usage_ms": 0, "delay_sec": 0, "context_free_actions": [],
          "actions": t["actions"], "transaction_extensions": []}
    packed = {"signatures": t.get("signatures") or [], "compression": 0, "packed_context_free_data": "",
              "packed_trx": pack_transaction(tx).hex()}
    wrap = t.get("wrap")
    if wrap == "send_transaction2":
        return {"return_failure_trace": False, "retry_trx": False, "transaction": packed}
    if wrap == "send_transaction2-trace":
        return {"return_failure_trace": True, "retry_trx": False, "transaction": packed}
    if wrap == "push_transactions":
        return [packed]
    return packed


def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


_RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
       3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
       4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
       15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
       12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
       11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
       9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
       9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
       8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]


def _f(j, x, y, z):
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(msg):
    """RIPEMD-160 in Python: OpenSSL 3 builds often do not offer it through hashlib."""
    try:
        h = hashlib.new("ripemd160")
        h.update(msg)
        return h.digest()
    except ValueError:
        return ripemd160_py(msg)


def ripemd160_py(msg):
    m = 0xFFFFFFFF
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    data = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + (len(msg) * 8).to_bytes(8, "little")
    for off in range(0, len(data), 64):
        x = [int.from_bytes(data[off + 4 * i:off + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (_rol((al + (_f(j, bl, cl, dl) & m) + x[_RL[j]] + _KL[j // 16]) & m, _SL[j]) + el) & m
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t
            t = (_rol((ar + (_f(79 - j, br, cr, dr) & m) + x[_RR[j]] + _KR[j // 16]) & m, _SR[j]) + er) & m
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t
        t = (h[1] + cl + dr) & m
        h[1], h[2], h[3], h[4], h[0] = (h[2] + dl + er) & m, (h[3] + el + ar) & m, (h[4] + al + br) & m, (h[0] + bl + cr) & m, t
    return b"".join(v.to_bytes(4, "little") for v in h)


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + raw


def key_bytes(key):
    if key.startswith("PUB_K1_"):
        raw, suffix = b58decode(key[7:]), b"K1"
    elif key.startswith("EOS"):
        raw, suffix = b58decode(key[3:]), b""
    else:
        raise ValueError("not a K1 public key: %r" % key)
    data, check = raw[:-4], raw[-4:]
    if len(data) != 33 or ripemd160(data + suffix)[:4] != check:
        raise ValueError("bad checksum or length in %r" % key)
    return data


def legacy_spelling(key):
    data = key_bytes(key)
    return "EOS" + b58encode(data + ripemd160(data)[:4])


def pub_spelling(key):
    data = key_bytes(key)
    return "PUB_K1_" + b58encode(data + ripemd160(data + b"K1")[:4])


# ---- HTTP ------------------------------------------------------------------------------------------------------
KEEP_HEADER = re.compile(r"^(content-type|x-pulse-edge|x-pulse-federation|access-control-.*)$")


class Endpoint:
    def __init__(self, base, host_header=None, rps=20.0, timeout=20.0):
        u = urllib.parse.urlsplit(base)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise SetupError("not an http(s) URL: %s" % base)
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.prefix = u.path.rstrip("/")
        self.host_header, self.timeout = host_header, timeout
        self.gap, self.next = 1.0 / max(rps, 0.1), 0.0

    def send(self, req):
        now = time.monotonic()
        if self.next > now:
            time.sleep(self.next - now)
        self.next = max(now, self.next) + self.gap
        method = req.get("method") or "POST"
        headers = dict(req.get("headers") or {})
        if self.host_header:
            headers["Host"] = self.host_header
        body = req.get("body")
        if method in ("GET", "HEAD", "OPTIONS"):
            body = None
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        t0 = time.monotonic()
        conn = cls(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, self.prefix + req["path"], body=None if body is None else body.encode(), headers=headers)
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", errors="replace")
            kept = {}
            for k, v in resp.getheaders():
                k = k.lower()
                if KEEP_HEADER.match(k):
                    kept[k] = kept[k] + ", " + v if k in kept else v
            out = {"status": resp.status, "headers": kept, "text": text, "ms": int((time.monotonic() - t0) * 1000)}
            try:
                out["json"], out["has_json"] = jparse(text), True
            except ValueError:
                out["json"], out["has_json"] = None, False
            return out
        except (OSError, http.client.HTTPException) as e:
            kind = "timeout after %d ms" % (self.timeout * 1000) if isinstance(e, TimeoutError) else (type(e).__name__ + ": " + str(e))
            return {"error": kind, "ms": int((time.monotonic() - t0) * 1000)}
        finally:
            conn.close()

    def post_json(self, path, body):
        r = self.send({"method": "POST", "path": path, "headers": {"content-type": "application/json"}, "body": jstr(body)})
        if r.get("error") or r["status"] != 200 or not r.get("has_json"):
            raise SetupError("%s: %s" % (path, r.get("error") or "HTTP %s %s" % (r["status"], r["text"][:200])))
        return r["json"]


# ---- run-time values -------------------------------------------------------------------------------------------
def chain_context(a, b):
    """Fill the corpus placeholders from the reference node.

    recent: an irreversible block both sides should hold (LIB-10, not below B's first block)
    deep:   a block Leap holds and B does not (below B's first block), as the recorded corpus had
    """
    ai, bi = a.post_json("/v1/chain/get_info", {}), b.post_json("/v1/chain/get_info", {})
    head, lib, lib_id = int(ai["head_block_num"]), int(ai["last_irreversible_block_num"]), ai["last_irreversible_block_id"]
    b_first = int(bi.get("earliest_available_block_num") or 1)
    recent = min(lib, max(lib - 10, b_first))
    deep = max(3, min(lib - 1000, b_first - 10) if lib - 1000 >= 3 else b_first - 10)
    recent_id = a.post_json("/v1/chain/get_block", {"block_num_or_id": recent})["id"]
    deep_id = a.post_json("/v1/chain/get_block", {"block_num_or_id": deep})["id"]
    acct = a.post_json("/v1/chain/get_account", {"account_name": "eosio"})
    keys = [k["key"] for p in acct.get("permissions", []) for k in p["required_auth"]["keys"]]
    if not keys:
        raise SetupError("eosio has no key on the reference node")
    values = {"A_HEAD": head, "BLOCK_RECENT": recent, "BLOCK_RECENT_ID": recent_id,
              "BLOCK_RECENT_ID_UPPER": recent_id.upper(), "BLOCK_DEEP": deep, "BLOCK_DEEP_ID": deep_id,
              "BLOCK_FUTURE": head + 50_000_000, "EOSIO_KEY_EOS": legacy_spelling(keys[0]),
              "EOSIO_KEY_PUB_K1": pub_spelling(keys[0])}
    state = {"head": head, "lib": lib, "lib_id": lib_id, "b_first": b_first,
             "a_chain_id": ai.get("chain_id"), "b_chain_id": bi.get("chain_id")}
    return values, state


def fill(text, values):
    if text is None:
        return None

    def sub(m):
        if m.group(1) not in values:
            raise SetupError("unknown placeholder {{%s}}" % m.group(1))
        return str(values[m.group(1)])
    return re.sub(r"\{\{([A-Z0-9_]+)\}\}", sub, text)


def resolve(req, values, state, now=None):
    req = dict(req)
    if req.get("tx_template"):
        req["body"] = jstr(build_tx(req["tx_template"], state, now))
        return req
    req["body"] = fill(req.get("body"), values)
    if req.get("dynamic"):
        body = jparse(req["body"] or "{}")
        for k, v in req["dynamic"].items():
            what, _, as_ = str(v).partition(":")
            m = re.match(r"^(head|lib)(?:-(\d+))?$", what)
            if not m:
                continue
            n = (state["head"] if m.group(1) == "head" else state["lib"]) - int(m.group(2) or 0)
            body[k] = str(n) if as_ == "string" else n
        req["body"] = jstr(body)
    return req


# ---- corpus, baseline, ratchet ---------------------------------------------------------------------------------
def load_corpus(path):
    lines = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    meta = next((l["_meta"] for l in lines if "_meta" in l), {})
    return meta, [l for l in lines if "_meta" not in l]


def load_baseline(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    for rid, e in doc["requests"].items():
        if e.get("class") not in RANK:
            raise SetupError("baseline %s: unknown class %r" % (rid, e.get("class")))
    return doc


def ratchet(results, baseline_requests, corpus_ids, budgets=None):
    out = {"regressed": [], "provisional": [], "improved": [], "moved": [],
           "stale": sorted(i for i in baseline_requests if i not in corpus_ids)}
    for r in results:
        e = baseline_requests.get(r["id"])
        want = e["class"] if e else "identical"
        item = dict(r, baseline=want, reason=(e or {}).get("reason", ""))
        if RANK[r["cls"]] > RANK[want]:
            # Rig scope gates (C28): worse than recorded fails even while the
            # entry still carries its archived-seed provisional mark. The
            # warn-only path remains for provisional entries of other scopes.
            gating = bool(e) and e.get("scope") == "rig"
            out["provisional" if e and e.get("provisional") and not gating else "regressed"].append(item)
        elif RANK[r["cls"]] < RANK[want]:
            out["improved"].append(item)
        elif e and "a_status" in e and (e["a_status"], e.get("b_status")) != (r["a"].get("status"), r["b"].get("status")):
            out["moved"].append(item)
    if budgets:
        # Total unexpected differences per scope must not exceed the committed
        # baseline count for that scope, independent of per-request movement.
        out["over_budget"] = [
            {"scope": scope, "got": got, "budget": budget}
            for scope, budget in sorted(budgets.items())
            for got in [sum(1 for r in results if r.get("scope", "rig") == scope and r["cls"] in FAILING)]
            if got > budget]
    return out


def make_baseline(results, scopes, previous, seeded_from, provisional_scopes=()):
    """A baseline from a run (or an archived report). Hand-written reasons survive while the class does."""
    reqs = {}
    for r in results:
        scope = scopes.get(r["id"], "rig")
        provisional = scope in provisional_scopes
        if r["cls"] == "identical" and not provisional:
            continue
        old = previous.get(r["id"]) or {}
        e = {"class": r["cls"], "scope": scope, "a_status": r["a"].get("status"), "b_status": r["b"].get("status")}
        if old.get("class") == r["cls"] and old.get("reason"):
            e["reason"] = old["reason"]
            if old.get("verdict"):
                e["verdict"] = old["verdict"]
        else:
            paths = ", ".join(d["path"] for d in (r.get("diff") or [])[:4])
            e["reason"] = "auto: A %s, B %s%s (review and replace)" % (e["a_status"], e["b_status"], ": " + paths if paths else "")
        if provisional:
            e["provisional"] = True
        reqs[r["id"]] = e
    return {"about": BASELINE_ABOUT, "seeded_from": seeded_from, "requests": dict(sorted(reqs.items()))}


BASELINE_ABOUT = (
    "Known differences between Leap 5.0.3 and PulseVM's native /v1, per corpus request id. A request not "
    "listed here must be identical. scripts/ci/api-conformance.py fails when a request gets a worse class than "
    "recorded here and prints the ones that got better; tighten this file by committing the proposed baseline the "
    "CI job uploads. Rig-scope entries gate even when marked provisional, and the rig failing-class total is "
    "budgeted by COMMITTED_RIG_UNEXPECTED in api-conformance.py; regenerate with "
    "scripts/ci/regen-conformance-corpus.sh on the fixture chain.")


def run_corpus(corpus, a, b, cov, values, state):
    results = []
    for i, req0 in enumerate(corpus, 1):
        req = resolve(req0, values, state)
        ra, rb = a.send(req), b.send(req)
        res = classify(req, ra, rb, cov.get(req["tags"][0]))

        def side(r):
            return {"status": r.get("status"), "error": r.get("error"), "ms": r.get("ms"),
                    "sample": (r.get("text") or "")[:300]}
        results.append({"id": req["id"], "endpoint": req["tags"][0], "scope": req.get("scope", "rig"),
                        "method": req.get("method"), "path": req["path"], "body": (req.get("body") or "")[:400],
                        "cls": res["cls"], "note": res.get("note"), "diff": res.get("diff"), "a": side(ra), "b": side(rb)})
        if i % 50 == 0:
            print("[conformance] %d/%d" % (i, len(corpus)), file=sys.stderr)
    return results


def _line(item):
    d = "; ".join("%s (%s)" % (x["path"], x["kind"]) for x in (item.get("diff") or [])[:4])
    return "  %s: %s -> %s  [A %s, B %s]%s" % (item["id"], item["baseline"], item["cls"], item["a"].get("status") or item["a"].get("error"),
                                               item["b"].get("status") or item["b"].get("error"), "  " + d if d else "")


def report(results, verdict, out=sys.stdout):
    counts = {c: sum(1 for r in results if r["cls"] == c) for c in CLASSES}
    print("classes: " + ", ".join("%s %d" % (c, n) for c, n in counts.items() if n), file=out)
    print("unexpected (failing classes): %d of %d" % (sum(counts[c] for c in FAILING), len(results)), file=out)
    gh = os.environ.get("GITHUB_ACTIONS") == "true"
    for item in verdict["regressed"]:
        if gh:
            print("::error title=API conformance regression::%s went from %s to %s" % (item["id"], item["baseline"], item["cls"]), file=out)
    for item in verdict["provisional"]:
        if gh:
            print("::warning title=API conformance (provisional baseline)::%s went from %s to %s" % (item["id"], item["baseline"], item["cls"]), file=out)
    for over in verdict.get("over_budget") or []:
        if gh:
            print("::error title=API conformance budget::%s scope has %d unexpected differences, budget %d" % (over["scope"], over["got"], over["budget"]), file=out)
        print("OVER BUDGET: %s scope has %d unexpected (failing-class) results; the committed baseline allows %d" % (over["scope"], over["got"], over["budget"]), file=out)
    for title, key in (("REGRESSED (fails the run)", "regressed"),
                       ("worse than a provisional entry (warning until the baseline is reseeded from a CI run)", "provisional"),
                       ("improved: tighten expected_differences.json with the proposed baseline", "improved"),
                       ("same class, different HTTP statuses than recorded", "moved")):
        if verdict[key]:
            print("\n%s: %d" % (title, len(verdict[key])), file=out)
            for item in verdict[key]:
                print(_line(item), file=out)
                if key == "regressed" and item["b"].get("sample"):
                    print("    B: %s" % item["b"]["sample"][:200].replace("\n", " "), file=out)
    if verdict["stale"]:
        print("\nbaseline ids missing from the corpus (fails the run): " + ", ".join(verdict["stale"]), file=out)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### /v1 conformance (Leap 5.0.3 vs PulseVM native)\n\n| class | requests |\n|---|--:|\n")
            for c, n in counts.items():
                if n:
                    f.write("| %s | %d |\n" % (c, n))
            f.write("\nregressed **%d**, provisional warnings %d, improved %d, stale baseline ids %d\n\n" % (
                len(verdict["regressed"]), len(verdict["provisional"]), len(verdict["improved"]), len(verdict["stale"])))
            for item in verdict["regressed"]:
                f.write("- regressed `%s`: %s -> %s\n" % (item["id"], item["baseline"], item["cls"]))


def write_json(path, doc):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")


def cmd_run(args):
    meta, corpus = load_corpus(args.corpus)
    baseline = load_baseline(args.baseline)
    with open(args.doc, encoding="utf-8") as f:
        cov = parse_coverage(f.read())
    ids = {r["id"] for r in corpus}
    if args.only:
        keep = set(args.only.split(","))
        corpus = [r for r in corpus if r["tags"][0] in keep]
    if args.scope:
        corpus = [r for r in corpus if r.get("scope", "rig") == args.scope]
    a = Endpoint(args.a, args.a_host_header, args.rps, args.timeout)
    b = Endpoint(args.b, None, args.rps, args.timeout)
    values, state = chain_context(a, b)
    print("[conformance] A head %d lib %d, B first block %d; recent %s, deep %s; A chain %s, B chain %s" % (
        state["head"], state["lib"], state["b_first"], values["BLOCK_RECENT"], values["BLOCK_DEEP"],
        state["a_chain_id"], state["b_chain_id"]), file=sys.stderr)
    results = run_corpus(corpus, a, b, cov, values, state)
    subset = {r["id"] for r in corpus}
    base_reqs = {k: v for k, v in baseline["requests"].items() if k in subset or k not in ids}
    # Budgets only mean something on a whole-scope run; --only subsets skip them.
    budgets = None
    if not args.only:
        budgeted = {args.scope} if args.scope else {"rig", "stateless"}
        budgets = {s: sum(1 for e in baseline["requests"].values()
                           if e.get("scope") == s and e["class"] in FAILING) for s in budgeted}
    verdict = ratchet(results, base_reqs, ids, budgets=budgets)
    report(results, verdict)
    if args.report:
        write_json(args.report, {"corpus": meta, "state": state, "values": values, "results": results,
                                 "verdict": {k: [i.get("id", i) if isinstance(i, dict) else i for i in v] for k, v in verdict.items()}})
    if args.write_baseline:
        if args.only or args.scope:
            print("[conformance] not writing a baseline from a partial run", file=sys.stderr)
        else:
            scopes = {r["id"]: r.get("scope", "rig") for r in corpus}
            seeded = {"report": "live run: Leap %s chain %s vs PulseVM chain %s, %s" % (
                meta.get("recorded_server_version", "?"), state["a_chain_id"], state["b_chain_id"],
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))}
            write_json(args.write_baseline, make_baseline(results, scopes, baseline["requests"], seeded))
    return 1 if verdict["regressed"] or verdict["stale"] or verdict.get("over_budget") else 0


def cmd_seed(args):
    """Seed a baseline from an archived report of the cutover repo's tool (report-native.json)."""
    _, corpus = load_corpus(args.corpus)
    scopes = {r["id"]: r.get("scope", "rig") for r in corpus}
    with open(args.from_report, encoding="utf-8") as f:
        rep = json.load(f)
    results = rep["results"]
    missing = sorted(set(scopes) - {r["id"] for r in results})
    if missing:
        print("[seed] %d corpus ids are not in the report; they will be expected identical: %s" % (len(missing), ", ".join(missing[:10])), file=sys.stderr)
    previous = load_baseline(args.baseline)["requests"] if os.path.exists(args.baseline) else {}
    seeded = {"report": "archived report %s (%s requests, %s unexpected)" % (
        os.path.basename(args.from_report), len(results), rep.get("failing"))}
    doc = make_baseline([r for r in results if r["id"] in scopes], scopes, previous, seeded, provisional_scopes=("rig",))
    write_json(args.out or args.baseline, doc)
    print("[seed] wrote %d entries" % len(doc["requests"]), file=sys.stderr)
    return 0


# ---- self-test ---------------------------------------------------------------------------------------------------
def _fake(status, body, headers=None):
    text = body if isinstance(body, str) else jstr(body)
    r = {"status": status, "headers": {k.lower(): v for k, v in (headers or {}).items()}, "text": text}
    try:
        r["json"], r["has_json"] = jparse(text), True
    except ValueError:
        r["json"], r["has_json"] = None, False
    return r


def cmd_self_test(args):
    failures = []

    def check(name, got, want):
        ok = got == want
        print("%s %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": got %r, want %r" % (got, want)))
        if not ok:
            failures.append(name)

    with open(args.cases, encoding="utf-8") as f:
        cases = json.load(f)

    for v in cases["ripemd160"]:
        check("ripemd160(%r)" % v["in"][:16], ripemd160(v["in"].encode()).hex(), v["out"])
        check("ripemd160 in Python (%r)" % v["in"][:16], ripemd160_py(v["in"].encode()).hex(), v["out"])
    for v in cases["keys"]:
        check("key %s.. to PUB_K1" % v["eos"][:10], pub_spelling(v["eos"]), v["pub_k1"])
        check("key %s.. to EOS" % v["pub_k1"][:13], legacy_spelling(v["pub_k1"]), v["eos"])
    try:
        key_bytes(cases["keys"][0]["eos"][:-1] + "z")
        check("corrupted key is rejected", "accepted", "rejected")
    except ValueError:
        check("corrupted key is rejected", "rejected", "rejected")
    for v in cases["names"]:
        check("name %s" % v["name"], name_to_u64(v["name"]).to_bytes(8, "little").hex(), v["le_hex"])
    for v in cases["packing"]:
        packed = pack_transaction(v["transaction"])
        if "packed_hex" in v:
            check("pack %s" % v["name"], packed.hex(), v["packed_hex"])
        check("transaction id %s (recorded Leap answer)" % v["name"], hashlib.sha256(packed).hexdigest(), v["leap_id"])
    st = {"head": 1000, "lib": 990, "lib_id": "000003de" + "00" * 4 + "78563412" + "00" * 20}
    tx = build_tx({"actions": [], "expire_in": 60, "wrap": "send_transaction2-trace"}, st, now=1767225600.7)
    packed = bytes.fromhex(tx["transaction"]["packed_trx"])
    check("build_tx expiration", int.from_bytes(packed[0:4], "little"), 1767225660)
    check("build_tx ref_block_num", int.from_bytes(packed[4:6], "little"), 990)
    check("build_tx ref_block_prefix", int.from_bytes(packed[6:10], "little"), 0x12345678)
    check("build_tx wrap", (tx["return_failure_trace"], tx["retry_trx"]), (True, False))

    cov = parse_coverage(open(args.doc, encoding="utf-8").read())
    check("coverage doc: documented 501 routes", sorted(k for k, v in cov.items() if v["b501"]), cases["doc_501_routes"])

    for c in cases["classify"]:
        got = classify(c["req"], _fake(**c["a"]) if "error" not in c["a"] else c["a"],
                       _fake(**c["b"]) if "error" not in c["b"] else c["b"], c.get("cov"))
        check("classify: " + c["name"], got["cls"], c["want"])

    rt = cases["ratchet"]
    v = ratchet([dict(r, a={"status": r["a"]}, b={"status": r["b"]}) for r in rt["results"]], rt["baseline"], set(rt["corpus_ids"]))
    check("ratchet", {k: sorted(i["id"] if isinstance(i, dict) else i for i in v[k]) for k in v}, rt["want"])

    # C28: rig scope gates. A rig entry still marked provisional from the
    # archived seed must regress (fail), not warn; and the rig unexpected
    # total is budgeted by the committed baseline count.
    rig_worse = ratchet([{"id": "rig1", "cls": "DIFF", "scope": "rig", "a": {"status": 200}, "b": {"status": 500}}],
                        {"rig1": {"class": "equal-after-normalization", "scope": "rig", "provisional": True}}, {"rig1"})
    check("rig worse-than-baseline regresses while provisional", [i["id"] for i in rig_worse["regressed"]], ["rig1"])
    check("rig worse-than-baseline does not warn as provisional", rig_worse["provisional"], [])
    nonrig_worse = ratchet([{"id": "s1", "cls": "DIFF", "scope": "stateless", "a": {"status": 200}, "b": {"status": 500}}],
                           {"s1": {"class": "identical", "scope": "stateless", "provisional": True}}, {"s1"})
    check("non-rig provisional still warns", [i["id"] for i in nonrig_worse["provisional"]], ["s1"])
    flood = [{"id": "r%d" % n, "cls": "DIFF", "scope": "rig", "a": {"status": 200}, "b": {"status": 500}} for n in range(3)]
    over = ratchet(flood, {}, {r["id"] for r in flood}, budgets={"rig": 2})
    check("rig unexpected total over budget is caught", over["over_budget"], [{"scope": "rig", "got": 3, "budget": 2}])
    under = ratchet(flood[:2], {}, {r["id"] for r in flood}, budgets={"rig": 2})
    check("rig unexpected total at budget passes", under["over_budget"], [])

    # The committed fixtures: consistent ids, known fields and placeholders, nothing that looks like a private key.
    meta, corpus = load_corpus(args.corpus)
    baseline = load_baseline(args.baseline)
    ids = [r["id"] for r in corpus]
    check("corpus ids are unique", len(ids), len(set(ids)))
    check("corpus size matches _meta", len(corpus), meta.get("requests"))
    check("corpus fields are known", sorted({k for r in corpus for k in r} - KNOWN_FIELDS), [])
    check("every request has a scope", sorted({r.get("scope") for r in corpus}), ["rig", "stateless"])
    blob = open(args.corpus, encoding="utf-8").read()
    check("corpus placeholders are known", sorted(set(re.findall(r"\{\{([A-Z0-9_]+)\}\}", blob)) - PLACEHOLDERS - {"PLACEHOLDERS"}), [])
    check("corpus carries no private key", re.findall(r"PVT_K1_\w+|\b5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b", blob), [])
    check("baseline ids exist in the corpus", sorted(set(baseline["requests"]) - set(ids)), [])
    # The rig budget and the committed baseline must agree; update both in
    # the commit that installs a regenerated baseline.
    check("rig unexpected budget matches the committed baseline",
          sum(1 for e in baseline["requests"].values() if e["scope"] == "rig" and e["class"] in FAILING),
          COMMITTED_RIG_UNEXPECTED)

    failures += _self_test_http(corpus)
    print("\nself-test: %s" % ("PASS" if not failures else "FAIL (%d): %s" % (len(failures), ", ".join(failures))))
    return 0 if not failures else 1


def _self_test_http(corpus):
    """End to end over loopback: two fake nodes, placeholders, dynamic blocks, a packed failed transaction."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen = {"A": [], "B": []}
    key = "PUB_K1_6zBp8vQZ36AjTbvNbYskQ7Mzucu9mMMw1woQuJyv1i89YeiGgw"

    def handler(side):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _answer(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode() if n else ""
                seen[side].append((self.command, self.path, self.headers.get("Host"), body))
                path = self.path.split("/ext/bc/X", 1)[-1]
                status, out = 404, {"code": 404, "message": "Not Found", "error": {"code": 0, "name": "exception", "what": "unspecified",
                                                                                  "details": [{"message": "Unknown Endpoint", "file": "x.hpp", "line_number": 1}]}}
                if path == "/v1/chain/get_info":
                    status, out = 200, {"head_block_num": 300, "last_irreversible_block_num": 299, "chain_id": side * 64,
                                        "last_irreversible_block_id": "0000012b" + "ab" * 28, "earliest_available_block_num": 151 if side == "B" else 1}
                elif path == "/v1/chain/get_block":
                    num = json.loads(body)["block_num_or_id"]
                    status, out = 200, {"id": "%08x" % int(num) + "cd" * 28, "block_num": int(num)}
                elif path == "/v1/chain/get_account":
                    status, out = 200, {"account_name": "eosio", "permissions": [{"perm_name": "owner", "required_auth": {"keys": [{"key": key}]}}]}
                elif path == "/v1/chain/push_transaction":
                    status = 500
                    out = {"code": 500, "error": {"code": 3040005 if side == "A" else 0, "name": "expired_tx_exception" if side == "A" else "transaction_error"}}
                elif path == "/v1/chain/get_block_header_state" and side == "B":
                    status, out = 501, {"code": 501, "message": "get_block_header_state is not served", "error": {"code": 0, "name": "exception"}}
                elif path == "/v1/chain/get_block_header_state":
                    status, out = 200, {"block_num": 297}
                if side == "B" and path.startswith("/v1/history/"):
                    raw = b"404 page not found\n"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                raw = jstr(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            do_POST = do_GET = do_OPTIONS = _answer
        return H

    servers = {s: ThreadingHTTPServer(("127.0.0.1", 0), handler(s)) for s in ("A", "B")}
    for s in servers.values():
        threading.Thread(target=s.serve_forever, daemon=True).start()
    failures = []
    try:
        a = Endpoint("http://127.0.0.1:%d" % servers["A"].server_address[1], "0.0.0.0:8888", rps=1000)
        b = Endpoint("http://127.0.0.1:%d/ext/bc/X" % servers["B"].server_address[1], None, rps=1000)
        values, state = chain_context(a, b)
        want = {"BLOCK_RECENT": 289, "BLOCK_DEEP": 141, "EOSIO_KEY_EOS": "EOS6zBp8vQZ36AjTbvNbYskQ7Mzucu9mMMw1woQuJyv1i89XbYhKr"}
        got = {k: values[k] for k in want}
        pick = {"get_block#004-num-number", "get_block_header_state#006-tapos-lib", "push_transaction#008-failed-missing-signature",
                "get_actions#009-no-pos", "get_key_accounts#001-EOS"}
        sub = [r for r in corpus if r["id"] in pick]
        cov = {"get_block_header_state": {"b501": True, "b404": False, "partial": False}}
        results = {r["id"]: r["cls"] for r in run_corpus(sub, a, b, cov, values, state)}
        checks = [
            ("http: placeholders from the reference node", got, want),
            ("http: classes", results, {"get_block#004-num-number": "identical",
                                        "get_block_header_state#006-tapos-lib": "B-501-expected",
                                        "push_transaction#008-failed-missing-signature": "error-shape-diff",
                                        "get_actions#009-no-pos": "error-shape-diff",
                                        "get_key_accounts#001-EOS": "error-shape-diff"}),
            ("http: Host header forged on A only", ({h for _, _, h, _ in seen["A"]}, "0.0.0.0:8888" in {h for _, _, h, _ in seen["B"]}),
             ({"0.0.0.0:8888"}, False)),
            ("http: dynamic lib block sent", any('"block_num_or_id":299' in bd for _, p, _, bd in seen["A"] if p.endswith("get_block_header_state")), True),
            ("http: deep block resolved in the body", any('"block_num_or_id":141' in bd for _, p, _, bd in seen["B"] if p.endswith("/get_block")), True),
            ("http: placeholder key sent", any("EOS6zBp8" in bd for _, p, _, bd in seen["B"] if "get_key_accounts" in p), True),
            ("http: same failed transaction bytes to both sides",
             [bd for _, p, _, bd in seen["A"] if p.endswith("push_transaction")] == [bd for _, p, _, bd in seen["B"] if p.endswith("push_transaction")], True),
        ]
        for name, g, w in checks:
            ok = g == w
            print("%s %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": got %r, want %r" % (g, w)))
            if not ok:
                failures.append(name)
    finally:
        for s in servers.values():
            s.shutdown()
    return failures


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("run", "seed", "self-test"):
        s = sub.add_parser(name)
        s.add_argument("--corpus", default=DEFAULT_CORPUS)
        s.add_argument("--baseline", default=DEFAULT_BASELINE)
        s.add_argument("--doc", default=DEFAULT_DOC, help="docs/http-api-compatibility.md (its route table names the documented 501s)")
        if name == "run":
            s.add_argument("--a", required=True, help="Leap 5.0.3 base URL (reference)")
            s.add_argument("--b", required=True, help="PulseVM base URL, e.g. http://127.0.0.1:9650/ext/bc/<id>")
            s.add_argument("--a-host-header", help="Host header for A (Leap validates it; 0.0.0.0:8888 behind a remapped port)")
            s.add_argument("--report", help="write every result as JSON here")
            s.add_argument("--write-baseline", help="write the baseline this run proposes here (commit it to tighten)")
            s.add_argument("--only", help="comma-separated endpoints")
            s.add_argument("--scope", choices=("stateless", "rig"), help="only requests of this scope")
            s.add_argument("--rps", type=float, default=20.0, help="requests per second per node")
            s.add_argument("--timeout", type=float, default=20.0)
        elif name == "seed":
            s.add_argument("--from-report", required=True)
            s.add_argument("--out")
        else:
            s.add_argument("--cases", default=DEFAULT_SELFTEST)
    args = p.parse_args(argv)
    try:
        return {"run": cmd_run, "seed": cmd_seed, "self-test": cmd_self_test}[args.cmd](args)
    except SetupError as e:
        print("api-conformance: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
