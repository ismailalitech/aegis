#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutational fuzzer for what the verifier reads from an endpoint (gateway/aegisd/fleet.py and common/): the verifier
connects to its endpoints, so whoever answers in an endpoint's place on the LAN feeds these parsers. Standard library
only (no atheris): inputs are mutated from valid replies, and an input that ends in an outcome not seen before (the
exception's type and the start of its text, or the verdict's first reason) joins the corpus.

Targets (--target, default all, each for its share of --seconds):
  lines      one reply line as _send_line returns it, to request_pq, request_eat, request_pq_key, request_token,
             query_session and heartbeat: only ValueError or OSError may come out
  provision  the PQKEMEK and PQKEMOK replies of an exchange that continues a quote (transcript v2), to provision():
             only ValueError or OSError, and never a session from a reply not signed over the transcript
  decoders   bytes to cbor.loads, psa_token.parse_plain, cose.parse and eat.read_evidence: only ValueError
  signed     mutated claims (CBOR and EAT) validly signed with the pinned key, to attest() as an aegis-tee endpoint's
             quote: attest never raises, never admits (the claims carry another challenge), and never refuses with
             an exception it did not expect (its catch-all reasons "token not usable" / "claims not usable")

  fuzz_gateway_replies.py [--seconds S] [--target T] [--seed N] [--out DIR]
An input that breaks a property is written to DIR (default: a temporary directory) with the traceback; the exit
status is 1 if there was any. A JSON summary is printed: executions and corpus per target, findings."""
import argparse
import json
import os
import random
import sys
import tempfile
import time
import traceback
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for p in ("common", "gateway/aegisd"):
    sys.path.insert(0, os.path.join(ROOT, p))
os.environ.setdefault("TSS2_LOG", "all+NONE")
import cbor  # noqa: E402
import cose  # noqa: E402
import eat  # noqa: E402
import fleet  # noqa: E402
import mldsa  # noqa: E402
import mlkem  # noqa: E402
import psa_token  # noqa: E402
import transcript  # noqa: E402

PK, SK = mldsa.keypair()           # the endpoint's key, pinned for the "signed" target
GW_PK, GW_SK = mldsa.keypair()
INTERESTING = [b"0", b"-1", b"4294967296", b"9" * 5000, b"END", b"\x00", b"\xff", b"\xc3\xa9", b"zz", b" ", b"\t",
               b"PQTOKEN", b"PQKEMEK", b"PQHB", b"PQKEMOK", b"ERR", b"1952", b"3309", b"1184"]


class Finding(Exception):
    pass


def mutate(b, rnd, corpus):
    b = bytearray(b)
    for _ in range(rnd.choice((1, 1, 2, 4, 8))):
        op = rnd.randrange(10)
        i = rnd.randrange(len(b) + 1)
        if op == 0 and b:
            b[min(i, len(b) - 1)] ^= 1 << rnd.randrange(8)
        elif op == 1 and b:
            b[min(i, len(b) - 1)] = rnd.randrange(256)
        elif op == 2:
            b[i:i] = bytes([rnd.randrange(256)])
        elif op == 3 and b:
            del b[i:i + rnd.randrange(1, 64)]
        elif op == 4:
            b[i:i] = rnd.choice(INTERESTING)
        elif op == 5 and b:
            j = rnd.randrange(len(b))
            b[i:i] = b[j:j + rnd.randrange(1, 32)]
        elif op == 6:
            b = b[:i]
        elif op == 7 and corpus:
            other = rnd.choice(corpus)
            b = b[:i] + other[rnd.randrange(len(other) + 1):]
        elif op == 8:
            # a whitespace-separated field replaced, dropped or doubled
            f = bytes(b).split(b" ")
            k = rnd.randrange(len(f))
            c = rnd.randrange(3)
            if c == 0:
                f[k] = rnd.choice(INTERESTING)
            elif c == 1:
                del f[k]
            else:
                f.insert(k, f[k])
            b = bytearray(b" ".join(f))
        elif op == 9 and b:
            # a hex field's length cut odd, or its digits in another case
            f = bytes(b).split(b" ")
            k = rnd.randrange(len(f))
            f[k] = f[k][:-1] if rnd.randrange(2) else f[k].upper()
            b = bytearray(b" ".join(f))
    return bytes(b[:70000])


def as_line(b):
    """what _send_line makes of the bytes received"""
    return b.split(b"\n")[0].strip().decode(errors="replace")


# ---- targets: each takes bytes and returns an outcome (a short text) or raises Finding ----

def outcome_text(t):
    """the start of a message, without what it quotes of the input"""
    t = t.split(":")[0].split("(")[0]
    return "".join(c for c in t if not c.isdigit())[:28]


def expect(fn, allowed):
    try:
        fn()
        return "ok"
    except allowed as e:
        return "%s:%s" % (type(e).__name__, outcome_text(str(e)))
    except Exception as e:  # noqa: BLE001
        raise Finding("%s raised %s: %s\n%s" % (getattr(fn, "__name__", fn), type(e).__name__, e,
                                                  traceback.format_exc())) from None


EP = {"name": "fz", "host": "127.0.0.1", "port": 9, "heartbeat_mac": "kmac256"}


def t_lines(b):
    line = as_line(b)
    out = []
    with mock.patch.object(fleet, "_request", lambda *a, **k: line):
        ch = b"\x11" * 32
        for name, call in (("pq", lambda: fleet.request_pq("h", 1, ch, 1)),
                           ("eat", lambda: fleet.request_eat("h", 1, ch, 1)),
                           ("key", lambda: fleet.request_pq_key("h", 1, 1)),
                           ("token", lambda: fleet.request_token("h", 1, ch, 1)),
                           ("session", lambda: fleet.query_session(EP, 1)),
                           ("hb", lambda: fleet.heartbeat(EP, b"\x22" * 32, 1))):
            call.__name__ = name
            out.append(expect(call, (ValueError, OSError)))
    return "|".join(out)


CH = b"\x33" * 32
TOK = b"\x44" * 100
T1 = transcript.quote(CH, fleet._sha3(TOK))


def seed_provision():
    ek, _ = mlkem.keypair()
    t2 = transcript.kem_init(T1, ek)
    sig = mldsa.sign(SK, transcript.KEM_INIT_LABEL, t2)
    ek_line = b"PQKEMEK %d %s %d %s END" % (len(ek), ek.hex().encode(), len(sig), sig.hex().encode())
    return ek_line + b"\n" + b"PQKEMOK " + b"ab" * 32 + b" END"


def t_provision(b):
    parts = b.split(b"\n", 1)
    replies = [as_line(parts[0]), as_line(parts[1]) if len(parts) > 1 else ""]
    ep = dict(EP, transcript="v2")
    got = {}

    def exchange(host, port, line, timeout):
        if not replies:
            raise OSError("no more replies")
        return replies.pop(0)

    def run():
        got["r"] = fleet.provision(ep, "/nonexistent", GW_SK, "00" * 32, {}, quote={
            "challenge": CH.hex(), "token_sha3_256": fleet._sha3(TOK).hex()})

    with mock.patch.object(fleet, "_exchange", exchange), \
            mock.patch.object(fleet, "device_key", lambda *a, **k: (PK, None)):
        out = expect(run, (ValueError, OSError))
    if "r" in got:
        raise Finding("provision() returned a session for replies %r" % b[:200])
    return out


def t_decoders(b):
    out = []
    for name, call in (("cbor", lambda: cbor.loads(b)), ("plain", lambda: psa_token.parse_plain(b)),
                       ("cose", lambda: cose.parse(b)), ("eat", lambda: eat.read_evidence(b, PK)),
                       ("psa", lambda: psa_token.parse(b))):
        call.__name__ = name
        out.append(expect(call, (ValueError,)))
    return "|".join(out)


_KEYDIR = tempfile.mkdtemp()
os.makedirs(os.path.join(_KEYDIR, "keys"))
with open(os.path.join(_KEYDIR, "keys", "fz.pub"), "w") as _f:
    _f.write(PK.hex() + "\n")
MEAS = "ab" * 32


def seed_claims():
    plain = cbor.dumps({265: fleet.TEE_PROFILE, 10: CH, 256: b"\x02" + b"\x55" * 32,
                        2399: [{1: "BOOTCHAIN", 2: bytes.fromhex(MEAS), 4: "0.2.0", 6: "x"}]})
    ev = eat.evidence_payload(CH, PK, comps=[("BOOTCHAIN", bytes.fromhex(MEAS), "0.2.0")], platform=fleet.TEE_PROFILE)
    return [b"P" + plain, b"E" + ev]


def t_signed(b):
    fmt, claims = b[:1], b[1:]
    ep = {"name": "fz", "kind": "aegis-tee", "host": "127.0.0.1", "port": 9, "pq_pub_file": "keys/fz.pub",
          "profile": fleet.TEE_PROFILE, "allowed": [{"type": "BOOTCHAIN", "measurement_value": MEAS}]}
    if fmt == b"E":
        ep["evidence_format"] = fleet.EAT_COSE
        obj = cose.sign1(SK, PK, claims)
        line = "PQEAT %d %s END" % (len(obj), obj.hex())
    else:
        sig = mldsa.sign(SK, fleet.PQ_LABEL, claims)
        line = "PQTOKEN %d %s %d %s END" % (len(claims), claims.hex(), len(sig), sig.hex())
    v = {}

    def run():
        v["v"] = fleet.attest(ep, psa_token.verify_with_cryptography, _KEYDIR, 1.0)

    with mock.patch.object(fleet, "_request", lambda *a, **k: line):
        out = expect(run, ())
    v = v["v"]
    if v.get("admitted"):
        raise Finding("admitted on claims with another challenge: %r" % claims[:200])
    for r in v.get("reasons", []):
        if r.startswith(("token not usable", "claims not usable")):
            raise Finding("attest's catch-all: %s (claims %r)" % (r, claims[:200]))
    return out + ":" + outcome_text((v.get("reasons") or ["-"])[0])


def seeds_lines():
    tok, sig = TOK, mldsa.sign(SK, fleet.PQ_LABEL, TOK)
    return [b"PQTOKEN %d %s %d %s END\r\n" % (len(tok), tok.hex().encode(), len(sig), sig.hex().encode()),
            b"PQEAT 4 d2840000 END\n", b"PQKEY %d %s END\n" % (len(PK), PK.hex().encode()),
            b"TOKEN 3 aabbcc END\n", b"PQSESSION " + b"11" * 32 + b" " + b"22" * 32 + b" END\n",
            b"PQHB 7265717565737473 0100000000000000 " + b"33" * 32 + b" END\n", b"ERR pq no-session\n"]


TARGETS = {
    "lines": (t_lines, seeds_lines),
    "provision": (t_provision, lambda: [seed_provision()]),
    "decoders": (t_decoders, lambda: [s[1:] for s in seed_claims()] + [cose.sign1(SK, PK, b"\xa0"), b"\xa0"]),
    "signed": (t_signed, seed_claims),
}


def run(name, seconds, rnd, out_dir):
    fn, seeds = TARGETS[name]
    corpus, seen, execs, findings = list(seeds()), set(), 0, []
    for s in list(corpus):
        seen.add(fn(s))
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        b = mutate(rnd.choice(corpus), rnd, corpus)
        execs += 1
        try:
            o = fn(b)
        except Finding as e:
            path = os.path.join(out_dir, "%s-%d" % (name, len(findings)))
            with open(path, "wb") as f:
                f.write(b)
            with open(path + ".txt", "w") as f:
                f.write(str(e))
            findings.append({"input": path, "what": str(e).splitlines()[0][:200]})
            if len(findings) >= 20:
                break
            continue
        if o not in seen:
            seen.add(o)
            corpus.append(b)
    return {"execs": execs, "corpus": len(corpus), "outcomes": len(seen), "findings": findings}


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--seconds", type=float, default=120)
    a.add_argument("--target", choices=sorted(TARGETS) + ["all"], default="all")
    a.add_argument("--seed", type=int, default=1)
    a.add_argument("--out")
    a = a.parse_args(argv)
    out = a.out or tempfile.mkdtemp(prefix="fz-gateway-")
    os.makedirs(out, exist_ok=True)
    names = sorted(TARGETS) if a.target == "all" else [a.target]
    rnd = random.Random(a.seed)
    res = {n: run(n, a.seconds / len(names), rnd, out) for n in names}
    print(json.dumps({"out": out, "targets": res}, indent=1))
    return 1 if any(r["findings"] for r in res.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
