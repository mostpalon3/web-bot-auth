"""Local demo app for The Signed Lane.

A small browser front end for a demo or a viva. It shows every published
result computed live from results/, runs the offline checks (unit tests,
instrument validation, figure reproduction), and lets you sign a request and
verify it against the strict reference verifier, run the full conformance
matrix against the strict and lax verifiers, or drive the verifier with
thousands of labelled synthetic requests (testbed/traffic.py) and watch it
score them live.

Offline by construction: it binds to 127.0.0.1, uses an ephemeral in-memory key
that is never written to disk, and sends nothing to any third party. Live
measurement stays behind `./run.sh measure`, which this app never calls.

    python -m ui.server              # http://127.0.0.1:8765, opens a browser
    python -m ui.server --port 9000 --no-browser
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import reproduce  # noqa: E402
from testbed import traffic  # noqa: E402
from testbed.origin import Rejected, Verifier  # noqa: E402
from wba.keys import SigningKey  # noqa: E402
from wba.mutations import CASES  # noqa: E402
from wba.signature import (PROFILES, Request, SigParams, agent_headers,  # noqa: E402
                           parse_signature_input, signature_base)

INDEX = Path(__file__).resolve().parent / "index.html"
PY = sys.executable

# One ephemeral identity per server start. Never saved, never sent anywhere.
KEY = SigningKey.generate(label="demo")
ALT = SigningKey.generate(label="other")
DIRECTORY = {"keys": [KEY.jwk()]}

# Each entry is a fixed command list; nothing from a request reaches a shell.
COMMANDS = {
    "tests": [[PY, "tests/test_rfc9421_vectors.py"],
              [PY, "tests/test_directory.py"],
              [PY, "tests/test_wba_profile.py"],
              [PY, "tests/test_traffic.py"],
              [PY, "tests/test_honeypot_resolution.py"]],
    "validate": [[PY, "validate.py"]],
    "verify_e1": [[PY, "verify_e1.py"]],
    "e3": [[PY, "validate_e3.py"]],
}
RUN_LOCK = threading.Lock()     # validate.py binds fixed loopback ports
CSRF_HEADER = "x-signed-lane"   # a custom header forces a CORS preflight we never answer


# ── results ───────────────────────────────────────────────────────────────

def _latest(pattern: str) -> dict:
    hits = sorted(glob.glob(str(ROOT / "results" / pattern)))
    return json.loads(Path(hits[-1]).read_text(encoding="utf-8"))


def _rates(rows: list, arms: list) -> dict:
    """Block rate per arm over origins with no errored arm."""
    clean = [r for r in rows if all(r[k] != "error" for k, _ in arms)]
    n = len(clean)
    return {"n": n, "arms": [
        {"label": label, "key": k,
         "blocked": sum(1 for r in clean if r[k] == "blocked"),
         "rate": round(100 * sum(1 for r in clean if r[k] == "blocked") / n, 2) if n else 0}
        for k, label in arms]}


def results() -> dict:
    checks = reproduce.compute()
    fig = {f"{c['group']}:{c['label']}": c["got"] for c in checks}
    panels = [
        {"id": "E1b", "title": "Is the cryptography checked?",
         **_rates(_latest("confound/confound_*.json")["rows"],
                  [("outcome_A", "nothing"), ("outcome_B", "valid signature"),
                   ("outcome_C", "decoy headers"), ("outcome_D", "real names, garbage")]),
         "hot": ["outcome_B", "outcome_D"]},
        {"id": "E7", "title": "Which of the three headers?",
         **_rates(_latest("decompose/decompose_*.json")["rows"],
                  [("A none", "nothing"), ("B agent only", "Signature-Agent only"),
                   ("C input only", "Signature-Input only"),
                   ("D proof no agent", "proof, no identity"),
                   ("E full valid", "all three, valid")]),
         "hot": ["C input only", "D proof no agent", "E full valid"]},
        {"id": "E9", "title": "Exact name, or anything similar?",
         **_rates(_latest("nearmiss/nearmiss_*.json")["rows"],
                  [("A none", "nothing"), ("B Signature-Input", "Signature-Input"),
                   ("C X-Signature-Input", "X-Signature-Input"),
                   ("D Signature-Inputs", "Signature-Inputs")]),
         "hot": ["B Signature-Input"]},
        {"id": "E10", "title": "Web Bot Auth, or all of RFC 9421?",
         **_rates(_latest("rfc9421/rfc9421_*.json")["rows"],
                  [("A none", "nothing"), ("B Input with tag", "with web-bot-auth tag"),
                   ("C Input no tag", "no tag, no agent"),
                   ("D RFC9421 API shape", "webhook / API shape")]),
         "hot": ["B Input with tag", "C Input no tag", "D RFC9421 API shape"]},
    ]
    e4 = _latest("keyfetch/keyfetch_*.json")
    return {
        "insights": insights(),
        "headline": {
            "e1": fig["E1:discordant b : c"], "e1_p": fig["E1:exact p"],
            "e1_pairs": fig["E1:clean pairs"],
            "e4_fetches": fig["E4:counter delta"], "e4_hosts": e4["hosts"],
            "e6": fig["E6:behavioural declarations"],
        },
        "figures": fig,
        "panels": panels,
        "checks_total": len(checks),
        "checks_ok": sum(c["ok"] for c in checks),
    }


def insights() -> dict:
    """Counts behind the overview and research visuals, from committed files."""
    admitted = _latest("admitted/admitted_*.json")["rows"]
    keyed = [r for r in admitted if r.get("key_count")]
    census = json.loads((ROOT / "results" / "census_consolidated.json").read_text(encoding="utf-8"))
    return {
        "admitted": len(admitted),
        "with_keys": len(keyed),
        "single_key": sum(1 for r in keyed if r["key_count"] == 1),
        "with_exp": sum(1 for r in keyed if r.get("has_exp")),
        "categories": Counter(r.get("category") or "OTHER" for r in admitted).most_common(),
        "census": {"distinct": census["distinct_hosts"], "resolvable": census["resolvable"],
                   "found": census["found"]},
    }


# ── checks ────────────────────────────────────────────────────────────────

def run_check(name: str) -> dict:
    if name == "reproduce":
        t0 = time.monotonic()
        try:
            checks = reproduce.compute()
        except SystemExit as exc:      # a missing results file
            return {"ok": False, "output": str(exc), "seconds": 0, "checks": []}
        ok = all(c["ok"] for c in checks)
        return {"ok": ok, "seconds": round(time.monotonic() - t0, 2), "checks": checks,
                "output": f"{sum(c['ok'] for c in checks)} of {len(checks)} figures match"}
    if name not in COMMANDS:
        return {"ok": False, "output": f"unknown check {name!r}", "seconds": 0}
    if not RUN_LOCK.acquire(blocking=False):
        return {"ok": False, "busy": True, "seconds": 0,
                "output": "another check is still running; try again when it finishes"}
    try:
        t0, out, ok = time.monotonic(), [], True
        for cmd in COMMANDS[name]:
            try:
                rc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                                    timeout=300)
                out.append(rc.stdout + rc.stderr)
                ok &= rc.returncode == 0
            except subprocess.TimeoutExpired:
                out.append(f"timed out: {' '.join(cmd[1:])}")
                ok = False
        return {"ok": ok, "output": "\n".join(out).strip(),
                "seconds": round(time.monotonic() - t0, 1)}
    finally:
        RUN_LOCK.release()


# ── signature lab ─────────────────────────────────────────────────────────

def lab_sign(body: dict) -> dict:
    url = (body.get("url") or "https://origin.example/").strip()
    agent = (body.get("agent") or "https://agent.example").strip()
    profile = body.get("profile") or "draft-01"
    if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).netloc:
        return {"error": "Enter a full URL, such as https://origin.example/"}
    if profile not in PROFILES:
        return {"error": f"Unknown profile {profile!r}"}
    headers = agent_headers(KEY, url, agent, profile=profile)
    parsed = parse_signature_input(headers["Signature-Input"])
    req = Request("GET", url, {"Signature-Agent": headers["Signature-Agent"]})
    base = signature_base(req, SigParams(keyid=KEY.thumbprint(), components=parsed.components),
                          raw_params=parsed.raw_params).decode()
    return {"url": url, "headers": headers, "base": base, "keyid": KEY.thumbprint(),
            "jwk": KEY.jwk(), "profile": profile, "profile_note": PROFILES[profile]}


def lab_verify(body: dict) -> dict:
    url = (body.get("url") or "").strip()
    headers = {str(k).strip().lower(): str(v).strip()
               for k, v in (body.get("headers") or {}).items() if str(k).strip()}
    verifier = Verifier(DIRECTORY, lax=bool(body.get("lax")))
    try:
        nonce = verifier.check("GET", url, headers)
        return {"accepted": True, "reason": "signature verified", "nonce": nonce}
    except Rejected as exc:
        return {"accepted": False, "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001 - a demo must explain, not crash
        return {"accepted": False, "reason": f"malformed input ({type(exc).__name__})"}


def matrix(lax: bool) -> dict:
    """Run every conformance case against one verifier, in process.

    Mirrors run_conformance.run(): non-stateful cases first, the control's
    nonce fed to the replay case, and the same scoring of each outcome.
    """
    target = "http://origin.test/robots.txt"
    ctx = {"origin_url": "http://peer.test/robots.txt"}
    verifier = Verifier(DIRECTORY, lax=lax)
    rows = []
    ordered = [c for c in CASES if not c.stateful] + [c for c in CASES if c.stateful]
    for case in ordered:
        request = Request("GET", target, {})
        params = SigParams.fresh(KEY.thumbprint())
        built = case.build(KEY, ALT, request, params, ctx)
        if built is None:
            rows.append({"case": case.name, "requirement": case.requirement,
                         "expectation": case.expectation, "outcome": "skipped",
                         "reason": "precondition unmet", "verdict": "skipped"})
            continue
        try:
            nonce = verifier.check("GET", target, {k.lower(): v for k, v in built.items()})
            outcome, why = "accepted", ""
            if case.name == "control_valid":
                ctx["last_accepted_nonce"] = nonce
        except Rejected as exc:
            outcome, why = "rejected", str(exc)
        if case.expectation == "policy":
            verdict = "policy"
        elif case.expectation == "accept":
            verdict = "ok" if outcome == "accepted" else "broken"
        else:
            verdict = "ok" if outcome == "rejected" else "finding"
        rows.append({"case": case.name, "requirement": case.requirement,
                     "expectation": case.expectation, "outcome": outcome,
                     "reason": why, "verdict": verdict, "rationale": case.rationale})
    return {"mode": "lax" if lax else "strict", "rows": rows,
            "weaknesses": list(Verifier.LAX_WEAKNESSES) if lax else [],
            "findings": [r["case"] for r in rows if r["verdict"] == "finding"]}


# ── synthetic traffic ─────────────────────────────────────────────────────

TRAFFIC = {"run": None}
TRAFFIC_LOCK = threading.Lock()


def traffic_start(body: dict) -> dict:
    """Start one labelled traffic run against a fresh verifier on loopback."""
    with TRAFFIC_LOCK:
        current = TRAFFIC["run"]
        if current is not None and current.state == "running":
            return {"error": "A run is already going. Stop it first.", "busy": True}
        try:
            run = traffic.Run(
                requests=int(body.get("requests", 10_000)),
                concurrency=int(body.get("concurrency", 16)),
                mix=str(body.get("mix", "realistic")),
                transport=str(body.get("transport", "http")),
                lax=bool(body.get("lax")),
                rate=float(body.get("rate", 0)),
            )
        except (TypeError, ValueError) as exc:
            return {"error": str(exc)}
        TRAFFIC["run"] = run.start()
    return run.snapshot()


def traffic_status() -> dict:
    run = TRAFFIC["run"]
    if run is None:
        return {"state": "idle", "mixes": traffic.MIX_NOTES,
                "kinds": [{"name": k.name, "label": k.label, "group": k.group,
                           "expect": k.expect} for k in traffic.KINDS]}
    return run.snapshot()


def traffic_stop() -> dict:
    run = TRAFFIC["run"]
    if run is not None:
        run.stop()
        run.wait(10)
    return traffic_status()


# ── HTTP ──────────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    server_version = "signed-lane-ui/1.0"
    port = 8765

    def log_message(self, fmt, *args):
        sys.stderr.write("  ui: " + fmt % args + "\n")

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload, code: int = 200) -> None:
        self._send(code, json.dumps(payload).encode(), "application/json")

    def _local_host(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        return host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def do_GET(self):
        if not self._local_host():
            return self._json({"error": "local access only"}, 403)
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            return self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
        if path == "/api/results":
            try:
                return self._json(results())
            except Exception as exc:  # noqa: BLE001
                return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
        if path == "/api/profiles":
            return self._json(PROFILES)
        if path == "/api/traffic":
            return self._json(traffic_status())
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._local_host() or self.headers.get(CSRF_HEADER) != "1":
            return self._json({"error": "local access only"}, 403)
        length = min(int(self.headers.get("Content-Length") or 0), 64_000)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._json({"error": "body is not JSON"}, 400)
        path = urlsplit(self.path).path
        if path.startswith("/api/check/"):
            return self._json(run_check(path.rsplit("/", 1)[-1]))
        if path == "/api/sign":
            return self._json(lab_sign(body))
        if path == "/api/verify":
            return self._json(lab_verify(body))
        if path == "/api/matrix":
            return self._json(matrix(bool(body.get("lax"))))
        if path == "/api/traffic/start":
            return self._json(traffic_start(body))
        if path == "/api/traffic/stop":
            return self._json(traffic_stop())
        return self._json({"error": "not found"}, 404)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    Handler.port = args.port
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        print(f"port {args.port} is unavailable ({exc.strerror}); try --port 9000")
        return 1
    url = f"http://127.0.0.1:{args.port}/"
    print(f"The Signed Lane demo running at {url}")
    print("offline: loopback only, ephemeral key, no third-party traffic. Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
