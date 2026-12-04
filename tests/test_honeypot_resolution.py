"""The honeypot resolves keys from the directory a request names, and only there.

E3 exists to attribute behaviour to cryptographically verified identities. The
honeypot's resolver once kept every key it had fetched in one table keyed by
keyid, so after an operator had been resolved once, its key verified requests
that named any other directory: the honeypot would log "verified" under an
identity the signer does not hold. These tests pin the fix - keys are looked up
by (directory, keyid) - and the fences around fetching a URL the client chose.

    python tests/test_honeypot_resolution.py
"""
from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import honeypot.server as hp  # noqa: E402
from wba.keys import SigningKey  # noqa: E402
from wba.signature import agent_headers  # noqa: E402

URL = "http://honeypot.test/private/page"


def _serve(body: bytes, status: int = 200, location: str = ""):
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}", hits


def _directory(*keys) -> bytes:
    return json.dumps({"keys": [k.jwk() for k in keys]}).encode()


def _inspect(cache, key, agent_url):
    h = agent_headers(key, URL, agent_url)
    return hp.inspect_signature("GET", URL, {k.lower(): v for k, v in h.items()}, cache)


def _cache(allow_local=True):
    cache = hp.DirectoryCache(allow_local=allow_local)
    hp.MIN_FETCH_INTERVAL = 0          # tests fetch back to back; rate is tested on its own
    return cache


def test_key_from_one_directory_does_not_verify_another():
    attacker, victim = SigningKey.generate(), SigningKey.generate()
    a, _ = _serve(_directory(attacker))
    b, _ = _serve(_directory(victim))
    cache = _cache()
    honest = _inspect(cache, attacker, a)
    assert honest["verified"] and honest["signature_agent"] == a
    forged = _inspect(cache, attacker, b)       # same key, now claiming to be b
    assert not forged["verified"], forged
    assert "not in the named directory" in forged["note"], forged["note"]


def test_operator_with_its_own_key_still_verifies():
    key = SigningKey.generate()
    a, hits = _serve(_directory(key))
    cache = _cache()
    assert _inspect(cache, key, a)["verified"]
    assert _inspect(cache, key, a)["verified"]
    assert len(hits) == 1, "a fresh directory is fetched once, then cached"


def test_public_deployment_refuses_local_and_insecure_targets():
    key = SigningKey.generate()
    local, hits = _serve(_directory(key))
    cache = _cache(allow_local=False)
    r = _inspect(cache, key, local)                       # http://127.0.0.1:port
    assert not r["verified"] and "not https" in r["note"], r["note"]
    for target in ("https://127.0.0.1:9", "https://10.0.0.1", "https://169.254.169.254",
                   "https://[::1]", "https://100.64.0.1"):
        r = _inspect(cache, key, target)
        assert not r["verified"] and "non-public address" in r["note"], (target, r["note"])
    assert hits == [], "nothing may be fetched from a refused target"


def test_redirects_are_not_followed():
    key = SigningKey.generate()
    real, real_hits = _serve(_directory(key))
    bouncer, _ = _serve(b"", status=302, location=real + "/.well-known/http-message-signatures-directory")
    r = _inspect(_cache(), key, bouncer)
    assert not r["verified"] and "HTTP 302" in r["note"], r["note"]
    assert real_hits == []


def test_oversized_directory_is_refused():
    key = SigningKey.generate()
    big = json.dumps({"keys": [key.jwk()], "pad": "x" * (hp.MAX_DIRECTORY_BYTES + 10)}).encode()
    url, _ = _serve(big)
    r = _inspect(_cache(), key, url)
    assert not r["verified"] and "larger than 64 KB" in r["note"], r["note"]


def test_fetch_rate_is_bounded():
    key = SigningKey.generate()
    a, _ = _serve(_directory(key))
    b, _ = _serve(_directory(key))
    cache = hp.DirectoryCache(allow_local=True)
    hp.MIN_FETCH_INTERVAL = 30
    try:
        assert _inspect(cache, key, a)["verified"]
        r = _inspect(cache, key, b)                 # a second new directory at once
        assert not r["verified"] and "rate-limited" in r["note"], r["note"]
        assert _inspect(cache, key, a)["verified"], "cached directories are unaffected"
    finally:
        hp.MIN_FETCH_INTERVAL = 0


def test_memory_is_bounded():
    saved = hp.MAX_DIRECTORIES
    hp.MAX_DIRECTORIES = 5
    try:
        cache = _cache(allow_local=False)
        key = SigningKey.generate()
        for i in range(20):
            cache.note_agent(f"https://agent-{i}.invalid")
            _inspect(cache, key, f"http://agent-{i}.invalid")
        assert len(cache.seen_agents) <= 5 and len(cache._dirs) <= 5
    finally:
        hp.MAX_DIRECTORIES = saved


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print(f"  PASS  {name}")
        except Exception as exc:  # noqa: BLE001 - report every failure
            failures += 1
            print(f"  FAIL  {name}\n        {type(exc).__name__}: {exc}")
    print()
    print("honeypot key resolution:", "OK" if failures == 0 else f"{failures} FAILURES")
    sys.exit(1 if failures else 0)
