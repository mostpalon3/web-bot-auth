"""The reference verifier under synthetic load, and the generator's own power.

testbed/traffic.py found three defects in the strict reference verifier that
no single-request test had: two copies of one signed request sent at the same
instant were both accepted (a check-then-record race on the nonce cache), and
non-integer `created`/`expires` or an unsupported derived component raised an
exception instead of a rejection. These tests pin the fixes, and pin the
generator itself: against the lax verifier it must mismatch exactly the kinds
that exercise its injected weaknesses, or it has lost the power to catch them.

    python tests/test_traffic.py
"""
from __future__ import annotations

import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from testbed.origin import Rejected, Verifier  # noqa: E402
from testbed.traffic import KINDS, LAX_EXPECTED_MISMATCHES, Run  # noqa: E402
from wba.keys import SigningKey  # noqa: E402
from wba.signature import Request, SigParams, agent_shape, sign  # noqa: E402

URL = "http://origin.test/articles/1"


def _signed(key, **params):
    hdr, comps = agent_shape("https://agent.test")
    p = replace(SigParams.fresh(key.thumbprint(), components=comps), **params)
    h = sign(key, Request("GET", URL, {"Signature-Agent": hdr}), p)
    h["Signature-Agent"] = hdr
    return {k.lower(): v for k, v in h.items()}


def _reason(verifier, headers):
    try:
        verifier.check("GET", URL, headers)
        return "accepted"
    except Rejected as exc:
        return str(exc)


def test_simultaneous_copies_accept_exactly_once():
    key = SigningKey.generate()
    verifier = Verifier({"keys": [key.jwk()]})
    for _ in range(40):
        headers = _signed(key)
        gate, out = threading.Barrier(8), []

        def fire():
            gate.wait()
            out.append(_reason(verifier, headers))

        threads = [threading.Thread(target=fire) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert out.count("accepted") == 1, out
        assert out.count("nonce_replayed") == 7, out


def test_non_integer_timestamps_are_rejected_not_raised():
    key = SigningKey.generate()
    verifier = Verifier({"keys": [key.jwk()]})
    assert _reason(verifier, _signed(key, created="soon")) == "malformed_signature_input"
    assert _reason(verifier, _signed(key, expires="later")) == "malformed_signature_input"
    lax = Verifier({"keys": [key.jwk()]}, lax=True)
    assert _reason(lax, _signed(key, expires="later")) == "malformed_signature_input"


def test_unsupported_component_is_rejected_not_raised():
    key = SigningKey.generate()
    verifier = Verifier({"keys": [key.jwk()]})
    h = _signed(key)
    h["signature-input"] = h["signature-input"].replace('"@path"', '"@path" "@bogus"')
    assert _reason(verifier, h) == "unsupported_component"


def test_nonce_cache_forgets_expired_entries():
    key = SigningKey.generate()
    verifier = Verifier({"keys": [key.jwk()]})
    now = int(time.time())
    verifier.seen_nonces["stale"] = now - 5      # its signature expired 5 s ago
    verifier._next_prune = 0
    assert _reason(verifier, _signed(key)) == "accepted"
    assert "stale" not in verifier.seen_nonces
    assert len(verifier.seen_nonces) == 1


def test_strict_inproc_every_kind_matches():
    snap = Run(requests=3_000, concurrency=12, mix="uniform", transport="inproc",
               seed=11).start()
    snap.wait()
    s = snap.snapshot()
    assert s["state"] == "done", s["error"]
    assert s["passed"], (s["mismatched_kinds"], s["crashes"], s["examples"][:3])
    assert all(k["count"] > 0 for k in s["kinds"]), [k["name"] for k in s["kinds"] if not k["count"]]
    assert s["bursts"]["groups"] > 0 and s["bursts"]["more_than_one"] == 0


def test_strict_http_matches():
    run = Run(requests=1_500, concurrency=8, mix="uniform", transport="http", seed=12).start()
    run.wait()
    s = run.snapshot()
    assert s["state"] == "done", s["error"]
    assert s["passed"], (s["mismatched_kinds"], s["crashes"], s["server_exceptions"])
    assert s["config"]["endpoint"].startswith("http://127.0.0.1:")


def test_http_high_concurrency_answers_everything():
    """Many clients and simultaneous bursts over real sockets: every request
    answered, no burst lets two copies through."""
    run = Run(requests=4_000, concurrency=48, mix="attack", transport="http", seed=14).start()
    run.wait()
    s = run.snapshot()
    assert s["passed"], (s["mismatched_kinds"], s["crashes"], s["server_exceptions"])
    assert s["bursts"]["groups"] > 20 and s["bursts"]["more_than_one"] == 0


def test_lax_negative_control_mismatches_exactly_the_weaknesses():
    run = Run(requests=3_000, concurrency=12, mix="uniform", transport="inproc", lax=True,
              seed=13).start()
    run.wait()
    s = run.snapshot()
    assert set(s["mismatched_kinds"]) == LAX_EXPECTED_MISMATCHES, s["mismatched_kinds"]
    assert not s["crashes"]
    assert s["passed"]


def test_every_kind_is_in_every_mix():
    from testbed.traffic import MIXES
    names = {k.name for k in KINDS}
    for mix, weights in MIXES.items():
        assert set(weights) == names, (mix, names ^ set(weights))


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
    print("verifier under synthetic load:", "OK" if failures == 0 else f"{failures} FAILURES")
    sys.exit(1 if failures else 0)
