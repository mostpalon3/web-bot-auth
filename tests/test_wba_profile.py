"""Pin the Web Bot Auth profile to draft-ietf-webbotauth-httpsig-protocol-01.

The September 2026 experiments sent `Signature-Agent` as a bare string and did
not cover it. Draft-01 (29 October 2026) requires a Dictionary keyed by the
signature label, covered as "signature-agent";key=<label> (s5.2.1). These tests
pin the signer, the parser and the strict reference verifier to the draft's
own Ed25519 test vector (Appendix E.2.1), which uses RFC 9421's
test-key-ed25519, so a pass cannot be produced by agreeing with ourselves.

    python tests/test_wba_profile.py
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from testbed.origin import Rejected, Verifier  # noqa: E402
from wba.keys import SigningKey, thumbprint_of_jwk, verify  # noqa: E402
from wba.signature import (PROFILES, Request, SigParams, agent_headers,  # noqa: E402
                           parse_signature_input, signature_agent_url,
                           signature_base, signature_value)

# RFC 9421 Appendix B.1.4 test-key-ed25519, public half only.
ED25519_PUBLIC = (b"-----BEGIN PUBLIC KEY-----\n"
                  b"MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=\n"
                  b"-----END PUBLIC KEY-----\n")
ED25519_JWK = {"kty": "OKP", "crv": "Ed25519",
               "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}

# draft-ietf-webbotauth-httpsig-protocol-01, Appendix E.2.1
E21_AGENT = 'sig2="https://signature-agent.test"'
E21_INPUT = (
    'sig2=("@authority" "signature-agent";key="sig2");created=1735689600;'
    'keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";'
    'expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYC'
    'qQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"'
)
E21_SIGNATURE = ('sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6'
                 'O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:')
E21_BASE = (
    '"@authority": example.com\n'
    '"signature-agent";key="sig2": "https://signature-agent.test"\n'
    '"@signature-params": ' + E21_INPUT[len("sig2="):]
)


def _e21_base() -> bytes:
    parsed = parse_signature_input(E21_INPUT)
    request = Request("GET", "https://example.com/", {"Signature-Agent": E21_AGENT})
    return signature_base(request, SigParams(keyid=parsed.params["keyid"],
                                             components=parsed.components),
                          raw_params=parsed.raw_params)


def test_draft_keyid_is_the_rfc7638_thumbprint():
    assert thumbprint_of_jwk(ED25519_JWK) == "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"


def test_draft_vector_base_matches_text():
    assert _e21_base().decode() == E21_BASE


def test_draft_vector_signature_verifies():
    """Load-bearing: the draft's published signature verifies over our base."""
    public = serialization.load_pem_public_key(ED25519_PUBLIC)
    assert verify(public, signature_value(E21_SIGNATURE, "sig2"), _e21_base())


def test_our_serialiser_reproduces_the_draft_params():
    """With the draft's parameter order, our signer emits the same bytes, so an
    Ed25519 signature from it would be byte-identical (Ed25519 is deterministic)."""
    parsed = parse_signature_input(E21_INPUT)
    p = SigParams(keyid=parsed.params["keyid"], components=parsed.components,
                  created=1735689600, expires=4889289600,
                  nonce=parsed.params["nonce"], alg="ed25519", tag="web-bot-auth",
                  order=("created", "keyid", "alg", "expires", "nonce", "tag"))
    assert p.serialize() == parsed.raw_params


def test_parser_picks_the_requested_label():
    two = 'a=("@authority");created=1;keyid="k1", b=("@path");created=2;keyid="k2"'
    assert parse_signature_input(two).label == "a"
    b = parse_signature_input(two, "b")
    assert b.components == ["@path"] and b.params["keyid"] == "k2"


def test_signature_agent_url_both_forms():
    assert signature_agent_url('"https://a.example"') == "https://a.example"
    assert signature_agent_url('sig1="https://a.example"', "sig1") == "https://a.example"
    assert signature_agent_url('x="https://x", sig1="https://b"', "sig1") == "https://b"
    # draft-01 s5.2.1: a member carrying parameters MUST be ignored
    assert signature_agent_url('sig1="https://a.example";p=1', "sig1") is None


def _verifier_for(key: SigningKey) -> Verifier:
    return Verifier({"keys": [key.jwk()]})


def _lower(headers: dict) -> dict:
    return {k.lower(): v for k, v in headers.items()}


def test_strict_verifier_accepts_the_draft_vector_shape():
    """A conforming signer that orders parameters differently from us must
    still verify. The verifier uses the received parameters verbatim."""
    key = SigningKey.generate()
    now = int(time.time())
    req = Request("GET", "http://origin.test/", {"Signature-Agent": 'sig1="https://a.test"'})
    from wba.signature import agent_component, sign
    p = SigParams(keyid=key.thumbprint(), components=["@authority", agent_component()],
                  created=now, expires=now + 300, nonce="abc", alg="ed25519",
                  tag="web-bot-auth",
                  order=("created", "keyid", "alg", "expires", "nonce", "tag"))
    h = sign(key, req, p)
    h["Signature-Agent"] = 'sig1="https://a.test"'
    _verifier_for(key).check("GET", "http://origin.test/", _lower(h))


def test_profiles_against_the_strict_verifier():
    key = SigningKey.generate()
    url = "http://origin.test/"
    for profile in PROFILES:
        h = _lower(agent_headers(key, url, "https://agent.test", profile=profile))
        v = _verifier_for(key)
        if profile == "legacy-uncovered":
            try:
                v.check("GET", url, h)
            except Rejected as exc:
                assert str(exc) == "signature_agent_uncovered", str(exc)
                continue
            raise AssertionError("an uncovered Signature-Agent was accepted")
        v.check("GET", url, h)


def test_legacy_uncovered_matches_what_the_experiments_sent():
    """The legacy profile must reproduce differential.py's request shape, or
    the E11 comparison would vary two things at once."""
    key = SigningKey.generate()
    h = agent_headers(key, "https://o.test/", "https://agent.test",
                      profile="legacy-uncovered")
    assert h["Signature-Agent"] == '"https://agent.test"'
    assert h["Signature-Input"].startswith('sig1=("@authority" "@method" "@path");')
    assert 'tag="web-bot-auth"' in h["Signature-Input"]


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
    print("Web Bot Auth draft-01 profile:", "OK" if failures == 0 else f"{failures} FAILURES")
    sys.exit(1 if failures else 0)
