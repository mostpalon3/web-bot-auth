"""E11 - does a draft-01-conformant signature change the outcome?

WHY THIS EXISTS
===============
Every signed request in E1-E10 sent `Signature-Agent` as a bare string and did
NOT cover it in `Signature-Input`. draft-ietf-webbotauth-httpsig-protocol-01
(29 October 2026, s5.2.1) requires the header to be a Dictionary keyed by the
signature label, with that member covered as "signature-agent";key=<label>.
Earlier drafts also required coverage. Found in code review, 3 December 2026.

So E1's arm B was a valid RFC 9421 signature over @authority, @method and @path,
but not a conformant Web Bot Auth request. A reviewer can argue that origins
refuse it *because* it is non-conformant. Three earlier results make that
unlikely - garbage values block as hard (E1b), no origin fetched the key (E4),
and `Signature-Input` alone reproduces the effect (E7) - but "validly signed"
in E1 should be tested, not argued.

Four arms, same origins, arm order randomised per origin:

  A  nothing                                   control
  B  legacy, uncovered                         byte-for-byte what E1 sent
  C  legacy string, covered "signature-agent"  isolates coverage
  D  draft-01 dictionary, covered with ;key=   the conformant request

READINGS, FIXED BEFORE COLLECTION
=================================
Primary comparison B -> D, exact McNemar. Fewer than 10 discordant pairs is
NOT read as a null (instrument defect 8: b = c = 0 gives p = 1 by
construction); with fewer than 10, the result is reported as uninformative.

  D blocked about as often as B     Conformance does not change the outcome.
  (>= 10 discordant, p >= 0.05,     E1-E10 stand as written, and "validly
   or D >= B)                       signed" is defensible for the conformant
                                    form too.

  D blocked significantly LESS      Conformance matters. Report prominently:
  than B (>= 10 discordant,         E1's headline must be restated as being
  p < 0.05)                         about a non-conformant signature, and E7's
                                    reading re-examined.

B -> C and C -> D separate coverage from header format if D differs from B.

Sends four GET / requests per origin, ~1 s apart, our own key and identity
only. ~1,200 requests for the 298 known blockers.

    python agentcover.py --agent https://<your worker>.workers.dev \\
        --contact you@university.edu --info-url https://<study page>/
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import requests  # noqa: E402

from wba.keys import SigningKey, thumbprint_of_jwk  # noqa: E402
from wba.signature import agent_headers  # noqa: E402

OUT = Path("results/agentcover")
CHALLENGE = ("just a moment", "checking your browser", "attention required",
             "cf_chl_opt", "verifying you are human")

ARMS = {
    "A none": None,
    "B legacy uncovered": "legacy-uncovered",
    "C legacy covered": "legacy-covered",
    "D draft-01": "draft-01",
}
MIN_DISCORDANT = 10


def classify(resp):
    if resp is None:
        return "error"
    if resp.status_code in (401, 403):
        return "blocked"
    if resp.status_code == 429:
        return "rate_limited"
    if resp.status_code == 402:
        return "payment_required"
    if 200 <= resp.status_code < 300:
        if "html" in resp.headers.get("Content-Type", "").lower():
            if any(m in resp.text[:8000].lower() for m in CHALLENGE):
                return "challenged"
        return "served"
    return "http_" + str(resp.status_code)


def mcnemar(rows, x, y):
    """b: blocked under y but not x; c: the reverse."""
    b = sum(1 for r in rows if r[x] != "blocked" and r[y] == "blocked")
    c = sum(1 for r in rows if r[x] == "blocked" and r[y] != "blocked")
    n = b + c
    if not n:
        return b, c, 1.0
    k = min(b, c)
    return b, c, min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / (2 ** n))


def preflight(agent: str, key: SigningKey) -> str:
    """Our directory must publish the key we sign with, or a null means nothing."""
    url = agent.rstrip("/") + "/.well-known/http-message-signatures-directory"
    try:
        doc = requests.get(url, timeout=20).json()
    except Exception as exc:  # noqa: BLE001
        return f"directory not readable at {url}: {exc}"
    kids = [thumbprint_of_jwk(k) for k in doc.get("keys", []) if isinstance(k, dict)]
    if key.thumbprint() not in kids:
        return (f"directory at {url} does not publish keyid {key.thumbprint()}; "
                "refusing to send signatures no verifier could check")
    return ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hosts", default="blockers.txt")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--agent", required=True,
                    help="our instrumented directory origin (the Worker URL)")
    ap.add_argument("--contact", required=True)
    ap.add_argument("--info-url", required=True)
    ap.add_argument("--delay", type=float, default=0.9)
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--seed", type=int, default=20261203)
    args = ap.parse_args()

    if "@" not in args.contact or not args.info_url.startswith("https://"):
        print("--contact must be a monitored address, --info-url an https page")
        return 1

    key = SigningKey.from_pem("keys/research.pem")
    problem = preflight(args.agent, key)
    if problem:
        print("ABORT - " + problem)
        return 1

    hosts = [h.strip() for h in
             Path(args.hosts).read_text(encoding="utf-8").splitlines()
             if h.strip() and not h.startswith("#")]
    if args.limit:
        hosts = hosts[:args.limit]

    session = requests.Session()
    session.headers["User-Agent"] = (
        "wba-agentcover/0.1 (+" + args.info_url + "; academic measurement; "
        "four requests per origin; contact: " + args.contact + ")")

    rng = random.Random(args.seed)
    names = list(ARMS)
    print(f"E11: {len(hosts)} origins x {len(names)} arms = {len(hosts) * len(names)} requests")
    print(f"keyid {key.thumbprint()}   agent {args.agent}")
    print("Ctrl+C within 10 seconds to abort.")
    time.sleep(10)

    rows, counts = [], defaultdict(Counter)
    for i, host in enumerate(hosts, 1):
        url = "https://" + host + "/"
        rec = {"host": host}
        order = names[:]
        rng.shuffle(order)
        for arm in order:
            profile = ARMS[arm]
            hdrs = {} if profile is None else agent_headers(key, url, args.agent,
                                                            profile=profile)
            try:
                resp = session.get(url, headers=hdrs, timeout=args.timeout,
                                   allow_redirects=True)
            except requests.RequestException:
                resp = None
            rec[arm] = classify(resp)
            counts[arm][rec[arm]] += 1
            time.sleep(args.delay)
        rows.append(rec)
        if i % 25 == 0 or i == len(hosts):
            print("  %4d/%d  blocked %s" % (i, len(hosts),
                                            {a: counts[a]["blocked"] for a in names}))

    OUT.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = OUT / f"agentcover_{stamp}.json"
    path.write_text(json.dumps({
        "collected_utc": stamp, "agent": args.agent, "keyid": key.thumbprint(),
        "arms": {a: (p or "unsigned") for a, p in ARMS.items()}, "rows": rows,
    }, indent=2), encoding="utf-8")

    clean = [r for r in rows if all(r[a] != "error" for a in names)]
    n = len(clean)
    print()
    print("=" * 66)
    print(f"BLOCK RATE BY SIGNING PROFILE  ({n} origins clean on all arms)")
    print("=" * 66)
    for a in names:
        k = sum(1 for r in clean if r[a] == "blocked")
        print("  %-22s %4d / %d   %6.2f%%" % (a, k, n, 100 * k / n if n else 0))
    if not n:
        print("\nno clean origins; nothing to read")
        return 0

    print("\n  paired comparisons (b = blocked only under the right-hand arm)")
    for x, y in (("A none", "B legacy uncovered"), ("A none", "D draft-01"),
                 ("B legacy uncovered", "D draft-01"),
                 ("B legacy uncovered", "C legacy covered"),
                 ("C legacy covered", "D draft-01")):
        b, c, p = mcnemar(clean, x, y)
        print("    %-20s -> %-20s b=%-4d c=%-4d p=%.4g" % (x, y, b, c, p))

    b, c, p = mcnemar(clean, "B legacy uncovered", "D draft-01")
    print()
    print("=" * 66)
    print("READING (fixed before collection)")
    print("=" * 66)
    if b + c < MIN_DISCORDANT:
        print(f"  {b + c} discordant pairs between B and D - fewer than {MIN_DISCORDANT}.")
        print("  The two profiles were treated identically almost everywhere.")
        print("  With this few discordant pairs McNemar cannot distinguish them;")
        print("  report the rates side by side and the count, not a p-value.")
    elif c > b and p < 0.05:
        print("  CONFORMANCE MATTERS. The draft-01 request was blocked")
        print(f"  significantly less often than E1's request (b={b}, c={c}, p={p:.3g}).")
        print("  E1's headline must be restated as concerning a non-conformant")
        print("  signature. Report this prominently, not as an aside.")
    else:
        print(f"  NO DIFFERENCE IN THE DIRECTION THAT MATTERS (b={b}, c={c}, p={p:.3g}).")
        print("  A draft-01-conformant signature is refused like E1's. E1-E10")
        print("  stand as written.")
    print(f"\nwritten: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
