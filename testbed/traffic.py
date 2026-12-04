"""Synthetic traffic for the reference verifier: a lot of it, every request labelled.

A verifier that is right one request at a time can still be wrong under load.
Shared state (the nonce cache) can race, memory can grow without bound, and
inputs no hand-written test sends turn up within minutes. This module generates
the mix of traffic an origin actually sees - browsers, unsigned scrapers,
conforming signed agents, misconfigured agents, impostors, on-path tampering,
replays, simultaneous replay bursts, malformed headers - sends it through the
reference verifier, and scores every response against the outcome the
specification requires. A request "matches" when the verifier accepts it, or
rejects it for exactly the expected reason.

Everything stays on this machine. In `http` mode the verifier runs behind a
real HTTP server that this module starts on an ephemeral 127.0.0.1 port; in
`inproc` mode it is called directly. The agents' keys are generated per run
and never saved. There is no option to point the generator at another host.

    python -m testbed.traffic                                  # 10,000 requests, every kind
    python -m testbed.traffic --requests 50000 --concurrency 32 --mix realistic
    python -m testbed.traffic --rate 500 --requests 20000      # steady 500 req/s
    python -m testbed.traffic --lax      # negative control: must mismatch exactly
                                         # no_tag, expired, forwarded_host,
                                         # replay and replay_burst
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import random
import sys
import threading
import time
import traceback
from collections import Counter, deque
from dataclasses import dataclass, replace
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from testbed.origin import Handler as OriginHandler, Rejected, Verifier  # noqa: E402
from wba.keys import SigningKey  # noqa: E402
from wba.signature import Request, SigParams, agent_shape, sign  # noqa: E402

ACCEPTED = "accepted"
CRASH = "crash"                       # in process: the verifier raised instead of answering
NO_RESPONSE = "no_response"           # over HTTP: the connection ended without a response
OTHER_HOST = "other-origin.test"      # where cross-origin signatures were minted
LIMITS = {"requests": (1, 200_000), "concurrency": (1, 64),
          "rate": (0, 20_000), "burst": (2, 16)}

# The lax verifier's four injected weaknesses surface as these kinds, and only
# these. A run against it that mismatches anything else, or misses one of
# these, means the generator has lost its power to detect a weak verifier.
LAX_EXPECTED_MISMATCHES = {"no_tag", "expired", "forwarded_host", "replay", "replay_burst"}


# ── who is sending ────────────────────────────────────────────────────────

AGENTS = [  # fictional operators; product token and Signature-Agent URL
    ("SearchBot/2.1", "https://search-agent.example"),
    ("NewsReader/1.4", "https://newsreader.example"),
    ("PriceWatch/0.9", "https://pricewatch.example"),
    ("ArchiveCrawler/3.0", "https://archive-crawler.example"),
    ("ResearchAssistant/1.0", "https://assistant.example"),
    ("FeedFetcher/5.2", "https://feeds.example"),
]
BROWSERS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
]
SCRAPERS = ["python-requests/2.32.3", "curl/8.7.1", "Go-http-client/1.1",
            "Scrapy/2.11.2 (+https://scrapy.org)", "Mozilla/5.0 (compatible; GenericCrawler/1.0)"]
LANGS = ["en-IN,en;q=0.9", "en-US,en;q=0.9", "hi-IN,hi;q=0.9,en;q=0.8", "de-DE,de;q=0.9"]
WORDS = ["monsoon", "cricket", "laptops", "metro", "elections", "recipes", "exams", "weather"]


class Fleet:
    """Registered agents, whose keys the directory lists, and impostors, whose keys it does not."""

    def __init__(self):
        self.agents = [(ua, url, SigningKey.generate(label=ua)) for ua, url in AGENTS]
        self.impostors = [SigningKey.generate(label=f"impostor-{i}") for i in range(3)]
        self.directory = {"keys": [k.jwk() for _, _, k in self.agents]}


def random_path(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.30:
        return f"/articles/{rng.randint(1, 5000)}"
    if r < 0.48:
        return f"/products/{rng.choice('ABCDEFGH')}{rng.randint(100, 999)}"
    if r < 0.60:
        return f"/search?q={rng.choice(WORDS)}&page={rng.randint(1, 5)}"
    if r < 0.68:
        return "/"
    if r < 0.74:
        return "/robots.txt"
    if r < 0.80:
        return "/sitemap.xml"
    if r < 0.92:
        return f"/api/items/{rng.randint(1, 99_999)}"
    return f"/static/img/{rng.randint(1, 400)}.webp"


# ── building requests ─────────────────────────────────────────────────────

@dataclass
class Built:
    headers: dict
    expect: Optional[str] = None      # overrides the kind's expectation
    variant: str = ""
    path: Optional[str] = None        # overrides the drawn path (replays)


def _signed(key: SigningKey, url: str, agent_url: str, *, profile: str = "draft-01",
            signer: Optional[SigningKey] = None, signed_url: Optional[str] = None,
            **params) -> dict:
    """Headers for one signed request; keyword params override SigParams fields."""
    hdr, comps = agent_shape(agent_url, profile)
    p = replace(SigParams.fresh(key.thumbprint(), components=comps), **params)
    headers = sign(signer or key, Request("GET", signed_url or url, {"Signature-Agent": hdr}), p)
    headers["Signature-Agent"] = hdr
    return headers


def _bot_ua(token: str, agent_url: str) -> str:
    return f"Mozilla/5.0 (compatible; {token}; +{agent_url})"


def _as_agent(g: "Run", rng, url, **kw) -> dict:
    token, agent_url, key = rng.choice(g.fleet.agents)
    h = _signed(key, url, agent_url, **kw)
    h["User-Agent"] = _bot_ua(token, agent_url)
    return h


def b_browser(g, rng, url, path):
    return Built({"User-Agent": rng.choice(BROWSERS), "Accept-Language": rng.choice(LANGS),
                  "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})


def b_scraper(g, rng, url, path):
    return Built({"User-Agent": rng.choice(SCRAPERS), "Accept": "*/*"})


def b_near_miss(g, rng, url, path):
    """The proof under look-alike names (E9): X-Signature-Input, X-Signature."""
    h = _as_agent(g, rng, url)
    h["X-Signature-Input"] = h.pop("Signature-Input")
    h["X-Signature"] = h.pop("Signature")
    return Built(h)


def b_agent(g, rng, url, path):
    return Built(_as_agent(g, rng, url))


def b_agent_legacy(g, rng, url, path):
    return Built(_as_agent(g, rng, url, profile="legacy-covered"))


def b_agent_uncovered(g, rng, url, path):
    return Built(_as_agent(g, rng, url, profile="legacy-uncovered"))


def b_no_tag(g, rng, url, path):
    return Built(_as_agent(g, rng, url, tag=None))


def b_clock_skew(g, rng, url, path):
    now = int(time.time())
    return Built(_as_agent(g, rng, url, created=now + 86_400, expires=now + 86_700))


def b_expired(g, rng, url, path):
    now = int(time.time())
    return Built(_as_agent(g, rng, url, created=now - 3_900, expires=now - 3_600))


def b_unknown_key(g, rng, url, path):
    key = rng.choice(g.fleet.impostors)
    h = _signed(key, url, "https://impostor.example")
    h["User-Agent"] = _bot_ua("SearchBot/2.1", "https://search-agent.example")
    return Built(h)


def b_stolen_keyid(g, rng, url, path):
    """Advertise a registered agent's keyid, sign with a different key."""
    token, agent_url, key = rng.choice(g.fleet.agents)
    h = _signed(key, url, agent_url, signer=rng.choice(g.fleet.impostors))
    h["User-Agent"] = _bot_ua(token, agent_url)
    return Built(h)


def b_agent_swap(g, rng, url, path):
    """An intermediary rewrites the covered Signature-Agent."""
    h = _as_agent(g, rng, url)
    h["Signature-Agent"] = 'sig1="https://impostor.example"'
    return Built(h)


def b_sig_flip(g, rng, url, path):
    h = _as_agent(g, rng, url)
    raw = bytearray(base64.b64decode(h["Signature"].split(":")[1]))
    raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
    h["Signature"] = f"sig1=:{base64.b64encode(bytes(raw)).decode()}:"
    return Built(h)


def b_cross_origin(g, rng, url, path):
    """A signature minted for another origin, presented here (draft s5.7)."""
    return Built(_as_agent(g, rng, url, signed_url=f"http://{OTHER_HOST}{path}"))


def b_forwarded_host(g, rng, url, path):
    h = _as_agent(g, rng, url, signed_url=f"http://{OTHER_HOST}{path}")
    h["X-Forwarded-Host"] = OTHER_HOST
    return Built(h)


def b_replay(g, rng, url, path):
    """Resend, unchanged, a request the verifier has already accepted."""
    with g.pool_lock:
        if not g.pool:
            return None
        old_path, headers = rng.choice(g.pool)
    return Built(dict(headers), path=old_path)


def b_replay_burst(g, rng, url, path):
    """One fresh request, sent several times at the same instant. Exactly one may win."""
    return Built(_as_agent(g, rng, url))


def _fuzz_agent(g, rng, url, **kw):
    return _as_agent(g, rng, url, **kw)


FUZZ = [
    # variant, expected outcome, mutation of a valid request
    ("unterminated_input", "malformed_signature_input",
     lambda g, rng, url: {**_fuzz_agent(g, rng, url),
                          "Signature-Input": 'sig1=("@authority" "@method" "@path"'}),
    ("created_not_integer", "malformed_signature_input",
     lambda g, rng, url: _fuzz_agent(g, rng, url, created="soon")),
    ("expires_not_integer", "malformed_signature_input",
     lambda g, rng, url: _fuzz_agent(g, rng, url, expires="later")),
    ("unsupported_component", "unsupported_component",
     lambda g, rng, url: (lambda h: {**h, "Signature-Input": h["Signature-Input"].replace(
         '"@path"', '"@path" "@bogus"')})(_fuzz_agent(g, rng, url))),
    ("label_mismatch", "malformed_signature",
     lambda g, rng, url: (lambda h: {**h, "Signature": h["Signature"].replace("sig1=", "sig2=", 1)})(
         _fuzz_agent(g, rng, url))),
    ("signature_not_bytes", "malformed_signature",
     lambda g, rng, url: {**_fuzz_agent(g, rng, url), "Signature": "sig1=not-a-byte-sequence"}),
    ("signature_truncated", "bad_signature",
     lambda g, rng, url: {**_fuzz_agent(g, rng, url), "Signature": "sig1=:AAAA:"}),
    ("agent_not_dictionary", "covered_component_missing",
     lambda g, rng, url: {**_fuzz_agent(g, rng, url),
                          "Signature-Agent": '"https://search-agent.example"'}),
]


def b_malformed(g, rng, url, path):
    variant, expect, make = rng.choice(FUZZ)
    return Built(make(g, rng, url), expect=expect, variant=variant)


@dataclass(frozen=True)
class Kind:
    name: str
    label: str
    group: str     # visitor | agent | misconfigured | attack | malformed
    expect: str    # the outcome the specification requires of a verifier
    build: Callable


KINDS = [
    Kind("browser", "Browser, no signature", "visitor", "no_signature", b_browser),
    Kind("scraper", "Unsigned scraper", "visitor", "no_signature", b_scraper),
    Kind("near_miss", "Proof under X-Signature-Input", "visitor", "no_signature", b_near_miss),
    Kind("agent", "Registered agent, draft-01", "agent", ACCEPTED, b_agent),
    Kind("agent_legacy", "Registered agent, legacy covered", "agent", ACCEPTED, b_agent_legacy),
    Kind("agent_uncovered", "Agent leaving Signature-Agent unsigned", "misconfigured",
         "signature_agent_uncovered", b_agent_uncovered),
    Kind("no_tag", "Agent omitting tag=web-bot-auth", "misconfigured",
         "tag_not_web_bot_auth", b_no_tag),
    Kind("clock_skew", "Agent clock a day fast", "misconfigured", "created_in_future", b_clock_skew),
    Kind("expired", "Captured signature, an hour stale", "attack", "expired", b_expired),
    Kind("unknown_key", "Impostor with its own key", "attack", "keyid_unknown", b_unknown_key),
    Kind("stolen_keyid", "Impostor claiming a real keyid", "attack", "bad_signature", b_stolen_keyid),
    Kind("agent_swap", "Signature-Agent rewritten in transit", "attack", "bad_signature", b_agent_swap),
    Kind("sig_flip", "One signature bit flipped", "attack", "bad_signature", b_sig_flip),
    Kind("cross_origin", "Signature minted for another origin", "attack", "bad_signature",
         b_cross_origin),
    Kind("forwarded_host", "Another origin's signature + X-Forwarded-Host", "attack",
         "bad_signature", b_forwarded_host),
    Kind("replay", "Replay of an accepted request", "attack", "nonce_replayed", b_replay),
    Kind("replay_burst", "Same request sent N times at once", "attack",
         "1 accepted, rest nonce_replayed", b_replay_burst),
    Kind("malformed", "Malformed signature headers", "malformed", "per variant", b_malformed),
]
KIND = {k.name: k for k in KINDS}

MIXES = {
    "realistic": {"browser": 52, "scraper": 14, "near_miss": 1, "agent": 16, "agent_legacy": 3,
                  "agent_uncovered": 4, "no_tag": 1, "clock_skew": 0.5, "expired": 1,
                  "unknown_key": 1.5, "stolen_keyid": 0.5, "agent_swap": 0.5, "sig_flip": 0.5,
                  "cross_origin": 0.5, "forwarded_host": 0.5, "replay": 1.5,
                  "replay_burst": 0.25, "malformed": 1},
    "attack": {"browser": 8, "scraper": 8, "near_miss": 2, "agent": 14, "agent_legacy": 2,
               "agent_uncovered": 3, "no_tag": 3, "clock_skew": 3, "expired": 6,
               "unknown_key": 6, "stolen_keyid": 6, "agent_swap": 6, "sig_flip": 6,
               "cross_origin": 6, "forwarded_host": 6, "replay": 6, "replay_burst": 1.5,
               "malformed": 6},
    "uniform": {k.name: 1 for k in KINDS},   # replay_burst is rescaled per burst size
}
MIX_NOTES = {
    "realistic": "mostly browsers and scrapers, a sixth signed agents, a few percent hostile",
    "attack": "an origin under attack: every hostile kind well represented",
    "uniform": "every kind at an equal share of requests: best coverage per request",
}


# ── transports ────────────────────────────────────────────────────────────

class InProcess:
    name = "inproc"
    base = "http://origin.test"

    def __init__(self, verifier: Verifier):
        self.verifier = verifier

    def send(self, path: str, headers: dict) -> tuple:
        try:
            self.verifier.check("GET", self.base + path, {k.lower(): v for k, v in headers.items()})
            return ACCEPTED, None
        except Rejected as exc:
            return str(exc), None
        except Exception as exc:  # noqa: BLE001 - a crash is a result, not an abort
            return CRASH, f"{type(exc).__name__}: {exc}"

    def connect(self):
        pass

    def release(self):
        pass

    def close(self):
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512
    crashes: Counter

    def handle_error(self, request, client_address):
        # A handler that raised has already lost its response. Count the
        # exception instead of printing a traceback for every request.
        etype, exc, _ = sys.exc_info()
        self.crashes[f"{etype.__name__}: {exc}"] += 1


class _QuietHandler(OriginHandler):
    protocol_version = "HTTP/1.1"     # keep-alive, so the load is on the verifier

    def log_message(self, fmt, *args):
        pass


class Http:
    """The reference origin behind a real HTTP server on an ephemeral loopback port."""

    name = "http"

    def __init__(self, verifier: Verifier, directory: dict):
        handler = type("TrafficHandler", (_QuietHandler,), {"verifier": verifier, "jwks": directory})
        self.server = _Server(("127.0.0.1", 0), handler)
        self.server.crashes = Counter()
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.local = threading.local()
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    def connect(self):
        """Open this thread's connection before anything is sent.

        Retrying here is safe because no request has gone out yet; retrying a
        send is not, because a resent signed request is a replay.
        """
        if getattr(self.local, "conn", None) is not None:
            return
        for attempt in range(5):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            try:
                conn.connect()
                self.local.conn = conn
                return
            except OSError:
                conn.close()
                time.sleep(0.05 * (attempt + 1))

    def send(self, path: str, headers: dict) -> tuple:
        self.connect()
        conn = getattr(self.local, "conn", None)
        if conn is None:
            return NO_RESPONSE, "could not connect"
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
        except (http.client.HTTPException, OSError) as exc:
            self.release()   # never retry: a resent signed request is a replay
            return NO_RESPONSE, f"connection ended without a response ({type(exc).__name__})"
        try:
            data = json.loads(body)
        except ValueError:
            return NO_RESPONSE, f"HTTP {resp.status}, body not JSON"
        if resp.status == 200 and data.get("verified"):
            return ACCEPTED, None
        return data.get("reason") or f"http_{resp.status}", None

    def release(self):
        conn = getattr(self.local, "conn", None)
        if conn is not None:
            conn.close()
            self.local.conn = None

    def close(self):
        self.server.shutdown()
        self.server.server_close()


# ── scoring ───────────────────────────────────────────────────────────────

class Stats:
    RESERVOIR = 50_000
    EXAMPLES = 25

    def __init__(self, seed: int):
        self.lock = threading.Lock()
        self.rng = random.Random(seed)
        self.done = self.matched = 0
        self.kinds = {k.name: {"count": 0, "matched": 0, "outcomes": Counter(), "variants": Counter()}
                      for k in KINDS}
        self.outcomes: Counter = Counter()
        self.crashes: Counter = Counter()
        self.timeline: dict = {}          # second -> [accepted ok, rejected ok, wrong]
        self.latency: list = []
        self.latency_n = 0
        self.examples: list = []
        self.bursts = {"groups": 0, "exactly_one": 0, "more_than_one": 0, "max_accepted": 0}

    def _latency(self, seconds: float):
        self.latency_n += 1
        if len(self.latency) < self.RESERVOIR:
            self.latency.append(seconds)
        else:
            j = self.rng.randrange(self.latency_n)
            if j < self.RESERVOIR:
                self.latency[j] = seconds

    def _tick(self, second: int, outcome: str, ok: bool):
        slot = self.timeline.setdefault(second, [0, 0, 0])
        slot[2 if not ok else 0 if outcome == ACCEPTED else 1] += 1

    def record(self, kind: Kind, built: Built, path: str, outcome: str, detail, seconds, second):
        expect = built.expect or kind.expect
        ok = outcome == expect
        with self.lock:
            self.done += 1
            self.matched += ok
            k = self.kinds[kind.name]
            k["count"] += 1
            k["matched"] += ok
            k["outcomes"][outcome] += 1
            if built.variant:
                k["variants"][f"{built.variant} → {outcome}"] += 1
            self.outcomes[outcome] += 1
            if detail:
                self.crashes[detail] += 1
            self._latency(seconds)
            self._tick(second, outcome, ok)
            if not ok and len(self.examples) < self.EXAMPLES:
                self.examples.append({"kind": kind.name, "variant": built.variant, "path": path,
                                      "expected": expect, "got": outcome, "detail": detail,
                                      "headers": _clip(built.headers)})

    def record_burst(self, kind: Kind, built: Built, path: str, results: list, second):
        n = len(results)
        won = sum(1 for o, _, _ in results if o == ACCEPTED)
        replayed = sum(1 for o, _, _ in results if o == "nonce_replayed")
        matched = min(won, 1) + min(replayed, n - 1)
        with self.lock:
            b = self.bursts
            b["groups"] += 1
            b["exactly_one"] += won == 1
            b["more_than_one"] += won > 1
            b["max_accepted"] = max(b["max_accepted"], won)
            k = self.kinds[kind.name]
            k["count"] += n
            k["matched"] += matched
            self.done += n
            self.matched += matched
            for i, (outcome, detail, seconds) in enumerate(results):
                k["outcomes"][outcome] += 1
                self.outcomes[outcome] += 1
                if detail:
                    self.crashes[detail] += 1
                self._latency(seconds)
                self._tick(second, outcome, i < matched)
            if matched < n and len(self.examples) < self.EXAMPLES:
                self.examples.append({
                    "kind": kind.name, "variant": f"burst of {n}", "path": path,
                    "expected": "1 accepted, the rest nonce_replayed",
                    "got": f"{won} accepted, {replayed} nonce_replayed",
                    "detail": None, "headers": _clip(built.headers)})


def _clip(headers: dict) -> dict:
    return {k: (v if len(v) <= 160 else v[:157] + "...") for k, v in headers.items()}


def _pct(sorted_values: list, q: float) -> float:
    if not sorted_values:
        return 0.0
    i = min(len(sorted_values) - 1, max(0, round(q * (len(sorted_values) - 1))))
    return sorted_values[i]


# ── a run ─────────────────────────────────────────────────────────────────

class Run:
    """One traffic run. start() returns at once; snapshot() is safe from any thread."""

    def __init__(self, *, requests: int = 10_000, concurrency: int = 16, mix: str = "uniform",
                 transport: str = "http", lax: bool = False, rate: float = 0.0, burst: int = 6,
                 seed: Optional[int] = None):
        if mix not in MIXES:
            raise ValueError(f"unknown mix {mix!r}; one of {sorted(MIXES)}")
        if transport not in ("http", "inproc"):
            raise ValueError("transport is http or inproc")
        for name, value in (("requests", requests), ("concurrency", concurrency),
                            ("rate", rate), ("burst", burst)):
            lo, hi = LIMITS[name]
            if not lo <= value <= hi:
                raise ValueError(f"{name} must be between {lo:,} and {hi:,}")
        self.requests, self.concurrency, self.mix = int(requests), int(concurrency), mix
        self.transport_name, self.lax, self.rate, self.burst = transport, bool(lax), float(rate), int(burst)
        self.seed = random.randrange(2 ** 31) if seed is None else int(seed)

        weights = dict(MIXES[mix])
        if mix == "uniform":
            weights["replay_burst"] = 1 / self.burst
        self.kind_list = [KIND[n] for n in weights]
        self.weights = list(weights.values())

        self.fleet = Fleet()
        self.verifier = Verifier(self.fleet.directory, lax=self.lax)
        self.stats = Stats(self.seed)
        self.pool: deque = deque(maxlen=512)
        self.pool_lock = threading.Lock()
        self.issued = 0
        self.issue_lock = threading.Lock()
        self.stop_event = threading.Event()
        # Each burst copy opens its own connection. Capping bursts in flight
        # keeps new connections under the OS listen backlog (128 on macOS);
        # past it the kernel resets connections the server never saw.
        self.burst_slots = threading.BoundedSemaphore(max(1, 96 // self.burst))
        self.state, self.error = "ready", None
        self.t0 = self.t_end = None
        self.transport = None
        self.thread = None

    # -- lifecycle

    def start(self) -> "Run":
        # The transport is up before start() returns, so the first snapshot
        # already names the endpoint, and a failure to bind is the caller's.
        self.transport = (Http(self.verifier, self.fleet.directory)
                          if self.transport_name == "http" else InProcess(self.verifier))
        self.t0 = time.perf_counter()
        self.thread = threading.Thread(target=self._run, name="traffic", daemon=True)
        self.state = "running"
        self.thread.start()
        return self

    def stop(self):
        self.stop_event.set()

    def wait(self, timeout: Optional[float] = None):
        if self.thread:
            self.thread.join(timeout)

    def _run(self):
        try:
            workers = [threading.Thread(target=self._worker, args=(i,), daemon=True)
                       for i in range(self.concurrency)]
            for w in workers:
                w.start()
            for w in workers:
                w.join()
            self.state = "stopped" if self.stop_event.is_set() else "done"
        except Exception as exc:  # noqa: BLE001
            self.state, self.error = "error", f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        finally:
            self.t_end = time.perf_counter()
            self.transport.close()

    def _take(self, wanted: int) -> int:
        """Reserve up to `wanted` request slots, pacing to the rate. 0 means finish."""
        with self.issue_lock:
            if self.stop_event.is_set() or self.issued >= self.requests:
                return 0
            first = self.issued
            granted = min(wanted, self.requests - first)
            self.issued += granted
        if self.rate:
            due = self.t0 + first / self.rate
            while not self.stop_event.is_set():
                wait = due - time.perf_counter()
                if wait <= 0:
                    break
                time.sleep(min(wait, 0.2))
        return 0 if self.stop_event.is_set() else granted

    def _second(self) -> int:
        return int(time.perf_counter() - self.t0)

    def _worker(self, index: int):
        rng = random.Random(self.seed * 1_000 + index)
        try:
            while True:
                kind = rng.choices(self.kind_list, self.weights)[0]
                copies = self.burst if kind.name == "replay_burst" else 1
                granted = self._take(copies)
                if not granted:
                    return
                if granted < 2 and copies > 1:
                    kind, copies = KIND["agent"], 1
                copies = granted
                path = random_path(rng)
                built = kind.build(self, rng, self.transport.base + path, path)
                if built is None:                       # nothing accepted yet to replay
                    kind, built = KIND["agent"], b_agent(self, rng, self.transport.base + path, path)
                path = built.path or path
                if copies > 1:
                    self._burst(kind, built, path, copies)
                else:
                    self._one(kind, built, path)
        finally:
            self.transport.release()

    def _one(self, kind: Kind, built: Built, path: str):
        t = time.perf_counter()
        outcome, detail = self.transport.send(path, built.headers)
        self.stats.record(kind, built, path, outcome, detail, time.perf_counter() - t, self._second())
        if kind.name == "agent" and outcome == ACCEPTED:
            with self.pool_lock:
                self.pool.append((path, built.headers))

    def _burst(self, kind: Kind, built: Built, path: str, copies: int):
        gate = threading.Barrier(copies)
        results = [None] * copies

        def fire(i):
            self.transport.connect()     # connected first, so the copies race on the request alone
            try:
                gate.wait(timeout=5)
            except threading.BrokenBarrierError:
                pass
            t = time.perf_counter()
            outcome, detail = self.transport.send(path, built.headers)
            results[i] = (outcome, detail, time.perf_counter() - t)
            self.transport.release()

        with self.burst_slots:
            threads = [threading.Thread(target=fire, args=(i,), daemon=True) for i in range(copies)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
        self.stats.record_burst(kind, built, path, results, self._second())

    # -- reporting

    def snapshot(self, timeline_seconds: int = 90) -> dict:
        s = self.stats
        now = self.t_end or time.perf_counter()
        elapsed = (now - self.t0) if self.t0 else 0.0
        with s.lock:
            lat = sorted(s.latency)
            done, matched = s.done, s.matched
            kinds = []
            for k in KINDS:
                row = s.kinds[k.name]
                if k.name not in MIXES[self.mix]:
                    continue
                kinds.append({"name": k.name, "label": k.label, "group": k.group,
                              "expect": k.expect, "count": row["count"],
                              "matched": row["matched"],
                              "outcomes": dict(row["outcomes"].most_common()),
                              "variants": dict(sorted(row["variants"].items()))})
            last = max(s.timeline) if s.timeline else -1
            first = max(0, last - timeline_seconds + 1)
            timeline = [{"t": t, "accepted": s.timeline.get(t, [0, 0, 0])[0],
                         "rejected": s.timeline.get(t, [0, 0, 0])[1],
                         "wrong": s.timeline.get(t, [0, 0, 0])[2]} for t in range(first, last + 1)]
            outcomes = dict(s.outcomes.most_common())
            crashes = dict(s.crashes.most_common(10))
            examples = list(s.examples)
            bursts = dict(s.bursts)
        current = 0
        if len(timeline) >= 2:
            row = timeline[-2]
            current = row["accepted"] + row["rejected"] + row["wrong"]
        elif timeline and self.state != "running":
            current = sum(timeline[-1][x] for x in ("accepted", "rejected", "wrong"))
        mismatched_kinds = sorted(k["name"] for k in kinds if k["count"] > k["matched"])
        if self.lax:
            passed = (set(mismatched_kinds) == LAX_EXPECTED_MISMATCHES and not crashes)
        else:
            passed = done > 0 and matched == done and not crashes
        return {
            "state": self.state, "error": self.error,
            "config": {"requests": self.requests, "concurrency": self.concurrency, "mix": self.mix,
                       "mix_note": MIX_NOTES[self.mix], "transport": self.transport_name,
                       "lax": self.lax, "rate": self.rate, "burst": self.burst, "seed": self.seed,
                       "agents": len(self.fleet.agents),
                       "endpoint": self.transport.base if self.transport else None},
            "elapsed": round(elapsed, 2), "planned": self.requests, "done": done,
            "matched": matched, "mismatched": done - matched,
            "rps": round(done / elapsed, 1) if elapsed > 0 else 0.0, "rps_now": current,
            "latency_ms": {q: round(1000 * _pct(lat, p), 3)
                           for q, p in (("p50", .50), ("p95", .95), ("p99", .99), ("max", 1.0))},
            "kinds": kinds, "outcomes": outcomes, "crashes": crashes,
            "crash_count": sum(s.crashes.values()),
            "server_exceptions": (dict(self.transport.server.crashes.most_common(10))
                                  if isinstance(self.transport, Http) else {}),
            "timeline": timeline, "bursts": bursts, "examples": examples,
            "mismatched_kinds": mismatched_kinds,
            "lax_expected": sorted(LAX_EXPECTED_MISMATCHES) if self.lax else [],
            "nonce_cache": len(self.verifier.seen_nonces),
            "passed": passed if self.state in ("done", "stopped") else None,
        }


# ── command line ──────────────────────────────────────────────────────────

def _report(snap: dict) -> str:
    out = []
    cfg = snap["config"]
    out.append(f"\n{snap['done']:,} requests in {snap['elapsed']:.1f}s "
               f"({snap['rps']:,.0f} req/s) · {cfg['transport']} · "
               f"{'LAX' if cfg['lax'] else 'strict'} verifier · mix {cfg['mix']} · "
               f"concurrency {cfg['concurrency']} · seed {cfg['seed']}")
    lat = snap["latency_ms"]
    out.append(f"latency ms  p50 {lat['p50']}  p95 {lat['p95']}  p99 {lat['p99']}  max {lat['max']}")
    out.append("")
    out.append(f"  {'kind':<17}{'requests':>9}{'matched':>9}  expected → got")
    for k in snap["kinds"]:
        if not k["count"]:
            continue
        mark = "  " if k["count"] == k["matched"] else "✗ "
        got = ", ".join(f"{o} {n:,}" for o, n in k["outcomes"].items())
        out.append(f"{mark}{k['name']:<17}{k['count']:>9,}{k['matched']:>9,}  {k['expect']} → {got}")
        for v, n in k["variants"].items():
            out.append(f"  {'':<17}{'':>18}    {v}  ×{n:,}")
    b = snap["bursts"]
    if b["groups"]:
        out.append(f"\nreplay bursts: {b['groups']:,} groups of {cfg['burst']}; exactly one accepted in "
                   f"{b['exactly_one']:,}; more than one in {b['more_than_one']:,} "
                   f"(max {b['max_accepted']})")
    if snap["crashes"]:
        out.append(f"\nunanswered requests: {snap['crash_count']:,}")
        for msg, n in snap["crashes"].items():
            out.append(f"  ×{n:<6,} {msg}")
        for msg, n in snap["server_exceptions"].items():
            out.append(f"  ×{n:<6,} raised in the server: {msg}")
    out.append(f"nonce cache after run: {snap['nonce_cache']:,} entries")
    out.append("")
    if cfg["lax"]:
        want = ", ".join(snap["lax_expected"])
        out.append(("PASS" if snap["passed"] else "FAIL") +
                   f"  negative control: mismatches in {', '.join(snap['mismatched_kinds']) or 'none'}"
                   f" (must be exactly {want})")
    else:
        out.append(("PASS" if snap["passed"] else "FAIL") +
                   f"  {snap['matched']:,} of {snap['done']:,} requests got the required outcome")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--requests", type=int, default=10_000)
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--mix", choices=sorted(MIXES), default="uniform")
    ap.add_argument("--transport", choices=("http", "inproc"), default="http")
    ap.add_argument("--rate", type=float, default=0, help="requests per second; 0 = as fast as possible")
    ap.add_argument("--burst", type=int, default=6, help="copies in a replay burst")
    ap.add_argument("--lax", action="store_true", help="negative control: the lax verifier")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--json", metavar="PATH", help="also write the final snapshot as JSON")
    ap.add_argument("--quiet", action="store_true", help="no progress lines")
    args = ap.parse_args(argv)

    try:
        run = Run(requests=args.requests, concurrency=args.concurrency, mix=args.mix,
                  transport=args.transport, lax=args.lax, rate=args.rate, burst=args.burst,
                  seed=args.seed)
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    run.start()
    try:
        while run.thread.is_alive():
            run.wait(1.0)
            if not args.quiet and run.thread.is_alive():
                s = run.snapshot(timeline_seconds=2)
                print(f"  {s['elapsed']:6.1f}s  {s['done']:>8,}/{s['planned']:,}  "
                      f"{s['rps_now']:>6,} req/s  p95 {s['latency_ms']['p95']:>6} ms  "
                      f"mismatched {s['mismatched']:,}  unanswered {s['crash_count']:,}", flush=True)
    except KeyboardInterrupt:
        run.stop()
        run.wait()
    snap = run.snapshot()
    print(_report(snap))
    if args.json:
        Path(args.json).write_text(json.dumps(snap, indent=2))
        print(f"wrote {args.json}")
    if snap["state"] == "error":
        print(f"error: {snap['error']}")
        return 2
    return 0 if snap["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
