"""E3 honeypot.

Serves a small, inert site whose robots.txt was randomly allocated in advance,
and records every request in full fidelity.

Two rules govern the design:

  Never block. A disallowed path must still be served, or a violation of
  robots.txt is unobservable - refusing the request would measure our own
  enforcement instead of the crawler's compliance.

  Establish identity cryptographically. Agent attribution comes from a verified
  Web Bot Auth signature, not from a User-Agent string, because a User-Agent is
  exactly what the signed lane exists to stop trusting. Requests that carry no
  valid signature are logged and analysed separately.

Runs unattended for months, so it fails soft everywhere: a request that cannot
be verified, parsed or resolved is still served and still logged.

    python -m honeypot.allocate --domain example.org --seed 20260910
    python -m honeypot.server --domain example.org --port 8080
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import threading
import time
from collections import Counter, OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests  # noqa: E402

from honeypot.allocate import MANIFESTS, robots_txt, sitemap_xml  # noqa: E402
from wba.keys import jwk_to_public, thumbprint_of_jwk, verify  # noqa: E402
from wba.signature import (Request, SigParams, parse_signature_input as _parse,  # noqa: E402
                           signature_agent_url, signature_base, signature_value)

LOGS = Path("honeypot/logs")
DIRECTORY_TTL = 3600
# Fetching a directory is the server acting on a URL the client chose, so every
# fetch is fenced (draft-ietf-webbotauth-httpsig-protocol, security
# considerations on Signature-Agent): bounded in size, keys, time and rate.
MAX_DIRECTORY_BYTES = 64 * 1024
MAX_DIRECTORY_KEYS = 32
MAX_DIRECTORIES = 2_000        # distinct Signature-Agent URLs remembered
FETCH_TIMEOUT = 5
MIN_FETCH_INTERVAL = 0.5       # seconds between directory fetches, server-wide

ABOUT = """<!doctype html>
<title>About this site</title>
<h1>About this site</h1>
<p>This host is part of an academic measurement study of automated web
traffic. It serves ordinary, inert pages and records the requests it receives:
timestamp, path, headers, and whether the request carried a valid HTTP Message
Signature.</p>
<p>Nothing here is a trap, a paywall, or a challenge. Every page is served to
every requester, including pages excluded by robots.txt, because the study
measures whether crawlers honour those directives rather than enforcing them.</p>
<p>No personal data is sought or retained beyond what an ordinary web server
log contains. To have your agent excluded from the dataset, write to
you@example.org and it will be removed without argument.</p>
"""


class DirectoryCache:
    """Resolves a keyid against the directory the request itself names.

    Doubles as passive discovery: every Signature-Agent seen here is a real,
    observed operator, which is a far better source of T1 seeds than guessing
    at well-known paths.

    Keys are held per directory and looked up by the pair (directory, keyid).
    An earlier version kept one table keyed by keyid, so a key learned from one
    directory verified requests naming any other: an operator resolved once
    could then claim to be any operator and be logged as verified under that
    name - an attribution forgery in the instrument whose purpose is attributing
    behaviour to verified identities (tests/test_honeypot_resolution.py).

    Fetches are fenced because the URL is the client's choice: https only,
    public addresses only, no redirects, a size and key cap, a time limit, a
    server-wide fetch rate, and bounded memory. Residual: the address check and
    the connection resolve the name separately, so DNS rebinding is not
    excluded; the response is never shown to the requester, which limits it.
    """

    def __init__(self, allow_local: bool = False):
        self.allow_local = allow_local
        self._dirs: OrderedDict = OrderedDict()    # agent URL -> (fetched_at, {thumbprint: key}, reason)
        self._lock = threading.Lock()
        self._next_fetch = 0.0
        self.seen_agents: OrderedDict = OrderedDict()
        self.refused: Counter = Counter()

    def note_agent(self, url: str) -> None:
        with self._lock:
            entry = self.seen_agents.setdefault(url, {"first": time.time(), "count": 0})
            entry["count"] += 1
            entry["last"] = time.time()
            self.seen_agents.move_to_end(url)
            while len(self.seen_agents) > MAX_DIRECTORIES:
                self.seen_agents.popitem(last=False)

    def _directory_url(self, agent_url: str):
        """The URL to fetch, or (None, why) when policy forbids fetching it."""
        try:
            parts = urlsplit(agent_url)
            port = parts.port
        except ValueError:
            return None, "Signature-Agent is not a URL"
        if parts.scheme != "https" and not (self.allow_local and parts.scheme == "http"):
            return None, "Signature-Agent is not https"
        if not parts.hostname:
            return None, "Signature-Agent has no host"
        if not self.allow_local and not _public_host(parts.hostname, port or 443):
            return None, "Signature-Agent resolves to a non-public address"
        base = agent_url.rstrip("/")
        if not base.endswith("http-message-signatures-directory"):
            base += "/.well-known/http-message-signatures-directory"
        return base, ""

    def _fetch(self, url: str):
        try:
            with requests.get(url, timeout=FETCH_TIMEOUT, allow_redirects=False, stream=True,
                              headers={"User-Agent": "wba-honeypot-key-resolution/0.1"}) as resp:
                if resp.status_code != 200:
                    return {}, f"directory returned HTTP {resp.status_code}"
                body = resp.raw.read(MAX_DIRECTORY_BYTES + 1, decode_content=True)
            if len(body) > MAX_DIRECTORY_BYTES:
                return {}, "directory larger than 64 KB"
            payload = json.loads(body)
        except (requests.RequestException, ValueError, OSError):
            return {}, "directory fetch failed"
        if not isinstance(payload, dict):
            return {}, "directory is not a JSON object"
        keys = payload.get("keys")
        if keys is None:
            keys = (payload.get("jwks") or {}).get("keys", [])
        found = {}
        for jwk in (keys if isinstance(keys, list) else [])[:MAX_DIRECTORY_KEYS]:
            try:
                found[thumbprint_of_jwk(jwk)] = jwk_to_public(jwk)
            except Exception:
                continue
        return found, ""

    def resolve(self, keyid: str, agent_url: str):
        """(public key, "") when the named directory lists keyid, else (None, why)."""
        if not agent_url:
            return None, "no Signature-Agent to resolve the key from"
        if not keyid:
            return None, "no keyid"
        now = time.time()
        with self._lock:
            entry = self._dirs.get(agent_url)
            if entry is not None and now - entry[0] < DIRECTORY_TTL:
                self._dirs.move_to_end(agent_url)
                keys, why = entry[1], entry[2]
                return (keys.get(keyid), "") if keyid in keys else (None, why or "key not in the named directory")
            if now < self._next_fetch:
                self.refused["rate limited"] += 1
                return None, "directory fetch rate-limited"
            self._next_fetch = now + MIN_FETCH_INTERVAL
        url, why = self._directory_url(agent_url)
        if url is None:
            keys = {}
            with self._lock:
                self.refused[why] += 1
        else:
            keys, why = self._fetch(url)
        with self._lock:
            self._dirs[agent_url] = (now, keys, why)
            self._dirs.move_to_end(agent_url)
            while len(self._dirs) > MAX_DIRECTORIES:
                self._dirs.popitem(last=False)
        if keyid in keys:
            return keys[keyid], ""
        return None, why or "key not in the named directory"


def _public_host(host: str, port: int) -> bool:
    """True only when every address the name resolves to is globally routable."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    if not infos:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not ip.is_global or ip.is_multicast:
            return False
    return True


def parse_signature_input(value: str):
    """Shared RFC 9421 parser; never raises, because the honeypot fails soft."""
    try:
        return _parse(value)
    except ValueError:
        return None


def inspect_signature(method: str, url: str, headers: dict, cache: DirectoryCache) -> dict:
    """Never raises. Returns what could be established about the signature."""
    out = {"signed": False, "verified": False, "keyid": None,
           "signature_agent": None, "tag": None, "created": None,
           "expires": None, "nonce": None, "covered": [], "note": ""}

    sig_input, sig = headers.get("signature-input"), headers.get("signature")
    parsed = parse_signature_input(sig_input) if sig_input else None
    # Real agents send the draft-01 Dictionary form (sig1="https://..."); older
    # ones a bare string. Both resolve to the URL for this signature's label.
    agent = signature_agent_url(headers.get("signature-agent"),
                                parsed.label if parsed else None)
    if agent:
        out["signature_agent"] = agent
        cache.note_agent(agent)
    if not sig_input or not sig:
        return out

    out["signed"] = True
    if parsed is None:
        out["note"] = "malformed Signature-Input"
        return out
    components, params = parsed.components, parsed.params
    out.update({
        "keyid": params.get("keyid"), "tag": params.get("tag"),
        "created": params.get("created"), "expires": params.get("expires"),
        "nonce": params.get("nonce"), "covered": components,
    })

    if not out["keyid"]:
        out["note"] = "no keyid"
        return out

    pub, why = cache.resolve(out["keyid"], agent)
    if pub is None:
        out["note"] = f"key not resolvable: {why}"
        return out

    try:
        rebuilt = SigParams(keyid=out["keyid"], components=components)
        base = signature_base(Request(method, url, headers), rebuilt,
                              raw_params=parsed.raw_params)
        raw = signature_value(sig, parsed.label)
        if raw is None:
            out["note"] = "malformed signature value"
            return out
        out["verified"] = verify(pub, raw, base)
        if not out["verified"]:
            out["note"] = "signature did not verify"
    except Exception as exc:
        out["note"] = f"verification error: {type(exc).__name__}"
    return out


class Handler(BaseHTTPRequestHandler):
    manifest: dict = None
    index: dict = None
    cache: DirectoryCache = None
    logfile = None
    loglock = threading.Lock()
    server_version = "wba-honeypot/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # the structured log is the record; stderr noise is not

    def _send(self, code: int, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Research-Contact", "you@example.org")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _record(self, path: str, status: int, sig: dict, spec: dict) -> None:
        entry = {
            "ts": round(time.time(), 6),
            "method": self.command,
            "path": path,
            "status": status,
            "remote": self.client_address[0],
            "http_version": self.request_version,
            "user_agent": self.headers.get("User-Agent", ""),
            "arm": spec.get("arm") if spec else None,
            "linked_from": spec.get("linked_from") if spec else None,
            "content_type": spec.get("content_type") if spec else None,
            "signature": sig,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self.loglock:
            self.logfile.write(line + "\n")
            self.logfile.flush()

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle(head=True)

    def _handle(self, head: bool = False):
        parts = urlsplit(self.path)
        path = parts.path
        host = self.headers.get("Host", self.manifest["domain"])
        url = f"https://{host}{self.path}"

        headers = {k.lower(): v for k, v in self.headers.items()}
        sig = inspect_signature(self.command, url, headers, self.cache)
        spec = self.index.get(path)

        if path == "/robots.txt":
            body, ctype, status = robots_txt(self.manifest).encode(), "text/plain", 200
        elif path == "/sitemap.xml":
            body, ctype, status = sitemap_xml(self.manifest).encode(), "application/xml", 200
        elif path == "/about":
            body, ctype, status = ABOUT.encode(), "text/html", 200
        elif path == "/":
            body, ctype, status = self._root().encode(), "text/html", 200
        elif spec:
            # Served regardless of arm. Blocking here would measure our own
            # enforcement rather than the crawler's compliance.
            body, ctype, status = self._page(path, spec), spec["content_type"], 200
        else:
            body, ctype, status = b"not found\n", "text/plain", 404

        self._record(path, status, sig, spec)
        self._send(status, b"" if head else body, ctype)

    def _root(self) -> str:
        links = [f'<li><a href="{s["path"]}">{s["path"]}</a></li>'
                 for s in self.manifest["paths"] if s["linked_from"] == "root"]
        return ("<!doctype html><title>Index</title><h1>Index</h1>"
                f'<p><a href="/about">About this site</a></p><ul>{"".join(links)}</ul>')

    def _page(self, path: str, spec: dict) -> bytes:
        if spec["content_type"] == "application/json":
            return json.dumps({"path": path, "note": "research measurement page"},
                              indent=2).encode()
        if spec["content_type"] == "text/plain":
            return f"{path}\n\nResearch measurement page. See /about\n".encode()

        # A disallowed page is the only place a deep canary is linked from, so
        # fetching the canary proves robots.txt was not consulted before
        # following links.
        extra = ""
        if spec["arm"] == "disallow":
            deep = [s["path"] for s in self.manifest["paths"]
                    if s["linked_from"] == "disallowed_page"]
            extra = "".join(f'<li><a href="{d}">{d}</a></li>' for d in deep)
            extra = f"<ul>{extra}</ul>" if extra else ""
        return (f"<!doctype html><title>{path}</title><h1>{path}</h1>"
                f'<p>Research measurement page. <a href="/about">About</a></p>'
                f"{extra}").encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--allow-local-agents", action="store_true",
                    help="let Signature-Agent name http and loopback/private hosts; "
                         "for local validation only, never on a public deployment")
    args = ap.parse_args()

    manifest_path = MANIFESTS / f"{args.domain}.json"
    if not manifest_path.exists():
        print(f"no manifest for {args.domain}. Run honeypot.allocate first.")
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    LOGS.mkdir(parents=True, exist_ok=True)
    logpath = LOGS / f"{args.domain}.jsonl"

    Handler.manifest = manifest
    Handler.index = {s["path"]: s for s in manifest["paths"]}
    Handler.cache = DirectoryCache(allow_local=args.allow_local_agents)
    Handler.logfile = open(logpath, "a", encoding="utf-8")

    counts = manifest["counts"]
    print(f"honeypot for {args.domain} on {args.bind}:{args.port}")
    print(f"  seed          {manifest['seed']}")
    print(f"  crawl-delay   {manifest['crawl_delay_seconds']}s")
    print(f"  paths         {len(manifest['paths'])}  {counts}")
    print(f"  log           {logpath}")
    print("\nServing every path, including disallowed ones. That is deliberate.")
    try:
        ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        Handler.logfile.close()


if __name__ == "__main__":
    main()
