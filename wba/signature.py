"""RFC 9421 HTTP Message Signatures, scoped to the Web Bot Auth profile.

Signing and header emission are deliberately separable: a conformance probe
needs to sign over one set of parameters and transmit another, which a
correctness-focused library would refuse to do.

Covered components are either a bare name ("@authority", "content-digest") or
a (name, {param: value}) pair for a parameterised identifier, such as
("signature-agent", {"key": "sig1"}) - the RFC 9421 s2.1.2 dictionary-member
form that draft-ietf-webbotauth-httpsig-protocol-01 s5.2.1 requires for the
Signature-Agent header.
"""
from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field, replace
from typing import Optional, Union
from urllib.parse import urlsplit

from .keys import SigningKey, b64u

DEFAULT_COMPONENTS = ["@authority", "@method", "@path"]
WEB_BOT_AUTH_TAG = "web-bot-auth"

# Serialisation order of @signature-params. Order is significant: a verifier
# must use the parameters exactly as received, never re-serialised in its own
# order, or any signer that orders them differently fails verification.
PARAM_ORDER = ("created", "expires", "keyid", "alg", "nonce", "tag")

Component = Union[str, tuple]


# --- component identifiers -------------------------------------------------

def component_name(c: Component) -> str:
    return c if isinstance(c, str) else c[0]


def component_params(c: Component) -> dict:
    return {} if isinstance(c, str) else dict(c[1])


def component_id(c: Component) -> str:
    """Serialised component identifier, RFC 9421 s2.1: quoted name + params."""
    out = f'"{component_name(c)}"'
    for k, v in component_params(c).items():
        if v is True:
            out += f";{k}"
        elif isinstance(v, int) and not isinstance(v, bool):
            out += f";{k}={v}"
        else:
            out += f';{k}="{v}"'
    return out


# --- minimal RFC 8941 structured-field handling ---------------------------

def _split_top(value: str, sep: str = ",") -> list:
    """Split on `sep` outside double quotes and parentheses."""
    parts, buf, depth, quoted, escaped = [], [], 0, False, False
    for ch in value:
        if quoted:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
            continue
        if ch == '"':
            quoted = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return [p for p in parts if p]


def dictionary_members(value: str) -> dict:
    """RFC 8941 Dictionary as {key: serialised member value}.

    Values are kept as the text that was received, which is exactly what
    RFC 9421 s2.1.2 puts in a signature base for a `;key=` component.
    """
    out = {}
    for part in _split_top(value):
        key, eq, rest = part.partition("=")
        out[key.strip()] = rest.strip() if eq else "?1"
    return out


_ITEM = re.compile(r'"([^"]*)"((?:;[A-Za-z0-9_*.-]+(?:=(?:"[^"]*"|[^\s;()]+))?)*)')
_PARAM = re.compile(r';\s*([A-Za-z0-9_*.-]+)(?:=("[^"]*"|[^;]*))?')


def _parse_params(text: str) -> dict:
    out = {}
    for k, raw in _PARAM.findall(text):
        raw = raw.strip()
        if raw == "":
            out[k] = True
        elif raw.startswith('"') and raw.endswith('"'):
            out[k] = raw[1:-1]
        elif re.fullmatch(r"-?\d+", raw):
            out[k] = int(raw)
        else:
            out[k] = raw
    return out


def _inner_list(raw: str) -> tuple:
    if not raw.startswith("("):
        raise ValueError("Signature-Input member is not an inner list")
    quoted = False
    for i in range(1, len(raw)):
        ch = raw[i]
        if ch == '"':
            quoted = not quoted
        elif ch == ")" and not quoted:
            return raw[1:i], raw[i + 1:]
    raise ValueError("unterminated inner list in Signature-Input")


@dataclass
class ParsedInput:
    """One signature's entry from a Signature-Input header."""

    label: str
    components: list
    params: dict
    raw_params: str          # the member exactly as received; used verbatim in the base


def parse_signature_input(value: str, label: Optional[str] = None) -> ParsedInput:
    """Parse Signature-Input. Picks `label`, or the first signature if None.

    Raises ValueError on anything malformed, so callers can map it to their
    own rejection reason.
    """
    members = dictionary_members(value or "")
    if not members:
        raise ValueError("empty Signature-Input")
    if label is None:
        label = next(iter(members))
    if label not in members:
        raise ValueError(f"no signature labelled {label!r}")
    raw = members[label]
    inner, tail = _inner_list(raw)
    components = []
    for name, ptxt in _ITEM.findall(inner):
        p = _parse_params(ptxt)
        components.append((name, p) if p else name)
    return ParsedInput(label, components, _parse_params(tail), raw)


def signature_value(value: str, label: str) -> Optional[bytes]:
    """The raw bytes of one labelled signature from a Signature header."""
    import base64

    member = dictionary_members(value or "").get(label)
    if not member:
        return None
    m = re.fullmatch(r":([A-Za-z0-9+/=]*):", member)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1), validate=True)
    except Exception:
        return None


def signature_agent_url(value: Optional[str], label: Optional[str] = None) -> Optional[str]:
    """The agent URL from a Signature-Agent header, in either form.

    draft-01 s5.2.1: a Dictionary keyed by signature label, whose member
    values are Strings; a member carrying parameters MUST be ignored. A legacy
    bare sf-string (`"https://..."`) MAY be accepted by verifiers.
    """
    v = (value or "").strip()
    if not v:
        return None
    if v.startswith('"'):
        m = re.fullmatch(r'"([^"]*)"', v)
        return m.group(1) if m else None
    members = dictionary_members(v)
    member = members.get(label) if label else next(iter(members.values()), None)
    if member is None:
        return None
    m = re.fullmatch(r'"([^"]*)"', member)
    return m.group(1) if m else None


# --- the request and its signature -----------------------------------------

@dataclass
class Request:
    """The request a signature is computed over."""

    method: str
    url: str
    headers: dict = field(default_factory=dict)

    @property
    def parts(self):
        return urlsplit(self.url)

    def derived(self, name: str) -> str:
        p = self.parts
        if name == "@method":
            return self.method.upper()
        if name == "@authority":
            return p.netloc.lower()
        if name == "@path":
            return p.path or "/"
        if name == "@scheme":
            return p.scheme.lower()
        if name == "@target-uri":
            return self.url
        if name == "@query":
            return f"?{p.query}" if p.query else "?"
        raise ValueError(f"unsupported derived component: {name}")

    def component_value(self, name: str, params: Optional[dict] = None) -> str:
        if name.startswith("@"):
            return self.derived(name)
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                value = str(v).strip()
                if params and "key" in params:
                    members = dictionary_members(value)
                    if params["key"] not in members:
                        raise KeyError(f"dictionary member {params['key']!r} "
                                       f"absent from {name}")
                    return members[params["key"]]
                return value
        raise KeyError(f"covered component not present in request: {name}")


@dataclass
class SigParams:
    """The contents of @signature-params."""

    keyid: str
    components: list = field(default_factory=lambda: list(DEFAULT_COMPONENTS))
    created: Optional[int] = None
    expires: Optional[int] = None
    nonce: Optional[str] = None
    alg: Optional[str] = "ed25519"
    tag: Optional[str] = WEB_BOT_AUTH_TAG
    order: tuple = PARAM_ORDER

    @classmethod
    def fresh(cls, keyid: str, lifetime: int = 300, **kw) -> "SigParams":
        now = int(time.time())
        return cls(
            keyid=keyid,
            created=now,
            expires=now + lifetime,
            nonce=b64u(secrets.token_bytes(16)),
            **kw,
        )

    def serialize(self) -> str:
        """Structured-field inner list with parameters, RFC 8941 s3.1.1.

        Parameter order is significant: it must be byte-identical between the
        signature base and the Signature-Input header, or verification fails.
        """
        out = "(" + " ".join(component_id(c) for c in self.components) + ")"
        for name in self.order:
            v = getattr(self, name)
            if v is None:
                continue
            out += f";{name}={v}" if isinstance(v, int) else f';{name}="{v}"'
        return out


def signature_base(request: Request, params: SigParams,
                   raw_params: Optional[str] = None) -> bytes:
    """Assemble the signature base, RFC 9421 s2.5.

    Every covered component contributes one LF-terminated line; the final
    @signature-params line carries no trailing LF. A verifier passes
    `raw_params` - the Signature-Input member exactly as received - so the
    base is rebuilt from what the signer sent rather than re-serialised.
    """
    lines = [
        f"{component_id(c)}: "
        f"{request.component_value(component_name(c), component_params(c))}"
        for c in params.components
    ]
    shown = raw_params if raw_params is not None else params.serialize()
    lines.append(f'"@signature-params": {shown}')
    return "\n".join(lines).encode("utf-8")


def sign(
    key: SigningKey,
    request: Request,
    params: SigParams,
    *,
    label: str = "sig1",
    emit_params: Optional[SigParams] = None,
    signature_override: Optional[bytes] = None,
) -> dict:
    """Return the Signature-Input and Signature headers.

    emit_params lets a probe transmit parameters that differ from those the
    signature actually covers - the mechanism behind most conformance cases.
    signature_override substitutes raw signature bytes wholesale.
    """
    base = signature_base(request, params)
    raw = signature_override if signature_override is not None else key.sign(base)
    shown = emit_params or params
    import base64 as _b64

    return {
        "Signature-Input": f"{label}={shown.serialize()}",
        "Signature": f"{label}=:{_b64.b64encode(raw).decode('ascii')}:",
    }


def with_component(params: SigParams, name: Component) -> SigParams:
    if name in params.components:
        return params
    return replace(params, components=params.components + [name])


# --- Web Bot Auth request profiles -----------------------------------------

PROFILES = {
    "draft-01": "Signature-Agent as a Dictionary keyed by label, covered as "
                '"signature-agent";key=<label>  '
                "(draft-ietf-webbotauth-httpsig-protocol-01 s5.2.1)",
    "legacy-covered": "Signature-Agent as a bare sf-string, covered as "
                      '"signature-agent"  (earlier architecture drafts)',
    "legacy-uncovered": "Signature-Agent as a bare sf-string and NOT covered - "
                        "what experiments E1-E10 sent in September 2026",
}


def agent_component(label: str = "sig1") -> tuple:
    return ("signature-agent", {"key": label})


def agent_shape(agent_url: str, profile: str = "draft-01", label: str = "sig1",
                components: Optional[list] = None) -> tuple:
    """The Signature-Agent value and covered components a profile sends."""
    base = list(components or DEFAULT_COMPONENTS)
    if profile == "draft-01":
        return f'{label}="{agent_url}"', base + [agent_component(label)]
    if profile == "legacy-covered":
        return f'"{agent_url}"', base + ["signature-agent"]
    if profile == "legacy-uncovered":
        return f'"{agent_url}"', base
    raise ValueError(f"unknown profile {profile!r}; one of {sorted(PROFILES)}")


def agent_headers(key: SigningKey, url: str, agent_url: str, *,
                  profile: str = "draft-01", label: str = "sig1",
                  method: str = "GET", lifetime: int = 300,
                  components: Optional[list] = None) -> dict:
    """Signature-Agent, Signature-Input and Signature for one request.

    `legacy-uncovered` reproduces byte-for-byte what differential.py and the
    other September 2026 experiments sent, so a re-run can compare the two.
    """
    hdr, comps = agent_shape(agent_url, profile, label, components)
    request = Request(method, url, {"Signature-Agent": hdr})
    params = SigParams.fresh(key.thumbprint(), lifetime=lifetime, components=comps)
    headers = sign(key, request, params, label=label)
    headers["Signature-Agent"] = hdr
    return headers
