# Research agenda: what this project can still find

Written 4 December 2026. Each direction says what is new about it, what this
repository already provides, how to run it, and what it would show either way.
Novelty was checked against the paper's related work (§2.1) and a literature
search on 4 December 2026. Where a claim comes from a secondary source it is
marked **reported**, and it must be confirmed before it is cited.

Ranked by novelty times feasibility. D1 and D3 can start this week, offline or
with traffic the project already runs. D2 is the most novel.

---

## Found in our own instruments, December 2026

Load-testing and code review of the project's two verifiers found five
defects. One-request-at-a-time testing had passed all of them. All five are
fixed, and each is pinned by a test that fails on the old code. No published
figure depends on any of them (PAPER.md §8).

| # | Instrument | Defect | How found | Test |
|---|---|---|---|---|
| 1 | reference verifier | Nonce checked early, recorded late: copies of one signed request sent together were all accepted, up to six of six | `testbed/traffic.py` replay bursts | `test_traffic.py` |
| 2 | reference verifier | Non-integer `created`/`expires` raised `TypeError` instead of a rejection | traffic fuzz variants | `test_traffic.py` |
| 3 | reference verifier | Unsupported derived component raised `ValueError` | traffic fuzz variants | `test_traffic.py` |
| 4 | honeypot | **Cross-directory key confusion.** Keys were cached by keyid alone. After one honest request from its own directory, a signer could name *any* operator's directory and be logged as verified under that operator's identity. This was an attribution forgery in the instrument meant to attribute robots.txt violations to verified identities. | code review, then reproduced on loopback | `test_honeypot_resolution.py` |
| 5 | honeypot | `Signature-Agent` fetches were unfenced: any scheme, private and link-local addresses, redirects followed, no size or rate limit | code review | `test_honeypot_resolution.py` |

Defects 4 and 5 were found before the honeypot was ever deployed. Had it been
deployed, defect 4 would have let one actor fabricate violations by named
companies, in data the paper would have reported.

These five are the motivation for D1. If two verifiers written carefully for a
research project had them, the question is how many production verifiers do.

---

## D1. Verifier implementation audit: binding, atomicity, fencing, robustness

**Question.** Do the Web Bot Auth verifiers that origins actually deploy
(open-source libraries, vendor SDKs, framework middleware) do four things?

- bind each key to the directory the request names;
- reject concurrent replays atomically;
- fence `Signature-Agent` fetches;
- reject malformed input without crashing.

**Why it is new.** The threat classes are known: the draft's security
considerations warn that `Signature-Agent` makes the verifier fetch a URL the
client chose, and community guidance says to look keys up by the pair
(directory URL, keyid). A later draft revision reportedly makes that a MUST. A
single GitHub issue reports the ordering flaw in one pre-release verifier. What
has not been measured is how many implementations get these right. We found no
published treatment of replay atomicity under concurrency for RFC 9421 or Web
Bot Auth verifiers. The RFC says a signature may be verified more than once,
but it does not address the race.

**Already built.**
- `testbed/traffic.py` sends 18 labelled kinds of request, simultaneous replay
  bursts and eight malformed-header variants, and scores every answer. Its
  negative control is that, against the lax verifier, it must mismatch exactly
  the planted weaknesses.
- The 19-case conformance matrix (`wba/mutations.py`).
- `tests/test_honeypot_resolution.py` encodes key binding and fetch fencing as
  executable checks.

**To do.**
1. List candidate implementations: npm, crates.io, PyPI and Go modules that
   advertise Web Bot Auth or RFC 9421 verification, plus vendor reference
   code. Downloading them needs the supervisor's OK; everything after that runs
   on loopback.
2. Write a 30-line loopback HTTP wrapper per implementation, so the traffic
   generator can drive it unchanged.
3. Add three kinds to the generator for fetching verifiers. Cross-directory
   key: the signer is resolved once from its own directory, then names
   another. SSRF canary: `Signature-Agent` points at a loopback canary that
   records whether it was fetched. Oversized directory.
4. Run strict, then report one row per implementation and property, with
   minimal reproductions.

**Output either way.** A conformance matrix of real implementations, which no
one has published, plus coordinated disclosure to maintainers. If every
implementation passes, that is itself a publishable bound.

**Ethics.** None beyond licences: no third-party traffic. **Effort:** 2–3 weeks.

---

## D2. Bot deny-lists as a downgrade attack on fediverse federation

**Question.** Does CDN filtering of `Signature-Input` push ActivityPub servers
off RFC 9421 and back onto the older draft-cavage signatures? Does the
fallback persist, so that one refusal pins a pair of servers to the weaker
scheme?

**Why it is new.** Three facts, never put together:
- **E10 (this project):** a bare RFC 9421 request is refused at 94.67% of
  origins that react to signing, and a webhook-shaped one at 96.00%. The tag
  is irrelevant (p = 1.0). §4.14 draws the consequence for webhooks and APIs,
  but not for federation.
- **Reported:** the Fedify ActivityPub framework tries an RFC 9421 signature
  first, falls back to draft-cavage when the recipient rejects it, and
  remembers which one worked.
- **Reported:** Mastodon accepts RFC 9421 since 4.5, and the fediverse is
  migrating to it.

Put together, a deny-list built against bots predicts a silent, sticky
protocol downgrade for server-to-server federation. Neither the bot-management
literature nor the fediverse-security literature appears to have studied it.

**Method, in rising order of cost.**
1. **Offline mechanism.** Run Fedify (or a Mastodon development instance)
   locally, with a reverse proxy in front of the recipient that does what E9
   measured: refuse requests carrying exactly `Signature-Input`. Record
   whether delivery falls back and whether the fallback is cached. This needs
   no network beyond the package download.
2. **Own infrastructure only.** Two instances the team controls, with the
   recipient behind a CDN zone on default settings. Measure whether RFC 9421
   deliveries are challenged, and whether the sender then downgrades.
3. **Exposure, passive.** From a public instance list, estimate what share of
   instances sit behind the vendors E1 and E8 show enforcing. This needs DNS
   and address-ownership lookups only; no request reaches any instance.

**Output either way.** If the downgrade is observed: a protocol-security
finding and a disclosure to the CDN, the IETF HTTP and Web Bot Auth working
groups, and the fediverse implementations. If it is not: the fallback logic or
the vendor configuration bounds the harm, and the paper can say so.

**Ethics.** Steps 1 and 3 send nothing to third parties. Step 2 uses only zones
the team owns. **Effort:** step 1 takes days; the full study, 4–6 weeks.

---

## D3. Key lifecycle: rotation readiness and the revocation gap

**Question.** Web Bot Auth defines no revocation. When an operator's signing
key leaks, how long does it stay valid at verifiers? And can operators rotate
keys without an outage?

**What the committed data already shows (E6, n = 82 directories with keys,
13 September 2026):**

| measure | count |
|---|---:|
| publish exactly one key, so there is no overlap to roll over | 74 / 82 |
| publish no `exp` on any key, so keys are valid indefinitely | 64 / 82 |
| publish a key-validity window (`exp`) | 18 / 82 |

Directory `Cache-Control` from the deep probe (6 census operators) ranges
from no caching to `max-age=86400`. A key removed from a directory can
therefore stay trusted for a day in a conforming cache. Where `exp` is absent,
nothing else bounds the key's life.

**Why it is new.** FINDINGS.md records that validity windows are rare. What is
new is the longitudinal question: how often do operators actually rotate,
and what is the worst-case revocation window per operator, given single-key
directories, missing `exp`, and cache lifetimes.

**Method.** Re-probe the same 82 directories with `admitted_probe.py`, which
the paper already lists as "re-probe in a month". That is one public GET per
operator. Then compute, per operator:
- whether its thumbprints changed since 13 September (a rotation);
- whether a rotation happened with overlap (old and new keys published
  together) or by hard cutover;
- the revocation window: `Cache-Control` max-age, plus the remaining `exp`.

**Output either way.** A first rotation rate for the protocol's admitted
population, and a revocation-window distribution: a concrete number for a gap
the specification leaves open.

**Ethics.** Same footprint as E6. **Effort:** days.

---

## D4. The signature as a cross-site identifier (privacy)

**Question.** A Web Bot Auth signature puts the same `keyid` and
`Signature-Agent` on every request to every site. For user-driven agents (32
of the 90 admitted are AI assistants acting for a user), what does that let
sites learn and link?

**Observation from E6.** 74 of 82 operators use a single key. All of an
assistant's users therefore share one identity at every site. That protects
users from per-user tracking. It also means the signature cannot carry
per-user accountability or per-user rate limits. Per-user or per-session keys
would reverse both properties.

**Why it is new.** The draft treats identity as the operator's. No measurement
or analysis we found asks what the identifier reveals about the users behind
an agent, or what trade-off operators have chosen, implicitly, by publishing
one key.

**Method.** An analysis paper: the threat model, E6 key-count data, and a
longitudinal check (from D3) of whether any operator moves to per-session
keys. **Effort:** 1–2 weeks of writing. Low cost, and it pairs well with D3.

---

## Already planned and still open

| item | state | note |
|---|---|---|
| E11: conformant signature re-test | script ready (`agentcover.py`) | decides how §4.5 may describe arm B |
| E3: honeypot | instrument now hardened (defects 4 and 5) | compliance *given verified identity*, the step Kim et al. could not take |
| Disclosure | drafted (`DISCLOSURE.md`) | not sent |

---

## Sources checked on 4 December 2026

- Web Bot Auth architecture draft, security considerations on `Signature-Agent`:
  <https://thibmeu.github.io/http-message-signatures-directory/draft-meunier-web-bot-auth-architecture.html>
- Report of a verifier letting `Signature-Agent` choose the directory before
  verification: <https://github.com/davidgin/web-bot-auth-skill/issues/4>
- A verifier that fences directory fetches (https only, allowlist, size caps,
  per-redirect re-validation): <https://pkg.go.dev/github.com/WebDecoy/web-bot-auth>
- Guidance on looking keys up by (directory URL, keyid):
  <https://nhimg.org/web-bot-auth-http-message-signatures-guide>
- RFC 9421, on signature replay and repeated verification: <https://rfc-editor.org/rfc/rfc9421>
- Fedify falling back from RFC 9421 to draft-cavage and remembering the result
  (reported): <https://hollo.social/@fedify/0196b3e9-275d-7141-b228-9e978521d3d9>
- Mastodon accepting RFC 9421 from 4.5 (reported, third-party):
  <https://docs.rs/actpub-httpsig>; Mastodon's own security documentation:
  <https://docs.joinmastodon.org/spec/security/>
- Fediverse discussion of the RFC 9421 migration:
  <https://socialhub.activitypub.rocks/t/rfc-9421-http-signatures-in-2026/8427>
