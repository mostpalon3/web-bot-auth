"""Recompute every headline figure in the paper from the committed result files.

`verify_e1.py` checks the single principal result. This checks all of them, so a
drift in any committed file is a failure rather than a quietly different number.

Nothing here touches the network. Every figure below is derived from a file in
results/, and the expected values are pinned so that a mismatch is loud.

    python reproduce.py

`compute()` returns the same checks as data, which is what the local demo UI
(`ui/server.py`) displays.
"""
from __future__ import annotations

import glob
import json
import math
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent / "results"
ERR = "error"


def pick(pattern: str):
    hits = sorted(glob.glob(str(RESULTS / pattern)))
    if not hits:
        raise SystemExit(f"missing: results/{pattern}")
    return json.loads(Path(hits[-1]).read_text(encoding="utf-8"))


def mcnemar(b: int, c: int) -> float:
    """Two-sided exact test on the discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n))


def rate(k: int, n: int) -> str:
    return f"{100 * k / n:.2f}%" if n else "n/a"


def compute() -> list[dict]:
    """Every pinned figure as {group, label, got, want, note, ok}."""
    checks: list[dict] = []
    group = ""

    def check(label: str, got, want, note: str = "") -> None:
        checks.append({"group": group, "label": label, "got": str(got),
                       "want": str(want), "note": note, "ok": str(got) == str(want)})

    # ── Census ────────────────────────────────────────────────────────────
    group = "Census"
    d = json.loads((RESULTS / "census_consolidated.json").read_text(encoding="utf-8"))
    hosts, resolvable, found = d["distinct_hosts"], d["resolvable"], d["found"]
    check("distinct hosts", hosts, 34900)
    check("resolvable", resolvable, 24069)
    check("operators found", found, 12)
    check("density", f"{100 * found / resolvable:.4f}%", "0.0499%")
    check("operators listed", len(d["operators"]), 12)

    # ── E1 — matched pair ─────────────────────────────────────────────────
    group = "E1"
    rows = json.loads((RESULTS / "differential" / "e1_summary.json")
                      .read_text(encoding="utf-8"))["rows"]
    clean = [r for r in rows if r["outcome_A"] != ERR and r["outcome_B"] != ERR]
    a_blocked = sum(1 for r in clean if r["outcome_A"] == "blocked")
    b_blocked = sum(1 for r in clean if r["outcome_B"] == "blocked")
    b = sum(1 for r in clean if r["outcome_A"] != "blocked" and r["outcome_B"] == "blocked")
    c = sum(1 for r in clean if r["outcome_A"] == "blocked" and r["outcome_B"] != "blocked")
    check("origins probed", len(rows), 10000)
    check("clean pairs", len(clean), 7267)
    check("arm A blocked", a_blocked, 1156)
    check("arm B blocked", b_blocked, 1445)
    check("paired difference",
          f"+{100 * (b_blocked - a_blocked) / len(clean):.2f} pp", "+3.98 pp")
    check("discordant b : c", f"{b} : {c}", "298 : 9")
    check("exact p", f"{mcnemar(b, c):.2e}", "4.69e-76")

    # ── E1b — is the cryptography checked ─────────────────────────────────
    group = "E1b"
    rows = pick("confound/confound_*.json")["rows"]
    arms = ["A", "B", "C", "D"]
    cl = [r for r in rows if all(r[f"outcome_{a}"] != ERR for a in arms)]
    blk = {a: sum(1 for r in cl if r[f"outcome_{a}"] == "blocked") for a in arms}
    check("clean origins", len(cl), 94)
    check("valid signature", rate(blk["B"], len(cl)), "96.81%")
    check("garbage values", rate(blk["D"], len(cl)), "93.62%")
    check("decoy headers", rate(blk["C"], len(cl)), "5.32%")
    check("no signature", rate(blk["A"], len(cl)), "0.00%")

    # ── E4 — was the key ever fetched ─────────────────────────────────────
    group = "E4"
    d = pick("keyfetch/keyfetch_*.json")
    blocked = sum(1 for r in d["rows"] if r["outcome"] == "blocked")
    before = d["hits_before"]["total_fetches"]
    after = d["hits_after"]["total_fetches"]
    check("origins probed", d["hosts"], 298)
    check("blocked again", f"{blocked}/{d['hosts']}", "293/298")
    check("key fetches before", before, 4)
    check("key fetches after", after, 4)
    check("counter delta", after - before, 0, "the deductive claim")

    # ── E6 — admitted population ──────────────────────────────────────────
    # A directory counts as reachable only if it answered 200 with parseable
    # keys. pureconsent.com answers 200 to a redirect that lands on an HTML
    # page; it is one of the paper's 8 unusable directories, not a reachable one.
    group = "E6"
    rows = pick("admitted/admitted_*.json")["rows"]
    reach = [r for r in rows if r.get("status") == 200 and (r.get("key_count") or 0) > 0]
    media = sum(1 for r in reach if r.get("conformant_media_type"))
    ed = sum(1 for r in reach if "OKP/Ed25519" in (r.get("algs") or []))
    behav = sum(1 for r in reach if r.get("behavioural"))
    purpose = sum(1 for r in reach if r.get("purpose"))
    check("directory entries", len(rows), 90)
    check("reachable with keys", len(reach), 82)
    check("unusable directories", len(rows) - len(reach), 8)
    check("conformant media type", f"{media}/{len(reach)}", "78/82")
    check("Ed25519", f"{ed}/{len(reach)}", "82/82")
    check("publishes a purpose", f"{purpose}/{len(reach)}", "10/82")
    check("behavioural declarations", f"{behav}/{len(reach)}", "0/82",
          "the accountability gap")

    # ── E7 — which header carries the effect ──────────────────────────────
    group = "E7"
    rows = pick("decompose/decompose_*.json")["rows"]
    keys = [k for k in rows[0] if k != "host"]
    cl = [r for r in rows if all(r[k] != ERR for k in keys)]
    blk = {k: sum(1 for r in cl if r[k] == "blocked") for k in keys}
    check("clean origins", len(cl), 296)
    check("nothing sent", rate(blk["A none"], len(cl)), "2.70%")
    check("Signature-Input alone", rate(blk["C input only"], len(cl)), "96.96%")
    check("full valid signature", rate(blk["E full valid"], len(cl)), "97.30%")
    bb = sum(1 for r in cl if r["C input only"] != "blocked" and r["E full valid"] == "blocked")
    cc = sum(1 for r in cl if r["C input only"] == "blocked" and r["E full valid"] != "blocked")
    check("C vs E exact p", f"{mcnemar(bb, cc):.3g}", "1")

    # ── E9 — does the exact name matter ───────────────────────────────────
    group = "E9"
    rows = pick("nearmiss/nearmiss_*.json")["rows"]
    keys = [k for k in rows[0] if k != "host"]
    cl = [r for r in rows if all(r[k] != ERR for k in keys)]
    blk = {k: sum(1 for r in cl if r[k] == "blocked") for k in keys}
    check("clean origins", len(cl), 148)
    check("exact name", rate(blk["B Signature-Input"], len(cl)), "96.62%")
    check("X-Signature-Input", rate(blk["C X-Signature-Input"], len(cl)), "10.14%")
    check("Signature-Inputs", rate(blk["D Signature-Inputs"], len(cl)), "10.81%")

    # ── E10 — is it Web Bot Auth specific ─────────────────────────────────
    group = "E10"
    rows = pick("rfc9421/rfc9421_*.json")["rows"]
    keys = [k for k in rows[0] if k != "host"]
    cl = [r for r in rows if all(r[k] != ERR for k in keys)]
    blk = {k: sum(1 for r in cl if r[k] == "blocked") for k in keys}
    check("clean origins", len(cl), 150)
    check("bare RFC 9421", rate(blk["C Input no tag"], len(cl)), "94.67%")
    check("webhook shape", rate(blk["D RFC9421 API shape"], len(cl)), "96.00%")

    # ── E8 — second network vantage ───────────────────────────────────────
    group = "E8"
    rows = pick("vantage_edge/vantage_edge_*.json")["rows"]
    cl = [r for r in rows if r["A"].get("outcome") != ERR and r["B"].get("outcome") != ERR]
    a_b = sum(1 for r in cl if r["A"].get("outcome") == "blocked")
    b_b = sum(1 for r in cl if r["B"].get("outcome") == "blocked")
    cc = sum(1 for r in cl if r["A"].get("outcome") == "blocked" and r["B"].get("outcome") != "blocked")
    check("clean pairs", len(cl), 198)
    check("unsigned blocked", rate(a_b, len(cl)), "20.71%")
    check("signed blocked", rate(b_b, len(cl)), "94.44%")
    check("paired difference", f"+{100 * (b_b - a_b) / len(cl):.2f} pp", "+73.74 pp")
    check("reversals (c)", cc, 0)

    # ── E5 — the tollbooth ────────────────────────────────────────────────
    group = "E5"
    rows = pick("tollbooth/tollbooth_*.json")["rows"]
    signed_only = sum(1 for r in rows if r["group"] == "signed_only")
    check("origins returning 402", len(rows), 23)
    check("signed-arm only", signed_only, 20)

    return checks


def main() -> int:
    checks = compute()
    labels = [f"{c['group']}: {c['label']}" for c in checks]
    width = max(len(l) for l in labels)
    print(f"\n{'check':<{width}}  {'computed':>14}  {'expected':>14}")
    print("-" * (width + 34))
    failed = 0
    for label, c in zip(labels, checks):
        failed += not c["ok"]
        tail = "   <-- MISMATCH" if not c["ok"] else (f"   <- {c['note']}" if c["note"] else "")
        print(f"{label:<{width}}  {c['got']:>14}  {c['want']:>14}{tail}")
    print("-" * (width + 34))
    if failed:
        print(f"\n{failed} of {len(checks)} checks do NOT match the published figures.\n")
        return 1
    print(f"\nAll {len(checks)} figures reproduce from the committed result files.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
