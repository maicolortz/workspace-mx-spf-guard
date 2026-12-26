#!/usr/bin/env python3
"""Read-only MX, SPF, and DMARC posture checker for B2B domains (MIT · Zero Dependencies)."""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from typing import Any, Callable

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def normalize_domain(raw: str) -> str:
    d = str(raw or "").strip().lower().rstrip(".")
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    if not DOMAIN_RE.match(d):
        raise ValueError(f"Invalid domain: {raw!r}")
    return d


def query_doh(name: str, rrtype: str, timeout: int = 10) -> list[str]:
    url = f"{DOH_URL}?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rrtype)}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": "workspace-mx-spf-guard/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    answers = payload.get("Answer") or []
    out: list[str] = []
    for ans in answers:
        data = str(ans.get("data") or "").strip()
        if rrtype.upper() == "TXT":
            data = data.strip('"').replace('" "', "")
        if data:
            out.append(data)
    return out


def classify_mail_provider(mx_records: list[str]) -> str:
    joined = " ".join(mx_records).lower()
    if any(tok in joined for tok in ("google.com", "googlemail.com", "aspmx.l.google")):
        return "google_workspace"
    if "outlook.com" in joined or "protection.outlook" in joined:
        return "microsoft_365"
    if "zoho." in joined:
        return "zoho_mail"
    if "protonmail." in joined or "proton.ch" in joined:
        return "proton_mail"
    if not mx_records:
        return "none"
    return "other"


def evaluate_domain(
    raw_domain: str,
    resolver: Callable[[str, str], list[str]] = query_doh,
) -> dict[str, Any]:
    domain = normalize_domain(raw_domain)
    mx = resolver(domain, "MX")
    txt = resolver(domain, "TXT")
    dmarc_txt = resolver(f"_dmarc.{domain}", "TXT")

    provider = classify_mail_provider(mx)
    spf_records = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc_records = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]

    score = 0
    notes: list[str] = []
    if mx:
        score += 30
    else:
        notes.append("No MX records detected.")

    if len(spf_records) == 1:
        spf = spf_records[0].lower()
        score += 35 if ("~all" in spf or "-all" in spf) else 20
        if "+all" in spf:
            score -= 20
            notes.append("Unsafe SPF '+all' detected.")
    elif len(spf_records) > 1:
        score += 10
        notes.append("Multiple v=spf1 records break SPF validation (RFC 7208).")
    else:
        notes.append("Missing v=spf1 TXT record.")

    dmarc_policy = "missing"
    if dmarc_records:
        dm = dmarc_records[0].lower()
        m = re.search(r"\bp=([a-z]+)", dm)
        dmarc_policy = m.group(1) if m else "unknown"
        if dmarc_policy == "reject":
            score += 35
        elif dmarc_policy == "quarantine":
            score += 30
        elif dmarc_policy == "none":
            score += 18
            notes.append("DMARC is p=none (monitoring only; consider quarantine/reject).")
    else:
        notes.append("Missing _dmarc TXT record.")

    score = max(0, min(100, score))
    return {
        "domain": domain,
        "provider": provider,
        "mx_count": len(mx),
        "mx": mx,
        "spf_count": len(spf_records),
        "spf": spf_records,
        "dmarc_policy": dmarc_policy,
        "dmarc": dmarc_records,
        "posture_score_100": score,
        "notes": notes,
    }


def format_markdown(results: list[dict[str, Any]]) -> str:
    lines = [
        "| Domain | Provider | MX | SPF | DMARC | Score | Notes |",
        "|---|---|---:|---:|---|---:|---|",
    ]
    for r in results:
        notes = "; ".join(r["notes"]) if r["notes"] else "OK"
        lines.append(
            f"| `{r['domain']}` | {r['provider']} | {r['mx_count']} | {r['spf_count']} | `{r['dmarc_policy']}` | **{r['posture_score_100']}/100** | {notes} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only MX, SPF, and DMARC posture guard.")
    parser.add_argument("domains", nargs="+", help="One or more domains to inspect.")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    args = parser.parse_args(argv)

    results = [evaluate_domain(d) for d in args.domains]
    if args.format == "json":
        print(json.dumps(results, indent=2))
    else:
        print(format_markdown(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
