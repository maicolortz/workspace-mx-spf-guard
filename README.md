# workspace-mx-spf-guard

A pure Python 3.11 zero-dependency CLI utility for inspecting and scoring email authentication posture (MX, SPF, and DMARC) via Cloudflare DNS-over-HTTPS (DoH) against RFC 7208 standards.

## Features

- **DoH Inspection:** Read-only DNS queries using Cloudflare's HTTPS API (`https://cloudflare-dns.com/dns-query`).
- **Provider Classification:** Identifies Google Workspace, Microsoft 365, Zoho Mail, and Proton Mail.
- **RFC 7208 Compliance:** Detects multiple `v=spf1` records (RFC 7208 violation), unsafe `+all` policies, and missing SPF or `_dmarc` records.
- **Security Scoring:** Computes a deterministic 0–100 DNS authentication posture score.
- **Flexible Output:** Renders structured Markdown tables (`--format markdown`, default) or machine-parseable JSON (`--format json`) for one or more domains.

## Installation

Requires Python 3.11+. No external dependencies are needed.

```bash
git clone https://github.com/maicolortz/workspace-mx-spf-guard.git
cd workspace-mx-spf-guard
```

## Usage

Inspect one or more domains and output results as JSON:

```bash
python3 workspace_guard.py example.com --format json
```

Inspect one or more domains and output a Markdown summary:

```bash
python3 workspace_guard.py example.com --format markdown
```

## Testing

Run the test suite using the standard library `unittest` runner:

```bash
python3 -m unittest discover -s tests -v
```

## Reference Standards

- [RFC 7208: Sender Policy Framework (SPF)](https://www.rfc-editor.org/rfc/rfc7208)

## Related Ecosystem Tools

- **Browser-Local DNS & SPF 10-Lookup Check:** [SignalScout DNS Audit](https://tools.universomaoai.com/signalscout/dns-audit/) — Read-only client-side MX, recursive SPF (RFC 7208 10-lookup counter), DMARC, and common DKIM selector validation over public DoH (`$0.00 USD`, zero login).
- **SignalScout Public Intent Radar:** [SignalScout Radar](https://tools.universomaoai.com/signalscout/)
  - `$19.00 USD` one-time 15-signal sample
  - `$49.00 USD` per month Founder license
  - `$149.00 USD` per month Agency license
  - `$249.00 USD` one-time BYOK Cloudflare Worker + D1 source kit
- **MAO OS Root:** [MAO OS](https://os.universomaoai.com/)

## License

Distributed under the [MIT License](LICENSE).

---

<p align="center">
  <a href="https://os.universomaoai.com/">MAO OS</a> &bull;
  <a href="https://tools.universomaoai.com/signalscout/dns-audit/">SignalScout DNS Audit</a> &bull;
  <a href="https://tools.universomaoai.com/signalscout/">SignalScout</a>
</p>
