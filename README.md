# workspace-mx-spf-guard

A pure Python 3.11 zero-dependency CLI utility for inspecting and scoring email authentication posture (MX, SPF, and DMARC) via Cloudflare DNS-over-HTTPS (DoH).

## Features

- **DoH Inspection:** Read-only DNS queries using Cloudflare's HTTPS API.
- **Provider Classification:** Identifies Google Workspace, Microsoft 365, Zoho, and Proton.
- **RFC Compliance:** Detects multiple SPF records (RFC 7208 violation) and misconfigurations.
- **Security Scoring:** Computes a deterministic 0–100 DNS authentication posture score.
- **Flexible Output:** Renders structured Markdown tables or machine-parseable JSON.

## Installation

Requires Python 3.11+. No external dependencies are needed.

```bash
git clone https://github.com/universomaoai/workspace-mx-spf-guard.git
cd workspace-mx-spf-guard
```

## Usage

Inspect a domain and output results as JSON:

```bash
python workspace_guard.py example.com --format json
```

Inspect a domain and output a Markdown summary:

```bash
python workspace_guard.py example.com --format markdown
```

## Testing

Run the test suite using the standard library `unittest` runner:

```bash
python -m unittest discover -s tests -v
```

## License

Distributed under the [MIT License](LICENSE).

---

<p align="center">
  <a href="https://os.universomaoai.com/">Universo Maoai OS</a> &bull;
  <a href="https://tools.universomaoai.com/signalscout/">SignalScout</a>
</p>
