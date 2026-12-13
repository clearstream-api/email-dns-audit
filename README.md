# Email DNS & DMARC/SPF Deliverability Audit (`email-dns-audit`)

**Zero-dependency Node.js CLI & Official GitHub Action** that audits **MX, SPF (with RFC 7208 10-lookup check), DMARC, MTA-STS, BIMI, mail provider detection, and disposable-domain checks** in milliseconds — with a `--min-score` CI gate so a DNS edit never silently breaks production email deliverability.

[![npm version](https://img.shields.io/npm/v/email-dns-audit?style=flat-square)](https://www.npmjs.com/package/email-dns-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](./LICENSE)

---

## 1. Quick Start (Free CLI — Zero API Key)

```bash
npx email-dns-audit stripe.com
npx email-dns-audit alice@stripe.com apify.com --min-score 80
npx email-dns-audit stripe.com --json
```

### What It Audits
- **MX Records & Gateway Fingerprinting:** Identifies Google Workspace, Microsoft 365, Proofpoint, Mimecast, Cloudflare, Fastmail, Proton Mail, Amazon SES, Postmark, Mailgun, and Zoho.
- **SPF (`v=spf1`):** Detects missing/duplicate SPF records (RFC 7208 PermError), dangerous `+all` open relays, `?all`, and `>10` DNS lookup limits.
- **DMARC (`_dmarc.<domain>`):** Validates `p=reject` / `p=quarantine` / `p=none`, `rua=` aggregate reporting, `sp=`, and `pct=`.
- **MTA-STS (`_mta-sts.<domain>`) & BIMI (`default._bimi.<domain>`):** Checks TLS transport enforcement and brand inbox logo records.
- **Disposable Domain Detection:** Flags common throwaway domains when auditing email addresses.

---

## 2. GitHub Actions CI Gate (Prevent DNS Deliverability Regressions)

Add to `.github/workflows/email-dns-audit.yml`:

```yaml
name: Email DNS Deliverability Gate
on:
  schedule:
    - cron: '0 13 * * 1' # Every Monday
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Audit MX, SPF, DMARC & MTA-STS
        uses: clearstream-api/email-dns-audit@v1
        with:
          domains: 'yourdomain.com mail.yourdomain.com'
          min-score: '85'
```

Writes a formatted Markdown summary directly into the GitHub Actions Job Summary and fails the workflow if any domain drops below `min-score`.

---

## 3. Scale to Bulk B2B Email List Verification (`$0.69 / 1,000` — Free `$5/mo` Apify Credit)

Need to verify **thousands of B2B leads** (live MX, SPF/DMARC, role/catch-all detection & SMTP checks) or extract verified contact emails from websites?

- **Bulk Email Verifier (`$0.69/1k` — ~7,240 free/mo on Apify's `$5/mo` Starter credit):** [`clearstream/email-verifier-smtp-mx-api`](https://apify.com/clearstream/email-verifier-smtp-mx-api)
- **Website Contact & Email Scraper + 90+ Tech Signatures (`$2.50/1k`):** [`clearstream/website-contact-tech-markdown-api`](https://apify.com/clearstream/website-contact-tech-markdown-api)
- **Zero-Dep Python CLI & 20-Actor SDK (PyPI):** [`pip install clearstream-data`](https://pypi.org/project/clearstream-data/)
- **All 20 Pure-HTTP Scrapers & Interactive Cost Calculator:** https://clearstream-api.github.io/
