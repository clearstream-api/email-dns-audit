#!/usr/bin/env node
import { auditEmailDomain } from '../src/audit.mjs';

function usage() {
  console.log(`Usage:
  email-dns-audit <domain-or-email> [domain2 ...] [--min-score <0-100>] [--json]

Examples:
  npx email-dns-audit stripe.com
  npx email-dns-audit alice@stripe.com apify.com --min-score 80
  npx email-dns-audit stripe.com --json

Bulk SMTP/catch-all list verification ($0.69/1k, $5/mo free Apify credit):
  https://apify.com/clearstream/email-verifier-smtp-mx-api`);
}

const args = process.argv.slice(2);
const targets = [];
let minScore = 0;
let asJson = false;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '-h' || a === '--help') {
    usage();
    process.exit(0);
  } else if (a === '--json') {
    asJson = true;
  } else if (a === '--min-score') {
    minScore = Number(args[++i] || '0');
  } else if (!a.startsWith('-')) {
    targets.push(a);
  }
}

if (targets.length === 0) {
  usage();
  process.exit(1);
}

const results = [];
let failedGate = false;

for (const t of targets) {
  const res = await auditEmailDomain(t);
  results.push(res);
  if (res.score < minScore) failedGate = true;
}

if (asJson) {
  console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
} else {
  for (const r of results) {
    console.log(`\n=== Email DNS & Deliverability Audit: ${r.domain} ===`);
    console.log(`Score:      ${r.score}/100 (Grade ${r.grade})`);
    console.log(`Providers:  ${r.providers.length ? r.providers.join(', ') : '(custom / unknown)'}`);
    console.log(`MX Hosts:   ${r.mx.length ? r.mx.slice(0, 3).map((m) => `${m.priority} ${m.exchange}`).join(' | ') : 'NONE'}`);
    console.log(`SPF:        ${r.spf.present ? `YES (${r.spf.mechanism || 'no-all'}, ~${r.spf.estimatedLookups} lookups)` : 'MISSING'}`);
    console.log(`DMARC:      ${r.dmarc.present ? `YES (p=${r.dmarc.policy || '?'}, rua=${r.dmarc.rua ? 'YES' : 'NO'})` : 'MISSING'}`);
    console.log(`Extras:     MTA-STS=${r.mtaSts.present ? 'YES' : 'NO'} | BIMI=${r.bimi.present ? 'YES' : 'NO'} | Disposable=${r.disposable ? 'YES' : 'NO'}`);
    if (r.criticalIssues.length) {
      console.log(`\nCritical Issues (${r.criticalIssues.length}):`);
      for (const c of r.criticalIssues) console.log(`  [FAIL] ${c}`);
    }
    if (r.warnings.length) {
      console.log(`\nWarnings (${r.warnings.length}):`);
      for (const w of r.warnings) console.log(`  [WARN] ${w}`);
    }
  }
  console.log(`\n--- Bulk Email List Verification ($0.69/1k) & B2B Contact Enrichment | Free $5/mo Apify credit ---`);
  console.log(`Bulk Email Verifier: https://apify.com/clearstream/email-verifier-smtp-mx-api`);
  console.log(`Website Contacts:    https://apify.com/clearstream/website-contact-tech-markdown-api`);
  console.log(`Python CLI (PyPI):   pip install clearstream-data\n`);
}

if (failedGate) {
  console.error(`CI Gate FAILED: one or more domains scored below --min-score ${minScore}`);
  process.exit(2);
}
