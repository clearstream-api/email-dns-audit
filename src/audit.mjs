import dns from 'node:dns/promises';

const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', '10minutemail.com', 'temp-mail.org',
  'yopmail.com', 'sharklasers.com', 'trashmail.com', 'getnada.com', 'dispostable.com',
  'maildrop.cc', 'throwawaymail.com', 'tempmail.com', 'fakemail.net',
]);

const PROVIDER_SIGNATURES = [
  { name: 'Google Workspace', re: /(aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)/i },
  { name: 'Microsoft 365', re: /(mail\.protection\.outlook\.com|olc\.protection\.outlook\.com)/i },
  { name: 'Proofpoint', re: /(pphosted\.com|ppe-hosted\.com)/i },
  { name: 'Mimecast', re: /mimecast\.com/i },
  { name: 'Cloudflare Email Routing', re: /mx\.cloudflare\.net/i },
  { name: 'Proton Mail', re: /mail\.protonmail\.ch/i },
  { name: 'Fastmail', re: /messagingengine\.com/i },
  { name: 'Zoho Mail', re: /zoho\.(com|eu|in)/i },
  { name: 'Amazon SES', re: /inbound-smtp\..*\.amazonaws\.com/i },
  { name: 'Postmark', re: /inbound\.postmarkapp\.com/i },
  { name: 'Mailgun', re: /mailgun\.org/i },
  { name: 'Barracuda', re: /barracudanetworks\.com/i },
];

export function extractDomain(input) {
  const raw = String(input || '').trim();
  if (!raw) throw new Error('Domain or email is required');
  let email = null;
  let host = raw;
  if (raw.includes('@') && !raw.includes('://')) {
    const parts = raw.split('@');
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      throw new Error(`Invalid email address: ${raw}`);
    }
    email = raw.toLowerCase();
    host = parts[1];
  } else {
    host = raw.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  }
  host = host.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) {
    throw new Error(`Invalid domain: ${raw}`);
  }
  return { domain: host, email };
}

export function detectMailProviders(mxRecords) {
  const found = new Set();
  for (const r of mxRecords || []) {
    const ex = String(r.exchange || '');
    for (const sig of PROVIDER_SIGNATURES) {
      if (sig.re.test(ex)) found.add(sig.name);
    }
  }
  return Array.from(found);
}

export function parseSpfRecord(txtRecords) {
  const spfRecords = (txtRecords || []).filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
  if (spfRecords.length === 0) {
    return { present: false, count: 0, record: null, mechanism: null, estimatedLookups: 0, issues: ['Missing SPF (v=spf1) TXT record'] };
  }
  const issues = [];
  if (spfRecords.length > 1) {
    issues.push(`Multiple SPF records detected (${spfRecords.length}) — RFC 7208 PermError`);
  }
  const rec = spfRecords[0].trim();
  const tokens = rec.split(/\s+/);
  const allTok = tokens.find((t) => /^[+\-~?]?all$/i.test(t)) || null;
  const lookupTokens = tokens.filter((t) => /^(?:[+\-~?])?(?:include:|a(?:[:/]|$)|mx(?:[:/]|$)|ptr(?:[:/]|$)|exists:|redirect=)/i.test(t));
  const estimatedLookups = lookupTokens.length;

  if (!allTok) {
    issues.push('SPF record has no terminal all mechanism (~all or -all)');
  } else if (/^\+?all$/i.test(allTok)) {
    issues.push('CRITICAL: SPF uses +all (allows any server worldwide to spoof your domain)');
  } else if (/^\?all$/i.test(allTok)) {
    issues.push('SPF uses ?all (neutral) — tighten to ~all or -all');
  }
  if (estimatedLookups > 10) {
    issues.push(`SPF exceeds RFC 7208 10-DNS-lookup limit (${estimatedLookups} direct mechanisms)`);
  }
  return { present: true, count: spfRecords.length, record: rec, mechanism: allTok, estimatedLookups, issues };
}

export function parseDmarcRecord(txtRecords) {
  const dmarcRecords = (txtRecords || []).filter((t) => /^v=DMARC1\s*;/i.test(t.trim()));
  if (dmarcRecords.length === 0) {
    return { present: false, count: 0, record: null, policy: null, subPolicy: null, rua: null, pct: 100, issues: ['Missing DMARC record at _dmarc'] };
  }
  const issues = [];
  if (dmarcRecords.length > 1) {
    issues.push(`Multiple DMARC records detected (${dmarcRecords.length}) — invalid per RFC 7489`);
  }
  const rec = dmarcRecords[0].trim();
  const tags = {};
  for (const part of rec.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      tags[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();
    }
  }
  const policy = (tags.p || '').toLowerCase() || null;
  const subPolicy = (tags.sp || '').toLowerCase() || null;
  const rua = tags.rua || null;
  const pct = tags.pct ? Number(tags.pct) : 100;

  if (!policy) {
    issues.push('DMARC record missing required p= policy tag');
  } else if (policy === 'none') {
    issues.push('DMARC policy is p=none (monitoring only — does not block spoofing; upgrade to quarantine or reject)');
  }
  if (!rua) {
    issues.push('DMARC missing rua= aggregate reporting address');
  }
  if (!Number.isNaN(pct) && pct < 100) {
    issues.push(`DMARC pct=${pct} (<100% enforcement)`);
  }
  return { present: true, count: dmarcRecords.length, record: rec, policy, subPolicy, rua, pct, issues };
}

export function scoreDeliverability({ mx, spf, dmarc, mtaSts, bimi, disposable }) {
  let score = 0;
  const criticalIssues = [];
  const warnings = [];

  if (disposable) {
    criticalIssues.push('Disposable / throwaway email domain');
  }

  // MX (25 pts)
  if (mx.length > 0 && !(mx.length === 1 && mx[0].exchange === '')) {
    score += 25;
  } else {
    criticalIssues.push('No valid MX records found (domain cannot receive email)');
  }

  // SPF (30 pts)
  if (spf.present) {
    score += 15;
    if (spf.count === 1) score += 5;
    if (spf.mechanism === '-all' || spf.mechanism === '~all') score += 7;
    if (spf.estimatedLookups <= 10) score += 3;
    for (const iss of spf.issues) {
      if (iss.startsWith('CRITICAL') || iss.includes('PermError') || iss.includes('10-DNS-lookup')) criticalIssues.push(iss);
      else warnings.push(iss);
    }
  } else {
    criticalIssues.push('Missing SPF (v=spf1) record');
  }

  // DMARC (35 pts)
  if (dmarc.present) {
    score += 15;
    if (dmarc.policy === 'reject') score += 15;
    else if (dmarc.policy === 'quarantine') score += 12;
    else if (dmarc.policy === 'none') score += 5;
    if (dmarc.rua) score += 5;
    if (dmarc.count > 1) score = Math.max(0, score - 10);
    for (const iss of dmarc.issues) {
      if (iss.includes('Multiple DMARC') || iss.includes('missing required')) criticalIssues.push(iss);
      else warnings.push(iss);
    }
  } else {
    criticalIssues.push('Missing DMARC (_dmarc) record — required by Gmail & Yahoo bulk sender rules');
  }

  // MTA-STS (6 pts) & BIMI (4 pts)
  if (mtaSts.present) score += 6;
  else warnings.push('No MTA-STS TXT record (_mta-sts) for enforced TLS transport');
  if (bimi.present) score += 4;

  if (disposable) score = Math.min(score, 20);
  score = Math.max(0, Math.min(100, score));

  const grade =
    score >= 95 ? 'A+' :
    score >= 90 ? 'A' :
    score >= 80 ? 'B' :
    score >= 70 ? 'C' :
    score >= 60 ? 'D' : 'F';

  return { score, grade, criticalIssues, warnings };
}

async function safeTxt(name, resolver) {
  try {
    const chunks = await resolver.resolveTxt(name);
    return chunks.map((arr) => arr.join(''));
  } catch {
    return [];
  }
}

async function safeMx(name, resolver) {
  try {
    const list = await resolver.resolveMx(name);
    return list.sort((a, b) => a.priority - b.priority);
  } catch {
    return [];
  }
}

export async function auditEmailDomain(input, resolver = dns) {
  const { domain, email } = extractDomain(input);
  const [mx, rootTxt, dmarcTxt, mtaStsTxt, bimiTxt] = await Promise.all([
    safeMx(domain, resolver),
    safeTxt(domain, resolver),
    safeTxt(`_dmarc.${domain}`, resolver),
    safeTxt(`_mta-sts.${domain}`, resolver),
    safeTxt(`default._bimi.${domain}`, resolver),
  ]);

  const providers = detectMailProviders(mx);
  const spf = parseSpfRecord(rootTxt);
  const dmarc = parseDmarcRecord(dmarcTxt);
  const mtaStsRec = mtaStsTxt.find((t) => /^v=STSv1/i.test(t.trim())) || null;
  const bimiRec = bimiTxt.find((t) => /^v=BIMI1/i.test(t.trim())) || null;
  const disposable = DISPOSABLE_DOMAINS.has(domain);

  const scored = scoreDeliverability({
    mx,
    spf,
    dmarc,
    mtaSts: { present: Boolean(mtaStsRec), record: mtaStsRec },
    bimi: { present: Boolean(bimiRec), record: bimiRec },
    disposable,
  });

  return {
    input,
    domain,
    email,
    disposable,
    score: scored.score,
    grade: scored.grade,
    providers,
    mx,
    spf,
    dmarc,
    mtaSts: { present: Boolean(mtaStsRec), record: mtaStsRec },
    bimi: { present: Boolean(bimiRec), record: bimiRec },
    criticalIssues: scored.criticalIssues,
    warnings: scored.warnings,
    auditedAt: new Date().toISOString(),
  };
}
