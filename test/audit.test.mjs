import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractDomain,
  detectMailProviders,
  parseSpfRecord,
  parseDmarcRecord,
  auditEmailDomain,
} from '../src/audit.mjs';

test('extractDomain handles emails, URLs, bare domains, and rejects invalid input', () => {
  assert.deepEqual(extractDomain('Alice@Stripe.COM'), { domain: 'stripe.com', email: 'alice@stripe.com' });
  assert.deepEqual(extractDomain('https://www.Apify.com/store'), { domain: 'apify.com', email: null });
  assert.throws(() => extractDomain('not_a_domain'));
});

test('detectMailProviders identifies Google Workspace, M365, Proofpoint, and Mimecast', () => {
  assert.deepEqual(
    detectMailProviders([
      { priority: 1, exchange: 'aspmx.l.google.com' },
      { priority: 10, exchange: 'mxa-00123.gslb.pphosted.com' },
    ]),
    ['Google Workspace', 'Proofpoint']
  );
});

test('parseSpfRecord catches +all vulnerability and RFC 7208 >10 lookup limit', () => {
  const vuln = parseSpfRecord(['v=spf1 include:_spf.google.com +all']);
  assert.ok(vuln.issues.some((i) => i.includes('CRITICAL')));

  const many = parseSpfRecord([
    'v=spf1 ' + Array.from({ length: 11 }, (_, i) => `include:s${i}.example.com`).join(' ') + ' ~all',
  ]);
  assert.equal(many.estimatedLookups, 11);
  assert.ok(many.issues.some((i) => i.includes('10-DNS-lookup')));
});

test('parseDmarcRecord scores p=reject vs p=none and flags missing rua', () => {
  const strong = parseDmarcRecord(['v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100']);
  assert.equal(strong.policy, 'reject');
  assert.equal(strong.issues.length, 0);

  const weak = parseDmarcRecord(['v=DMARC1; p=none']);
  assert.ok(weak.issues.some((i) => i.includes('p=none')));
  assert.ok(weak.issues.some((i) => i.includes('rua=')));
});

test('auditEmailDomain computes 100/100 A+ on perfect mocked DNS and flags disposable domains', async () => {
  const perfectResolver = {
    resolveMx: async () => [{ priority: 1, exchange: 'aspmx.l.google.com' }],
    resolveTxt: async (name) => {
      if (name === 'example.com') return [['v=spf1 include:_spf.google.com -all']];
      if (name === '_dmarc.example.com') return [['v=DMARC1; p=reject; rua=mailto:dmarc@example.com']];
      if (name === '_mta-sts.example.com') return [['v=STSv1; id=20261212']];
      if (name === 'default._bimi.example.com') return [['v=BIMI1; l=https://example.com/logo.svg']];
      return [];
    },
  };
  const perfect = await auditEmailDomain('ops@example.com', perfectResolver);
  assert.equal(perfect.score, 100);
  assert.equal(perfect.grade, 'A+');
  assert.equal(perfect.criticalIssues.length, 0);

  const disp = await auditEmailDomain('test@mailinator.com', perfectResolver);
  assert.equal(disp.disposable, true);
  assert.ok(disp.score <= 20);
});
