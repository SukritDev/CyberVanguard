import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeUrlLexical,
  calculateShannonEntropy,
  computeHybridRiskScore,
} from './heuristics';

test('calculateShannonEntropy returns higher entropy for random strings', () => {
  const low = calculateShannonEntropy('aaaaaaab');
  const high = calculateShannonEntropy('a9f3k2m8x1z7q4w6');
  assert.ok(high > low);
});

test('analyzeUrlLexical flags brand impersonation, HTTP, suspicious TLD, and keywords', () => {
  const res = analyzeUrlLexical('http://sbi-kyc-verify-login.xyz/update-otp?urgent=1');
  assert.equal(res.isHttpOnly, true);
  assert.equal(res.impersonatedBrand, 'SBI');
  assert.ok(res.suspiciousKeywords.includes('kyc'));
  assert.ok(res.riskPoints >= 65);
  assert.ok(res.findings.some((f) => f.code === 'BRAND_IMPERSONATION'));
  assert.ok(res.findings.some((f) => f.code === 'SUSPICIOUS_TLD'));
});

test('analyzeUrlLexical considers official Google domain low risk', () => {
  const res = analyzeUrlLexical('https://www.google.com');
  assert.equal(res.impersonatedBrand, null);
  assert.equal(res.riskPoints, 0);
  assert.equal(res.findings.length, 0);
});

test('analyzeUrlLexical catches punycode and @ redirect tricks', () => {
  const puny = analyzeUrlLexical('https://xn--pypal-4ve.com/login');
  assert.equal(puny.isPunycode, true);
  assert.ok(puny.findings.some((f) => f.code === 'HOMOGLYPH_PUNYCODE'));

  const at = analyzeUrlLexical('https://google.com@evil-site.top/signin');
  assert.equal(at.hasAtSymbol, true);
  assert.ok(at.findings.some((f) => f.code === 'AT_SYMBOL'));
});

test('computeHybridRiskScore scores newly registered invalid-SSL lookalikes as HIGH RISK', () => {
  const lexical = analyzeUrlLexical('http://sbi-kyc-verify-login.xyz/update-otp');
  const result = computeHybridRiskScore({
    lexical,
    dns: { resolved: true, addresses: ['198.51.100.10'], ipv6Addresses: [], latencyMs: 42 },
    tls: {
      checked: true,
      hasTls: false,
      valid: false,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysUntilExpiry: null,
      authorizationError: null,
      protocol: null,
    },
    redirects: {
      checked: true,
      finalUrl: 'http://other-domain.top/steal',
      finalHost: 'other-domain.top',
      lastStatusCode: 200,
      hops: 2,
      chain: [],
      crossDomainRedirect: true,
    },
    rdap: {
      checked: true,
      registrableDomain: 'sbi-kyc-verify-login.xyz',
      registeredAt: new Date().toISOString(),
      ageDays: 4,
      ageLabel: '4 days',
      isNewDomain: true,
      registrar: 'Example Registrar',
    },
    aiScore: 92,
    aiFlagged: true,
  });

  assert.equal(result.verdict, 'HIGH RISK');
  assert.ok(result.riskScore >= 80);
});
