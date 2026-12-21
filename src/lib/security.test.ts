import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractUrlsFromText,
  formatDomainAge,
  getRegistrableDomain,
  isPrivateOrReservedIp,
  safeExternalHref,
  validateAndNormalizeUrl,
} from './security';

test('blocks loopback, private, link-local, metadata, and IPv4-mapped IPv6 addresses', () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.0.0.5'), true);
  assert.equal(isPrivateOrReservedIp('172.16.4.1'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.20'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('0.0.0.0'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('fc00::1'), true);
  assert.equal(isPrivateOrReservedIp('fe80::1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
});

test('validateAndNormalizeUrl blocks SSRF vectors and unsafe schemes', () => {
  assert.equal(validateAndNormalizeUrl('http://localhost:3000').valid, false);
  assert.equal(validateAndNormalizeUrl('http://127.0.0.1/admin').valid, false);
  assert.equal(validateAndNormalizeUrl('http://169.254.169.254/latest/meta-data').valid, false);
  assert.equal(validateAndNormalizeUrl('http://192.168.0.1').valid, false);
  assert.equal(validateAndNormalizeUrl('http://2130706433').valid, false);
  assert.equal(validateAndNormalizeUrl('javascript:alert(1)').valid, false);
  assert.equal(validateAndNormalizeUrl('data:text/html,hi').valid, false);
  assert.equal(validateAndNormalizeUrl('internal.service.local').valid, false);

  const ok = validateAndNormalizeUrl('example.com');
  assert.equal(ok.valid, true);
  assert.equal(ok.normalized, 'https://example.com/');
  assert.equal(ok.hostname, 'example.com');
});

test('extractUrlsFromText extracts only safe public http/https URLs', () => {
  const urls = extractUrlsFromText(
    'Visit http://127.0.0.1/x or https://example-check.xyz/kyc, also https://google.com.'
  );
  assert.deepEqual(urls, ['https://example-check.xyz/kyc', 'https://google.com/']);
});

test('safeExternalHref rejects non-http schemes', () => {
  assert.equal(safeExternalHref('javascript:alert(1)'), null);
  assert.equal(safeExternalHref('data:image/svg+xml,<svg/>'), null);
  assert.equal(safeExternalHref('https://www.cisa.gov/kev'), 'https://www.cisa.gov/kev');
});

test('getRegistrableDomain handles multi-part ccTLDs correctly', () => {
  assert.equal(getRegistrableDomain('login.sub.sbi.co.in'), 'sbi.co.in');
  assert.equal(getRegistrableDomain('portal.cert-in.gov.in'), 'cert-in.gov.in');
  assert.equal(getRegistrableDomain('www.iitb.ac.in'), 'iitb.ac.in');
  assert.equal(getRegistrableDomain('www.npci.org.in'), 'npci.org.in');
  assert.equal(getRegistrableDomain('www.google.com'), 'google.com');
  assert.equal(getRegistrableDomain('portal.example.org.uk'), 'example.org.uk');
});

test('extractUrlsFromText extracts bare domains and skips emails, file extensions, and numeric tokens', () => {
  const urls = extractUrlsFromText(
    'Verify KYC at sbi-kyc.in or bit.ly/xyz now. Contact support@google.com, see receipt.png, amount 12.34.'
  );
  assert.deepEqual(urls, ['https://sbi-kyc.in/', 'https://bit.ly/xyz']);
});

test('formatDomainAge produces readable year/month/day labels', () => {
  assert.equal(formatDomainAge(0), '0 days (Today)');
  assert.equal(formatDomainAge(1), '1 day');
  assert.equal(formatDomainAge(14), '14 days');
  assert.equal(formatDomainAge(95), '3mo 5d');
  assert.equal(formatDomainAge(365), '1y');
  assert.equal(formatDomainAge(400), '1y 35d');
});
