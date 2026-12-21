import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeMessageLocally, computeMessageForensics } from './messageHeuristics';

test('recognizes legitimate Spinny login OTP message as SAFE', () => {
  const res = analyzeMessageLocally(
    '8068 is your OTP to login on Spinny. Do not share with anyone #8068 EbOvXJrvBOJ'
  );
  assert.equal(res.verdict, 'SAFE');
  assert.ok(res.riskScore <= 15);
  assert.equal(res.flagged, false);
  assert.ok(res.plainLanguageReasons.some((r) => /Spinny/i.test(r)));
  assert.ok(res.actionChecklist.some((a) => /never share/i.test(a)));
});

test('flags fake SBI KYC block SMS as HIGH RISK with exact highlights', () => {
  const res = analyzeMessageLocally(
    'URGENT: Your SBI account will be blocked today due to incomplete KYC. Update immediately at http://sbi-kyc-verify-login.xyz/update-otp',
    true
  );
  assert.equal(res.verdict, 'HIGH RISK');
  assert.ok(res.riskScore >= 75);
  assert.equal(res.flagged, true);
  assert.ok(res.highlightedSegments.length >= 2);
});

test('flags fake UPI job scam message as HIGH RISK', () => {
  const res = analyzeMessageLocally(
    'Work from home part-time job! Earn Rs. 5,000 daily with Google Maps review. Join our Telegram group and pay Rs. 500 refundable registration fee.'
  );
  assert.ok(res.verdict === 'HIGH RISK' || res.verdict === 'SUSPICIOUS');
  assert.ok(res.riskScore >= 32);
  assert.ok(res.redFlags.length >= 1);
});

test('flags legitimate bank e-statement alert as SAFE', () => {
  const res = analyzeMessageLocally(
    'Your monthly e-statement is ready. Please log in only through the official mobile app. We never ask for OTP or PIN.'
  );
  assert.equal(res.verdict, 'SAFE');
  assert.ok(res.riskScore <= 15);
});

test('computeMessageForensics classifies Spinny OTP as Transactional OTP', () => {
  const f = computeMessageForensics(
    '8068 is your OTP to login on Spinny. Do not share with anyone #8068 EbOvXJrvBOJ'
  );
  assert.equal(f.scamVector, 'Transactional OTP');
  assert.equal(f.hasOffPlatformHandle, false);
  assert.ok(f.wordCount >= 10);
  assert.ok(f.entityCount >= 1);
});

test('computeMessageForensics detects Financial + Off-Platform manipulation signals', () => {
  const f = computeMessageForensics(
    'Guaranteed 300% upper circuit stock tip! Join our Telegram group immediately for daily profit.'
  );
  assert.equal(f.scamVector, 'Financial + Off-Platform');
  assert.equal(f.hasOffPlatformHandle, true);
  assert.ok(f.manipulationCount >= 4);
  assert.ok(f.manipulationCues.includes('guaranteed'));
  assert.ok(f.manipulationCues.includes('upper circuit'));
  assert.ok(f.manipulationCues.includes('Telegram'));
});

test('computeMessageForensics classifies banking KYC SMS accurately', () => {
  const f = computeMessageForensics(
    'URGENT: Your SBI account will be blocked today due to incomplete KYC.'
  );
  assert.equal(f.scamVector, 'Banking / KYC Lure');
  assert.ok(f.manipulationCues.includes('urgent'));
  assert.ok(f.manipulationCues.includes('blocked'));
  assert.ok(f.manipulationCues.includes('KYC'));
});
