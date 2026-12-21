import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateHygieneUpdate, createDefaultHygieneProfile } from './hygiene';

test('calculateHygieneUpdate increments score, streak, and unlocks badges', () => {
  let profile = createDefaultHygieneProfile();
  assert.equal(profile.score, 50);

  const step1 = calculateHygieneUpdate(profile, {
    category: 'upi',
    verdictCorrect: true,
    redFlagCorrect: true,
  });
  profile = step1.updated;
  assert.equal(profile.score, 58);
  assert.equal(profile.streak, 1);
  assert.ok(step1.newlyUnlocked.some((b) => b.id === 'first-defense'));

  const step2 = calculateHygieneUpdate(profile, {
    category: 'upi',
    verdictCorrect: true,
    redFlagCorrect: true,
  });
  profile = step2.updated;
  assert.ok(step2.newlyUnlocked.some((b) => b.id === 'upi-shield'));

  const step3 = calculateHygieneUpdate(profile, {
    category: 'phishing',
    verdictCorrect: true,
    redFlagCorrect: true,
  });
  profile = step3.updated;
  assert.equal(profile.streak, 3);
  assert.ok(step3.newlyUnlocked.some((b) => b.id === 'streak-3'));
});

test('wrong verdict resets streak and reduces score with floor of 0', () => {
  const profile = { ...createDefaultHygieneProfile(), score: 2, streak: 4 };
  const res = calculateHygieneUpdate(profile, {
    category: 'job',
    verdictCorrect: false,
    redFlagCorrect: false,
  });
  assert.equal(res.updated.streak, 0);
  assert.equal(res.updated.score, 0);
});
