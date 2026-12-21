import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ALL_SCHEDULED_22_COUNT,
  PRIMARY_LANGUAGES,
  REGIONAL_LANGUAGES,
  SCHEDULED_OTHER_LANGUAGES,
  findLanguageByCode,
  isRtlLanguage,
  normalizeLanguageKey,
  resolveLanguageOption,
  sanitizeCustomLanguageName,
} from './languages.ts';

describe('multilingual language catalog & sanitization', () => {
  it('contains all 22 Eighth Schedule Indian languages (Hindi, Bengali + 20 others)', () => {
    const scheduled = [
      ...PRIMARY_LANGUAGES.filter((l) => l.code === 'hi' || l.code === 'bn'),
      ...SCHEDULED_OTHER_LANGUAGES,
    ];
    assert.equal(scheduled.length, ALL_SCHEDULED_22_COUNT);
    assert.equal(new Set(scheduled.map((l) => l.code)).size, 22);
  });

  it('includes Hinglish and major regional languages', () => {
    assert.ok(REGIONAL_LANGUAGES.some((l) => l.code === 'hi-latn'));
    assert.ok(REGIONAL_LANGUAGES.some((l) => l.code === 'bho'));
    assert.ok(REGIONAL_LANGUAGES.some((l) => l.code === 'tcy'));
  });

  it('marks Urdu, Kashmiri, and Sindhi as RTL', () => {
    assert.equal(isRtlLanguage('ur'), true);
    assert.equal(isRtlLanguage('ks'), true);
    assert.equal(isRtlLanguage('sd'), true);
    assert.equal(isRtlLanguage('custom:hyderabadi-urdu', 'Hyderabadi Urdu'), true);
    assert.equal(isRtlLanguage('mr'), false);
    assert.equal(isRtlLanguage('ta'), false);
    assert.equal(isRtlLanguage('hi-latn'), false);
  });

  it('sanitizes custom language inputs against injection and enforces 40-char max', () => {
    assert.equal(
      sanitizeCustomLanguageName('  Banglish<script>{}alert(1)  '),
      'Banglishscriptalert(1)'
    );
    assert.equal(sanitizeCustomLanguageName('a'.repeat(80)).length, 40);
    assert.equal(sanitizeCustomLanguageName('\u0000\n  Tanglish  '), 'Tanglish');
  });

  it('normalizes cache keys consistently', () => {
    assert.equal(normalizeLanguageKey('MR'), 'mr');
    assert.equal(normalizeLanguageKey('hi-latn'), 'hi-latn');
    assert.equal(normalizeLanguageKey('Banglish (Roman)', true), 'custom:banglish-roman');
    assert.equal(findLanguageByCode('sat')?.name, 'Santali');
    assert.equal(resolveLanguageOption('custom:mizo', 'Mizo').dir, 'ltr');
  });
});
