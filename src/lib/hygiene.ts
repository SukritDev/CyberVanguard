import type { AwarenessCategory, HygieneBadge, HygieneProfile } from '../types';

export const BADGE_CATALOG: HygieneBadge[] = [
  {
    id: 'first-defense',
    title: 'First Defense',
    description: 'Completed your first spot-the-scam simulation.',
  },
  {
    id: 'streak-3',
    title: 'Sharp Instincts',
    description: 'Answered 3 consecutive challenges accurately.',
  },
  {
    id: 'upi-shield',
    title: 'UPI Guardian',
    description: 'Solved 2 or more fake UPI/banking SMS simulations correctly.',
  },
  {
    id: 'phish-hunter',
    title: 'Link Detective',
    description: 'Solved 2 or more phishing URL challenges correctly.',
  },
  {
    id: 'cyber-kavach-pro',
    title: 'CyberVanguard Sentinel',
    description: 'Reached a Personal Cyber Hygiene Score of 80 or above.',
  },
];

export function createDefaultHygieneProfile(): HygieneProfile {
  return {
    score: 50,
    streak: 0,
    bestStreak: 0,
    completedChallenges: 0,
    correctAnswers: 0,
    categories: {
      phishing: { attempted: 0, correct: 0 },
      upi: { attempted: 0, correct: 0 },
      job: { attempted: 0, correct: 0 },
      qr: { attempted: 0, correct: 0 },
    },
    badges: [],
    lastUpdated: new Date().toISOString(),
  };
}

export interface HygieneAttemptResult {
  category: AwarenessCategory;
  verdictCorrect: boolean;
  redFlagCorrect: boolean;
  nowIso?: string;
}

export function calculateHygieneUpdate(
  profile: HygieneProfile,
  attempt: HygieneAttemptResult
): { updated: HygieneProfile; newlyUnlocked: HygieneBadge[]; pointsDelta: number } {
  const nowIso = attempt.nowIso ?? new Date().toISOString();
  const fullSuccess = attempt.verdictCorrect && attempt.redFlagCorrect;
  const partialSuccess = attempt.verdictCorrect && !attempt.redFlagCorrect;

  let pointsDelta = -4;
  if (fullSuccess) {
    pointsDelta = 8;
  } else if (partialSuccess) {
    pointsDelta = 3;
  }

  const nextScore = Math.max(0, Math.min(100, profile.score + pointsDelta));
  const nextStreak = attempt.verdictCorrect ? profile.streak + 1 : 0;
  const nextBestStreak = Math.max(profile.bestStreak, nextStreak);
  const nextCompleted = profile.completedChallenges + 1;
  const nextCorrect = profile.correctAnswers + (attempt.verdictCorrect ? 1 : 0);

  const prevCat = profile.categories[attempt.category] ?? { attempted: 0, correct: 0 };
  const nextCategories: Record<AwarenessCategory, { attempted: number; correct: number }> = {
    ...profile.categories,
    [attempt.category]: {
      attempted: prevCat.attempted + 1,
      correct: prevCat.correct + (attempt.verdictCorrect ? 1 : 0),
    },
  };

  const unlockedIds = new Set(profile.badges.map((b) => b.id));
  const newlyUnlocked: HygieneBadge[] = [];

  const maybeUnlock = (id: string, condition: boolean) => {
    if (condition && !unlockedIds.has(id)) {
      const def = BADGE_CATALOG.find((b) => b.id === id);
      if (def) {
        const badge = { ...def, unlockedAt: nowIso };
        newlyUnlocked.push(badge);
        unlockedIds.add(id);
      }
    }
  };

  maybeUnlock('first-defense', nextCompleted >= 1);
  maybeUnlock('streak-3', nextStreak >= 3);
  maybeUnlock('upi-shield', nextCategories.upi.correct >= 2);
  maybeUnlock('phish-hunter', nextCategories.phishing.correct >= 2);
  maybeUnlock('cyber-kavach-pro', nextScore >= 80);

  return {
    updated: {
      score: nextScore,
      streak: nextStreak,
      bestStreak: nextBestStreak,
      completedChallenges: nextCompleted,
      correctAnswers: nextCorrect,
      categories: nextCategories,
      badges: [...profile.badges, ...newlyUnlocked],
      lastUpdated: nowIso,
    },
    newlyUnlocked,
    pointsDelta,
  };
}
