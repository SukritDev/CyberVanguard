import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';

export type ThemeMode = 'light' | 'dark';
export type AccentThemeId = 'cobalt' | 'teal' | 'indigo' | 'emerald' | 'slate';

export interface AccentThemeOption {
  id: AccentThemeId;
  name: string;
  mood: string;
  lightSwatch: string;
  secondarySwatch: string;
  darkSwatch: string;
}

export const ACCENT_THEMES: AccentThemeOption[] = [
  {
    id: 'cobalt',
    name: 'Cobalt Enterprise',
    mood: 'Cloud security',
    lightSwatch: '#2563EB',
    secondarySwatch: '#93C5FD',
    darkSwatch: '#3B82F6',
  },
  {
    id: 'teal',
    name: 'Cyber Teal',
    mood: 'Modern SOC',
    lightSwatch: '#0D9488',
    secondarySwatch: '#5EEAD4',
    darkSwatch: '#14B8A6',
  },
  {
    id: 'indigo',
    name: 'Indigo Shield',
    mood: 'Executive SaaS',
    lightSwatch: '#4F46E5',
    secondarySwatch: '#A5B4FC',
    darkSwatch: '#6366F1',
  },
  {
    id: 'emerald',
    name: 'Emerald Guard',
    mood: 'Calm protection',
    lightSwatch: '#059669',
    secondarySwatch: '#6EE7B7',
    darkSwatch: '#10B981',
  },
  {
    id: 'slate',
    name: 'Slate Minimal',
    mood: 'Monochrome pro',
    lightSwatch: '#0F172A',
    secondarySwatch: '#94A3B8',
    darkSwatch: '#E2E8F0',
  },
];

const MODE_STORAGE_KEY = 'cybervanguard_mode_v1';
const ACCENT_STORAGE_KEY = 'cybervanguard_accent_v1';

const VALID_ACCENTS = new Set<AccentThemeId>(ACCENT_THEMES.map((t) => t.id));

function readInitialMode(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(MODE_STORAGE_KEY);
    return saved === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function readInitialAccent(): AccentThemeId {
  try {
    const saved = window.localStorage.getItem(ACCENT_STORAGE_KEY) as AccentThemeId | null;
    if (saved && VALID_ACCENTS.has(saved)) return saved;
  } catch {
    // Ignore storage read failure
  }
  return 'cobalt';
}

interface ThemeContextValue {
  mode: ThemeMode;
  accent: AccentThemeId;
  activeTheme: AccentThemeOption;
  setMode: (mode: ThemeMode) => void;
  toggleMode: () => void;
  setAccent: (accent: AccentThemeId) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<ThemeMode>(() => readInitialMode());
  const [accent, setAccentState] = useState<AccentThemeId>(() => readInitialAccent());

  useEffect(() => {
    const root = document.documentElement;
    if (mode === 'dark') {
      root.classList.add('dark');
      root.style.colorScheme = 'dark';
    } else {
      root.classList.remove('dark');
      root.style.colorScheme = 'light';
    }
    try {
      window.localStorage.setItem(MODE_STORAGE_KEY, mode);
    } catch {
      // Ignore storage quota failure
    }
  }, [mode]);

  useEffect(() => {
    document.documentElement.setAttribute('data-accent', accent);
    try {
      window.localStorage.setItem(ACCENT_STORAGE_KEY, accent);
    } catch {
      // Ignore storage quota failure
    }
  }, [accent]);

  const setMode = useCallback((next: ThemeMode) => setModeState(next), []);
  const toggleMode = useCallback(() => {
    setModeState((prev) => (prev === 'light' ? 'dark' : 'light'));
  }, []);
  const setAccent = useCallback((next: AccentThemeId) => setAccentState(next), []);

  const activeTheme = useMemo(
    () => ACCENT_THEMES.find((t) => t.id === accent) ?? ACCENT_THEMES[0],
    [accent]
  );

  const value = useMemo(
    () => ({ mode, accent, activeTheme, setMode, toggleMode, setAccent }),
    [mode, accent, activeTheme, setMode, toggleMode, setAccent]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return ctx;
}
