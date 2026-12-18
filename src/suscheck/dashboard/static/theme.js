'use strict';
// Loaded synchronously in <head> so the saved theme applies before first paint (no light flash).
// Stored value: "light" | "dark" | absent (follow the operating system).
(function () {
  const KEY = 'suscheck.theme';
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  const stored = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
  const apply = () => {
    const choice = stored();
    document.documentElement.dataset.theme = choice || (media.matches ? 'dark' : 'light');
  };
  apply();
  media.addEventListener('change', apply);

  window.susTheme = {
    LABELS: { null: 'Theme: system', light: 'Theme: light', dark: 'Theme: dark' },
    current: () => stored(),
    cycle() {
      const order = [null, 'light', 'dark'];
      const next = order[(order.indexOf(stored()) + 1) % order.length];
      try { if (next) localStorage.setItem(KEY, next); else localStorage.removeItem(KEY); } catch { /* storage disabled */ }
      apply();
      return next;
    },
  };
}());
