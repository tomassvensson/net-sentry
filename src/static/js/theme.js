/* Theme: System (follows the OS/browser light/dark setting), Light or Dark.
 * The [data-theme-toggle] button cycles System -> Light -> Dark -> System and shows the current mode.
 * Loaded in <head> (not deferred) so the page is painted in the right theme. */
(() => {
    'use strict';
    const KEY = 'net-sentry-theme';
    /** @typedef {'system' | 'light' | 'dark'} Mode */
    /** @type {Mode[]} */
    const MODES = ['system', 'light', 'dark'];
    /** @type {Record<Mode, string>} */
    const ICONS = {
        // Drawn with currentColor on a transparent background.
        system: '<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="currentColor"/></svg>',
        light: '<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><circle cx="12" cy="12" r="4.5" fill="none" stroke="currentColor" stroke-width="2"/><g stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/></g></svg>',
        dark: '<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>',
    };
    /** @type {Record<Mode, string>} */
    const LABELS = {system: 'System theme', light: 'Light theme', dark: 'Dark theme'};
    const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
    const systemTheme = () => (media && !media.matches ? 'light' : 'dark');
    function mode() {
        try { const value = localStorage.getItem(KEY); return value === 'light' || value === 'dark' ? value : 'system'; }
        catch (_) { return 'system'; }
    }
    /** @type {Mode} */
    let current = mode();
    /** @param {HTMLElement} button */
    function render(button) {
        const next = MODES[(MODES.indexOf(current) + 1) % MODES.length];
        button.innerHTML = ICONS[current] + '<span>' + LABELS[current] + '</span>';
        button.title = LABELS[current] + (current === 'system' ? ' (follows your system, now ' + systemTheme() + ')' : '')
            + '. Click for ' + LABELS[next].toLowerCase() + '.';
        button.setAttribute('aria-label', button.title);
        button.dataset.mode = current;
    }
    function apply() {
        document.documentElement.dataset.theme = current === 'system' ? systemTheme() : current;
        document.querySelectorAll('[data-theme-toggle]').forEach(button => render(/** @type {HTMLElement} */ (button)));
    }
    function cycle() {
        current = MODES[(MODES.indexOf(current) + 1) % MODES.length];
        try {
            if (current === 'system') localStorage.removeItem(KEY); else localStorage.setItem(KEY, current);
        } catch (_) { /* storage unavailable: change only this page */ }
        apply();
    }
    apply();
    if (media && media.addEventListener) media.addEventListener('change', apply);
    window.addEventListener('storage', event => { if (event.key === KEY) { current = mode(); apply(); } });
    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('[data-theme-toggle]').forEach(button => button.addEventListener('click', cycle));
        apply();
    });
})();
