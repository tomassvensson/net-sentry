/* Keyboard shortcuts on every page: g then a letter goes to a page (the letter is underlined on the buttons),
 * / focuses the search box, r refreshes the device table, and u (see back-link.js) goes up a level.
 * The keys of the device table itself are in table-keys.js. */
(() => {
    'use strict';
    const PAGES = {d: '/', n: '/nearby', i: '/internet', s: '/statistics', a: '/alerts', r: '/radio'};
    const WAIT_MS = 1500;  // how long g waits for the letter
    let pendingSince = 0;

    /** @param {EventTarget | null} target */
    function typing(target) {
        const node = /** @type {HTMLElement | null} */ (target);
        return Boolean(node && node.closest && node.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])'));
    }

    document.addEventListener('keydown', event => {
        if (event.defaultPrevented || event.repeat || event.metaKey || event.ctrlKey || event.altKey) return;
        const key = event.key;
        if (key === 'Escape' && event.target instanceof HTMLInputElement && event.target.type === 'search') {
            event.target.blur();  // leave the search box, as in Gmail
            return;
        }
        if (typing(event.target) || document.querySelector('dialog[open]')) return;
        if (pendingSince && Date.now() - pendingSince < WAIT_MS && !event.shiftKey) {
            pendingSince = 0;
            if (Object.hasOwn(PAGES, key)) {
                event.preventDefault();  // so table-keys.js does not also read it, e.g. the s of "g s"
                const target = PAGES[/** @type {keyof typeof PAGES} */ (key)];
                if (location.pathname !== target) location.assign(target);
            }
            return;
        }
        pendingSince = 0;
        if (event.shiftKey) return;
        if (key === 'g') {
            pendingSince = Date.now();
        } else if (key === '/') {
            const search = /** @type {HTMLInputElement | null} */ (document.querySelector('input.filter-search, input[type="search"]'));
            if (!search) return;
            event.preventDefault();
            search.focus();
            search.select();
        } else if (key === 'r') {
            const refresh = /** @type {HTMLButtonElement | null} */ (document.getElementById('device-refresh'));
            if (!refresh || refresh.disabled) return;
            event.preventDefault();
            refresh.click();
        }
    });
})();
