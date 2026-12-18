/* Press "u" (as in Gmail) to go up a level: it activates the page's back button.
 * "Back to dashboard" buttons return to the device table as it was left: same sort, page and rows.
 * The dashboard stores its URL and rows when it is left (see dashboard.js). Coming straight from it, the
 * button goes back in history, which restores the rows exactly; otherwise it opens the stored URL. */
(() => {
    'use strict';
    const SELECTOR = 'a.back-btn[href="/"], a.back-btn[data-dashboard-link]';
    function savedUrl() {
        try {
            const saved = JSON.parse(sessionStorage.getItem('ns-device-table') || 'null');
            const url = saved && typeof saved.url === 'string' ? saved.url : null;
            // Only local dashboard URLs ("/" with a query), never another origin or path.
            return url && /^\/(\?[^#]*)?$/.test(url) ? url : null;
        } catch (_) {
            return null;
        }
    }
    function cameFromDashboard() {
        try {
            const referrer = new URL(document.referrer);
            return referrer.origin === location.origin && referrer.pathname === '/' && history.length > 1;
        } catch (_) {
            return false;
        }
    }
    function start() {
        document.querySelectorAll('a.back-btn').forEach(link => link.setAttribute('title', 'Press u to go up a level'));
        const url = savedUrl();
        if (!url) return;
        // The real link target too, so "open in new tab" and the status bar show the sorted dashboard.
        document.querySelectorAll(SELECTOR).forEach(link => {
            link.setAttribute('href', url);
            /** @type {HTMLElement} */ (link).dataset.dashboardLink = '';
        });
    }
    document.addEventListener('click', event => {
        const target = /** @type {Element} */ (event.target);
        const link = target.closest && target.closest(SELECTOR);
        if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        if (cameFromDashboard()) {
            event.preventDefault();
            history.back();
        }
    });
    /** @param {EventTarget | null} target */
    function typing(target) {
        const node = /** @type {HTMLElement | null} */ (target);
        return Boolean(node && node.closest && node.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])'));
    }
    document.addEventListener('keydown', event => {
        if (event.key !== 'u' || event.defaultPrevented || event.repeat || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
        if (typing(event.target) || document.querySelector('dialog[open]')) return;
        const link = /** @type {HTMLElement | null} */ (document.querySelector('a.back-btn'));
        if (!link) return;
        event.preventDefault();
        link.click();
    });
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
