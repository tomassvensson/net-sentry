/* Device table refreshes: keep the selected page and sorting, never reorder rows under an active pointer,
 * and come back from a device page to the rows exactly as they were left. */
(() => {
    'use strict';
    const body = /** @type {HTMLElement} */ (document.getElementById('device-table-body'));
    const region = /** @type {HTMLElement} */ (body.closest('.table-scroll') || body);
    const paused = document.getElementById('refresh-paused');
    const statusMenu = document.getElementById('status-menu');
    const REFRESH_MS = 30000;
    const QUIET_MS = 60000;  // activity on the table this recent holds back automatic refreshes
    const FLUSH_MS = 5000;  // how often a queued refresh checks whether it may run
    const refreshedText = /** @type {HTMLTimeElement} */ (document.getElementById('table-refreshed'));
    const nextText = /** @type {HTMLTimeElement} */ (document.getElementById('table-next-refresh'));
    let refreshedAt = Date.now();
    let nextTick = Date.now() + REFRESH_MS;
    let nextFlush = Date.now() + FLUSH_MS;
    let pointerInside = false;
    let touch = false;
    let keyboard = false;  // the arrow keys were the last input: hold back refreshes until the pointer moves
    let lastActivity = 0;
    let pending = false;

    function refresh() {
        pending = false;
        showPaused();
        // HTMX error events display request context; consume its rejected promise here.
        htmx.ajax('GET', /** @type {string} */ (body.dataset.refreshUrl), {target: body, swap: 'innerHTML'}).catch(() => {});
    }

    // In use: the status picker is open, or the table was used in the last minute and the pointer is still
    // over it (touch screens have no hover, so recent touches alone count, and neither do keys, see table-keys.js).
    function inUse() {
        if (statusMenu && !statusMenu.hidden) return true;
        return Date.now() - lastActivity < QUIET_MS && (pointerInside || touch || keyboard);
    }

    function showPaused() {
        if (paused) paused.hidden = !pending;
    }

    // When the table will next refresh if it is not touched again; null while the status menu holds it back.
    function estimateNextRefresh() {
        if (statusMenu && !statusMenu.hidden) return null;
        const free = inUse() ? lastActivity + QUIET_MS : Date.now();
        if (!pending && free <= nextTick) return nextTick;
        // Queued: the first check of either timer once the table is free.
        /**
         * @param {number} tick
         * @param {number} period
         */
        const firstAfter = (tick, period) => tick + Math.max(0, Math.ceil((free - tick) / period)) * period;
        return Math.min(firstAfter(nextTick, REFRESH_MS), firstAfter(nextFlush, FLUSH_MS));
    }

    /**
     * @param {HTMLTimeElement} element
     * @param {number | null} timestamp
     * @param {string} text
     */
    function showTime(element, timestamp, text) {
        if (timestamp === null) element.removeAttribute('datetime');
        else element.dateTime = new Date(timestamp).toISOString();
        if (element.textContent !== text) element.textContent = text;
    }

    function showRefreshTimes() {
        const format = /** @param {number} timestamp */ timestamp => window.NetSentryTime.format(new Date(timestamp));
        showTime(refreshedText, refreshedAt, format(refreshedAt));
        const next = estimateNextRefresh();
        if (next === null) {
            showTime(nextText, null, 'after the menu closes');
            return;
        }
        const seconds = Math.ceil((next - Date.now()) / 1000);
        // A time in the past means a late timer (background tab, sleeping computer).
        showTime(nextText, next, seconds > 0 ? `~${format(next).slice(-8)} (in ${seconds} s)` : 'due now');
    }

    // Automatic refresh: run now, or queue it until the table is no longer in use.
    function autoRefresh() {
        if (inUse()) {
            pending = true;
            showPaused();
        } else {
            refresh();
        }
    }

    function flushPending() {
        if (pending && !inUse()) refresh();
    }

    /** @param {Event} event */
    function activity(event) {
        touch = /** @type {PointerEvent} */ (event).pointerType === 'touch' || event.type === 'touchstart';
        lastActivity = Date.now();
    }

    // Keys moved the selection: that is the last input until the pointer moves. After that the pointer decides,
    // so a pointer outside the table lets the queued refresh run.
    document.addEventListener('ns-table-keyboard', () => {
        keyboard = true;
        lastActivity = Date.now();
        showRefreshTimes();
    });
    document.addEventListener('pointermove', () => {
        if (!keyboard) return;
        keyboard = false;
        flushPending();
        showRefreshTimes();
    }, {passive: true});
    region.addEventListener('pointerenter', event => {
        pointerInside = true;
        activity(event);
    });
    region.addEventListener('pointerleave', /** @param {PointerEvent} event */ event => {
        pointerInside = false;
        if (event.pointerType !== 'touch') {
            touch = false;
            flushPending();
            showRefreshTimes();
        }
    });
    for (const type of ['pointermove', 'pointerdown', 'wheel', 'keydown', 'focusin', 'touchstart']) {
        region.addEventListener(type, activity, {passive: true});
    }
    if (statusMenu) {
        statusMenu.addEventListener('pointermove', activity, {passive: true});
        // The picker closed: catch up if the pointer is no longer over the table.
        new MutationObserver(() => setTimeout(flushPending, 0)).observe(statusMenu, {attributes: true, attributeFilter: ['hidden']});
        new MutationObserver(showRefreshTimes).observe(statusMenu, {attributes: true, attributeFilter: ['hidden']});
    }

    /** @type {HTMLElement} */ (document.getElementById('device-refresh')).addEventListener('click', refresh);  // explicit: always refresh
    document.body.addEventListener('htmx:afterSwap', /** @type {EventListener} */ (/** @param {CustomEvent} event */ event => {
        if (event.detail.target !== body || !event.detail.xhr) return;
        const url = new URL(event.detail.xhr.responseURL);
        if (url.pathname !== '/api/v1/devices-table' || url.searchParams.has('restore')) return;
        body.dataset.refreshUrl = url.pathname + url.search;
        refreshedAt = Date.now();
        showRefreshTimes();
    }));
    // Never use markup or request URLs from browser storage. Ask the same, filtered
    // table endpoint to render up to one page of current records in their previous order.
    async function restoreOrder() {
        const nav = /** @type {PerformanceNavigationTiming | undefined} */ (performance.getEntriesByType('navigation')[0]);
        if (nav?.type !== 'back_forward') return;
        try {
            const saved = JSON.parse(sessionStorage.getItem('ns-device-table') || 'null');
            if (saved?.url !== location.pathname + location.search || !Number.isFinite(saved.at)
                || Math.abs(Date.now() - saved.at) > 3600000 || !Array.isArray(saved.ids)
                || !saved.ids.length || saved.ids.length > 50 || !saved.ids.every(Number.isSafeInteger)) return;
            const params = new URLSearchParams(location.search);
            params.set('restore', saved.ids.join(','));
            await htmx.ajax('GET', '/api/v1/devices-table?' + params.toString(), {target: body, swap: 'innerHTML'});
            if (Number.isSafeInteger(saved.refreshedAt) && saved.refreshedAt > 0 && saved.refreshedAt <= saved.at) {
                refreshedAt = saved.refreshedAt;
                showRefreshTimes();
            }
            if (Number.isFinite(saved.scrollY)) window.scrollTo(0, saved.scrollY);
        } catch { /* Missing or outdated state leaves the fresh table in place. */ }
    }
    restoreOrder().catch(console.error);
    setInterval(() => {
        nextTick = Date.now() + REFRESH_MS;
        autoRefresh();
        showRefreshTimes();
    }, REFRESH_MS);
    setInterval(() => {  // a queued refresh runs once a minute passes without activity
        nextFlush = Date.now() + FLUSH_MS;
        flushPending();
    }, FLUSH_MS);
    setInterval(showRefreshTimes, 1000);
    showRefreshTimes();

    // Save ordering only. Row text, attributes and links are always server-rendered.
    window.addEventListener('pagehide', () => {
        try {
            sessionStorage.setItem('ns-device-table', JSON.stringify({
                url: location.pathname + location.search,
                ids: Array.from(body.querySelectorAll('[data-row-id]'), row => Number(row.getAttribute('data-row-id'))),
                scrollY: window.scrollY,
                refreshedAt,
                at: Date.now(),
            }));
        } catch { /* Storage unavailable. */ }
    });
})();
