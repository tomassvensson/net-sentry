/* Device table refreshes: keep the selected page and sorting, never reorder rows under an active pointer,
 * and come back from a device page to the rows exactly as they were left. */
(() => {
    const body = document.getElementById('device-table-body');
    const region = body.closest('.table-scroll') || body;
    const paused = document.getElementById('refresh-paused');
    const statusMenu = document.getElementById('status-menu');
    const REFRESH_MS = 30000;
    const QUIET_MS = 60000;  // activity on the table this recent holds back automatic refreshes
    const FLUSH_MS = 5000;  // how often a queued refresh checks whether it may run
    const refreshedText = document.getElementById('table-refreshed');
    const nextText = document.getElementById('table-next-refresh');
    let refreshedAt = Number(body.dataset.refreshedAt) || Date.now();  // preset when Back restored older rows
    let nextTick = Date.now() + REFRESH_MS;
    let nextFlush = Date.now() + FLUSH_MS;
    let pointerInside = false;
    let touch = false;
    let lastActivity = 0;
    let pending = false;

    function refresh() {
        pending = false;
        showPaused();
        // HTMX error events display request context; consume its rejected promise here.
        htmx.ajax('GET', body.dataset.refreshUrl, {target: body, swap: 'innerHTML'}).catch(() => {});
    }

    // In use: the status picker is open, or the table was used in the last minute and the pointer is still
    // over it (touch screens have no hover, so recent touches alone count).
    function inUse() {
        if (statusMenu && !statusMenu.hidden) return true;
        return Date.now() - lastActivity < QUIET_MS && (pointerInside || touch);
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
        const firstAfter = (tick, period) => tick + Math.max(0, Math.ceil((free - tick) / period)) * period;
        return Math.min(firstAfter(nextTick, REFRESH_MS), firstAfter(nextFlush, FLUSH_MS));
    }

    function showTime(element, timestamp, text) {
        if (timestamp === null) element.removeAttribute('datetime');
        else element.dateTime = new Date(timestamp).toISOString();
        if (element.textContent !== text) element.textContent = text;
    }

    function showRefreshTimes() {
        const format = timestamp => window.NetSentryTime.format(new Date(timestamp));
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

    function activity(event) {
        touch = event.pointerType === 'touch' || event.type === 'touchstart';
        lastActivity = Date.now();
    }

    region.addEventListener('pointerenter', event => {
        pointerInside = true;
        activity(event);
    });
    region.addEventListener('pointerleave', event => {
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

    document.getElementById('device-refresh').addEventListener('click', refresh);  // explicit: always refresh
    document.body.addEventListener('htmx:afterSwap', event => {
        if (event.detail.target !== body || !event.detail.xhr) return;
        delete body.dataset.restored;
        const url = new URL(event.detail.xhr.responseURL);
        if (url.pathname !== '/api/v1/devices-table') return;
        body.dataset.refreshUrl = url.pathname + url.search;
        refreshedAt = Date.now();
        showRefreshTimes();
    });
    // Restored rows keep their order, but get current contents (e.g. a status changed on the device page).
    async function updateRestoredRows() {
        try {
            const response = await fetch(body.dataset.refreshUrl, {credentials: 'same-origin'});
            if (!response.ok || !body.dataset.restored) return;
            const fresh = document.createElement('tbody');
            fresh.innerHTML = await response.text();
            const rowFor = root => new Map(Array.from(root.querySelectorAll('button[data-status-mac]'),
                button => [button.dataset.statusMac, button.closest('tr')]));
            const current = rowFor(fresh);
            rowFor(body).forEach((row, mac) => {
                if (current.has(mac)) row.replaceWith(current.get(mac));
            });
            htmx.process(body);
        } catch (error) {
            console.error(error);
        }
    }
    if (body.dataset.restored) updateRestoredRows();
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

    // Remember the rows as shown, so Back from a device page restores them (see the script after the table).
    window.addEventListener('pagehide', () => {
        try {
            sessionStorage.setItem('ns-device-table', JSON.stringify({
                url: location.pathname + location.search,
                refreshUrl: body.dataset.refreshUrl,
                html: body.innerHTML.replace(/aria-expanded="true"/g, 'aria-expanded="false"'),
                scrollY: window.scrollY,
                refreshedAt,
                columns: body.closest('table').tHead.rows[0].cells.length,  // the device table's own columns
                at: Date.now(),
            }));
        } catch (_) { /* storage full or unavailable: Back shows a fresh table */ }
    });
})();
