/* Presence notification toasts: polls unread notifications and shows one toast per device.
 * A device's toast shows its newest change; earlier unread changes for it are in an expandable list.
 * Collector stop/start messages share one toast, and so do nearby-device messages. Each alert has its own. Nothing is hidden: the stack scrolls when long. */
(() => {
    'use strict';
    const POLL_MS = 15000;
    const FETCH_LIMIT = 200;
    const container = document.createElement('div');
    container.className = 'ns-toasts';
    container.setAttribute('role', 'region');
    container.setAttribute('aria-label', 'Notifications');
    container.setAttribute('aria-live', 'polite');
    /**
     * @typedef {{id: number, kind: string, title: string, message: string, priority?: number | null, mac_address?: string | null, event_at?: string | null, created_at: string}} Notice
     */
    /** @type {Map<string, {element: HTMLElement, ids: number[]}>} */
    const rendered = new Map(); // device MAC or 'collector' -> {element, ids}
    /** @type {HTMLButtonElement | null} */
    let dismissAll = null;
    let overflow = 0; // unread notifications beyond FETCH_LIMIT
    // Start an async task without awaiting it; unexpected failures are logged, never unhandled.
    const run = /** @param {Promise<unknown>} promise */ promise => promise.catch(/** @param {unknown} error */ error => console.error(error));

    function csrf() {
        const part = document.cookie.split('; ').find(item => item.startsWith('csrftoken='));
        return part ? decodeURIComponent(part.substring(10)) : '';
    }
    /** @param {string} ids  comma-separated notification ids, or 'all' */
    async function markRead(ids) {
        const body = new FormData();
        body.append('ids', ids);
        try {
            await fetch('/api/v1/notifications/read', {method: 'POST', body, credentials: 'same-origin', headers: {'X-CSRFToken': csrf()}});
        } catch (error) { console.error(error); }
    }
    /**
     * @template {keyof HTMLElementTagNameMap} K
     * @param {K} tag
     * @param {string} [className]
     * @param {string} [text]
     * @returns {HTMLElementTagNameMap[K]}
     */
    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }
    const fmt = /** @param {Date} date */ date => window.NetSentryTime ? window.NetSentryTime.format(date, 'weekday') : date.toISOString();
    const localiseText = /** @param {string} text */ text => window.NetSentryTime ? window.NetSentryTime.localiseText(text) : String(text);
    /** @param {Notice} item */
    function when(item) {
        return fmt(new Date(item.event_at || item.created_at));
    }
    /**
     * @param {Notice} item
     * @param {string} text
     */
    function deviceLink(item, text) {
        const nearby = item.kind.startsWith('nearby_') || item.kind.startsWith('alert_nearby_');
        const alert = item.kind.startsWith('alert_');
        if (!item.mac_address && !nearby && !alert) return el('span', '', text);
        const link = el('a', '', text);
        if (nearby) link.href = '/nearby';
        else if (item.mac_address) link.href = '/devices/' + encodeURIComponent(item.mac_address) + '/timeline';
        else link.href = '/alerts';
        return link;
    }
    /**
     * @param {string} key
     * @param {Notice[]} items
     * @param {boolean} keepOpen
     */
    function buildToast(key, items, keepOpen) {
        // items are oldest first; the newest is shown in full, earlier ones in an expandable list.
        const latest = items[items.length - 1];
        let classes = 'ns-toast ns-' + latest.kind;
        if (latest.kind.startsWith('alert_')) classes += /** @type {number} */ (latest.priority) >= 4 ? ' ns-alert-high' : ' ns-alert';
        const toast = el('div', classes);
        const head = el('div', 'ns-head');
        const close = el('button', 'ns-close', '\u00d7');
        close.type = 'button';
        close.title = items.length > 1 ? 'Dismiss these ' + items.length + ' notifications' : 'Dismiss notification';
        close.setAttribute('aria-label', close.title);
        close.addEventListener('click', () => dismiss(key));
        const title = el('div', 'ns-title');
        title.append(deviceLink(latest, latest.title));
        head.append(title, close);
        toast.append(head, el('div', 'ns-body', localiseText(latest.message)), el('div', 'ns-time', when(latest)));
        if (items.length > 1) {
            const details = el('details', 'ns-history');
            details.open = keepOpen;
            details.append(el('summary', '', (items.length - 1) + ' earlier change' + (items.length > 2 ? 's' : '')));
            const list = el('ul', 'ns-list');
            items.slice(0, -1).reverse().forEach(item => {
                const li = el('li');
                li.append(el('span', 'ns-item-time', when(item)), el('strong', '', ' ' + item.title));
                li.append(el('div', 'ns-item-text', localiseText(item.message)));
                list.append(li);
            });
            details.append(list);
            toast.append(details);
        }
        return toast;
    }
    /** @param {string} batchId */
    function dismiss(batchId) {
        const entry = rendered.get(batchId);
        if (!entry) return;
        entry.element.remove();
        rendered.delete(batchId);
        run(markRead(entry.ids.join(',')));
        updateDismissAll();
    }
    function updateDismissAll() {
        if (dismissAll) dismissAll.textContent = 'Dismiss all' + (overflow ? ' (' + overflow + ' older not shown)' : '');
        if ((rendered.size > 1 || overflow) && !dismissAll) {
            dismissAll = (el('button', 'ns-all', 'Dismiss all' + (overflow ? ' (' + overflow + ' older not shown)' : '')));
            dismissAll.type = 'button';
            dismissAll.addEventListener('click', () => {
                rendered.forEach(entry => entry.element.remove());
                rendered.clear();
                run(markRead('all'));
                updateDismissAll();
            });
            container.prepend(dismissAll);
        } else if (rendered.size <= 1 && !overflow && dismissAll) {
            dismissAll.remove();
            dismissAll = null;
        }
    }
    async function poll() {
        /** @type {{notifications: Notice[], unread: number}} */
        let body;
        try {
            const response = await fetch('/api/v1/notifications?unread=true&limit=' + FETCH_LIMIT, {credentials: 'same-origin'});
            if (!response.ok) return;
            body = await response.json();
        } catch (_) { return; }
        /** @type {Map<string, Notice[]>} */
        const groups = new Map();
        body.notifications.slice().reverse().forEach(item => {
            // Alerts get their own toast, so a later "has left" cannot hide one under "earlier changes".
            const key = item.kind.startsWith('alert_') ? item.kind + '|' + (item.mac_address || '')
                : item.mac_address || (item.kind.startsWith('nearby_') ? 'nearby' : 'collector');
            if (!groups.has(key)) groups.set(key, []);
            /** @type {Notice[]} */ (groups.get(key)).push(item);
        });
        rendered.forEach((entry, key) => {
            if (!groups.has(key)) { entry.element.remove(); rendered.delete(key); } // dismissed elsewhere
        });
        groups.forEach((items, key) => {
            const ids = items.map(i => i.id);
            const existing = rendered.get(key);
            if (existing && existing.ids.join() === ids.join()) return;
            const wasOpen = Boolean(existing && existing.element.querySelector('details[open]'));
            const toast = buildToast(key, items, wasOpen);
            if (existing) existing.element.replaceWith(toast); else container.append(toast);
            rendered.set(key, {element: toast, ids});
        });
        overflow = body.unread > body.notifications.length ? body.unread - body.notifications.length : 0;
        updateDismissAll();
    }
    function start() {
        document.body.append(container);
        run(poll());
        setInterval(() => { if (!document.hidden) run(poll()); }, POLL_MS);
        window.addEventListener('net-sentry:notifications-refresh', () => setTimeout(() => run(poll()), 300));
        document.addEventListener('visibilitychange', () => { if (!document.hidden) run(poll()); });
    }
    if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
})();
