/* Device table: click an icon to edit tags; the choice saves at once.
 * The menu lives outside the table body, so the 30-second table refresh does not destroy it. */
(() => {
    'use strict';
    const menuElement = document.getElementById('status-menu');
    const bodyElement = document.getElementById('device-table-body');
    if (!menuElement || !bodyElement) return;
    // Not null from here on, also inside the functions below.
    const menu = menuElement;
    const body = bodyElement;
    // These are in the same template as the menu.
    const title = /** @type {HTMLElement} */ (document.getElementById('status-menu-title'));
    const message = /** @type {HTMLElement} */ (document.getElementById('status-menu-message'));
    const items = () => /** @type {HTMLElement[]} */ (Array.from(menu.querySelectorAll('[data-status-option]')));
    /** @type {string | null | undefined} */
    let mac = null;  // device whose status is being changed while the menu is open
    let saving = false;

    const anchorFor = /** @param {string | null | undefined} key */ key => /** @type {HTMLButtonElement[]} */ (Array.from(body.querySelectorAll('button[data-status-mac]'))).find(b => b.dataset.statusMac === key);

    /** @param {HTMLElement} anchor */
    function place(anchor) {
        const list = /** @type {HTMLElement} */ (menu.querySelector('.status-menu-items'));
        list.style.maxHeight = '';
        menu.style.left = '0px';
        menu.style.top = '0px';
        const rect = anchor.getBoundingClientRect();
        const width = menu.offsetWidth;
        const left = Math.max(8, Math.min(rect.left, document.documentElement.clientWidth - width - 8));
        const screen = window.innerHeight - 16;
        // Only a menu taller than the whole screen gets a scrolling list.
        if (menu.offsetHeight > screen) list.style.maxHeight = Math.max(120, list.offsetHeight - (menu.offsetHeight - screen)) + 'px';
        const height = menu.offsetHeight;
        // Below the icon, else above it, else as close to it as the screen allows (covering the row).
        let top;
        if (rect.bottom + 4 + height <= window.innerHeight - 8) top = rect.bottom + 4;
        else if (rect.top - 4 - height >= 8) top = rect.top - 4 - height;
        else top = Math.max(8, Math.min(rect.top, window.innerHeight - 8 - height));
        menu.style.left = (left + window.scrollX) + 'px';
        menu.style.top = (top + window.scrollY) + 'px';
    }

    /** @param {string} text */
    function say(text) {
        message.textContent = text;
        message.hidden = !text;
    }

    /** @param {HTMLElement} anchor */
    function open(anchor) {
        mac = anchor.dataset.statusMac;
        title.textContent = 'Tags for ' + (anchor.dataset.statusName || mac);
        say('');
        items().forEach(item => item.setAttribute('aria-checked', String((anchor.dataset.status || '').split(',').includes(item.dataset.statusOption || ''))));
        body.querySelectorAll('button[aria-expanded="true"]').forEach(b => b.setAttribute('aria-expanded', 'false'));
        anchor.setAttribute('aria-expanded', 'true');
        menu.hidden = false;
        place(anchor);
        /** @type {HTMLElement} */ (menu.querySelector('[aria-checked="true"]') || items()[0]).focus();
    }

    /** @param {boolean} returnFocus */
    function close(returnFocus) {
        if (menu.hidden) return;
        const anchor = mac && anchorFor(mac);
        menu.hidden = true;
        mac = null;
        if (anchor) {
            anchor.setAttribute('aria-expanded', 'false');
            if (returnFocus) anchor.focus();
        }
    }

    /**
     * @param {HTMLElement} anchor
     * @param {{trust_status: string, tone: string, tags: string[], labels: string[]}} result
     */
    function show(anchor, result) {
        anchor.dataset.status = result.tags.join(',');
        anchor.className = 'trust-icon trust-' + result.trust_status + ' trust-tone-' + result.tone;
        anchor.replaceChildren();
        for (const tag of result.tags) {
            const icon = menu.querySelector('[data-status-option="' + tag + '"] .trust-icon');
            if (icon) {
                const span = document.createElement('span');
                span.textContent = icon.textContent;
                anchor.append(span);
            }
        }
        const labels = result.labels.join(', ');
        anchor.title = labels + '. Click to edit tags.';
        anchor.setAttribute('aria-label', 'Tags: ' + labels + '. Edit tags');
    }

    /** @param {HTMLElement} item */
    async function choose(item) {
        if (saving || !mac) return;
        const key = mac;
        const fd = new FormData();
        fd.append('status', /** @type {string} */ (item.dataset.statusOption));
        fd.append('selected', String(item.getAttribute('aria-checked') !== 'true'));
        saving = true;
        say('Saving…');
        try {
            const result = await NetSentryRequests.fetchJson(
                'Save device tags', '/api/v1/devices/' + encodeURIComponent(key) + '/status', {method: 'PATCH', body: fd});
            const anchor = anchorFor(key);
            if (anchor) show(anchor, result);
            if (mac === key) {
                items().forEach(option => option.setAttribute('aria-checked', String(result.tags.includes(option.dataset.statusOption))));
                say('');
                if (anchor) place(anchor);
            }
        } catch (error) {
            console.error(error);
            if (mac === key) say(/** @type {Error} */ (error).message || 'Could not save tags.');
        } finally {
            saving = false;
        }
    }

    body.addEventListener('click', event => {
        const anchor = /** @type {HTMLElement | null} */ (/** @type {Element} */ (event.target).closest('button[data-status-mac]'));
        if (!anchor) return;
        event.preventDefault();
        if (!menu.hidden && mac === anchor.dataset.statusMac) close(false);
        else open(anchor);
    });
    menu.addEventListener('click', event => {
        const item = /** @type {HTMLElement | null} */ (/** @type {Element} */ (event.target).closest('[data-status-option]'));
        if (item) choose(item).catch(console.error);
    });
    /** @type {HTMLElement} */ (document.getElementById('status-menu-close')).addEventListener('click', () => close(true));
    document.addEventListener('click', event => {
        const target = /** @type {Element} */ (event.target);
        if (!menu.hidden && !menu.contains(target) && !target.closest('button[data-status-mac]')) close(false);
    });
    menu.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            event.preventDefault();
            close(true);
            return;
        }
        // Arrow keys move through the grid (one to three columns); Home/End jump to the ends.
        const list = items();
        const index = list.indexOf(/** @type {HTMLElement} */ (document.activeElement));
        if (index < 0) return;
        const columns = getComputedStyle(/** @type {Element} */ (menu.querySelector('.status-menu-items'))).gridTemplateColumns.split(' ').length;
        /** @type {Record<string, number>} */
        const moves = {ArrowDown: columns, ArrowUp: -columns, ArrowRight: 1, ArrowLeft: -1, Home: -index, End: list.length - 1 - index};
        if (!(event.key in moves)) return;
        event.preventDefault();
        list[Math.max(0, Math.min(list.length - 1, index + moves[event.key]))].focus();
    });
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape' && !menu.hidden && !menu.contains(/** @type {Node} */ (event.target))) close(false);
    });
    window.addEventListener('resize', () => close(false));
    const scroller = body.closest('.table-scroll');
    if (scroller) scroller.addEventListener('scroll', () => close(false), {passive: true});
    // The periodic refresh replaces the rows: keep the menu on the device's new icon, or close it.
    document.body.addEventListener('htmx:afterSwap', event => {
        if (/** @type {CustomEvent} */ (event).detail.target !== body || menu.hidden) return;
        const anchor = anchorFor(mac);
        if (!anchor) {
            close(false);
            return;
        }
        anchor.setAttribute('aria-expanded', 'true');
        place(anchor);
    });
})();
