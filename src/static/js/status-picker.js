/* Device table: click a status icon to pick a new status from a list; the choice saves at once.
 * The menu lives outside the table body, so the 30-second table refresh does not destroy it. */
(() => {
    const menu = document.getElementById('status-menu');
    const body = document.getElementById('device-table-body');
    if (!menu || !body) return;
    const title = document.getElementById('status-menu-title');
    const message = document.getElementById('status-menu-message');
    const items = () => Array.from(menu.querySelectorAll('[data-status-option]'));
    let mac = null;  // device whose status is being changed while the menu is open
    let saving = false;

    const anchorFor = key => Array.from(body.querySelectorAll('button[data-status-mac]')).find(b => b.dataset.statusMac === key);

    function place(anchor) {
        const list = menu.querySelector('.status-menu-items');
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

    function say(text) {
        message.textContent = text;
        message.hidden = !text;
    }

    function open(anchor) {
        mac = anchor.dataset.statusMac;
        title.textContent = 'Status of ' + (anchor.dataset.statusName || mac);
        say('');
        items().forEach(item => item.setAttribute('aria-checked', String(item.dataset.statusOption === anchor.dataset.status)));
        body.querySelectorAll('button[aria-expanded="true"]').forEach(b => b.setAttribute('aria-expanded', 'false'));
        anchor.setAttribute('aria-expanded', 'true');
        menu.hidden = false;
        place(anchor);
        (menu.querySelector('[aria-checked="true"]') || items()[0]).focus();
    }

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

    function show(anchor, result) {
        anchor.dataset.status = result.trust_status;
        anchor.className = 'trust-icon trust-' + result.trust_status + ' trust-tone-' + result.tone;
        anchor.textContent = result.icon;
        anchor.title = result.label + ': ' + result.description + '. Click to change.';
        anchor.setAttribute('aria-label', 'Status: ' + result.label + '. Change status');
    }

    async function choose(item) {
        if (saving || !mac) return;
        const key = mac;
        const fd = new FormData();
        fd.append('status', item.dataset.statusOption);
        saving = true;
        say('Saving…');
        try {
            const result = await NetSentryRequests.fetchJson(
                'Save device status', '/api/v1/devices/' + encodeURIComponent(key) + '/status', {method: 'PATCH', body: fd});
            const anchor = anchorFor(key);
            if (anchor) show(anchor, result);
            if (mac === key) close(true);
        } catch (error) {
            console.error(error);
            if (mac === key) say(error.message || 'Could not save the status.');
        } finally {
            saving = false;
        }
    }

    body.addEventListener('click', event => {
        const anchor = event.target.closest('button[data-status-mac]');
        if (!anchor) return;
        event.preventDefault();
        if (!menu.hidden && mac === anchor.dataset.statusMac) close(false);
        else open(anchor);
    });
    menu.addEventListener('click', event => {
        const item = event.target.closest('[data-status-option]');
        if (item) choose(item);
    });
    document.getElementById('status-menu-close').addEventListener('click', () => close(true));
    document.addEventListener('click', event => {
        if (!menu.hidden && !menu.contains(event.target) && !event.target.closest('button[data-status-mac]')) close(false);
    });
    menu.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            event.preventDefault();
            close(true);
            return;
        }
        // Arrow keys move through the grid (one to three columns); Home/End jump to the ends.
        const list = items();
        const index = list.indexOf(document.activeElement);
        if (index < 0) return;
        const columns = getComputedStyle(menu.querySelector('.status-menu-items')).gridTemplateColumns.split(' ').length;
        const moves = {ArrowDown: columns, ArrowUp: -columns, ArrowRight: 1, ArrowLeft: -1, Home: -index, End: list.length - 1 - index};
        if (!(event.key in moves)) return;
        event.preventDefault();
        list[Math.max(0, Math.min(list.length - 1, index + moves[event.key]))].focus();
    });
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape' && !menu.hidden && !menu.contains(event.target)) close(false);
    });
    window.addEventListener('resize', () => close(false));
    const scroller = body.closest('.table-scroll');
    if (scroller) scroller.addEventListener('scroll', () => close(false), {passive: true});
    // The periodic refresh replaces the rows: keep the menu on the device's new icon, or close it.
    document.body.addEventListener('htmx:afterSwap', event => {
        if (event.detail.target !== body || menu.hidden) return;
        const anchor = anchorFor(mac);
        if (!anchor) {
            close(false);
            return;
        }
        anchor.setAttribute('aria-expanded', 'true');
        place(anchor);
    });
})();
