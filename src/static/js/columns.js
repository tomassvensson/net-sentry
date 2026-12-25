/* The device table's columns: switch them on and off and reorder them. The choice is kept in this browser. */
(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    const body = /** @type {HTMLElement} */ (document.getElementById('device-table-body'));
    const menu = /** @type {HTMLDetailsElement} */ (document.getElementById('column-menu'));
    const list = /** @type {HTMLElement} */ (menu.querySelector('ul'));
    const head = /** @type {HTMLTableRowElement} */ (body.closest('table')?.querySelector('thead tr'));
    const STORAGE = 'ns-columns';
    const headings = Array.from(head.querySelectorAll('th[data-column]'), th => /** @type {HTMLElement} */ (th));
    const original = headings.map(th => th.dataset.column || '');
    const narrow = matchMedia('(max-width: 640px)');
    function defaultOrder() {
        const first = narrow.matches ? ['select', 'status', 'name', 'signal', 'last_seen'] : [];
        return [...first.filter(key => original.includes(key)), ...original.filter(key => !first.includes(key))];
    }
    let defaults = defaultOrder();
    let customized = false;
    const labels = new Map(headings.map(th => [th.dataset.column || '', th.dataset.label || '']));

    /** @returns {{order: string[], hidden: Set<string>}} */
    function load() {
        /** @type {{order?: unknown, hidden?: unknown}} */
        let saved = {};
        try { saved = JSON.parse(localStorage.getItem(STORAGE) || '{}') || {}; } catch { /* Unavailable or damaged. */ }
        const known = /** @param {unknown} keys */ keys => (Array.isArray(keys) ? keys.filter(key => defaults.includes(key)) : []);
        const order = [...new Set(known(saved.order))];
        customized = order.length > 0;
        // A column added in a later version appears after its default neighbour.
        defaults.forEach((key, index) => {
            if (!order.includes(key)) order.splice(index ? order.indexOf(defaults[index - 1]) + 1 : 0, 0, key);
        });
        return {order, hidden: new Set(known(saved.hidden))};
    }
    let state = load();

    function save() {
        customized = true;
        try {
            localStorage.setItem(STORAGE, JSON.stringify({order: state.order, hidden: [...state.hidden]}));
        } catch { /* Storage unavailable: the choice lasts until the page is left. */ }
    }

    /** @param {Element} row */
    function arrange(row) {
        const cells = new Map(Array.from(row.querySelectorAll(':scope > [data-column]'),
            cell => [/** @type {HTMLElement} */ (cell).dataset.column, /** @type {HTMLTableCellElement} */ (cell)]));
        if (!cells.size) {  // the "no devices" and page number rows span the whole table
            const wide = /** @type {HTMLTableCellElement | null} */ (row.querySelector(':scope > td[colspan]'));
            if (wide) wide.colSpan = defaults.length - state.hidden.size;
            return;
        }
        state.order.forEach(key => {
            const cell = cells.get(key);
            if (!cell) return;
            cell.hidden = state.hidden.has(key);
            row.append(cell);
        });
    }
    function apply() {
        arrange(head);
        body.querySelectorAll(':scope > tr').forEach(arrange);
    }

    /** @param {string} [focus] the label of the control to focus again */
    function draw(focus) {
        list.replaceChildren(...state.order.map((key, index) => {
            const name = labels.get(key) || key;
            const box = el('input');
            box.type = 'checkbox';
            box.checked = !state.hidden.has(key);
            box.addEventListener('change', () => {
                if (box.checked) state.hidden.delete(key); else state.hidden.add(key);
                save();
                apply();
            });
            const label = el('label');
            label.append(box, ' ' + name);
            const moves = [-1, 1].map(step => {
                const button = el('button', 'btn', step < 0 ? '↑' : '↓');
                button.type = 'button';
                button.setAttribute('aria-label', `Move ${name} ${step < 0 ? 'earlier' : 'later'}`);
                button.disabled = !state.order[index + step];
                button.addEventListener('click', () => {
                    [state.order[index], state.order[index + step]] = [state.order[index + step], state.order[index]];
                    save();
                    apply();
                    draw(button.getAttribute('aria-label') || '');
                });
                return button;
            });
            const item = el('li');
            item.append(label, ...moves);
            return item;
        }));
        if (focus) /** @type {HTMLElement | null} */ (list.querySelector(`[aria-label="${focus}"]:enabled`))?.focus();
    }

    menu.querySelector('[data-reset-columns]')?.addEventListener('click', () => {
        state = {order: [...defaults], hidden: new Set()};
        customized = false;
        try { localStorage.removeItem(STORAGE); } catch { /* Session only. */ }
        apply();
        draw();
    });
    narrow.addEventListener('change', () => {
        defaults = defaultOrder();
        if (customized) return;
        state.order = [...defaults];
        apply();
        draw();
    });
    document.addEventListener('click', event => {
        // A redrawn button is no longer in the page, but its click still came from the menu.
        const target = /** @type {Node} */ (event.target);
        if (target.isConnected && !menu.contains(target)) menu.open = false;
    });
    menu.addEventListener('keydown', event => {
        if (event.key === 'Escape') { event.preventDefault(); menu.open = false; menu.querySelector('summary')?.focus(); }
    });
    // Every refresh, page change and restored order brings new rows in the default arrangement.
    new MutationObserver(apply).observe(body, {childList: true});
    apply();
    draw();
})();
