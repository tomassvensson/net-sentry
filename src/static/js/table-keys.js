/* Keyboard use of the device table: Up/Down highlight a device, Space or x ticks it for the bulk actions, Esc clears, Enter opens its
 * page, s opens its status picker.
 * While the arrow keys were the last input the table does not refresh, as when the pointer is over it (see dashboard.js). */
(() => {
    'use strict';
    const body = /** @type {HTMLElement} */ (document.getElementById('device-table-body'));
    const SELECTED = 'kbd-selected';
    /** @type {string | null} */
    let selectedMac = null;

    /** @param {Element} row @returns {string | null} */
    const macOf = row => /** @type {HTMLElement | null} */ (row.querySelector('button[data-status-mac]'))?.dataset.statusMac ?? null;
    /** @returns {HTMLTableRowElement[]} */
    const rows = () => /** @type {HTMLTableRowElement[]} */ (Array.from(body.querySelectorAll(':scope > tr')).filter(row => macOf(row)));
    const current = () => rows().find(row => macOf(row) === selectedMac) || null;

    /** @param {boolean} [scroll] */
    function mark(scroll = false) {
        body.querySelectorAll('.' + SELECTED).forEach(row => {
            row.classList.remove(SELECTED);
            row.removeAttribute('aria-current');
        });
        const row = current();
        if (!row) return;
        row.classList.add(SELECTED);
        row.setAttribute('aria-current', 'true');
        if (scroll) row.scrollIntoView({block: 'nearest'});
    }

    /** @param {EventTarget | null} target */
    function interactive(target) {
        const node = /** @type {HTMLElement | null} */ (target);
        return Boolean(node && node.closest && node.closest('input, textarea, select, button, a, summary, [contenteditable]:not([contenteditable="false"]), [role="menu"]'));
    }
    const blocked = () => Boolean(document.querySelector('dialog[open]')) || !document.getElementById('status-menu')?.hidden;

    /** @param {Element} row */
    function onScreen(row) {
        const box = row.getBoundingClientRect();
        return box.bottom > 0 && box.top < window.innerHeight;
    }

    /**
     * Select the neighbour of the highlighted row. Without a highlight, start from the first (or last) row that is on
     * screen, so a table scrolled out of view leaves the arrow keys to scroll the page.
     * @param {number} step
     * @returns {boolean} whether a row was selected
     */
    function move(step) {
        const list = rows();
        if (!list.length) return false;
        const index = list.findIndex(row => macOf(row) === selectedMac);
        let next;
        if (index < 0) {
            const visible = list.filter(onScreen);
            if (!visible.length) return false;
            next = step > 0 ? visible[0] : visible[visible.length - 1];
        } else {
            next = list[Math.max(0, Math.min(list.length - 1, index + step))];
        }
        selectedMac = macOf(next);
        mark(true);
        return true;
    }

    document.addEventListener('keydown', event => {
        if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey || blocked()) return;
        const key = event.key;
        if (key === 'ArrowDown' || key === 'ArrowUp') {
            if (interactive(event.target) || !rows().length) return;
            if (!move(key === 'ArrowDown' ? 1 : -1)) return;
            event.preventDefault();
            // The table is being used by keyboard: hold back refreshes, like while the pointer is over it.
            document.dispatchEvent(new CustomEvent('ns-table-keyboard'));
            return;
        }
        if (key === 'Escape' && !interactive(event.target)) {
            const clear = /** @type {HTMLElement | null} */ (document.getElementById('bulk-clear'));
            const ticked = Boolean(clear && !/** @type {HTMLElement} */ (clear.closest('#bulk-bar')).hidden);
            if (!selectedMac && !ticked) return;
            selectedMac = null;
            mark();
            if (ticked && clear) clear.click();
            return;
        }
        const row = current();
        if (!row || event.repeat) return;
        if (key === 'Enter' && !interactive(event.target)) {
            const link = /** @type {HTMLElement | null} */ (row.querySelector('a[href^="/devices/"]'));
            if (link) { event.preventDefault(); link.click(); }
        } else if ((key === ' ' || key === 'x') && !interactive(event.target)) {
            const box = /** @type {HTMLInputElement | null} */ (row.querySelector('input[data-select]'));
            if (box?.offsetParent) { event.preventDefault(); box.click(); }  // not while that column is off  // a click, so the bulk bar counts it like a mouse tick
        } else if (key === 's' && !interactive(event.target)) {
            const button = /** @type {HTMLElement | null} */ (row.querySelector('button[data-status-mac]'));
            if (button?.offsetParent) { event.preventDefault(); button.click(); }  // not while the Tags column is off
            document.dispatchEvent(new CustomEvent('ns-table-keyboard'));
        }
    });
    // A refresh replaces the rows: keep the selection on the same device.
    document.body.addEventListener('htmx:afterSwap', event => {
        if (/** @type {CustomEvent} */ (event).detail.target === body) mark();
    });
    // Clicking a row selects it too, so the keys continue from there.
    body.addEventListener('click', event => {
        const row = /** @type {Element} */ (event.target).closest('tr');
        const mac = row && macOf(row);
        if (mac) { selectedMac = mac; mark(); }
    });
})();
