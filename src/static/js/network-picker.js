/* "Your networks" of the evil twin alert: pick from the access points seen, or type; several of each.
 * The editable rows are what gets saved; the checkboxes just add and remove MAC addresses in them. */
(() => {
    'use strict';
    /** @param {ParentNode} root */
    function read(root) {
        return Array.from(root.querySelectorAll('[data-network]'), row => ({
            ssid: /** @type {HTMLInputElement} */ (row.querySelector('[data-ssid]')).value,
            aps: Array.from(/** @type {NodeListOf<HTMLInputElement>} */ (row.querySelectorAll('[data-ap]')), input => input.value.trim()).filter(Boolean),
        })).filter(network => network.ssid.trim() || network.aps.length);
    }
    window.NetSentryNetworks = {read};

    const found = /** @type {HTMLElement | null} */ (document.querySelector('[data-networks]'));
    if (!found) return;
    const root = found;  // not null from here on, also inside the functions below
    // These are all in the alerts template whenever [data-networks] is.
    const chosen = /** @type {HTMLElement} */ (root.querySelector('[data-chosen]'));
    const list = /** @type {HTMLElement} */ (root.querySelector('[data-seen]'));
    const filter = /** @type {HTMLInputElement} */ (root.querySelector('[data-filter]'));
    /**
     * @typedef {{mac_address: string, ssid: string, hidden: boolean, vendor?: string | null, security?: string | null, channel?: number | null, status?: string | null, last_seen?: string | null}} AccessPoint
     */
    /** @type {AccessPoint[]} */
    let points = [];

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
    /**
     * @param {string} text
     * @param {string} marker  attribute that identifies the button
     */
    function button(text, marker) {
        const node = el('button', 'remove', text);
        node.type = 'button';
        node.setAttribute(marker, '');
        return node;
    }
    const normal = /** @param {string} mac */ mac => mac.trim().toUpperCase().replaceAll('-', ':');
    const apInputs = () => /** @type {HTMLInputElement[]} */ (Array.from(chosen.querySelectorAll('[data-ap]')));
    const nameInputs = () => /** @type {HTMLInputElement[]} */ (Array.from(chosen.querySelectorAll('[data-ssid]')));

    /**
     * @param {Element} row
     * @param {string} mac
     */
    function addAp(row, mac) {
        const line = el('div', 'line');
        const input = el('input');
        input.type = 'text';
        input.maxLength = 17;
        input.value = mac;
        input.setAttribute('data-ap', '');
        input.setAttribute('list', 'known-aps');
        input.setAttribute('aria-label', 'MAC address (BSSID)');
        const remove = button('\u00d7', 'data-remove-ap');
        remove.title = 'Remove this MAC address';
        remove.setAttribute('aria-label', mac ? 'Remove ' + mac : remove.title);
        line.append(input, remove);
        /** @type {Element} */ (row.querySelector('.mac-list')).append(line);
        return input;
    }
    /**
     * @param {string} name
     * @param {boolean} [hidden]
     */
    function addNetwork(name, hidden) {
        const row = el('div', 'network');
        row.setAttribute('data-network', '');
        const head = el('div', 'line');
        const input = el('input');
        input.type = 'text';
        input.maxLength = 32;
        input.value = name;
        input.placeholder = hidden ? "Type this hidden network's name" : 'Network name (SSID)';
        input.setAttribute('data-ssid', '');
        input.setAttribute('list', 'known-ssids');
        input.setAttribute('aria-label', 'Network name (SSID)');
        head.append(input, button('Remove network', 'data-remove-network'));
        const foot = el('div', 'line');
        const learns = el('span', 'hint', 'No MAC: trusts the access points seen first.');
        learns.setAttribute('data-learns', '');
        foot.append(button('Add MAC address', 'data-add-ap'), learns);
        row.append(head, el('div', 'mac-list'), foot);
        chosen.append(row);
        return row;
    }

    /**
     * @param {AccessPoint} point
     * @param {boolean} wanted
     */
    function select(point, wanted) {
        const inputs = apInputs().filter(input => normal(input.value) === point.mac_address);
        if (!wanted) {
            for (const input of inputs) {
                const row = /** @type {HTMLElement} */ (input.closest('[data-network]'));
                /** @type {HTMLElement} */ (input.parentElement).remove();
                // Unticking the last one takes the network away; it must not silently turn into "trust any".
                if (!row.querySelector('[data-ap]')) row.remove();
            }
            return;
        }
        if (inputs.length) return;
        /** @type {HTMLElement | null | undefined} */
        let row = point.hidden ? null
            : nameInputs().find(input => input.value === point.ssid)?.closest('[data-network]');
        if (!row) row = /** @type {HTMLElement} */ (addNetwork(point.hidden ? '' : point.ssid, point.hidden));
        addAp(row, point.mac_address);
        if (point.hidden) /** @type {HTMLElement} */ (row.querySelector('[data-ssid]')).focus();
    }
    function sync() {
        const macs = new Set(apInputs().map(input => normal(input.value)));
        list.querySelectorAll('input[data-mac]').forEach(box => {
            const input = /** @type {HTMLInputElement} */ (box);
            input.checked = macs.has(/** @type {string} */ (input.dataset.mac));
        });
        list.querySelectorAll('input[data-all]').forEach(element => {
            const all = /** @type {HTMLInputElement} */ (element);
            const boxes = /** @type {HTMLInputElement[]} */ (Array.from(/** @type {Element} */ (all.closest('.seen-network')).querySelectorAll('input[data-mac]')));
            const count = boxes.filter(box => box.checked).length;
            all.checked = count === boxes.length;
            all.indeterminate = count > 0 && count < boxes.length;
        });
        chosen.querySelectorAll('[data-network]').forEach(row => {
            /** @type {HTMLElement} */ (row.querySelector('[data-learns]')).hidden = Boolean(row.querySelector('[data-ap]'));
        });
    }

    /** @param {AccessPoint} point */
    function details(point) {
        const parts = [point.vendor, point.security, point.channel ? 'channel ' + point.channel : null];
        if (point.status) parts.push('status: ' + point.status);
        if (point.last_seen) {
            const date = new Date(point.last_seen);
            parts.push('last seen ' + (window.NetSentryTime ? window.NetSentryTime.format(date, 'minute') : date.toISOString()));
        }
        return parts.filter(Boolean).join(', ');
    }
    /** @param {AccessPoint} point */
    function apLine(point) {
        const label = el('label', 'ap');
        const box = el('input');
        box.type = 'checkbox';
        box.dataset.mac = point.mac_address;
        box.addEventListener('change', () => {
            select(point, box.checked);
            sync();
        });
        label.append(box, ' ', el('code', '', point.mac_address), el('span', 'hint', ' ' + details(point)));
        return label;
    }
    /**
     * @param {string} title
     * @param {AccessPoint[]} members
     * @param {boolean} hidden
     */
    function group(title, members, hidden) {
        const section = el('div', 'seen-network');
        section.dataset.search = [title, ...members.flatMap(p => [p.mac_address, p.vendor || ''])].join(' ').toLowerCase();
        const head = el(hidden ? 'div' : 'label');
        if (!hidden) {
            const all = el('input');
            all.type = 'checkbox';
            all.setAttribute('data-all', '');
            all.addEventListener('change', () => {
                members.forEach(point => select(point, all.checked));
                sync();
            });
            head.append(all, ' ');
        }
        head.append(el('strong', '', title));
        section.append(head, ...members.map(apLine));
        return section;
    }
    function applyFilter() {
        const wanted = filter.value.trim().toLowerCase();
        list.querySelectorAll('.seen-network').forEach(element => {
            const section = /** @type {HTMLElement} */ (element);
            section.hidden = Boolean(wanted) && !(/** @type {string} */ (section.dataset.search)).includes(wanted);
        });
    }
    function render() {
        /** @type {Map<string, AccessPoint[]>} */
        const named = new Map();
        points.filter(point => !point.hidden).forEach(point => {
            if (!named.has(point.ssid)) named.set(point.ssid, []);
            /** @type {AccessPoint[]} */ (named.get(point.ssid)).push(point);
        });
        const sections = Array.from(named, ([name, members]) => group(name, members, false));
        const hidden = points.filter(point => point.hidden);
        if (hidden.length) sections.push(group('Hidden networks (tick, then type the name)', hidden, true));
        if (!sections.length) sections.push(el('p', 'hint', 'No access points seen yet. You can type your network instead.'));
        list.replaceChildren(...sections);
        /** @type {HTMLElement} */ (root.querySelector('#known-ssids')).replaceChildren(...Array.from(named.keys(), name => new Option(name)));
        /** @type {HTMLElement} */ (root.querySelector('#known-aps')).replaceChildren(
            ...points.map(point => new Option(point.hidden ? 'hidden' : point.ssid, point.mac_address)));
        applyFilter();
        sync();
    }
    async function load() {
        try {
            const body = await window.NetSentryRequests.fetchJson('List access points', '/api/v1/wifi/access-points');
            points = body.access_points;
            render();
        } catch (error) {
            console.error(error);
            list.replaceChildren(el('p', 'hint', /** @type {Error} */ (error).message));
        }
    }

    chosen.addEventListener('click', event => {
        const target = /** @type {Element} */ (event.target).closest('button');
        if (!target) return;
        const row = /** @type {HTMLElement} */ (target.closest('[data-network]'));
        if (target.hasAttribute('data-remove-network')) row.remove();
        else if (target.hasAttribute('data-remove-ap')) /** @type {HTMLElement} */ (target.parentElement).remove();
        else if (target.hasAttribute('data-add-ap')) addAp(row, '').focus();
        sync();
    });
    chosen.addEventListener('input', sync);
    /** @type {HTMLElement} */ (root.querySelector('[data-add-network]')).addEventListener('click', () => {
        /** @type {HTMLElement} */ (addNetwork('', false).querySelector('[data-ssid]')).focus();
        sync();
    });
    /** @type {HTMLElement} */ (root.querySelector('[data-reload]')).addEventListener('click', load);
    filter.addEventListener('input', applyFilter);
    load();
})();
