/* "Your networks" of the evil twin alert: pick from the access points seen, or type; several of each.
 * The editable rows are what gets saved; the checkboxes just add and remove MAC addresses in them. */
(() => {
    function read(root) {
        return Array.from(root.querySelectorAll('[data-network]'), row => ({
            ssid: row.querySelector('[data-ssid]').value,
            aps: Array.from(row.querySelectorAll('[data-ap]'), input => input.value.trim()).filter(Boolean),
        })).filter(network => network.ssid.trim() || network.aps.length);
    }
    window.NetSentryNetworks = {read};

    const root = document.querySelector('[data-networks]');
    if (!root) return;
    const chosen = root.querySelector('[data-chosen]');
    const list = root.querySelector('[data-seen]');
    const filter = root.querySelector('[data-filter]');
    let points = [];

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }
    function button(text, marker) {
        const node = el('button', 'remove', text);
        node.type = 'button';
        node.setAttribute(marker, '');
        return node;
    }
    const normal = mac => mac.trim().toUpperCase().replaceAll('-', ':');
    const apInputs = () => Array.from(chosen.querySelectorAll('[data-ap]'));
    const nameInputs = () => Array.from(chosen.querySelectorAll('[data-ssid]'));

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
        row.querySelector('.mac-list').append(line);
        return input;
    }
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

    function select(point, wanted) {
        const inputs = apInputs().filter(input => normal(input.value) === point.mac_address);
        if (!wanted) {
            for (const input of inputs) {
                const row = input.closest('[data-network]');
                input.parentElement.remove();
                // Unticking the last one takes the network away; it must not silently turn into "trust any".
                if (!row.querySelector('[data-ap]')) row.remove();
            }
            return;
        }
        if (inputs.length) return;
        let row = point.hidden ? null
            : nameInputs().find(input => input.value === point.ssid)?.closest('[data-network]');
        if (!row) row = addNetwork(point.hidden ? '' : point.ssid, point.hidden);
        addAp(row, point.mac_address);
        if (point.hidden) row.querySelector('[data-ssid]').focus();
    }
    function sync() {
        const macs = new Set(apInputs().map(input => normal(input.value)));
        list.querySelectorAll('input[data-mac]').forEach(box => { box.checked = macs.has(box.dataset.mac); });
        list.querySelectorAll('input[data-all]').forEach(all => {
            const boxes = Array.from(all.closest('.seen-network').querySelectorAll('input[data-mac]'));
            const count = boxes.filter(box => box.checked).length;
            all.checked = count === boxes.length;
            all.indeterminate = count > 0 && count < boxes.length;
        });
        chosen.querySelectorAll('[data-network]').forEach(row => {
            row.querySelector('[data-learns]').hidden = Boolean(row.querySelector('[data-ap]'));
        });
    }

    function details(point) {
        const parts = [point.vendor, point.security, point.channel ? 'channel ' + point.channel : null];
        if (point.status) parts.push('status: ' + point.status);
        if (point.last_seen) {
            const date = new Date(point.last_seen);
            parts.push('last seen ' + (window.NetSentryTime ? window.NetSentryTime.format(date, 'minute') : date.toISOString()));
        }
        return parts.filter(Boolean).join(', ');
    }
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
        list.querySelectorAll('.seen-network').forEach(section => {
            section.hidden = Boolean(wanted) && !section.dataset.search.includes(wanted);
        });
    }
    function render() {
        const named = new Map();
        points.filter(point => !point.hidden).forEach(point => {
            if (!named.has(point.ssid)) named.set(point.ssid, []);
            named.get(point.ssid).push(point);
        });
        const sections = Array.from(named, ([name, members]) => group(name, members, false));
        const hidden = points.filter(point => point.hidden);
        if (hidden.length) sections.push(group('Hidden networks (tick, then type the name)', hidden, true));
        if (!sections.length) sections.push(el('p', 'hint', 'No access points seen yet. You can type your network instead.'));
        list.replaceChildren(...sections);
        root.querySelector('#known-ssids').replaceChildren(...Array.from(named.keys(), name => new Option(name)));
        root.querySelector('#known-aps').replaceChildren(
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
            list.replaceChildren(el('p', 'hint', error.message));
        }
    }

    chosen.addEventListener('click', event => {
        const target = event.target.closest('button');
        if (!target) return;
        const row = target.closest('[data-network]');
        if (target.hasAttribute('data-remove-network')) row.remove();
        else if (target.hasAttribute('data-remove-ap')) target.parentElement.remove();
        else if (target.hasAttribute('data-add-ap')) addAp(row, '').focus();
        sync();
    });
    chosen.addEventListener('input', sync);
    root.querySelector('[data-add-network]').addEventListener('click', () => {
        addNetwork('', false).querySelector('[data-ssid]').focus();
        sync();
    });
    root.querySelector('[data-reload]').addEventListener('click', load);
    filter.addEventListener('input', applyFilter);
    load();
})();
