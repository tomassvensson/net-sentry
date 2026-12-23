/* The device groups page: save, test and delete presence rules. */
(() => {
    'use strict';
    const storage = 'net-sentry.group-sort.v1';
    const criteria = new Map([
        ['tagged', 'Has a tag'], ['tags', 'Tag count'], ['named', 'Has a name'],
        ['vendor', 'Has a vendor'], ['changes', 'Presence changes'], ['name', 'Device name']
    ]);
    const period = /** @type {HTMLSelectElement} */ (document.querySelector('#sort-period'));
    const list = /** @type {HTMLOListElement} */ (document.querySelector('#sort-options'));
    const defaults = () => [...criteria.keys()].map(key => ({key, direction:key === 'name' ? 'asc' : 'desc'}));
    let order = defaults();
    try {
        /** @type {{order: typeof order, days: string}} */
        const saved = JSON.parse(localStorage.getItem(storage) || 'null');
        if (saved && ['1','7'].includes(saved.days) && saved.order.length === criteria.size &&
            new Set(saved.order.map(item => item.key)).size === criteria.size &&
            saved.order.every(item => criteria.has(item.key) && ['asc','desc','off'].includes(item.direction))) {
            order = saved.order;
            period.value = saved.days;
        }
    } catch { /* Storage may be unavailable. */ }
    /** @type {Array<() => void>} */
    const refresh = [];
    function update() {
        try { localStorage.setItem(storage, JSON.stringify({order, days:period.value})); } catch { /* Session only. */ }
        refresh.forEach(fn => fn());
    }
    function render() {
        list.replaceChildren();
        order.forEach((item, index) => {
            const title = criteria.get(item.key) || '';
            const row = document.createElement('li');
            const label = document.createElement('span');
            label.textContent = title;
            const select = document.createElement('select');
            select.setAttribute('aria-label', title);
            const binary = ['tagged','named','vendor'].includes(item.key);
            select.add(new Option(binary ? 'Yes first' : 'Descending', 'desc'));
            select.add(new Option(binary ? 'No first' : 'Ascending', 'asc'));
            select.add(new Option('Ignore', 'off'));
            select.value = item.direction;
            select.onchange = () => { item.direction = select.value; update(); };
            row.append(label, select);
            [-1,1].forEach(step => {
                const button = document.createElement('button');
                button.type = 'button';
                button.textContent = step < 0 ? '↑' : '↓';
                button.setAttribute('aria-label', 'Move ' + title + (step < 0 ? ' up' : ' down'));
                button.disabled = !order[index + step];
                button.onclick = () => {
                    order.splice(index, 1);
                    order.splice(index + step, 0, item);
                    render();
                    update();
                    list.children[index + step].querySelector('select')?.focus();
                };
                row.append(button);
            });
            list.append(row);
        });
    }
    period.onchange = update;
    document.querySelector('#sort-reset')?.addEventListener('click', () => {
        order = defaults();
        period.value = '7';
        render();
        update();
    });
    render();
    /** @type {Map<string, Promise<Record<string, number>>>} */
    const history = new Map();
    const collator = new Intl.Collator(undefined, {numeric:true, sensitivity:'base'});
    document.querySelectorAll('form[data-group]').forEach(element => {
        const form = /** @type {HTMLFormElement} */ (element);
        const id = form.dataset.group;
        const message = /** @type {HTMLElement} */ (form.querySelector('[data-message]'));
        /** @param {string} name @returns {HTMLInputElement} */
        const field = name => /** @type {HTMLInputElement} */ (form.elements.namedItem(name));
        const count = field('at_least');
        const rule = field('rule');
        const showCount = () => { count.disabled = rule.value !== 'at_least'; };
        rule.addEventListener('change', showCount);
        showCount();
        field('timezone').value = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
        const find = /** @type {HTMLInputElement} */ (form.querySelector('[data-find]'));
        const members = /** @type {HTMLElement} */ (form.querySelector('.members'));
        const rows = [...members.querySelectorAll('label')].map(label => ({
            label, input: /** @type {HTMLInputElement} */ (label.querySelector('input')),
            changes: /** @type {HTMLElement} */ (label.querySelector('[data-changes]'))
        }));
        function sortRows() {
            const sorted = rows.slice().sort((a,b) => {
                const selected = Number(b.input.defaultChecked) - Number(a.input.defaultChecked);
                if (selected) return selected;
                const x = a.label.dataset, y = b.label.dataset;
                for (const {key, direction} of order) {
                    if (direction === 'off') continue;
                    const diff = key === 'name' ? collator.compare(x.name || '', y.name || '') :
                        Number(x[key]) - Number(y[key]);
                    if (diff) return direction === 'asc' ? diff : -diff;
                }
                return collator.compare(x.name || '', y.name || '') || a.input.value.localeCompare(b.input.value);
            });
            sorted.forEach(row => members.append(row.label));
        }
        const away = field('away_after_minutes');
        const status = /** @type {HTMLElement} */ (form.querySelector('[data-history]'));
        let current = '';
        async function loadHistory() {
            if (!away.checkValidity()) return;
            const key = new URLSearchParams({minutes:away.value, days:period.value}).toString();
            if (key === current) { sortRows(); return; }
            current = key;
            status.textContent = 'Loading history…';
            const range = period.value === '7' ? '7 days' : '24 hours';
            try {
                if (!history.has(key)) history.set(key, window.NetSentryRequests.fetchJson(
                    'Load presence changes', '/api/v1/groups/member-changes?' + key, {}));
                const counts = await history.get(key);
                if (current !== key || !counts) return;
                rows.forEach(row => {
                    const n = counts[row.input.value] || 0;
                    row.label.dataset.changes = String(n);
                    row.changes.textContent = n + (n === 1 ? ' change' : ' changes');
                });
                status.textContent = 'Last ' + range + '.';
            } catch (error) {
                history.delete(key);
                if (current !== key) return;
                current = '';
                rows.forEach(row => { delete row.label.dataset.changes; row.changes.textContent = '—'; });
                status.textContent = /** @type {Error} */ (error).message;
            }
            sortRows();
        }
        const panel = form.closest('details');
        const refreshPanel = () => { if (panel?.open) void loadHistory(); };
        refresh.push(refreshPanel);
        panel?.addEventListener('toggle', refreshPanel);
        away.addEventListener('change', refreshPanel);
        refreshPanel();
        find.addEventListener('input', () => {
            const wanted = find.value.trim().toLowerCase();
            form.querySelectorAll('.members label').forEach(label => {
                /** @type {HTMLElement} */ (label).hidden = !(label.textContent || '').toLowerCase().includes(wanted);
            });
        });
        /**
         * @param {string} action
         * @param {string} url
         * @param {RequestInit} options
         * @param {(result: {results?: Record<string, string>}) => void} done
         */
        async function act(action, url, options, done) {
            try {
                done(await window.NetSentryRequests.fetchJson(action, url, options));
            } catch (error) {
                message.className = 'bad';
                message.textContent = /** @type {Error} */ (error).message;
            }
        }
        form.addEventListener('submit', event => {
            event.preventDefault();
            const body = new FormData(form);
            body.delete('members');
            rows.filter(row => row.input.checked).forEach(row => body.append('members', row.input.value));
            for (const name of ['notify_on', 'notify_off']) body.set(name, String(field(name).checked));
            void act('Save device group', '/api/v1/groups' + (id ? '/' + id : ''), {method: id ? 'PUT' : 'POST', body},
                () => window.location.reload());
        });
        form.querySelector('[data-test]')?.addEventListener('click', () => {
            void act('Send group test notification', `/api/v1/groups/${id}/test`, {method: 'POST'}, result => {
                const parts = Object.entries(result.results || {}).map(([channel, outcome]) => channel + ': ' + outcome);
                message.className = 'ok';
                message.textContent = 'Test sent to the saved channels. ' + parts.join(' · ');
                window.dispatchEvent(new Event('net-sentry:notifications-refresh'));
            });
        });
        form.querySelector('[data-delete]')?.addEventListener('click', () => {
            if (window.confirm('Delete this group?')) {
                void act('Delete device group', `/api/v1/groups/${id}`, {method: 'DELETE'}, () => window.location.reload());
            }
        });
    });
})();
