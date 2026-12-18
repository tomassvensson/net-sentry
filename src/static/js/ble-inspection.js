(() => {
    'use strict';
    const panel = document.getElementById('ble-inspection');
    if (!panel) return;
    const form = /** @type {HTMLFormElement} */ (panel.querySelector('form'));
    const button = /** @type {HTMLButtonElement} */ (form.querySelector('button'));
    const status = /** @type {HTMLElement} */ (panel.querySelector('[role=status]'));
    const results = /** @type {HTMLElement} */ (panel.querySelector('[data-results]'));

    // Peripheral names and characteristic values are untrusted text.
    /**
     * @template {keyof HTMLElementTagNameMap} K
     * @param {K} tag
     * @param {string} [text]
     * @param {string} [className]
     * @returns {HTMLElementTagNameMap[K]}
     */
    function element(tag, text, className) {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = text;
        if (className) node.className = className;
        return node;
    }

    /**
     * @typedef {{name: string, uuid: string, properties: string[], value: string | null, status: string}} Characteristic
     * @typedef {{name: string, uuid: string, characteristics: Characteristic[]}} GattService
     */
    /** @param {GattService[]} services */
    function show(services) {
        const readings = element('div', undefined, 'meta-grid');
        const groups = document.createDocumentFragment();
        let count = 0;
        for (const service of services) {
            const group = element('details');
            const title = element('summary', service.name + ' · ' + service.characteristics.length);
            title.append(element('small', service.uuid));
            group.append(title);
            const table = element('table', undefined, 'identity-table');
            const header = table.createTHead().insertRow();
            for (const label of ['Characteristic', 'Properties', 'Result']) {
                header.append(element('th', label));
            }
            const body = table.createTBody();
            for (const item of service.characteristics) {
                const row = body.insertRow();
                const name = row.insertCell();
                name.append(element('strong', item.name), element('small', item.uuid));
                row.insertCell().textContent = item.properties.join(', ') || '—';
                row.insertCell().textContent = item.value ?? item.status;
                if (item.value !== null) {
                    const field = element('div', undefined, 'meta-item');
                    field.append(element('span', item.name, 'meta-label'), element('span', item.value));
                    readings.append(field);
                    count++;
                }
            }
            group.append(table);
            groups.append(group);
        }
        status.textContent = 'Disconnected. ' + services.length + ' services found. ' +
            (count ? 'Expand a service for details.' : 'No standard device or battery values were returned.');
        const clear = element('button', 'Clear results', 'btn');
        clear.type = 'button';
        clear.addEventListener('click', () => {
            results.replaceChildren();
            status.textContent = '';
        });
        results.replaceChildren(readings, clear, groups);
    }

    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (button.disabled || !form.reportValidity()) return;
        button.disabled = true;
        results.replaceChildren();
        status.textContent = 'Looking for this address and reading available information. Allow about 30 seconds.';
        const body = new FormData();
        body.set('confirmed', 'true');
        try {
            const path = '/api/v1/devices/' + encodeURIComponent(String(panel.dataset.mac)) + '/ble-inspection';
            const result = await NetSentryRequests.fetchJson('Inspect BLE device', path, {method: 'POST', body});
            show(result.services);
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
        } finally {
            button.disabled = false;
            form.reset();
        }
    });
})();
