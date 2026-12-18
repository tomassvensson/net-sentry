(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    const panel = document.getElementById('ble-inspection');
    if (!panel) return;
    const form = /** @type {HTMLFormElement} */ (panel.querySelector('form'));
    const button = /** @type {HTMLButtonElement} */ (form.querySelector('button'));
    const status = /** @type {HTMLElement} */ (panel.querySelector('[role=status]'));
    const results = /** @type {HTMLElement} */ (panel.querySelector('[data-results]'));

    // Peripheral names and characteristic values are untrusted text.

    /**
     * @typedef {{name: string, uuid: string, properties: string[], value: string | null, status: string}} Characteristic
     * @typedef {{name: string, uuid: string, characteristics: Characteristic[]}} GattService
     */
    /** @param {GattService[]} services */
    function show(services) {
        const readings = el('div', 'meta-grid');
        const groups = document.createDocumentFragment();
        let count = 0;
        for (const service of services) {
            const group = el('details');
            const title = el('summary', null, service.name + ' · ' + service.characteristics.length);
            title.append(el('small', null, service.uuid));
            group.append(title);
            const table = el('table', 'identity-table');
            const header = table.createTHead().insertRow();
            for (const label of ['Characteristic', 'Properties', 'Result']) {
                header.append(el('th', null, label));
            }
            const body = table.createTBody();
            for (const item of service.characteristics) {
                const row = body.insertRow();
                const name = row.insertCell();
                name.append(el('strong', null, item.name), el('small', null, item.uuid));
                row.insertCell().textContent = item.properties.join(', ') || '—';
                row.insertCell().textContent = item.value ?? item.status;
                if (item.value !== null) {
                    const field = el('div', 'meta-item');
                    field.append(el('span', 'meta-label', item.name), el('span', null, item.value));
                    readings.append(field);
                    count++;
                }
            }
            group.append(table);
            groups.append(group);
        }
        status.textContent = 'Disconnected. ' + services.length + ' services found. ' +
            (count ? 'Expand a service for details.' : 'No standard device or battery values were returned.');
        const clear = el('button', 'btn', 'Clear results');
        clear.type = 'button';
        clear.addEventListener('click', () => {
            results.replaceChildren();
            status.textContent = '';
        });
        results.replaceChildren(readings, clear, groups);
    }

    // The tick is the remembered decision: changing it saves it for this device.
    const permission = /** @type {HTMLInputElement} */ (form.querySelector('input[type=checkbox]'));
    permission.addEventListener('change', async () => {
        try {
            await NetSentryRequests.fetchJson(
                'Remember inspection permission',
                '/api/v1/devices/' + encodeURIComponent(String(panel.dataset.mac)) + '/inspection-permission',
                {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({allowed: permission.checked})});
            status.textContent = '';
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
        }
    });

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
        }
    });
})();
