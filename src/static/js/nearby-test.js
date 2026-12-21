/* The "Test discovery" box on the Nearby devices page. */
(() => {
    'use strict';
    const URL_TEST = '/api/v1/nearby/test';
    const start = /** @type {HTMLButtonElement | null} */ (document.getElementById('nearby-test-start'));
    if (!start) return;
    const copy = /** @type {HTMLButtonElement} */ (document.getElementById('nearby-test-copy'));
    const bluetooth = /** @type {HTMLInputElement | null} */ (document.getElementById('nearby-test-bluetooth'));
    const status = /** @type {HTMLElement} */ (document.getElementById('nearby-test-status'));
    const output = /** @type {HTMLElement} */ (document.getElementById('nearby-test-report'));
    let report = '';

    /**
     * Device names come from strangers' devices: only ever written as text.
     * @param {string} tag
     * @param {string} [text]
     */
    const element = (tag, text) => {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = text;
        return node;
    };

    /**
     * @param {string} title
     * @param {string[]} headings
     * @param {string[][]} rows
     */
    const table = (title, headings, rows) => {
        const box = element('div');
        box.className = 'scroll';
        const result = element('table');
        result.append(element('caption', title));
        const head = element('tr');
        head.append(...headings.map(text => element('th', text)));
        result.append(head);
        for (const row of rows) {
            const line = element('tr');
            line.append(...row.map(text => element('td', text)));
            result.append(line);
        }
        box.append(result);
        return box;
    };

    /** @param {any} data */
    const show = data => {
        const list = element('ul');
        list.append(...[...data.conclusions, ...data.errors].map((/** @type {string} */ text) => element('li', text)));
        output.replaceChildren(list);
        output.append(data.endpoints.length
            ? table('Heard during the test', ['Name', 'Heard by', 'Confirmed present', 'Manufacturer', 'Model', 'Address'],
                data.endpoints.map((/** @type {any} */ row) => [row.name || 'Not advertised', row.source,
                    row.present ? 'yes' : row.remembered ? 'no (paired, not connected)' : 'no (not recorded)', row.manufacturer, row.model, row.address]))
            : element('p', 'No endpoint was heard.'));
        if (data.direct_networks.length) {
            output.append(table('Devices running their own Wi-Fi network', ['Network', 'Address', 'Signal'],
                data.direct_networks.map((/** @type {any} */ n) => [n.name, n.address, n.signal])));
        }
        const computer = [
            ...data.adapters.map((/** @type {any} */ a) => [`Wi-Fi adapter ${a.name}`, `${a.description}: ${a.status}`]),
            ...data.radios.map((/** @type {any} */ r) => [`${r.kind} radio`, r.state]),
            ...data.services.map((/** @type {any} */ s) => [`Service ${s.name}`, s.status]),
            ...(data.networks_heard === null ? [] : [['Wi-Fi networks heard', String(data.networks_heard)]]),
            ...data.drivers.map((/** @type {string} */ line) => ['Driver', line]),
            ...Object.entries(data.events).map(([name, count]) => [`Events from ${name}`, String(count)]),
        ];
        if (computer.length) output.append(table(`This computer (${data.host})`, ['Item', 'State'], computer));
        report = JSON.stringify(data, null, 2);
        copy.hidden = false;
    };

    /** @param {unknown} error */
    const fail = error => {
        start.disabled = false;
        status.textContent = /** @type {Error} */ (error).message;
    };

    /** @param {any} job */
    const follow = job => {
        start.disabled = job.state === 'running';
        if (job.state === 'running') {
            const elapsed = Math.round((Date.now() - Date.parse(job.started_at)) / 1000);
            status.textContent = `Listening… ${Math.max(0, elapsed)} s (about ${job.seconds + 10} s in total)`;
            setTimeout(() => NetSentryRequests.fetchJson('Read discovery test', URL_TEST).then(follow).catch(fail), 1000);
            return;
        }
        status.textContent = job.state === 'failed' ? job.error : job.state === 'done' ? 'Test finished.' : '';
        if (job.state === 'done') show(job.report);
    };

    start.addEventListener('click', async () => {
        start.disabled = true;
        copy.hidden = true;
        output.replaceChildren();
        try {
            const query = bluetooth?.checked ? '?bluetooth=true' : '';
            follow(await NetSentryRequests.fetchJson('Start discovery test', URL_TEST + query, {method: 'POST'}));
        } catch (error) { fail(error); }
    });
    copy.addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(report);
            status.textContent = 'Report copied.';
        } catch (_) {
            const text = /** @type {HTMLTextAreaElement} */ (element('textarea'));
            text.value = report;
            text.rows = 10;
            text.style.width = '100%';
            output.prepend(text);
            text.select();
            status.textContent = 'Copying is not allowed here. Copy the selected text.';
        }
    });
    NetSentryRequests.fetchJson('Read discovery test', URL_TEST).then(follow).catch(fail);
})();
