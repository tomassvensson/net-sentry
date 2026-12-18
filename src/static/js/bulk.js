/* Select devices in the table (across pages and refreshes) and hide, show, delete or scan them together. */
(() => {
    'use strict';
    const body = document.getElementById('device-table-body');
    const barElement = document.getElementById('bulk-bar');
    if (!body || !barElement) return;
    const bar = /** @type {HTMLElement} */ (barElement);
    const pageBox = /** @type {HTMLInputElement} */ (document.getElementById('select-page'));
    const count = /** @type {HTMLElement} */ (document.getElementById('bulk-count'));
    const selectAll = /** @type {HTMLElement} */ (document.getElementById('bulk-select-all'));
    const message = /** @type {HTMLElement} */ (document.getElementById('bulk-message'));
    const shown = Number(bar.dataset.shown) || 0;
    const selected = new Map(); // Keep each selected device's type across page changes.
    const allowed = new Set(); // Selected devices whose Bluetooth inspection is already allowed.
    const review = /** @type {HTMLElement} */ (bar.querySelector('[data-bulk="merge_review"]'));
    let allMatching = false;  // every device the filter matches, also on other pages
    /** @type {HTMLInputElement | null} */
    let lastClicked = null;

    const boxes = () => /** @type {HTMLInputElement[]} */ ([...body.querySelectorAll('input[data-select]')]);
    /** @param {HTMLInputElement} box */
    function pick(box) {
        selected.set(box.value, box.dataset.kind);
        if (box.dataset.allowed) allowed.add(box.value); else allowed.delete(box.value);
    }
    /** @param {HTMLInputElement} box */
    function drop(box) {
        selected.delete(box.value);
        allowed.delete(box.value);
    }
    const total = () => (allMatching ? shown : selected.size);
    /**
     * @param {number} n
     * @param {string} word
     */
    const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;

    function sync() {
        const list = boxes();
        list.forEach(box => { box.checked = allMatching || selected.has(box.value); });
        const ticked = list.filter(box => box.checked).length;
        pageBox.checked = list.length > 0 && ticked === list.length;
        pageBox.indeterminate = ticked > 0 && ticked < list.length;
        bar.hidden = total() === 0;
        const bluetooth = [...selected.values()].filter(kind => kind === 'bluetooth').length;
        review.hidden = allMatching ? shown < 2 : bluetooth < 2;
        count.textContent = allMatching ? `All ${plural(shown, 'matching device')} selected` : `${plural(selected.size, 'device')} selected`;
        // The whole page is ticked but the filter matches more: offer all of them.
        const more = !allMatching && pageBox.checked && shown > selected.size;
        selectAll.hidden = !more;
        if (more) selectAll.textContent = `Select all ${plural(shown, 'matching device')}`;
    }
    function leaveAllMatching() {
        if (!allMatching) return;
        allMatching = false;
        boxes().forEach(pick);
    }

    body.addEventListener('click', event => {
        const box = /** @type {HTMLInputElement | null} */ (/** @type {Element} */ (event.target).closest('input[data-select]'));
        if (!box) return;
        leaveAllMatching();
        const list = boxes();
        // Shift-click ticks or unticks the range from the previous box.
        const range = event.shiftKey && lastClicked && list.includes(lastClicked)
            ? list.slice(Math.min(list.indexOf(lastClicked), list.indexOf(box)), Math.max(list.indexOf(lastClicked), list.indexOf(box)) + 1)
            : [box];
        range.forEach(item => (box.checked ? pick(item) : drop(item)));
        lastClicked = box;
        message.textContent = '';
        sync();
    });
    pageBox.addEventListener('change', () => {
        leaveAllMatching();
        boxes().forEach(box => (pageBox.checked ? pick(box) : drop(box)));
        if (!pageBox.checked) allMatching = false;
        sync();
    });
    selectAll.addEventListener('click', () => {
        allMatching = true;
        sync();
    });
    /** @type {HTMLElement} */ (document.getElementById('bulk-clear')).addEventListener('click', () => {
        allMatching = false;
        selected.clear();
        message.textContent = '';
        sync();
    });
    // Refreshes and page changes replace the rows: tick them again.
    document.body.addEventListener('htmx:afterSwap', event => { if (/** @type {CustomEvent} */ (event).detail.target === body) sync(); });

    /** @type {Record<string, (n: number) => string>} */
    const confirms = {
        delete: n => `Delete ${plural(n, 'device')} with all their history?\n\nSightings, addresses, ping and Wi-Fi history, traffic, notifications and settings are removed. A device that is still around is added again as a new device at the next scan.`,
        ble_inspection: n => `Connect to the selected Bluetooth LE devices, one after the other, and read their name, model, firmware and battery?\n\nOnly continue if you own these devices or may inspect them; this is remembered for them. Each takes up to 30 seconds; the readings are not saved. Devices without a BLE advertisement are skipped (${plural(n, 'device')} selected).`,
        inspection_allow: n => `Remember that you own the selected Bluetooth devices or may inspect them (${plural(n, 'device')} selected)?\n\nInspecting them then starts without asking. Devices that are not Bluetooth are left as they are.`,
    };
    /** @type {Record<string, (n: number) => string>} */
    const done = {
        hide: n => `Hid ${plural(n, 'device')}. They come back when they appear again.`,
        unhide: n => `${plural(n, 'device')} shown again.`,
        delete: n => `Deleted ${plural(n, 'device')} with their history.`,
        inspection_allow: n => `Bluetooth inspection is allowed for ${plural(n, 'device')}.`,
        inspection_ask: n => `${plural(n, 'device')} will ask before Bluetooth inspection.`,
    };

    /**
     * @param {string} action
     * @param {HTMLElement} button
     */
    async function run(action, button) {
        const n = total();
        // Devices that are all allowed already are inspected without asking again.
        const askFirst = action === 'ble_inspection' ? allMatching || [...selected].some(([mac, kind]) => kind === 'bluetooth' && !allowed.has(mac)) : true;
        if (confirms[action] && askFirst && !window.confirm(confirms[action](n))) return;
        let ports = 'replace';
        if (['port_scan', 'full_port_scan', 'udp_scan', 'full_udp_scan'].includes(action)) {
            const choice = await window.NetSentryPortMode.ask(plural(n, 'selected device'), {
                warning: action === 'full_port_scan'
                    ? 'A full scan checks all 65,535 TCP ports of each device, one after the other. It takes about 1–5 minutes per device, sends a lot of connection attempts and may trigger security alerts.'
                    : action === 'full_udp_scan'
                        ? 'A full UDP scan probes all 65,535 UDP ports of each device, one after the other. It takes a few minutes per device, longer when a device limits its replies, and may trigger security alerts. Only ports that answer are listed.'
                        : undefined,
            });
            if (!choice) return;
            ports = choice;
        }
        const buttons = bar.querySelectorAll('[data-bulk]');
        buttons.forEach(item => { /** @type {HTMLButtonElement} */ (item).disabled = true; });
        message.textContent = 'Working…';
        try {
            const result = await NetSentryRequests.fetchJson(button.textContent.replace('…', '').trim(), '/api/v1/devices/bulk', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({
                    action,
                    macs: allMatching ? [] : [...selected.keys()],
                    filter: allMatching ? bar.dataset.filter : null,
                    confirmed: askFirst && (action === 'ble_inspection' || action === 'inspection_allow'),
                    ports,
                }),
            });
            if (action === 'merge_review') {
                const query = new URLSearchParams({compare: result.macs.join(',')});
                window.location.assign('/devices/' + encodeURIComponent(result.macs[0]) + '?' + query + '#lookalikes');
                return;
            }
            const skipped = result.skipped ? ` ${plural(result.skipped, 'device')} skipped.` : '';
            if (done[action]) {
                // The page message survives the reload that updates the table and its counts.
                try { sessionStorage.setItem('port-scan-result', done[action](result.count)); } catch (_) { /* shown nowhere */ }
                window.location.reload();
                return;
            }
            selected.clear();
            allMatching = false;
            sync();
            if (action === 'ble_inspection') {
                showInspection(result.job);
            } else {
                message.textContent = `${action === 'identify_services' ? 'Reading the services' : 'Port scan started'} for ${plural(result.count, 'device')}.${skipped} Progress is shown at the bottom of the page.`;
                bar.hidden = false;
            }
        } catch (error) {
            message.textContent = /** @type {Error} */ (error).message;
        } finally {
            buttons.forEach(item => { /** @type {HTMLButtonElement} */ (item).disabled = false; });
        }
    }
    bar.addEventListener('click', async event => {
        const button = /** @type {HTMLElement | null} */ (/** @type {Element} */ (event.target).closest('[data-bulk]'));
        if (button && total()) await run(/** @type {string} */ (button.dataset.bulk), button);
    });

    // Bluetooth results: polled while the job runs, kept only in this dialog.
    const dialog = /** @type {HTMLDialogElement} */ (document.getElementById('ble-results'));
    const dialogStatus = /** @type {HTMLElement} */ (document.getElementById('ble-results-status'));
    const rows = /** @type {HTMLTableSectionElement} */ (dialog.querySelector('tbody'));
    /** @type {number | null} */
    let polling = null;
    /**
     * @param {HTMLTableRowElement} row
     * @param {string | Node} content
     * @param {string} [className]
     */
    function cell(row, content, className) {
        const td = row.insertCell();
        if (className) td.className = className;
        td.append(content);
    }
    /**
     * @typedef {{mac_address: string, name: string, error?: string, readings: Record<string, string>, services: number}} InspectionResult
     * @typedef {{state: string, completed: number, total: number, results: InspectionResult[]}} InspectionJob
     */
    /** @param {InspectionJob} job */
    function render(job) {
        rows.replaceChildren();
        job.results.forEach(result => {
            const row = rows.insertRow();
            const link = document.createElement('a');
            link.href = '/devices/' + encodeURIComponent(result.mac_address);
            link.textContent = result.name;  // untrusted text from the device: textContent only
            cell(row, link);
            if (result.error) {
                cell(row, result.error, 'ble-error');
            } else {
                const readings = Object.entries(result.readings).map(([name, value]) => `${name}: ${value}`);
                cell(row, readings.length ? readings.join(' · ') : `${plural(result.services, 'service')}, no standard values readable`);
            }
        });
        const running = job.state === 'running';
        dialogStatus.textContent = running
            ? `Inspecting ${job.completed + 1} of ${job.total}… allow up to 30 seconds per device.`
            : `Done: ${job.completed} of ${job.total} inspected.`;
        return running;
    }
    async function poll() {
        try {
            const job = await NetSentryRequests.fetchJson('Read Bluetooth inspection progress', '/api/v1/ble-inspection');
            if (!render(job)) { clearInterval(/** @type {number} */ (polling)); polling = null; }
        } catch (error) {
            dialogStatus.textContent = /** @type {Error} */ (error).message;
        }
    }
    /** @param {InspectionJob} job */
    function showInspection(job) {
        render(job);
        if (!dialog.open) dialog.showModal();
        if (!polling) polling = setInterval(poll, 2000);
    }
    /** @type {HTMLElement} */ (document.getElementById('ble-results-close')).addEventListener('click', () => dialog.close());

    sync();
})();
