/* Shared manual port-scan controls, including dynamically refreshed table rows. */
(() => {
    let active = false;
    let initiated = false;
    let progressError = null;
    const status = () => document.getElementById('port-scan-status');
    // Start an async task without awaiting it; unexpected failures are logged, never unhandled.
    const run = promise => promise.catch(error => console.error(error));
    let lastShown = null;  // polling repeats the text: a message that was closed stays closed
    function show(message) {
        if (message === lastShown) return;
        lastShown = message;
        if (!status()) return;
        status().textContent = message;
        status().closest('.page-message')?.classList.toggle('empty', !message);
    }
    document.getElementById('port-scan-status-close')?.addEventListener('click', () => {
        status().textContent = '';
        status().closest('.page-message').classList.add('empty');
    });
    function disableButtons(disabled) {
        document.querySelectorAll('[data-port-scan]').forEach(button => {
            button.disabled = disabled;
        });
    }
    async function poll() {
        try {
            const job = await NetSentryRequests.fetchJson('Read port-scan progress', '/api/v1/port-scan');
            if (progressError && !initiated && job.state !== 'running') show('');
            progressError = null;
            const wasActive = active;
            active = job.state === 'running';
            disableButtons(active);
            if (active) {
                initiated = true;
                if (job.full) {
                    const which = job.total > 1 ? ', device ' + Math.min(job.completed + 1, job.total) + ' of ' + job.total : '';
                    show('Full port scan' + which + ': ' + job.ports_done.toLocaleString() + ' / ' + job.ports_total.toLocaleString()
                        + ' TCP ports checked, ' + job.open_found + ' open so far.');
                } else {
                    show('Scanning TCP ports: ' + job.completed + '/' + job.total + ' devices processed.');
                }
            } else if (initiated || wasActive) {
                const waiting = job.deferred || 0;
                const scanned = Math.max(0, job.completed - job.failed - waiting);
                let result = scanned + ' of ' + job.total + ' devices scanned.';
                if (job.failed) result += ' ' + job.failed + ' failed.';
                if (waiting) result += ' ' + waiting + ' waiting for device. The collector will retry automatically.';
                if (job.full && job.total > 1) {
                    result = 'Full port scan finished: ' + scanned + ' of ' + job.total + ' devices scanned, ' + job.open_found + ' open ports found.';
                    if (job.failed) result += ' ' + job.failed + ' failed.';
                    if (waiting) result += ' ' + waiting + ' did not respond.';
                } else if (job.full) {
                    result = job.deferred ? 'Full port scan not run: the device did not respond.'
                        : job.failed ? 'Full port scan failed.'
                        : 'Full port scan finished: all ' + job.ports_total.toLocaleString() + ' TCP ports checked, ' + job.open_found + ' open.';
                }
                sessionStorage.setItem('port-scan-result', result);
                initiated = false;
                window.location.reload();
            }
        } catch (error) {
            progressError = progressError || error;
            show(progressError.message);
        }
    }
    document.addEventListener('click', async event => {
        const button = event.target.closest('[data-port-scan]');
        if (!button || active) return;
        const full = button.dataset.full === '1';
        if (full && !window.confirm('Scan all 65,535 TCP ports of this device?\n\nThis usually takes 1–5 minutes, sends a lot of connection attempts and may trigger security alerts on the device or network.')) return;
        active = true;
        disableButtons(true);
        lastShown = null;  // a new attempt shows even the same text again
        show(full ? 'Starting full port scan…' : 'Starting TCP port scan…');
        try {
            const mac = button.dataset.portScan;
            const url = '/api/v1/port-scan' + (mac ? '?mac_address=' + encodeURIComponent(mac) : '') + (full ? '&full=true' : '');
            await NetSentryRequests.fetchJson(full ? 'Start full port scan' : mac ? 'Start device port scan' : 'Start all-device port scan', url, {method: 'POST'});
            initiated = true;
            await poll();
        } catch (error) {
            active = false;
            disableButtons(false);
            show(error.message);
        }
    });
    document.addEventListener('htmx:afterSwap', () => disableButtons(active));
    const previousResult = sessionStorage.getItem('port-scan-result');
    if (previousResult) {
        show(previousResult);
        sessionStorage.removeItem('port-scan-result');
    }
    run(poll());
    setInterval(() => run(poll()), 2000);
})();
