/* Shared manual port-scan controls, including dynamically refreshed table rows. */
(() => {
    let active = false;
    let initiated = false;
    let progressError = null;
    const status = () => document.getElementById('port-scan-status');
    function show(message) {
        if (status() && status().textContent !== message) status().textContent = message;
    }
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
                show('Scanning TCP ports: ' + job.completed + '/' + job.total + ' devices finished.');
            } else if (initiated || wasActive) {
                sessionStorage.setItem('port-scan-result', 'Scan attempt finished: ' + job.completed + '/' + job.total + ' devices; ' + job.failed + ' failed; ' + (job.deferred || 0) + ' waiting for device.');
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
        active = true;
        disableButtons(true);
        show('Starting TCP port scan…');
        try {
            const mac = button.dataset.portScan;
            const url = '/api/v1/port-scan' + (mac ? '?mac_address=' + encodeURIComponent(mac) : '');
            await NetSentryRequests.fetchJson(mac ? 'Start device port scan' : 'Start all-device port scan', url, {method: 'POST'});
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
    poll();
    setInterval(poll, 2000);
})();
