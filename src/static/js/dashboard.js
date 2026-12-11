/* Preserve the selected page and global sorting during manual/periodic refreshes. */
(() => {
    const body = document.getElementById('device-table-body');
    function updateAges() {
        const now = Date.now();
        document.querySelectorAll('time.compact-age').forEach(element => {
            const timestamp = Date.parse(element.dateTime);
            if (!Number.isFinite(timestamp)) return;
            const minutes = Math.max(0, (now - timestamp) / 60000);
            const units = [[525600, 'y'], [43200, 'M'], [1440, 'd'], [60, 'h']];
            const unit = units.find(([size]) => minutes >= size) || [1, 'm'];
            element.textContent = Math.floor(minutes / unit[0]) + unit[1];
        });
    }
    updateAges();
    setInterval(updateAges, 30000);
    function refresh() {
        // HTMX error events display request context; consume its rejected promise here.
        htmx.ajax('GET', body.dataset.refreshUrl, {target: body, swap: 'innerHTML'}).catch(() => {});
    }
    document.getElementById('device-refresh').addEventListener('click', refresh);
    document.body.addEventListener('htmx:afterSwap', event => {
        if (event.detail.target !== body || !event.detail.xhr) return;
        updateAges();
        const url = new URL(event.detail.xhr.responseURL);
        if (url.pathname === '/api/v1/devices-table') body.dataset.refreshUrl = url.pathname + url.search;
    });
    setInterval(refresh, 30000);
})();
