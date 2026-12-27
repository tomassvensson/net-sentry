(() => {
    'use strict';
    const refresh = document.getElementById('ops-refresh');
    const auto = document.getElementById('ops-auto');
    const error = document.getElementById('ops-error');
    const report = document.getElementById('operations-report');
    if (!(refresh instanceof HTMLButtonElement) || !(auto instanceof HTMLInputElement) || !report || !error) return;

    const update = async () => {
        if (refresh.disabled) return;
        refresh.disabled = true;
        refresh.textContent = 'Refreshing…';
        try {
            const response = await fetch('/operations?partial=1', {cache: 'no-store', signal: AbortSignal.timeout(12000)});
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const html = new DOMParser().parseFromString(await response.text(), 'text/html');
            const next = html.getElementById('operations-report');
            if (!next) throw new Error('Reload to check your sign-in.');
            report.replaceChildren(...next.childNodes);
            error.hidden = true;
        } catch (reason) {
            error.textContent = new Date().toLocaleTimeString() + ' · Could not refresh Operations. Showing the previous report. ' +
                (reason instanceof Error ? reason.message : '');
            error.hidden = false;
        } finally {
            refresh.disabled = false;
            refresh.textContent = 'Refresh';
        }
    };
    const tick = () => {
        if (auto.checked && !document.hidden) void update();
    };
    refresh.addEventListener('click', () => void update());
    auto.addEventListener('change', tick);
    document.addEventListener('visibilitychange', tick);
    window.setInterval(tick, 15000);
})();
