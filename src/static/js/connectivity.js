(() => {
    'use strict';
    const result = document.getElementById('connectivity-result');
    const error = document.getElementById('connectivity-error');
    if (!result?.querySelector('[data-active]') || !error) return;
    const url = '/internet/connectivity';
    let busy = false;
    const refresh = async () => {
        if (document.hidden || busy) return;
        busy = true;
        try {
            const response = await fetch(url, {cache: 'no-store', signal: AbortSignal.timeout(9000)});
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const next = new DOMParser().parseFromString(await response.text(), 'text/html');
            const panel = next.querySelector('[data-connectivity-panel]');
            if (!panel) throw new Error('Reload the dashboard to check your session');
            const history = result.querySelector('details');
            const scroll = result.querySelector('.history-scroll');
            const updated = panel.querySelector('details');
            if (updated && history) {
                history.replaceChildren(...Array.from(updated.childNodes));
                updated.replaceWith(history);
            }
            result.replaceChildren(panel);
            result.querySelector('.history-scroll')?.scrollTo(scroll?.scrollLeft || 0, scroll?.scrollTop || 0);
            error.hidden = true;
        } catch (reason) {
            error.textContent = window.NetSentryRequests.message('Update connectivity', url, 'GET', String(reason));
            error.hidden = false;
        } finally {
            busy = false;
        }
    };
    setInterval(refresh, 10000);
    document.addEventListener('visibilitychange', refresh);
})();
