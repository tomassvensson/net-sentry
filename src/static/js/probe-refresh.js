(() => {
    'use strict';
    const auto = /** @type {HTMLInputElement} */ (document.getElementById('probe-auto'));
    const status = /** @type {HTMLElement} */ (document.getElementById('probe-refresh-status'));
    let pending = false;
    const networks = /** @type {HTMLDetailsElement} */ (document.getElementById('network-filter'));
    let editing = false;
    networks.addEventListener('change', () => { editing = true; });
    networks.addEventListener('click', event => {
        if (!(event.target instanceof HTMLButtonElement)) return;
        const mode = event.target.dataset.netMode;
        if (!mode) return;
        editing = true;
        for (const input of networks.querySelectorAll('input')) {
            if (input.type === 'hidden') input.value = mode;
            else if (input.value === mode) input.checked = true;
        }
    });
    /** @param {Document} next @param {string} selector */
    function update(next, selector) {
        const old = document.querySelector(selector);
        const fresh = next.querySelector(selector);
        if (!old || !fresh || old.contains(document.activeElement)) return;
        const scroll = Array.from(old.querySelectorAll('.scroll,section'), node => [node.scrollTop, node.scrollLeft]);
        old.querySelectorAll('details[id]').forEach(node => {
            fresh.querySelector('#' + CSS.escape(node.id))?.toggleAttribute('open', node.hasAttribute('open'));
        });
        old.replaceChildren(...Array.from(fresh.childNodes));
        old.querySelectorAll('.scroll,section').forEach((node, i) => {
            if (scroll[i]) node.scrollTo(scroll[i][1], scroll[i][0]);
        });
    }
    async function refresh() {
        if (pending || document.hidden || !auto.checked || !document.querySelector('#probes[open]')) return;
        pending = true;
        try {
            const response = await fetch(window.location.href, {cache: 'no-store', signal: AbortSignal.timeout(12000)});
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const next = new DOMParser().parseFromString(await response.text(), 'text/html');
            if (!next.querySelector('#probe-health')) throw new Error('Reload the dashboard to check your session');
            if (!auto.checked) return;
            if (!editing && !networks.open) update(next, '#network-filter');
            for (const selector of ['#probe-health', '#probe-charts', '#probes > summary', '#probe-results']) {
                update(next, selector);
            }
            status.textContent = 'Updated ' + new Date().toLocaleTimeString();
        } catch (error) {
            status.textContent = window.NetSentryRequests.message('Refresh probes', '/nearby', 'GET', String(error));
        } finally {
            pending = false;
        }
    }
    setInterval(refresh, 15000);
    document.addEventListener('visibilitychange', refresh);
    auto.addEventListener('change', refresh);
})();
