(() => {
    'use strict';
    const auto = /** @type {HTMLInputElement} */ (document.getElementById('probe-auto'));
    const status = /** @type {HTMLElement} */ (document.getElementById('probe-refresh-status'));
    let pending = false;
    const networks = /** @type {HTMLDetailsElement} */ (document.getElementById('network-filter'));
    const capabilities = /** @type {HTMLDetailsElement} */ (document.getElementById('capability-filter'));
    let editing = false;
    let capabilitiesEdited = false;
    capabilities.addEventListener('change', () => { capabilitiesEdited = true; });
    function drawActivity() {
        const host = document.getElementById('probe-activity');
        if (!host) return;
        const data = JSON.parse(host.dataset.series || '{}');
        window.NetSentryCharts.render(host, {
            title: 'Requests and responses per interval', format: 'count', zero: true, times: data.times,
            series: [
                {name: 'Requests', values: data.requests, color: 'chart-realtime'},
                {name: 'Responses', values: data.responses, color: 'chart-up'},
            ],
        });
    }
    drawActivity();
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
        // Keep the chart's element, so that its opened table stays open across the refresh.
        const chart = /** @type {HTMLElement | null} */ (old.querySelector('#probe-activity'));
        const next_chart = /** @type {HTMLElement | null} */ (fresh.querySelector('#probe-activity'));
        if (chart && next_chart) {
            chart.dataset.series = next_chart.dataset.series;
            next_chart.replaceWith(chart);
        }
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
            if (!capabilitiesEdited && !capabilities.open) update(next, '#capability-filter');
            for (const selector of ['#probe-health', '#probe-charts', '#probes > summary', '#probe-results']) {
                update(next, selector);
            }
            drawActivity();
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
