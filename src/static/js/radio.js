(() => {
    'use strict';
    const period = /** @type {HTMLSelectElement} */ (document.getElementById('minutes'));
    period.addEventListener('change', () => period.form?.requestSubmit());
    const charts = document.getElementById('capture-charts');
    if (charts) {
        const data = JSON.parse(charts.getAttribute('data-series') || '{}');
        /** @param {string} title @param {ChartFormat} format @param {ChartSeries[]} series */
        function plot(title, format, series) {
            if (!charts || !series.some(s => s.values.some(v => v !== null))) return;
            const host = document.createElement('div');
            host.className = 'chart';
            charts.append(host);
            window.NetSentryCharts.render(host, {title, format, times: data.times, start: data.start, end: data.end, series, zero: format === 'percent' || format === 'count'});
        }
        plot('Captured frames per capture', 'count', [{name: 'Frames', values: data.frames, color: 'chart-down'}]);
        plot('Observed retries', 'percent', [{name: 'Retries', values: data.retry, color: 'chart-up'}]);
        plot('Bad FCS flags', 'percent', [{name: 'Bad FCS', values: data.fcs, color: 'chart-background'}]);
        plot('Mean signal and noise', 'dbm', [
            {name: 'Signal', values: data.signal, color: 'chart-down'},
            {name: 'Noise', values: data.noise, color: 'chart-up'}
        ]);
        plot('Distinct frequencies reported', 'count', [{name: 'Frequencies', values: data.frequencies, color: 'chart-important'}]);
        plot('Mean signal-to-noise ratio', 'db', [{name: 'SNR', values: data.snr, color: 'chart-realtime'}]);
    }
    const form = /** @type {HTMLFormElement} */ (document.getElementById('radio-import'));
    const status = /** @type {HTMLElement} */ (document.getElementById('import-status'));
    const previous = sessionStorage.getItem('radio-import-result');
    if (previous) { status.textContent = previous; sessionStorage.removeItem('radio-import-result'); }
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = /** @type {HTMLButtonElement} */ (form.querySelector('button'));
        button.disabled = true;
        status.textContent = 'Importing…';
        try {
            const result = await NetSentryRequests.fetchJson('Import router radar log', '/api/v1/radio/events/import', {
                method: 'POST', body: new FormData(form)
            });
            sessionStorage.setItem('radio-import-result', 'Imported ' + result.imported + ' new radar reports.');
            window.location.reload();
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
            button.disabled = false;
        }
    });
})();
