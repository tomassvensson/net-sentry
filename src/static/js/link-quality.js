(() => {
    'use strict';
/** @typedef {{checks:number,failed:number,attempts:number,replies:number,loss:number|null,failure:number|null,minimum:number|null,average:number|null,p95:number|null,maximum:number|null,jitter:number|null}} InternetQualityValues */
/** @typedef {{name:string,description:string,mac:string,speed:number,address:string,gateways?:string[]}} LocalLink */
/** @typedef {{times:string[],step:number,legacy:boolean,hourly:boolean,diagnosis:string|null,series:Record<string,{total:InternetQualityValues,points:InternetQualityValues[]}>,adapters:LocalLink[]}} LinkReport */
    const root = document.getElementById('link-quality');
    if (!root) return;
    /** @param {string} id */
    const el = id => /** @type {HTMLElement} */ (document.getElementById('quality-' + id));
    const range = /** @type {HTMLSelectElement} */ (el('range'));
    const target = /** @type {HTMLSelectElement} */ (el('target'));
    const start = /** @type {HTMLInputElement} */ (el('start'));
    const end = /** @type {HTMLInputElement} */ (el('end'));
    const button = /** @type {HTMLButtonElement} */ (root.querySelector('button'));
    const colors = ['chart-down', 'chart-up', 'chart-realtime', 'chart-important'];
    /** @type {LinkReport | undefined} */
    let data;
    let version = 0;
    /** @param {number|null} n @param {string} [unit] */
    const show = (n, unit = ' ms') => n === null ? '—' : n.toLocaleString(undefined, {maximumFractionDigits:4}) + unit;
    /** @param {string} id @param {string[][]} rows */
    function table(id, rows) {
        el(id).replaceChildren(...rows.map(values => {
            const row = document.createElement('tr');
            for (const value of values) row.insertCell().textContent = value;
            return row;
        }));
    }
    /** @param {LinkReport} report */
    function bounds(report) {
        return report.times.length === 1 ? {end:new Date(Date.parse(report.times[0])+report.step*1000).toISOString()} : {};
    }
    /** @param {LinkReport} report */
    function latency(report) {
        const points = report.series[target.value]?.points || [];
        /** @type {[keyof InternetQualityValues,string][]} */
        const keys = [['minimum','Min'],['average','Mean'],['p95','P95'],['maximum','Max']];
        window.NetSentryCharts.render(el('latency'), {title:'Round-trip time',format:'ms',times:report.times,...bounds(report),
            empty:'No ping replies in this period.',
            series:keys.map(([key,name],i) => ({name,color:colors[i],values:points.map(p => p[key])}))});
    }
    /** @param {LinkReport} report */
    function draw(report) {
        const names = Object.keys(report.series);
        const selected = target.value;
        target.replaceChildren(...names.map(name => new Option(name,name)));
        if (names.includes(selected)) target.value = selected;
        else if (names.includes('Cloudflare')) target.value = 'Cloudflare';
        target.disabled = !names.length;
        el('state').textContent = names.length ? (report.diagnosis || 'No recent diagnosis for this period.') : 'No measurements in this period.';
        table('summary',names.map(name => {
            const v = report.series[name].total;
            return [name,v.checks ? v.failed+' / '+v.checks : '—',show(v.failure,' %'),
                v.attempts ? (v.attempts-v.replies)+' / '+v.attempts : '—',show(v.loss,' %'),
                show(v.minimum),show(v.average),show(v.p95),show(v.maximum),show(v.jitter)];
        }));
        table('links',report.adapters.map(a => [a.name,a.address,a.mac,a.speed>0 ? a.speed+' Mbit/s' : '—',a.gateways?.join(', ') || '—',a.description || '—']));
        if (!report.adapters.length) table('links',[['No adapter details available']]);
        el('resolution').textContent = 'Each point covers '+report.step/60+' min. ' +
            (report.legacy ? 'Older TCP counts are estimated from recorded periods. Ping history starts with the upgrade. ' : '') +
            (report.hourly ? 'After seven days only whole UTC hours are included.' : '');
        /** @type {[keyof InternetQualityValues,string][]} */
        const metrics = [['failure','TCP connection failures'],['loss','ICMP ping loss'],['jitter','Ping jitter']];
        for (const [key,title] of metrics) {
            window.NetSentryCharts.render(el(key),{title,format:key === 'jitter' ? 'ms' : 'percent',times:report.times,...bounds(report),
                series:names.map((name,i) => ({name,color:colors[i],values:report.series[name].points.map(p => p[key])}))});
        }
        latency(report);
    }
    async function refresh() {
        const request = ++version;
        let url = '/api/v1/internet/quality?';
        if (range.value === 'custom') {
            const a = new Date(start.value), b = new Date(end.value);
            if (!(b > a) || b.getTime()-a.getTime()>90*86400000) {
                el('state').textContent = 'Choose a start before the end, up to 90 days apart.';
                return;
            }
            url += new URLSearchParams({start:a.toISOString(),end:b.toISOString()});
        } else url += 'hours=' + range.value;
        button.disabled = true;
        button.textContent = 'Loading…';
        try {
            const response = await fetch(url,{cache:'no-store',signal:AbortSignal.timeout(20000)});
            if (!response.ok) throw new Error('HTTP '+response.status);
            const result = await response.json();
            if (request === version) {
                draw(result);
                data = result;
            }
        } catch (error) {
            if (request === version) el('state').textContent = new Date().toLocaleTimeString()+' · Internet quality could not refresh. '+String(error);
        } finally {
            if (request === version) {
                button.disabled = false;
                button.textContent = range.value === 'custom' ? 'Apply' : 'Refresh';
            }
        }
    }
    range.addEventListener('change',() => {
        const custom = range.value === 'custom';
        el('custom').hidden = !custom;
        start.disabled = end.disabled = !custom;
        if (!custom) { void refresh(); return; }
        version++;
        button.disabled = false;
        button.textContent = 'Apply';
        if (!start.value) {
            const now = new Date();
            const local = now.getTime() - now.getTimezoneOffset()*60000;
            start.value = new Date(local-86400000).toISOString().slice(0,16);
            end.value = new Date(local).toISOString().slice(0,16);
        }
    });
    target.addEventListener('change',() => { if (data) latency(data); });
    el('filter').addEventListener('submit',event => {event.preventDefault(); void refresh();});
    void refresh();
    setInterval(() => {
        if (!document.hidden && !button.disabled && range.value !== 'custom' && !document.getElementById('link-quality')?.contains(document.activeElement)) void refresh();
    },60000);
})();
