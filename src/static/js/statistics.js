/* The statistics page: presence, connection quality, Wi-Fi roaming, traffic and the scanner, across all devices. */
(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    const page = /** @type {HTMLElement | null} */ (document.querySelector('[data-statistics]'));
    if (!page) return;
    const root = page;  // not null from here on, also inside the functions below
    const range = /** @type {HTMLSelectElement} */ (root.querySelector('[data-range]'));
    const status = /** @type {HTMLElement} */ (root.querySelector('[data-status]'));
    const heatKind = /** @type {HTMLSelectElement} */ (root.querySelector('[data-heat-kind]'));
    const signalDevice = /** @type {HTMLSelectElement} */ (root.querySelector('[data-signal-device]'));
    const smoothing = /** @type {HTMLSelectElement} */ (root.querySelector('[data-smoothing]'));
    const perDb = /** @type {HTMLSelectElement} */ (root.querySelector('[data-per-db]'));
    // A bar width only exists without smoothing; on curves it would merely rescale the axis, so they keep 5 dB.
    const densityQuery = () => {
        perDb.disabled = smoothing.value !== '0';
        return `&smoothing=${smoothing.value}&per_db=${perDb.disabled ? 5 : perDb.value}`;
    };
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    const HOURS = Array.from({length: 24}, (_, hour) => String(hour).padStart(2, '0'));
    /** @type {Record<string, string>} */
    const KIND_COLORS = {lan: 'chart-realtime', wifi: 'chart-down', ap: 'chart-important', bluetooth: 'chart-default'};
    const PALETTE = ['chart-down', 'chart-up', 'chart-realtime', 'chart-important', 'chart-default', 'chart-background'];
    const charts = () => window.NetSentryCharts;
    /**
     * @param {string} part
     * @param {string} [extra]
     */
    const get = (part, extra = '') => window.NetSentryRequests.fetchJson('Load statistics',
        `/api/v1/statistics/${part}?hours=${range.value}&tz=${encodeURIComponent(tz)}${extra}`);
    const host = /** @param {string} name */ name => /** @type {HTMLElement} */ (root.querySelector(`[data-chart="${name}"]`));
    /**
     * Shapes of the /api/v1/statistics/* responses (see src/history/insights.py).
     * @typedef {{name: string, mac_address: string}} DeviceRef
     * @typedef {{times: string[], offline: boolean[], kinds: Record<string, string>, series: Record<string, number[]>,
     *   bluetooth_days: {days: string[], devices: number[]}, heatmap: {days: number, values: Record<string, number[][]>}}} PresenceStats
     * @typedef {{signals: number[], smoothing_db: number, per_db: number,
     *   series: {kind: string, name: string, devices: number, values: number[]}[]}} DensityStats
     * @typedef {{devices: DeviceRef[], points: {signal: number, rtt: number | null, loss: number | null, count: number, name: string}[],
     *   speeds: {signal: number, speed_kbit: number, count: number, name: string}[]}} SignalStats
     * @typedef {{measured: number, min_attempts: number,
     *   loss: (DeviceRef & {loss_percent: number, attempts: number, rtt_ms: number | null})[],
     *   slow: (DeviceRef & {rtt_ms: number | null, rtt_max_ms: number | null, loss_percent: number | null})[]}} ConnectionStats
     * @typedef {{times: string[], start: string, end: string, nodes: string[], bands: string[],
     *   per_node: Record<string, number[]>, per_band: Record<string, number[]>,
     *   devices: (DeviceRef & {switches: number, spans: [string, string, string, string][]})[]}} RoamingStats
     * @typedef {{times: string[], offline: boolean[], busy: Record<string, (number | null)[]>,
     *   nearby: {bands: string[], channels: number[], counts: Record<string, number>, mine: string[], total: number,
     *     widths: Record<string, number>, generations: Record<string, number>}}} RadioStats
     * @typedef {{hourly: {times: string[], devices: {name: string, bytes: number[]}[], other: number[]},
     *   heatmap: {days: number, values: number[][]}}} TrafficStats
     * @typedef {{times: string[], offline: boolean[], coverage_percent: number | null, scans: number, failed_cycles: number,
     *   duration: {mean: (number | null)[], max: (number | null)[]},
     *   found: {network: number[], wifi: number[], bluetooth: number[]}, failures: Record<string, number[]>,
     *   failed_scanners: {scanner: string, count: number, last: string, reason: string}[]}} ScannerStats
     */
    /** @type {PresenceStats | null} */
    let presenceData = null;

    /** @param {DeviceRef} device */
    function link(device) {
        const anchor = el('a', null, device.name);  // names come from devices: text only
        anchor.href = '/devices/' + encodeURIComponent(device.mac_address);
        return anchor;
    }
    /**
     * @param {string} name
     * @param {(string | Node)[][]} rows
     * @param {string} empty
     */
    function fillTable(name, rows, empty) {
        const body = /** @type {HTMLTableSectionElement} */ (root.querySelector(`[data-table="${name}"] tbody`));
        body.replaceChildren();
        (rows.length ? rows : [[empty]]).forEach(cells => {
            const row = body.insertRow();
            cells.forEach(value => {
                const cell = row.insertCell();
                cell.append(value);
                if (!rows.length) cell.colSpan = /** @type {HTMLTableSectionElement} */ (/** @type {HTMLTableElement} */ (body.parentElement).tHead).rows[0].cells.length;
            });
        });
    }
    /**
     * @param {string} name
     * @param {string} value
     * @param {string} [detail]
     */
    function tile(name, value, detail = '') {
        const box = /** @type {HTMLElement} */ (root.querySelector(`[data-tile="${name}"]`));
        /** @type {HTMLElement} */ (box.querySelector('b')).textContent = value;
        /** @type {HTMLElement} */ (box.querySelector('small')).textContent = detail;
    }
    /* Sum hourly values into buckets the chart can show: hours, 6 hours, days or 3 days. */
    /**
     * @param {string[]} times
     * @param {number[][]} series
     * @param {number} hours
     */
    function sumHours(times, series, hours) {
        const size = hours <= 24 ? 1 : hours <= 168 ? 6 : hours <= 720 ? 24 : 72;
        /** @type {{times: string[], series: number[][]}} */
        const out = {times: [], series: series.map(() => [])};
        times.forEach((time, index) => {
            if (index % size === 0) {
                out.times.push(time);
                out.series.forEach(values => values.push(0));
            }
            series.forEach((values, which) => { out.series[which][out.series[which].length - 1] += values[index] || 0; });
        });
        return out;
    }

    /** @param {PresenceStats} data */
    function showPresence(data) {
        presenceData = data;
        const {render} = charts();
        const series = Object.entries(data.kinds).map(([key, name]) => ({name, values: data.series[key], color: KIND_COLORS[key]}));
        render(host('seen'), {title: 'Devices seen', format: 'count', zero: true, times: data.times, shade: data.offline, series});
        render(host('bluetooth'), {
            title: 'Bluetooth devices nearby', format: 'count', zero: true, times: data.times, shade: data.offline,
            series: [{name: 'Bluetooth', values: data.series.bluetooth, color: 'chart-default'}],
        });
        render(host('bluetooth-days'), {
            title: 'Different Bluetooth devices per day', kind: 'bar', format: 'count',
            times: data.bluetooth_days.days.map(day => day + 'T00:00:00'),
            series: [{name: 'Devices', values: data.bluetooth_days.devices, color: 'chart-default'}],
        });
        showPresenceHeat();
    }
    function showPresenceHeat() {
        if (!presenceData) return;
        const kind = heatKind.value;
        charts().heatmap(host('presence-heat'), {
            title: 'When devices are around: average devices seen per hour',
            note: `Last ${presenceData.heatmap.days} days, in your time zone. Hours when the collector was not running are left out.`,
            rows: DAYS, columns: HOURS, values: presenceData.heatmap.values[kind], format: 'count', unit: 'devices on average',
            color: KIND_COLORS[kind] || 'chart-down',
        });
    }

    /** @param {DensityStats} data */
    function showDensity(data) {
        charts().curves(host('signal-density'), {
            title: 'How many devices at which signal strength',
            note: `Devices per ${data.per_db} dB. Each device counts once, at its average signal`
                + (data.smoothing_db ? `, spread over about ±${data.smoothing_db} dB so that close values add up.` : '. No smoothing.'),
            step: !data.smoothing_db,
            x: data.signals, xFormat: 'dbm', xLabel: 'Signal', yLabel: `devices per ${data.per_db} dB`,
            series: data.series.map(series => ({
                name: `${series.name} (${series.devices})`, values: series.values, color: KIND_COLORS[series.kind] || 'chart-up',
            })),
            empty: 'No device with a signal reading in this period.',
        });
    }

    /**
     * @param {SignalStats} data
     * @param {string} mac
     */
    function showSignal(data, mac) {
        const {scatter} = charts();
        const current = signalDevice.value;
        signalDevice.replaceChildren(new Option('All Wi-Fi devices', ''), ...data.devices.map(device => new Option(device.name, device.mac_address)));
        signalDevice.value = data.devices.some(device => device.mac_address === current) ? current : '';
        const all = !mac;
        const points = /** @param {'rtt' | 'loss'} key */ key => data.points.map(point => ({x: point.signal, y: point[key], size: point.count, label: point.name}));
        const empty = 'No Wi-Fi device has both router signal readings and pings in this period.';
        const sizeLabel = all ? '5-minute readings' : 'readings';
        scatter(host('signal-rtt'), {
            title: 'Wi-Fi signal and ping time', x: {label: 'signal', format: 'dbm'}, y: {label: 'average ping', format: 'ms', zero: true},
            points: points('rtt'), sizeLabel, empty,
        });
        scatter(host('signal-loss'), {
            title: 'Wi-Fi signal and packet loss', x: {label: 'signal', format: 'dbm'}, y: {label: 'lost', format: 'percent', zero: true},
            points: points('loss'), sizeLabel, empty, color: 'chart-up',
        });
        scatter(host('signal-speed'), {
            title: 'Wi-Fi signal and connection speed', x: {label: 'signal', format: 'dbm'}, y: {label: 'link rate', format: 'kbit', zero: true},
            points: data.speeds.map(point => ({x: point.signal, y: point.speed_kbit, size: point.count, label: point.name})),
            sizeLabel: 'readings', color: 'chart-realtime',
            empty: 'The router reported no Wi-Fi signal and link rate in this period.',
        });
        /** @type {HTMLElement} */ (root.querySelector('[data-signal-note]')).textContent = (all
            ? 'One dot per device and 2 dB of signal; bigger dots stand for more readings. '
            : 'Ping charts: one dot per 5 minutes. Speed chart: one dot per signal value and 10 Mbit/s. ')
            + 'Signal as the router reports it. Connection speed is the Wi-Fi link rate towards the device, not a speed test. '
            + 'The ping charts count at most the last 7 days: older ping history is kept per hour.';
    }

    /** @param {ConnectionStats} data */
    function showConnections(data) {
        const {formats} = charts();
        const ms = /** @param {number | null} value */ value => (value === null ? '–' : formats.ms(value));
        fillTable('loss', data.loss.map(d => [link(d), formats.percent(d.loss_percent), d.attempts.toLocaleString(), ms(d.rtt_ms)]),
            'No device lost pings in this period.');
        fillTable('slow', data.slow.map(d => [link(d), ms(d.rtt_ms), ms(d.rtt_max_ms), d.loss_percent === null ? '–' : formats.percent(d.loss_percent)]),
            'No ping replies in this period.');
        /** @type {HTMLElement} */ (root.querySelector('[data-connections-note]')).textContent =
            `${data.measured} devices had at least ${data.min_attempts} pings in this period. Up to 20 are listed in each table.`;
    }

    /** @param {RoamingStats} data */
    function showRoaming(data) {
        const {render, periods} = charts();
        /** @type {Record<string, string>} */
        const nodeColor = Object.fromEntries(data.nodes.map((node, index) => [node, PALETTE[index % PALETTE.length]]));
        /** @type {Record<string, string>} */
        const bandColor = Object.fromEntries(data.bands.map((band, index) => [band, PALETTE[(index + 2) % PALETTE.length]]));
        render(host('per-node'), {
            title: 'Wi-Fi clients per access point', kind: 'stack', format: 'count', times: data.times,
            series: data.nodes.map(node => ({name: node, values: data.per_node[node], color: nodeColor[node]})),
            empty: 'The router reported no Wi-Fi clients in this period.',
        });
        render(host('per-band'), {
            title: 'Wi-Fi clients per band', kind: 'stack', format: 'count', times: data.times,
            series: data.bands.map(band => ({name: band, values: data.per_band[band], color: bandColor[band]})),
            empty: 'The router reported no Wi-Fi clients in this period.',
        });
        periods(host('roaming'), {
            title: 'Which access point each device used', start: data.start, end: data.end,
            legend: data.nodes.map(node => ({name: node, color: nodeColor[node]})),
            columns: ['Device', 'Access point and band', 'From', 'To'],
            rows: data.devices.map(device => ({
                label: device.name, hint: `${device.name} (${device.switches} switches)`, kind: '', color: 'chart-down',
                spans: device.spans.map(([since, until, node, band]) => [since, until, `${node}, ${band}`, nodeColor[node]]),
            })),
            empty: 'The router reported no Wi-Fi clients in this period.',
        });
    }

    /** @param {RadioStats} data */
    function showRadios(data) {
        const {render, heatmap, formats} = charts();
        const near = data.nearby;
        const BAND_COLOR = {'2.4': 'chart-important', '5': 'chart-down', '6': 'chart-default'};
        tile('nearby', near.total.toLocaleString(), near.total ? 'heard by the scanner in the last hour' : 'none heard recently');
        const modern = Object.entries(near.generations).filter(([name]) => /Wi-Fi (6|7|8)/.test(name)).reduce((sum, [, count]) => sum + count, 0);
        tile('modern', near.total ? formats.percent(Math.round(100 * modern / near.total)) : '–', 'of the networks nearby');
        const crowded = Object.entries(near.counts).sort((a, b) => b[1] - a[1])[0];
        const mine = near.mine.map(key => key.replace(':', ' GHz, channel ')).join('; ');
        tile('crowded', crowded ? `Channel ${crowded[0].split(':')[1]}` : '–',
            [crowded && `${crowded[0].split(':')[0]} GHz, ${crowded[1]} networks`, mine && 'your router: ' + mine].filter(Boolean).join('; '));
        render(host('busy'), {
            title: 'Channel utilization of your router’s radios', format: 'percent', zero: true, times: data.times, shade: data.offline,
            series: Object.entries(data.busy).map(([band, values]) => ({name: band + ' GHz', values, color: BAND_COLOR[/** @type {'2.4' | '5' | '6'} */ (band)] || 'chart-up'})),
            empty: 'The router reported no radio load in this period.',
        });
        const generations = Object.keys(near.generations);
        heatmap(host('generations'), {
            title: 'Networks nearby by Wi-Fi generation', rows: ['Networks'], columns: generations,
            values: [generations.map(name => near.generations[name])], format: 'count', unit: 'networks', color: 'chart-realtime',
            empty: 'No scan with this information in the last hour.',
        });
        heatmap(host('channels'), {
            title: 'Networks nearby per channel', rows: near.bands.map(band => band + ' GHz'), columns: near.channels.map(String),
            values: near.bands.map(band => near.channels.map(channel => near.counts[`${band}:${channel}`] || null)),
            format: 'count', unit: 'networks', color: 'chart-important', empty: 'No scan with this information in the last hour.',
        });
    }

    /**
     * @param {TrafficStats} data
     * @param {number} hours
     */
    function showTraffic(data, hours) {
        const {render, heatmap} = charts();
        const hourly = data.hourly;
        const summed = sumHours(hourly.times, [...hourly.devices.map(device => device.bytes), hourly.other], hours);
        const series = hourly.devices.map((device, index) => ({name: device.name, values: summed.series[index], color: PALETTE[index]}));
        series.push({name: 'All other devices', values: summed.series[summed.series.length - 1], color: 'chart-background'});
        render(host('talkers'), {
            title: 'Internet traffic of the busiest devices', kind: 'stack', format: 'bytes', times: summed.times, series,
            empty: 'No traffic recorded in this period: traffic per device needs a FRITZ!Box or ASUS router.',
        });
        heatmap(host('traffic-heat'), {
            title: 'When the internet is busy: average traffic per hour',
            note: `Last ${data.heatmap.days} days, in your time zone, download and upload together.`,
            rows: DAYS, columns: HOURS, values: data.heatmap.values, format: 'bytes', unit: 'per hour on average', color: 'chart-up',
            empty: 'No traffic recorded yet: traffic needs a FRITZ!Box or ASUS router.',
        });
    }

    /** @param {ScannerStats} data */
    function showScanner(data) {
        const {render, formats, when} = charts();
        const durations = data.duration.mean.filter(value => value !== null).sort((a, b) => a - b);
        tile('coverage', data.coverage_percent === null ? '–' : formats.percent(data.coverage_percent), 'of this period');
        tile('scans', data.scans.toLocaleString(), 'scan cycles recorded');
        tile('duration', durations.length ? formats.seconds(durations[Math.floor(durations.length / 2)]) : '–', 'median of the intervals');
        const failed = data.failed_scanners.reduce((sum, item) => sum + item.count, 0);
        /** @param {number} count */
        const share = count => data.scans ? (count / data.scans).toLocaleString(undefined, {style: 'percent', maximumFractionDigits: 2}) : '–';
        tile('failed', failed.toLocaleString(), data.scans ? share(data.failed_cycles) + ' of cycles affected' : 'No cycles');
        render(host('duration'), {
            title: 'Scan duration', format: 'seconds', zero: true, times: data.times, shade: data.offline,
            series: [
                {name: 'Average', values: data.duration.mean, color: 'chart-down'},
                {name: 'Longest', values: data.duration.max, color: 'chart-down-alt'},
            ],
            empty: 'No scan cycles recorded in this period.',
        });
        render(host('found'), {
            title: 'Found per scan', format: 'count', zero: true, times: data.times, shade: data.offline,
            series: [
                {name: 'Network', values: data.found.network, color: 'chart-realtime'},
                {name: 'Wi-Fi networks', values: data.found.wifi, color: 'chart-important'},
                {name: 'Bluetooth', values: data.found.bluetooth, color: 'chart-default'},
            ],
            empty: 'No scan cycles recorded in this period.',
        });
        // Counts of an interval are bars, and few enough of them to see: at most about 50.
        const names = Object.keys(data.failures);
        const every = Math.ceil(data.times.length / 50);
        const times = data.times.filter((_, index) => index % every === 0);
        const per = times.length > 1 ? charts().duration((Date.parse(times[1]) - Date.parse(times[0])) / 1000) : 'interval';
        render(host('failures'), {
            title: `Failed scans per ${per}`, kind: 'bar', format: 'count', times,
            series: names.map((name, index) => ({
                name, color: PALETTE[index % PALETTE.length],
                values: times.map((_, slot) => data.failures[name].slice(slot * every, slot * every + every).reduce((a, b) => a + b, 0) || null),
            })),
            empty: 'No scanner failed in this period.',
        });
        fillTable('failed', data.failed_scanners.map(item => [item.scanner, item.count.toLocaleString(), share(item.count), when(item.last), item.reason]),
            'No scanner failed in this period.');
    }

    let request = 0;
    async function load() {
        const mine = ++request;
        const hours = Number(range.value);
        root.classList.add('loading');
        root.setAttribute('aria-busy', 'true');
        try {
            const mac = signalDevice.value;
            const [presence, density, signal, connections, roaming, radios, traffic, scanner] = await Promise.all([
                get('presence'), get('density', densityQuery()), get('signal', mac ? '&mac_address=' + encodeURIComponent(mac) : ''), get('connections'),
                get('roaming'), get('radios'), get('traffic'), get('scanner'),
            ]);
            if (mine !== request) return;
            showPresence(presence);
            showDensity(density);
            showSignal(signal, mac);
            showConnections(connections);
            showRoaming(roaming);
            showRadios(radios);
            showTraffic(traffic, hours);
            showScanner(scanner);
            status.textContent = 'Updated ' + window.NetSentryTime.format(new Date(), 'minute');
        } catch (error) {
            if (mine === request) status.textContent = /** @type {Error} */ (error).message;
        } finally {
            if (mine === request) {
                root.classList.remove('loading');
                root.setAttribute('aria-busy', 'false');
            }
        }
    }
    async function loadSignal() {
        try {
            const mac = signalDevice.value;
            showSignal(await get('signal', mac ? '&mac_address=' + encodeURIComponent(mac) : ''), mac);
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
        }
    }
    async function loadDensity() {
        try {
            showDensity(await get('density', densityQuery()));
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
        }
    }
    range.addEventListener('change', load);
    smoothing.addEventListener('change', loadDensity);
    perDb.addEventListener('change', loadDensity);
    heatKind.addEventListener('change', showPresenceHeat);
    signalDevice.addEventListener('change', loadSignal);
    const start = () => load();
    if (document.readyState === 'complete') start().catch(error => { status.textContent = error.message; });
    else window.addEventListener('load', start);
})();
