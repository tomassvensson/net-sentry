/* The Internet page and the history on a device's page. */
/** @typedef {(number | null)[]} Series */
/** @typedef {{name?: string | null, mac_address: string, known?: boolean}} DeviceRef */
/** @typedef {{times: string[], down_bytes: Series, up_bytes: Series}} HourlyTraffic */
/** The chart specs are typed in charts.js; the helpers here add `times` (and `shade`) themselves. @typedef {Omit<ChartSeriesSpec, 'times' | 'shade'> & {times?: string[], shade?: boolean[] | null}} ChartInput */
/** @typedef {(name: string, spec: ChartInput) => void} ChartFn */
/** @typedef {{up: boolean, speed_mbps: number, node?: string | null, port?: string, stale?: boolean, max_mbps?: number | null, clients?: DeviceRef[], changed_at?: string | null}} EthernetPort */
/** @typedef {DeviceRef & {node?: string | null, via?: string | null, ssid?: string | null, band?: string | null, signal_dbm?: number | null, probe?: {signal_dbm: number} | null, speed_down_kbit?: number | null, speed_up_kbit?: number | null, connected_seconds?: number | null}} ClientReading */
/**
 * What /api/v1/history/line returns, as far as this file reads it.
 * @typedef {object} LineData
 * @property {{times: string[], start: string, end: string, gapMs: number, shade: boolean[], series: Record<string, Series>}} readings
 * @property {string[]} times
 * @property {boolean[]} offline
 * @property {Record<string, Series>} series
 * @property {null | {online: boolean | null, connection_uptime: number | null, stale: boolean, at: string, rate_down_kbit: number | null, rate_up_kbit: number | null, margin_down_db: number | null, margin_up_db: number | null, firmware?: string | null, wan_type?: string | null, uptime?: number | null, mesh_total?: number | null, mesh_online?: number, cpu_percent?: number | null, memory_percent?: number | null}} current
 * @property {number | null} availability_percent
 * @property {{crc_errors: number | null}} totals
 * @property {{kind: string, start: string, end?: string | null, end_unknown?: boolean}[]} events
 * @property {{ports: EthernetPort[], changes: {at: string, node?: string | null, port: string, before: EthernetPort, after: EthernetPort}[], wired_clients: ClientReading[]}} ethernet
 * @property {ClientReading[]} wifi_clients
 */
/** @typedef {{hourly: HourlyTraffic, devices: (DeviceRef & {down_bytes: number, up_bytes: number})[], check: Record<string, {down_bytes: number, up_bytes: number} | null>}} TrafficData */
/** @typedef {{share_percent: Record<string, number | null>, times: string[], step_seconds: number, series: Record<string, Series>, devices: (DeviceRef & {kind: string, spans: ChartSpan[], seconds: number, now: boolean})[]}} PriorityData */
/** @typedef {{rtt_ms: number | null, rtt_max_ms: number | null, loss_percent: number | null, attempts: number, replies: number, series: Record<string, Series>}} PingData */
/** @typedef {{ratio_to_ping: number | null, compared: number, current: {raw: number, at: string} | null, series: Record<string, Series>}} RouterLatencyData */
/**
 * What /api/v1/history/devices/<mac> returns, as far as this file reads it.
 * @typedef {object} DeviceData
 * @property {string[]} times
 * @property {Record<string, Series>} series
 * @property {null | {signal_dbm: number | null, strength_percent: number | null, band?: string | null, via?: string | null, ssid?: string | null, speed_down_kbit: number | null, speed_up_kbit: number | null, connected_seconds?: number | null, standards?: string | null, generation?: number | null, security?: string | null, width_mhz?: number | null, streams?: number | null, features?: string | null}} current
 * @property {{signal_dbm: number, at: string} | null} probe
 * @property {{down_bytes: number | null, up_bytes: number | null, hourly: HourlyTraffic}} traffic
 * @property {PingData} ping
 * @property {RouterLatencyData} router_latency
 * @property {RadioData[]} [radios]
 */
/** @typedef {{at: string, source: string, band: string | null, channel: number | null, width_mhz: number | null, standards: string | null, generation: number | null, security: string | null, features: string | null, streams: number | null, signal_dbm: number | null, noise_dbm: number | null, utilization_percent: number | null, stations: number | null}} RadioReading */
/** What an access point's radio supports and how busy it is, one per band. @typedef {{band: string | null, current: RadioReading | null, last: RadioReading, series: Record<string, Series>}} RadioData */
(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    /** @param {string} url */
    const get = url => window.NetSentryRequests.fetchJson('Loading the history', url);
    /** @param {Series} down @param {Series} up @param {string[]} [names] @returns {ChartSeries[]} */
    const pair = (down, up, names = ['Download', 'Upload']) => [
        {name: names[0], values: down, color: 'chart-down'},
        {name: names[1], values: up, color: 'chart-up'},
    ];

    /* Sum hourly values into buckets that start at whole hours or days of the browser's time zone. */
    /** @param {HourlyTraffic} hourly @param {number} hours */
    function buckets(hourly, hours) {
        const size = hours <= 24 ? 1 : hours <= 168 ? 6 : hours <= 720 ? 24 : 72;
        /** @param {string} time */
        const bucketStart = time => {
            const date = new Date(time);
            if (size === 1) return date.toISOString();
            date.setMinutes(0, 0, 0);
            date.setHours(size < 24 ? Math.floor(date.getHours() / size) * size : 0);
            if (size > 24) date.setDate(date.getDate() - (Math.round(date.getTime() / 86400000) % 3));
            return date.toISOString();
        };
        /** @type {string[]} */
        const times = [];
        /** @type {Series} */
        const down = [];
        /** @type {Series} */
        const up = [];
        hourly.times.forEach((time, index) => {
            const key = bucketStart(time);
            if (times[times.length - 1] !== key) { times.push(key); down.push(null); up.push(null); }
            const last = times.length - 1;
            if (hourly.down_bytes[index] !== null) down[last] = (down[last] || 0) + hourly.down_bytes[index];
            if (hourly.up_bytes[index] !== null) up[last] = (up[last] || 0) + hourly.up_bytes[index];
        });
        return {times, down, up};
    }
    /* Error counts are totals of an interval, so they are bars, and few enough of them to see. */
    /** @param {string[]} times @param {Series[]} series */
    function totals(times, ...series) {
        const every = Math.ceil(times.length / 48);
        return {
            times: times.filter((_, index) => index % every === 0),
            sums: series.map(values => times.reduce((/** @type {Series} */ result, _, index) => {
                if (index % every === 0) result.push(null);
                if (values[index] !== null) result[result.length - 1] = (result[result.length - 1] || 0) + values[index];
                return result;
            }, [])),
        };
    }
    /** @param {ParentNode} root @param {string} name @param {string} value @param {string} [detail] */
    function tile(root, name, value, detail = '') {
        const box = root.querySelector(`[data-tile="${name}"]`);
        if (!box) return;
        /** @type {HTMLElement} */ (box.querySelector('b')).textContent = value;
        /** @type {HTMLElement} */ (box.querySelector('small')).textContent = detail;
    }
    /** @param {DeviceRef} device @param {number} [trafficHours] */
    function link(device, trafficHours) {
        const name = device.name || device.mac_address;
        if (!device.known && !trafficHours) return el('span', '', name);
        const anchor = el('a', '', name);
        anchor.href = '/devices/' + encodeURIComponent(device.mac_address);
        if (trafficHours && !device.known) anchor.search = '?hours=' + trafficHours;
        return anchor;
    }
    /** @param {ParentNode} root @param {string} name @param {(string | Node)[][]} rows @param {string} empty */
    function fillTable(root, name, rows, empty) {
        const body = /** @type {HTMLTableSectionElement} */ (root.querySelector(`[data-table="${name}"] tbody`));
        body.replaceChildren();
        (rows.length ? rows : [[empty]]).forEach(cells => {
            const row = el('tr');
            cells.forEach(value => {
                const cell = el('td');
                cell.append(value);
                if (!rows.length) cell.colSpan = /** @type {HTMLTableSectionElement} */ (/** @type {HTMLTableElement} */ (body.parentElement).tHead).rows[0].cells.length;
                row.append(cell);
            });
            body.append(row);
        });
    }

    /** @param {HTMLElement} root @param {LineData} line */
    function showLine(root, line) {
        const {render, formats, duration, when} = window.NetSentryCharts;
        /** @type {ChartFn} */
        const chart = (name, spec) => render(/** @type {HTMLElement} */ (root.querySelector(`[data-chart="${name}"]`)), /** @type {ChartSeriesSpec} */ ({times: line.times, shade: line.offline, ...spec}));
        const s = line.series;
        /** @param {number | null} a @param {number | null} b */
        const bothKbit = (a, b) => (a === null || b === null ? '–' : formats.kbit(a) + ' / ' + formats.kbit(b));
        const now = line.current;
        if (now) {
            const state = now.online === true ? 'Online' : now.online === false ? 'Offline' : 'Not reported';
            const since = now.online && now.connection_uptime !== null ? 'for ' + duration(now.connection_uptime) : '';
            tile(root, 'state', now.stale ? 'No recent data' : state, now.stale ? 'last ' + when(now.at) : since);
            tile(root, 'sync', bothKbit(now.rate_down_kbit, now.rate_up_kbit), 'down / up');
            const margins = [now.margin_down_db, now.margin_up_db];
            tile(root, 'margin', margins.includes(null) ? '–' : /** @type {number[]} */ (margins).map(formats.db).join(' / '), 'down / up, higher is better');
        } else {
            ['state', 'sync', 'margin'].forEach(name => tile(root, name, '–', 'no data in this period'));
        }
        tile(root, 'available', line.availability_percent === null ? '–' :
            (line.availability_percent === 100 ? '100' : Math.min(99.99, line.availability_percent).toFixed(2)) + ' %', 'online while watched');
        tile(root, 'errors', line.totals.crc_errors === null ? '–' : formats.count(line.totals.crc_errors), 'in this period');

        const readings = line.readings;
        chart('throughput', {...readings, title: 'Measured throughput', format: 'bits', zero: true, series: pair(readings.series.used_down_bps, readings.series.used_up_bps)});
        [['down', 'Download'], ['up', 'Upload']].forEach(([key, label]) => chart('rate-' + key, {
            title: label + ' sync rate', format: 'kbit', series: [
                {name: 'In use', values: s[`rate_${key}_kbit`], color: 'chart-' + key},
                {name: 'Line could carry', values: s[`rate_max_${key}_kbit`], color: 'chart-' + key + '-alt'},
            ],
        }));
        chart('margin', {title: 'Noise margin (lowest in each interval)', format: 'db', zero: true, series: pair(s.margin_down_db, s.margin_up_db)});
        chart('attenuation', {title: 'Attenuation', format: 'db', series: pair(s.attenuation_down_db, s.attenuation_up_db)});
        const {times, sums: [crc, exchange, fec, fecExchange, seconds, severe]} = totals(line.times, s.crc_errors, s.crc_exchange, s.fec_errors, s.fec_exchange, s.errored_seconds, s.severe_seconds);
        const per = times.length > 1 ? duration((Date.parse(times[1]) - Date.parse(times[0])) / 1000) : 'interval';
        /** @param {string} name @param {string} title @param {ChartSeries[]} series */
        const counts = (name, title, series) => chart(name, {title: `${title} per ${per}`, kind: 'bar', format: 'count', times, shade: null, series});
        counts('crc', 'CRC errors', pair(crc, exchange, ['At your router (download)', 'At the exchange (upload)']));
        counts('fec', 'Corrected errors (FEC)', pair(fec, fecExchange, ['At your router (download)', 'At the exchange (upload)']));
        counts('seconds', 'Seconds with errors (download)', [
            {name: 'Seconds with errors', values: seconds, color: 'chart-down'},
            {name: 'Seconds with many errors', values: severe, color: 'chart-up'},
        ]);

        /** @type {Record<string, string>} */
        const kinds = {outage: 'Outage', reconnect: 'Reconnected', resync: 'DSL resync', restart: 'Router restarted'};
        fillTable(root, 'events', line.events.map(event => {
            let length = '–';
            if (event.kind === 'outage') {
                if (event.end) length = (event.end_unknown ? 'at least ' : '') + duration((Date.parse(event.end) - Date.parse(event.start)) / 1000);
                else length = 'still offline';
            }
            return [when(event.start), kinds[event.kind], length];
        }), 'Nothing happened on the line in this period.');
    }

    /** @param {HTMLElement} root @param {TrafficData['devices']} devices @param {number} hours */
    function trafficTable(root, devices, hours) {
        const {formats} = window.NetSentryCharts;
        const all = devices.reduce((total, device) => total + device.down_bytes + device.up_bytes, 0);
        const rows = devices.map(device => {
            const {down_bytes: down, up_bytes: up, mac_address: mac} = device;
            const ratio = down ? 100 * up / down : null;
            const share = all ? 100 * (down + up) / all : null;
            return {
                mac,
                values: [device.name || mac, mac, down, up, ratio, share],
                cells: [link(device, hours), mac, formats.bytes(down), formats.bytes(up),
                    ratio === null ? '–' : formats.percent(ratio), share === null ? '–' : formats.percent(share)],
            };
        });
        // Only the body is replaced on refresh, so the active heading keeps the chosen order.
        const headers = /** @type {NodeListOf<HTMLTableCellElement>} */ (root.querySelectorAll('[data-table="traffic"] th'));
        /** @param {HTMLTableCellElement} header */
        function draw(header) {
            const column = header.cellIndex;
            const direction = header.getAttribute('aria-sort') === 'ascending' ? 1 : -1;
            rows.sort((a, b) => {
                const x = a.values[column], y = b.values[column];
                if (x === null || y === null) return Number(x === null) - Number(y === null);
                const order = typeof x === 'number' && typeof y === 'number'
                    ? x - y : String(x).localeCompare(String(y), undefined, {numeric: true, sensitivity: 'base'});
                return direction * order || a.mac.localeCompare(b.mac);
            });
            fillTable(root, 'traffic', rows.map(row => row.cells), 'No traffic recorded in this period.');
        }
        headers.forEach(header => {
            if (header.hasAttribute('aria-sort')) draw(header);
            const button = header.querySelector('button');
            if (!button) return;
            button.onclick = () => {
                const current = header.getAttribute('aria-sort');
                const ascending = current ? current === 'descending' : header.cellIndex < 2;
                headers.forEach(other => other.removeAttribute('aria-sort'));
                header.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
                draw(header);
            };
        });
    }

    /** @param {HTMLElement} root @param {TrafficData} traffic @param {number} hours */
    function showTraffic(root, traffic, hours) {
        const {render, formats} = window.NetSentryCharts;
        const sums = buckets(traffic.hourly, hours);
        render(/** @type {HTMLElement} */ (root.querySelector('[data-chart="traffic"]')), {title: 'Internet traffic', kind: 'bar', format: 'bytes', times: sums.times, series: pair(sums.down, sums.up)});
        trafficTable(root, traffic.devices, hours);
        const names = {router_counters: "The router's own total", devices_sum: 'Sum of the devices', measured: 'Measured throughput × time'};
        fillTable(root, 'check', Object.entries(names).map(([key, label]) => {
            const value = traffic.check[key];
            return value ? [label, formats.bytes(value.down_bytes), formats.bytes(value.up_bytes)] : [label, '–', '–'];
        }), '');
    }

    /** @param {HTMLElement} root @param {LineData} line */
    function showRouterHealth(root, line) {
        const {render, duration, formats} = window.NetSentryCharts;
        const now = line.current;
        tile(root, 'firmware', now?.firmware || '–');
        tile(root, 'wan-type', now?.wan_type || '–');
        tile(root, 'uptime', now?.uptime != null ? duration(now.uptime) : '–');
        tile(root, 'mesh', now?.mesh_total != null ? now.mesh_online + ' / ' + now.mesh_total : '–');
        tile(root, 'cpu', now?.cpu_percent != null ? formats.percent(now.cpu_percent) : '–');
        tile(root, 'memory', now?.memory_percent != null ? formats.percent(now.memory_percent) : '–');
        render(/** @type {HTMLElement} */ (root.querySelector('[data-chart="resources"]')), {
            title: 'Router CPU and memory',
            ...line.readings,
            format: 'percent',
            zero: true,
            series: pair(line.readings.series.cpu_percent, line.readings.series.memory_percent, ['CPU', 'Memory']),
        });
    }

    /** @param {HTMLElement} root @param {LineData} line */
    function showRouterLinks(root, line) {
        const {duration, formats, when} = window.NetSentryCharts;
        /** @param {EthernetPort} port */
        const portSpeed = port => port.up && port.speed_mbps > 0 ? formats.kbit(port.speed_mbps * 1000) : '–';
        /** @param {EthernetPort} port */
        const portStatus = port => port.up ? 'Up' : 'Down';
        /** @param {EthernetPort} port */
        const describe = port => port.up && port.speed_mbps > 0 ? portSpeed(port) : portStatus(port);
        /** @param {EthernetPort} port */
        const portClients = port => {
            if (!port.up) return '–';
            if (!port.clients?.length) return 'Not reported';
            const list = el('span', '');
            port.clients.forEach((client, index) => {
                if (index) list.append(', ');
                list.append(link(client));
            });
            return list;
        };
        fillTable(root, 'ethernet', line.ethernet.ports.map(port => [
            port.node || 'Main router', /** @type {string} */ (port.port),
            port.stale ? portStatus(port) + ' at last reading' : portStatus(port),
            portSpeed(port),
            port.max_mbps ? formats.kbit(port.max_mbps * 1000) : '–',
            portClients(port),
            port.changed_at ? when(port.changed_at) : '–',
        ]), 'The router hasn’t reported Ethernet port status yet.');
        fillTable(root, 'ethernet-changes', line.ethernet.changes.map(change => [
            when(change.at), change.node || 'Main router', change.port, describe(change.before), describe(change.after),
        ]), 'No Ethernet link changes detected in this period.');
        fillTable(root, 'router-wired', line.ethernet.wired_clients.map(client => [
            link(client), client.node || 'Not reported',
        ]), 'No current wired client readings.');

        const multipleAPs = new Set(line.wifi_clients.map(client => client.via).filter(Boolean)).size > 1;
        /** @param {number | null | undefined} value */
        const rate = value => value == null ? '–' : formats.kbit(value);
        fillTable(root, 'router-wifi', line.wifi_clients.map(client => [
            link(client), client.via || '–', client.ssid || '–', client.band || '–',
            client.signal_dbm == null ? '–' : formats.dbm(client.signal_dbm),
            client.probe == null ? '–' : formats.dbm(client.probe.signal_dbm),
            rate(client.speed_down_kbit) + ' / ' + rate(client.speed_up_kbit),
            client.connected_seconds == null ? '–' : duration(client.connected_seconds),
        ]), 'No current Wi-Fi client readings.');
        /** @type {NodeListOf<HTMLElement>} */ (root.querySelectorAll('[data-table="router-wifi"] tr > :nth-child(2)')).forEach(cell => {
            cell.hidden = !multipleAPs;
        });
    }

    /** @param {HTMLElement} root @param {PriorityData} priority */
    function showPriority(root, priority) {
        const {render, periods, formats, duration} = window.NetSentryCharts;
        /** @type {[string, string, string][]} */
        const classes = [
            ['prio_realtime_bps', 'Real-time', 'chart-realtime'],
            ['prio_high_bps', 'Important', 'chart-important'],
            ['prio_default_bps', 'Default', 'chart-default'],
            ['prio_low_bps', 'Background', 'chart-background'],
        ];
        classes.forEach(([key]) => {
            const share = priority.share_percent[key];
            tile(root, key, share === null ? '–' : formats.percent(share), 'of the upload');
        });
        render(/** @type {HTMLElement} */ (root.querySelector('[data-chart="classes"]')), {
            title: 'Upload by priority class', kind: 'stack', format: 'bits', times: priority.times,
            series: classes.map(([key, name, color]) => ({name, values: priority.series[key], color})),
            empty: 'The router reported no priority classes in this period.',
        });
        /** @type {Record<string, [string, string]>} */
        const kinds = {rule: ['Always (your rule)', 'chart-realtime'], active: ['Temporarily prioritized', 'chart-default']};
        const end = new Date(Date.parse(priority.times[priority.times.length - 1]) + priority.step_seconds * 1000).toISOString();
        periods(/** @type {HTMLElement} */ (root.querySelector('[data-chart="prioritized"]')), {
            title: 'Prioritized devices', start: priority.times[0], end,
            legend: Object.values(kinds).map(([name, color]) => ({name, color})),
            rows: priority.devices.map(device => ({
                label: device.name || device.mac_address,
                hint: device.name ? `${device.name} (${device.mac_address})` : device.mac_address,
                kind: kinds[device.kind][0], color: kinds[device.kind][1], spans: device.spans,
            })),
            empty: 'No device was prioritized in this period.',
        });
        fillTable(root, 'priority', priority.devices.map(device => [
            link(device), device.mac_address, kinds[device.kind][0], duration(device.seconds), device.now ? 'Yes' : 'No',
        ]), 'No device was prioritized in this period.');
    }

    /** @param {HTMLElement} root @param {DeviceData} data @param {number} hours */
    function showDevice(root, data, hours) {
        const {render, formats, duration, when} = window.NetSentryCharts;
        /** @type {ChartFn} */
        const chart = (name, spec) => render(/** @type {HTMLElement} */ (root.querySelector(`[data-chart="${name}"]`)), /** @type {ChartSeriesSpec} */ ({times: data.times, ...spec}));
        const now = data.current;
        const hasDbm = data.series.signal_dbm.some(value => value !== null);
        let signal = '–';
        if (now && now.signal_dbm !== null) signal = formats.dbm(now.signal_dbm);
        else if (now && now.strength_percent !== null) signal = formats.percent(now.strength_percent);
        tile(root, 'signal', signal, now ? [now.band, now.via && 'via ' + now.via].filter(Boolean).join(', ') : 'not on Wi-Fi now');
        tile(root, 'probe', data.probe ? formats.dbm(data.probe.signal_dbm) : '–',
            data.probe ? 'heard ' + when(data.probe.at) : 'no recent capture');
        /** @param {number | null} value */
        const speed = value => (now && value !== null ? formats.kbit(value) : '–');
        tile(root, 'speed', now ? speed(now.speed_down_kbit) + ' / ' + speed(now.speed_up_kbit) : '–', 'link rate, down / up');
        const connection = now?.connected_seconds == null ? '' : 'connected for ' + duration(now.connected_seconds);
        tile(root, 'access-point', now?.via || '–', [now?.ssid, connection].filter(Boolean).join(', '));
        const standard = now?.generation ? 'Wi-Fi ' + now.generation : (now?.standards ? '802.11 ' + now.standards : '–');
        tile(root, 'standard', standard, [now?.generation && now.standards && '802.11 ' + now.standards, now?.width_mhz && now.width_mhz + ' MHz',
            now?.streams && now.streams + ' × ' + now.streams].filter(Boolean).join(', '));
        tile(root, 'security', now?.security || '–', (now?.features || '').split(',').filter(Boolean).join(', '));
        const used = data.traffic;
        tile(root, 'traffic', used.down_bytes === null ? '–' : formats.bytes(used.down_bytes) + ' / ' + formats.bytes(/** @type {number} */ (used.up_bytes)), 'down / up in this period');
        chart('signal', hasDbm ?
            {title: 'Wi-Fi signal', format: 'dbm', series: [{name: 'Signal', values: data.series.signal_dbm, color: 'chart-down'}]} :
            {title: 'Wi-Fi signal strength', format: 'percent', zero: true, series: [{name: 'Strength', values: data.series.strength_percent, color: 'chart-down'}]});
        chart('speed', {title: 'Wi-Fi link rate', format: 'kbit', zero: true, series: pair(data.series.speed_down_kbit, data.series.speed_up_kbit)});
        const sums = buckets(used.hourly, hours);
        render(/** @type {HTMLElement} */ (root.querySelector('[data-chart="traffic"]')), {title: 'Internet traffic', kind: 'bar', format: 'bytes', times: sums.times, series: pair(sums.down, sums.up)});
        showPing(root, data.ping, chart);
        showRouterLatency(root, data.router_latency, chart);
        showRadios(root, data);
    }

    /* An access point (the router's own radios, or a network seen by a scan): one block per band. */
    /** @param {HTMLElement} root @param {DeviceData} data */
    function showRadios(root, data) {
        const {render, formats} = window.NetSentryCharts;
        const host = /** @type {HTMLElement} */ (root.querySelector('[data-radios]'));
        host.replaceChildren();
        const radios = data.radios || [];
        host.hidden = !radios.length;
        radios.forEach(radio => {
            const now = radio.current || radio.last;
            const block = el('section', 'radio');
            block.append(el('h3', '', (radio.band ? radio.band + ' GHz' : 'Radio') + (radio.current ? '' : ' (not seen recently)')));
            const tiles = el('div', 'history-tiles');
            /** @param {string} label @param {string} value @param {string} detail */
            const add = (label, value, detail) => {
                const box = el('div', 'history-tile');
                box.append(el('span', '', label), el('b', '', value), el('small', '', detail));
                tiles.append(box);
            };
            add('Wi-Fi standard', now.generation ? 'Wi-Fi ' + now.generation : (now.standards ? '802.11 ' + now.standards : '–'),
                [now.generation && now.standards && '802.11 ' + now.standards, now.streams && now.streams + ' × ' + now.streams].filter(Boolean).join(', '));
            add('Channel', now.channel ? String(now.channel) : '–', now.width_mhz ? now.width_mhz + ' MHz wide' : '');
            add('Encryption', now.security || '–', (now.features || '').split(',').filter(Boolean).join(', '));
            add('Busy', now.utilization_percent == null ? '–' : formats.percent(now.utilization_percent),
                now.stations == null ? 'channel utilization' : `channel utilization, ${now.stations} ${now.stations === 1 ? 'client' : 'clients'}`);
            if (now.noise_dbm != null) add('Noise floor', formats.dbm(now.noise_dbm), 'background noise on the channel');
            if (now.signal_dbm != null) add('Signal here', formats.dbm(now.signal_dbm), 'as heard by this scanner');
            block.append(tiles);
            const grid = el('div', 'history-grid');
            /** @param {string} title @param {ChartFormat} format @param {string} key @param {string} name @param {string} color @param {boolean} [zero] */
            const line = (title, format, key, name, color, zero = false) => {
                const values = radio.series[key];
                if (!values || !values.some(value => value !== null)) return;
                const box = el('div', 'chart');
                grid.append(box);
                render(box, {title, format, zero, times: data.times, series: [{name, values, color}]});
            };
            line('Channel utilization', 'percent', 'utilization_percent', 'Busy', 'chart-important', true);
            line('Clients on this radio', 'count', 'stations', 'Clients', 'chart-down', true);
            line('Noise floor', 'dbm', 'noise_dbm', 'Noise', 'chart-up');
            line('Signal strength here', 'dbm', 'signal_dbm', 'Signal', 'chart-down');
            line('Channel', 'raw', 'channel', 'Channel', 'chart-default');
            line('Channel width (MHz)', 'raw', 'width_mhz', 'Width', 'chart-realtime', true);
            block.append(grid);
            host.append(block);
        });
    }

    /* The router's own measurement (FRITZ!Box rt_latency): AVM documents no unit, so it is shown as reported. */
    /** @param {HTMLElement} root @param {RouterLatencyData} latency @param {ChartFn} chart */
    function showRouterLatency(root, latency, chart) {
        const {formats, when} = window.NetSentryCharts;
        const ratio = latency.ratio_to_ping;
        let hint = 'no ping to compare with';
        if (ratio !== null) hint = `about ${formats.raw(ratio)} × our ping time (${latency.compared} intervals)`;
        tile(root, 'router-latency', latency.current ? formats.raw(latency.current.raw) : '–',
            latency.current ? `raw value, ${when(latency.current.at)}; ${hint}` : 'the router reported none in this period');
        const box = /** @type {HTMLElement} */ (root.querySelector('[data-chart="router-latency"]'));
        // Only routers that measure (FRITZ!Box mesh) have this: leave the space to the other charts otherwise.
        box.hidden = !latency.series.raw.some(value => value !== null);
        const tileBox = /** @type {HTMLElement | null} */ (root.querySelector('[data-tile="router-latency"]'));
        if (tileBox) tileBox.hidden = box.hidden && !latency.current;
        if (box.hidden) return;
        chart('router-latency', {
            title: 'Latency measured by the router', format: 'raw', zero: true,
            note: 'Raw value as the router reports it: AVM documents no unit. ' +
                (ratio !== null ? `It runs at about ${formats.raw(ratio)} × our own ping time to this device.` : ''),
            series: [
                {name: 'Average', values: latency.series.raw, color: 'chart-important'},
                {name: 'Highest', values: latency.series.raw_max, color: 'chart-important-alt'},
            ],
        });
    }

    /** @param {HTMLElement} root @param {PingData} ping @param {ChartFn} chart */
    function showPing(root, ping, chart) {
        const {formats} = window.NetSentryCharts;
        tile(root, 'ping', ping.rtt_ms === null ? '–' : formats.ms(ping.rtt_ms),
            ping.rtt_max_ms === null ? 'no replies in this period' : 'average, highest ' + formats.ms(ping.rtt_max_ms));
        tile(root, 'loss', ping.loss_percent === null ? '–' : formats.percent(ping.loss_percent),
            ping.attempts ? `${formats.count(ping.attempts - ping.replies)} of ${formats.count(ping.attempts)} pings lost` : 'not pinged in this period');
        const empty = 'Not pinged in this period.';
        chart('ping', {title: 'Ping time', format: 'ms', zero: true, empty, series: [
            {name: 'Average', values: ping.series.rtt_ms, color: 'chart-down'},
            {name: 'Highest', values: ping.series.rtt_max_ms, color: 'chart-down-alt'},
        ]});
        chart('loss', {title: 'Packet loss', format: 'percent', zero: true, empty, series: [
            {name: 'Lost', values: ping.series.loss_percent, color: 'chart-up'},
        ]});
    }

    /** @param {HTMLElement} root */
    function start(root) {
        const range = /** @type {HTMLSelectElement} */ (root.querySelector('[data-range]'));
        const router = /** @type {HTMLSelectElement} */ (root.querySelector('[data-router]'));  // only on the Internet page
        const status = /** @type {HTMLElement} */ (root.querySelector('[data-status]'));
        const device = root.dataset.mac;
        const period = new URLSearchParams(location.search).get('hours');
        if (device && period && Array.from(range.options).some(option => option.value === period)) range.value = period;
        let request = 0;
        const load = async () => {
            const mine = ++request;
            root.classList.add('loading');
            root.setAttribute('aria-busy', 'true');
            try {
                const hours = Number(range.value);
                if (device) {
                    const data = await get(`/api/v1/history/devices/${encodeURIComponent(device)}?hours=${hours}`);
                    if (mine === request) showDevice(root, data, hours);
                } else {
                    const query = `?hours=${hours}&router=${encodeURIComponent(router.value)}`;
                    const [line, traffic, priority] = await Promise.all(
                        ['line', 'traffic', 'priority'].map(part => get(`/api/v1/history/${part}${query}`)));
                    if (mine === request) {
                        const asus = router.selectedOptions[0]?.dataset.routerType === 'asuswrt';
                        const showLinks = asus || root.hasAttribute('data-simulated');
                        /** @type {NodeListOf<HTMLElement>} */ (root.querySelectorAll('[data-fritzbox-only]')).forEach(node => { node.hidden = asus; });
                        /** @type {NodeListOf<HTMLElement>} */ (root.querySelectorAll('[data-asus-only]')).forEach(node => { node.hidden = !showLinks; });
                        showLine(root, line);
                        showTraffic(root, traffic, hours);
                        if (showLinks) {
                            showRouterHealth(root, line);
                            showRouterLinks(root, line);
                        }
                        if (!asus) showPriority(root, priority);
                    }
                }
                if (mine === request) status.textContent = 'Updated ' + window.NetSentryTime.format(new Date(), 'minute');
            } catch (error) {
                if (mine === request) status.textContent = /** @type {Error} */ (error).message;
            } finally {
                if (mine === request) {
                    root.classList.remove('loading');
                    root.setAttribute('aria-busy', 'false');
                }
            }
        };
        range.addEventListener('change', load);
        if (router) router.addEventListener('change', load);
        // Redrawing under the pointer or the focus would take away what is being read.
        setInterval(() => {
            if (!document.hidden && !root.querySelector('.chart-plot:hover, .chart-plot :focus, .chart-table[open]')) void load();
        }, 60000);
        void load();
    }
    const init = () => /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('[data-history]')).forEach(start);
    if (document.readyState === 'complete') init();
    else document.addEventListener('DOMContentLoaded', init);
})();
