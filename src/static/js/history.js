/* The Internet page and the history on a device's page. */
(() => {
    function element(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }
    const get = url => window.NetSentryRequests.fetchJson('Loading the history', url);
    const pair = (down, up, names = ['Download', 'Upload']) => [
        {name: names[0], values: down, color: 'chart-down'},
        {name: names[1], values: up, color: 'chart-up'},
    ];

    /* Sum hourly values into buckets that start at whole hours or days of the browser's time zone. */
    function buckets(hourly, hours) {
        const size = hours <= 24 ? 1 : hours <= 168 ? 6 : hours <= 720 ? 24 : 72;
        const start = time => {
            const date = new Date(time);
            if (size === 1) return date.toISOString();
            date.setMinutes(0, 0, 0);
            date.setHours(size < 24 ? Math.floor(date.getHours() / size) * size : 0);
            if (size > 24) date.setDate(date.getDate() - (Math.round(date.getTime() / 86400000) % 3));
            return date.toISOString();
        };
        const times = [];
        const down = [];
        const up = [];
        hourly.times.forEach((time, index) => {
            const key = start(time);
            if (times[times.length - 1] !== key) { times.push(key); down.push(null); up.push(null); }
            const last = times.length - 1;
            if (hourly.down_bytes[index] !== null) down[last] = (down[last] || 0) + hourly.down_bytes[index];
            if (hourly.up_bytes[index] !== null) up[last] = (up[last] || 0) + hourly.up_bytes[index];
        });
        return {times, down, up};
    }
    /* Error counts are totals of an interval, so they are bars, and few enough of them to see. */
    function totals(times, ...series) {
        const every = Math.ceil(times.length / 48);
        return {
            times: times.filter((_, index) => index % every === 0),
            sums: series.map(values => times.reduce((result, _, index) => {
                if (index % every === 0) result.push(null);
                if (values[index] !== null) result[result.length - 1] = (result[result.length - 1] || 0) + values[index];
                return result;
            }, [])),
        };
    }
    function tile(root, name, value, detail = '') {
        const box = root.querySelector(`[data-tile="${name}"]`);
        if (!box) return;
        box.querySelector('b').textContent = value;
        box.querySelector('small').textContent = detail;
    }
    function link(device) {
        const name = device.name || device.mac_address;
        if (!device.known) return element('span', '', name);
        const anchor = element('a', '', name);
        anchor.href = '/devices/' + encodeURIComponent(device.mac_address);
        return anchor;
    }
    function fillTable(root, name, rows, empty) {
        const body = root.querySelector(`[data-table="${name}"] tbody`);
        body.replaceChildren();
        (rows.length ? rows : [[empty]]).forEach(cells => {
            const row = element('tr');
            cells.forEach(value => {
                const cell = element('td');
                cell.append(value);
                if (!rows.length) cell.colSpan = body.parentElement.tHead.rows[0].cells.length;
                row.append(cell);
            });
            body.append(row);
        });
    }

    function showLine(root, line) {
        const {render, formats, duration, when} = window.NetSentryCharts;
        const chart = (name, spec) => render(root.querySelector(`[data-chart="${name}"]`), {times: line.times, shade: line.offline, ...spec});
        const s = line.series;
        const bothKbit = (a, b) => (a === null || b === null ? '–' : formats.kbit(a) + ' / ' + formats.kbit(b));
        const now = line.current;
        if (now) {
            const state = now.online === true ? 'Online' : now.online === false ? 'Offline' : 'Not reported';
            const since = now.online && now.connection_uptime !== null ? 'for ' + duration(now.connection_uptime) : '';
            tile(root, 'state', now.stale ? 'No recent data' : state, now.stale ? 'last ' + when(now.at) : since);
            tile(root, 'sync', bothKbit(now.rate_down_kbit, now.rate_up_kbit), 'down / up');
            const margins = [now.margin_down_db, now.margin_up_db];
            tile(root, 'margin', margins.includes(null) ? '–' : margins.map(formats.db).join(' / '), 'down / up, higher is better');
        } else {
            ['state', 'sync', 'margin'].forEach(name => tile(root, name, '–', 'no data in this period'));
        }
        tile(root, 'available', line.availability_percent === null ? '–' :
            (line.availability_percent === 100 ? '100' : Math.min(99.99, line.availability_percent).toFixed(2)) + ' %', 'online while watched');
        tile(root, 'errors', line.totals.crc_errors === null ? '–' : formats.count(line.totals.crc_errors), 'in this period');

        chart('throughput', {title: 'Measured throughput', format: 'bits', zero: true, series: pair(s.used_down_bps, s.used_up_bps)});
        [['down', 'Download'], ['up', 'Upload']].forEach(([key, label]) => chart('rate-' + key, {
            title: label + ' sync rate', format: 'kbit', series: [
                {name: 'In use', values: s[`rate_${key}_kbit`], color: 'chart-' + key},
                {name: 'Line could carry', values: s[`rate_max_${key}_kbit`], color: 'chart-' + key, dashed: true},
            ],
        }));
        chart('margin', {title: 'Noise margin (lowest in each interval)', format: 'db', zero: true, series: pair(s.margin_down_db, s.margin_up_db)});
        chart('attenuation', {title: 'Attenuation', format: 'db', series: pair(s.attenuation_down_db, s.attenuation_up_db)});
        const {times, sums: [crc, exchange, fec, seconds]} = totals(line.times, s.crc_errors, s.crc_exchange, s.fec_errors, s.errored_seconds);
        const per = times.length > 1 ? duration((Date.parse(times[1]) - Date.parse(times[0])) / 1000) : 'interval';
        const counts = (name, title, series) => chart(name, {title: `${title} per ${per}`, kind: 'bar', format: 'count', times, shade: null, series});
        counts('crc', 'CRC errors', pair(crc, exchange, ['At your router (download)', 'At the exchange (upload)']));
        counts('fec', 'Corrected errors (FEC)', [{name: 'Corrected', values: fec, color: 'chart-down'}]);
        counts('seconds', 'Seconds with errors', [{name: 'Seconds', values: seconds, color: 'chart-down'}]);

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

    function showTraffic(root, traffic, hours) {
        const {render, formats} = window.NetSentryCharts;
        const sums = buckets(traffic.hourly, hours);
        render(root.querySelector('[data-chart="traffic"]'), {title: 'Internet traffic', kind: 'bar', format: 'bytes', times: sums.times, series: pair(sums.down, sums.up)});
        const all = traffic.devices.reduce((total, device) => total + device.down_bytes + device.up_bytes, 0);
        fillTable(root, 'traffic', traffic.devices.map(device => [
            link(device), device.mac_address, formats.bytes(device.down_bytes), formats.bytes(device.up_bytes),
            formats.percent(100 * (device.down_bytes + device.up_bytes) / all),
        ]), 'No traffic recorded in this period.');
        const names = {router_counters: "The router's own total", devices_sum: 'Sum of the devices', measured: 'Measured throughput × time'};
        fillTable(root, 'check', Object.entries(names).map(([key, label]) => {
            const value = traffic.check[key];
            return value ? [label, formats.bytes(value.down_bytes), formats.bytes(value.up_bytes)] : [label, '–', '–'];
        }), '');
    }

    function showRouterHealth(root, line) {
        const {render, duration, formats} = window.NetSentryCharts;
        const now = line.current;
        tile(root, 'firmware', now?.firmware || '–');
        tile(root, 'wan-type', now?.wan_type || '–');
        tile(root, 'uptime', now?.uptime != null ? duration(now.uptime) : '–');
        tile(root, 'mesh', now?.mesh_total != null ? now.mesh_online + ' / ' + now.mesh_total : '–');
        tile(root, 'cpu', now?.cpu_percent != null ? formats.percent(now.cpu_percent) : '–');
        tile(root, 'memory', now?.memory_percent != null ? formats.percent(now.memory_percent) : '–');
        render(root.querySelector('[data-chart="resources"]'), {
            title: 'Router CPU and memory',
            times: line.times,
            format: 'percent',
            zero: true,
            series: pair(line.series.cpu_percent, line.series.memory_percent, ['CPU', 'Memory']),
        });
    }

    function showRouterLinks(root, line) {
        const {duration, formats, when} = window.NetSentryCharts;
        const portSpeed = port => port.up && port.speed_mbps > 0 ? formats.kbit(port.speed_mbps * 1000) : '–';
        const portStatus = port => port.up ? 'Up' : 'Down';
        const describe = port => port.up && port.speed_mbps > 0 ? portSpeed(port) : portStatus(port);
        const portClients = port => {
            if (!port.up) return '–';
            if (!port.clients?.length) return 'Not reported';
            const list = element('span', '');
            port.clients.forEach((client, index) => {
                if (index) list.append(', ');
                list.append(link(client));
            });
            return list;
        };
        fillTable(root, 'ethernet', line.ethernet.ports.map(port => [
            port.node || 'Main router', port.port,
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
        const rate = value => value == null ? '–' : formats.kbit(value);
        fillTable(root, 'router-wifi', line.wifi_clients.map(client => [
            link(client), client.via || '–', client.ssid || '–', client.band || '–',
            client.signal_dbm == null ? '–' : formats.dbm(client.signal_dbm),
            client.probe == null ? '–' : formats.dbm(client.probe.signal_dbm),
            rate(client.speed_down_kbit) + ' / ' + rate(client.speed_up_kbit),
            client.connected_seconds == null ? '–' : duration(client.connected_seconds),
        ]), 'No current Wi-Fi client readings.');
        root.querySelectorAll('[data-table="router-wifi"] tr > :nth-child(2)').forEach(cell => {
            cell.hidden = !multipleAPs;
        });
    }

    function showPriority(root, priority) {
        const {render, periods, formats, duration} = window.NetSentryCharts;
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
        render(root.querySelector('[data-chart="classes"]'), {
            title: 'Upload by priority class', kind: 'stack', format: 'bits', times: priority.times,
            series: classes.map(([key, name, color]) => ({name, values: priority.series[key], color})),
            empty: 'The router reported no priority classes in this period.',
        });
        const kinds = {rule: ['Always (your rule)', 'chart-realtime'], active: ['Temporarily prioritized', 'chart-default']};
        const end = new Date(Date.parse(priority.times[priority.times.length - 1]) + priority.step_seconds * 1000).toISOString();
        periods(root.querySelector('[data-chart="prioritized"]'), {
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

    function showDevice(root, data, hours) {
        const {render, formats, duration, when} = window.NetSentryCharts;
        const chart = (name, spec) => render(root.querySelector(`[data-chart="${name}"]`), {times: data.times, ...spec});
        const now = data.current;
        const hasDbm = data.series.signal_dbm.some(value => value !== null);
        let signal = '–';
        if (now && now.signal_dbm !== null) signal = formats.dbm(now.signal_dbm);
        else if (now && now.strength_percent !== null) signal = formats.percent(now.strength_percent);
        tile(root, 'signal', signal, now ? [now.band, now.via && 'via ' + now.via].filter(Boolean).join(', ') : 'not on Wi-Fi now');
        tile(root, 'probe', data.probe ? formats.dbm(data.probe.signal_dbm) : '–',
            data.probe ? 'heard ' + when(data.probe.at) : 'no recent capture');
        const speed = value => (now && value !== null ? formats.kbit(value) : '–');
        tile(root, 'speed', now ? speed(now.speed_down_kbit) + ' / ' + speed(now.speed_up_kbit) : '–', 'link rate, down / up');
        const connection = now?.connected_seconds == null ? '' : 'connected for ' + duration(now.connected_seconds);
        tile(root, 'access-point', now?.via || '–', [now?.ssid, connection].filter(Boolean).join(', '));
        const used = data.traffic;
        tile(root, 'traffic', used.down_bytes === null ? '–' : formats.bytes(used.down_bytes) + ' / ' + formats.bytes(used.up_bytes), 'down / up in this period');
        chart('signal', hasDbm ?
            {title: 'Wi-Fi signal', format: 'dbm', series: [{name: 'Signal', values: data.series.signal_dbm, color: 'chart-down'}]} :
            {title: 'Wi-Fi signal strength', format: 'percent', zero: true, series: [{name: 'Strength', values: data.series.strength_percent, color: 'chart-down'}]});
        chart('speed', {title: 'Wi-Fi link rate', format: 'kbit', zero: true, series: pair(data.series.speed_down_kbit, data.series.speed_up_kbit)});
        const sums = buckets(used.hourly, hours);
        render(root.querySelector('[data-chart="traffic"]'), {title: 'Internet traffic', kind: 'bar', format: 'bytes', times: sums.times, series: pair(sums.down, sums.up)});
        showPing(root, data.ping, chart);
        showRouterLatency(root, data.router_latency, chart);
    }

    /* The router's own measurement (FRITZ!Box rt_latency): AVM documents no unit, so it is shown as reported. */
    function showRouterLatency(root, latency, chart) {
        const {formats, when} = window.NetSentryCharts;
        const ratio = latency.ratio_to_ping;
        let hint = 'no ping to compare with';
        if (ratio !== null) hint = `about ${formats.raw(ratio)} × our ping time (${latency.compared} intervals)`;
        tile(root, 'router-latency', latency.current ? formats.raw(latency.current.raw) : '–',
            latency.current ? `raw value, ${when(latency.current.at)}; ${hint}` : 'the router reported none in this period');
        const box = root.querySelector('[data-chart="router-latency"]');
        // Only routers that measure (FRITZ!Box mesh) have this: leave the space to the other charts otherwise.
        box.hidden = !latency.series.raw.some(value => value !== null);
        const tileBox = root.querySelector('[data-tile="router-latency"]');
        if (tileBox) tileBox.hidden = box.hidden && !latency.current;
        if (box.hidden) return;
        chart('router-latency', {
            title: 'Latency measured by the router', format: 'raw', zero: true,
            note: 'Raw value as the router reports it: AVM documents no unit. ' +
                (ratio !== null ? `It runs at about ${formats.raw(ratio)} × our own ping time to this device.` : ''),
            series: [
                {name: 'Average', values: latency.series.raw, color: 'chart-important'},
                {name: 'Highest', values: latency.series.raw_max, color: 'chart-important', dashed: true},
            ],
        });
    }

    function showPing(root, ping, chart) {
        const {formats} = window.NetSentryCharts;
        tile(root, 'ping', ping.rtt_ms === null ? '–' : formats.ms(ping.rtt_ms),
            ping.rtt_max_ms === null ? 'no replies in this period' : 'average, highest ' + formats.ms(ping.rtt_max_ms));
        tile(root, 'loss', ping.loss_percent === null ? '–' : formats.percent(ping.loss_percent),
            ping.attempts ? `${formats.count(ping.attempts - ping.replies)} of ${formats.count(ping.attempts)} pings lost` : 'not pinged in this period');
        const empty = 'Not pinged in this period.';
        chart('ping', {title: 'Ping time', format: 'ms', zero: true, empty, series: [
            {name: 'Average', values: ping.series.rtt_ms, color: 'chart-down'},
            {name: 'Highest', values: ping.series.rtt_max_ms, color: 'chart-down', dashed: true},
        ]});
        chart('loss', {title: 'Packet loss', format: 'percent', zero: true, empty, series: [
            {name: 'Lost', values: ping.series.loss_percent, color: 'chart-up'},
        ]});
    }

    function start(root) {
        const range = root.querySelector('[data-range]');
        const router = root.querySelector('[data-router]');
        const status = root.querySelector('[data-status]');
        const device = root.dataset.mac;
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
                        root.querySelectorAll('[data-fritzbox-only]').forEach(node => { node.hidden = asus; });
                        root.querySelectorAll('[data-asus-only]').forEach(node => { node.hidden = !showLinks; });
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
                if (mine === request) status.textContent = error.message;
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
            if (!document.hidden && !root.querySelector('.chart-plot:hover, .chart-plot :focus, .chart-table[open]')) load();
        }, 60000);
        load();
    }
    const init = () => document.querySelectorAll('[data-history]').forEach(start);
    if (document.readyState === 'complete') init();
    else document.addEventListener('DOMContentLoaded', init);
})();
