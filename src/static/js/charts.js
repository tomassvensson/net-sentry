/* A small SVG chart module: line, bar, stacked area and period charts.
 * Every chart has a crosshair tooltip (pointer and arrow keys), a legend for two or more series and a table. */
/** @typedef {'bits' | 'kbit' | 'bytes' | 'db' | 'dbm' | 'ms' | 'seconds' | 'raw' | 'percent' | 'count'} ChartFormat */
/** @typedef {{name: string, color: string}} ChartLegendEntry */
/** @typedef {ChartLegendEntry & {values: (number | null)[]}} ChartSeries */
/** @typedef {{title: string, note?: string, empty?: string, legend?: ChartLegendEntry[]}} ChartFrameSpec */
/** @typedef {ChartFrameSpec & {kind?: 'line' | 'bar' | 'stack', format: ChartFormat, times: string[], series: ChartSeries[], zero?: boolean, shade?: boolean[], start?: string, end?: string, gapMs?: number}} ChartSeriesSpec */
/** @typedef {[start: string, end: string, kind?: string, color?: string]} ChartSpan */
/** @typedef {{label: string, hint: string, color: string, kind: string, spans: ChartSpan[]}} ChartPeriodRow */
/** @typedef {ChartFrameSpec & {start: string, end: string, rows: ChartPeriodRow[], columns?: string[]}} ChartPeriodsSpec */
/** @typedef {ChartFrameSpec & {format: ChartFormat, values: (number | null)[][], rows: string[], columns: string[], color?: string, unit?: string}} ChartHeatmapSpec */
/** @typedef {{x: number | null, y: number | null, size?: number, label?: string}} ChartPointInput */
/** @typedef {{x: number, y: number, size?: number, label?: string}} ChartPoint */
/** @typedef {ChartFrameSpec & {points: ChartPointInput[], x: {format: ChartFormat, label: string}, y: {format: ChartFormat, label: string, zero?: boolean}, color?: string, sizeLabel?: string}} ChartScatterSpec */
/** @typedef {ChartFrameSpec & {x: number[], series: ChartSeries[], xFormat: ChartFormat, xLabel: string, yLabel: string, step?: boolean}} ChartCurvesSpec */
/** @typedef {HTMLElement & {stopChart?: (() => void) | null}} ChartHost */
/** @typedef {{name: string, value: string, color?: string}} ChartTipLine */

(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    const NS = 'http://www.w3.org/2000/svg';
    const HEIGHT = 190;
    const PAD = {top: 10, right: 12, bottom: 24, left: 62};

    /** An SVG element whose attributes may be given as numbers (the browser turns them into text). */
    /** @typedef {SVGElement & {setAttribute(name: string, value: string | number): void}} SvgNode */
    /**
     * @param {string} tag
     * @param {Record<string, string | number>} [attributes]
     * @param {Element | null} [parent]
     * @returns {SvgNode}
     */
    function svg(tag, attributes = {}, parent = null) {
        const node = /** @type {SvgNode} */ (document.createElementNS(NS, tag));
        Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, value));
        if (parent) parent.append(node);
        return node;
    }
    /** @param {number} value */
    function number(value) {
        const size = Math.abs(value);
        const digits = size >= 20 ? 0 : size >= 1 ? 1 : size === 0 ? 0 : 2;
        return String(Number(value.toFixed(digits)));
    }
    /**
     * @param {number} value
     * @param {string[]} units
     * @param {number} [unitStep]
     */
    function scaled(value, units, unitStep = 1000) {
        let index = 0;
        let shown = value;
        while (Math.abs(shown) >= unitStep && index < units.length - 1) { shown /= unitStep; index++; }
        return number(shown) + ' ' + units[index];
    }
    /** @type {Record<ChartFormat, (value: number) => string>} */
    const formats = {
        bits: value => scaled(value, ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']),
        kbit: value => scaled(value, ['kbit/s', 'Mbit/s', 'Gbit/s']),
        bytes: value => scaled(value, ['B', 'kB', 'MB', 'GB', 'TB']),
        db: value => number(value) + ' dB',
        dbm: value => number(value) + ' dBm',
        ms: value => number(value) + ' ms',
        seconds: value => number(value) + ' s',
        raw: value => value.toLocaleString(undefined, {maximumFractionDigits: 1}),
        percent: value => number(value) + ' %',
        count: value => scaled(value, ['', 'k', 'M', 'G']).trim(),
    };
    /** @param {number} seconds */
    function duration(seconds) {
        const minutes = Math.round(seconds / 60);
        if (minutes < 1) return '<1 min';
        if (minutes < 60) return minutes + ' min';
        const hours = Math.floor(minutes / 60);
        if (hours < 48) return hours + ' h' + (minutes % 60 ? ' ' + minutes % 60 + ' min' : '');
        return Math.floor(hours / 24) + ' d' + (hours % 24 ? ' ' + hours % 24 + ' h' : '');
    }
    /**
     * @param {string | number} time
     * @param {boolean} [long]
     */
    function when(time, long = true) {
        const date = new Date(time);
        return window.NetSentryTime ? window.NetSentryTime.format(date, long ? 'weekday' : 'short') : date.toISOString();
    }
    /**
     * @param {number} low
     * @param {number} high
     * @param {boolean} whole
     */
    function ticks(low, high, whole) {
        const raw = Math.max((high - low) / 4 || 1, whole ? 1 : 0);
        const power = 10 ** Math.floor(Math.log10(raw));
        const step = /** @type {number} */ ([1, 2, 5, 10].find(factor => factor * power >= raw)) * power;  // 10 * power is always >= raw
        /** @type {number[]} */
        const result = [];
        for (let index = Math.floor(low / step); result.length < 12; index++) {
            result.push(index * step);
            if (index * step >= high) break;
        }
        if (result.length < 2) result.push(result[0] + step);
        return result;
    }
    /**
     * @param {Element} root
     * @param {number} start
     * @param {number} end
     * @param {(time: number) => number} x
     * @param {number} bottom
     * @param {number} width
     */
    function timeAxis(root, start, end, x, bottom, width) {
        const span = end - start;
        const count = Math.max(2, Math.min(7, Math.floor(width / 125)));
        const minute = 60000;
        const hour = 60 * minute;
        const steps = [...[1, 2, 5, 10, 15, 30].map(value => value * minute),
            ...[1, 2, 3, 6, 12, 24, 48, 168, 336, 720].map(value => value * hour)];
        const step = steps.find(value => span / value <= count) || steps[steps.length - 1];
        const at = new Date(start);
        at.setSeconds(0, 0);
        if (step < hour) at.setMinutes(Math.floor(at.getMinutes() / (step / minute)) * (step / minute));
        else at.setMinutes(0);
        if (step >= 24 * hour) at.setHours(0);
        else if (step >= hour) at.setHours(Math.floor(at.getHours() / (step / hour)) * (step / hour));
        /** @param {number} time */
        const textFor = time => {
            const label = when(time, false);
            return step >= 24 * hour ? label.split(' ')[0] : span > 36 * hour ? label : label.split(' ')[1];
        };
        /** @type {{place: number, text: string}[]} */
        let labels = [];
        for (let guard = 0; guard < 40 && at.getTime() <= end; guard++) {
            const time = at.getTime();
            if (time >= start) {
                const text = textFor(time);
                const place = x(time);
                const half = text.length * 3.3;
                if (place - half >= 0 && place + half <= width) {
                    labels.push({place, text});
                }
            }
            if (step >= 24 * hour) at.setDate(at.getDate() + step / (24 * hour));
            else at.setTime(time + step);
        }
        // One time alone gives no scale: label both ends instead.
        if (labels.length < 2 && span > 0) {
            labels = [start, end].map(time => {
                const text = textFor(time);
                return {place: Math.max(text.length * 3.3, Math.min(width - text.length * 3.3, x(time))), text};
            });
        }
        labels.forEach(({place, text}) => {
            svg('text', {x: place, y: bottom + 17, 'text-anchor': 'middle', class: 'chart-tick'}, root).textContent = text;
        });
    }

    /**
     * @param {HTMLElement} host
     * @param {ChartFrameSpec & {series?: ChartLegendEntry[]}} spec
     */
    function frame(host, spec) {
        host.replaceChildren();
        host.classList.add('chart');
        host.append(el('h3', 'chart-title', spec.title));
        if (spec.note) host.append(el('p', 'chart-note', spec.note));
        const named = spec.legend || (spec.series && spec.series.length > 1 ? spec.series : []);
        if (named.length) {
            const legend = el('ul', 'chart-legend');
            named.forEach(series => {
                const item = el('li');
                const key = el('span', 'chart-key');
                key.style.setProperty('--key', 'var(--' + series.color + ')');
                item.append(key, series.name);
                legend.append(item);
            });
            host.append(legend);
        }
        const plot = el('div', 'chart-plot');
        host.append(plot);
        return plot;
    }
    /**
     * @param {HTMLElement} host
     * @param {string[]} headings
     * @param {() => string[][]} rows
     * @param {boolean} open
     */
    function tableView(host, headings, rows, open) {
        const details = el('details', 'chart-table');
        details.append(el('summary', '', 'Show as table'));
        let filled = false;
        const fill = () => {
            if (filled || !details.open) return;
            filled = true;
            const scroll = el('div', 'chart-scroll');
            const table = el('table');
            const head = el('tr');
            headings.forEach(text => head.append(el('th', '', text)));
            table.append(el('thead'), el('tbody'));
            /** @type {HTMLTableSectionElement} */ (table.tHead).append(head);
            rows().forEach(row => {
                const line = el('tr');
                row.forEach(text => line.append(el('td', '', text)));
                table.tBodies[0].append(line);
            });
            scroll.append(table);
            details.append(scroll);
        };
        details.addEventListener('toggle', fill);
        host.append(details);
        if (open) { details.open = true; fill(); }
    }
    /**
     * @param {HTMLElement} plot
     * @param {number} left
     * @param {number} top
     * @param {string} title
     * @param {ChartTipLine[]} lines
     */
    function tooltip(plot, left, top, title, lines) {
        /** @type {HTMLElement | null} */
        let tip = plot.querySelector('.chart-tip');
        if (!tip) {
            tip = el('div', 'chart-tip');
            tip.setAttribute('role', 'status');
            plot.append(tip);
        }
        tip.replaceChildren(el('strong', '', title));
        lines.forEach(line => {
            const row = el('div', 'chart-tip-row');
            if (line.color) {
                const key = el('span', 'chart-key');
                key.style.setProperty('--key', 'var(--' + line.color + ')');
                row.append(key);
            }
            row.append(el('b', '', line.value), ' ' + line.name);
            tip.append(row);
        });
        tip.hidden = false;
        const room = plot.clientWidth - tip.offsetWidth;
        const beside = left + 12 <= room ? left + 12 : left - tip.offsetWidth - 12;
        tip.style.left = Math.max(0, Math.min(room, beside)) + 'px';
        tip.style.top = top + 'px';
    }
    /** @param {HTMLElement} plot */
    function hideTip(plot) {
        const tip = /** @type {HTMLElement | null} */ (plot.querySelector('.chart-tip'));
        if (tip) tip.hidden = true;
    }
    /**
     * @param {HTMLElement} plot
     * @param {(width: number) => void} draw
     */
    function observe(plot, draw) {
        let width = 0;
        const redraw = () => {
            const next = Math.floor(plot.clientWidth);
            if (next && next !== width) { width = next; draw(next); }
        };
        const observer = new ResizeObserver(redraw);
        observer.observe(plot);
        redraw();
        return () => observer.disconnect();
    }

    /**
     * @param {HTMLElement} plot
     * @param {ChartSeriesSpec} spec
     * @param {number} width
     */
    function drawSeries(plot, spec, width) {
        const times = spec.times.map(time => Date.parse(time));
        const step = times.length > 1 ? times[1] - times[0] : 3600000;
        const bars = spec.kind === 'bar';
        const stacked = spec.kind === 'stack';
        const start = spec.start ? Date.parse(spec.start) : times[0];
        const end = spec.end ? Date.parse(spec.end) : times[times.length - 1] + (bars ? step : 0);
        /** @type {{base: number[], top: (number | null)[]}[]} */
        const tops = [];
        let below = times.map(() => 0);
        if (stacked) {
            spec.series.forEach(series => {
                const top = series.values.map((value, index) => (value === null ? null : below[index] + value));
                tops.push({base: below.slice(), top});
                below = below.map((value, index) => value + (series.values[index] || 0));
            });
        }
        const shown = stacked ? below : spec.series.flatMap(series => series.values).filter(value => value !== null);
        let low = shown.reduce((a, b) => Math.min(a, b), Infinity);
        let high = shown.reduce((a, b) => Math.max(a, b), -Infinity);
        if (bars || stacked || spec.zero) low = Math.min(0, low);
        else {
            const room = Math.max((high - low) * 0.15, Math.abs(high) * 0.02, 1);
            low = low >= 0 ? Math.max(0, low - room) : low - room;
            high = high <= 0 ? Math.min(0, high + room) : high + room;
        }
        if (high <= low) high = low + 1;
        const yTicks = ticks(low, high, ['count', 'dbm'].includes(spec.format));
        low = yTicks[0];
        high = yTicks[yTicks.length - 1];
        const right = width - PAD.right;
        const bottom = HEIGHT - PAD.bottom;
        /** @param {number} time */
        const x = time => PAD.left + (time - start) / ((end - start) || 1) * (right - PAD.left);
        /** @param {number} value */
        const y = value => bottom - (value - low) / (high - low) * (bottom - PAD.top);
        const format = formats[spec.format];

        const root = svg('svg', {
            width, height: HEIGHT, viewBox: `0 0 ${width} ${HEIGHT}`, tabindex: 0, role: 'img',
            'aria-label': spec.title + '. Arrow keys read the values; a table follows.',
        });
        (spec.shade || []).forEach((on, index) => {
            if (!on) return;
            const from = x(times[index]);
            const next = times[index + 1];
            const until = spec.gapMs ? (next - times[index] <= spec.gapMs ? next : times[index]) : times[index] + step;
            const band = Math.max(2, x(until) - from);
            svg('rect', {x: from, y: PAD.top, width: band, height: bottom - PAD.top, class: 'chart-offline'}, root);
        });
        yTicks.forEach(value => {
            svg('line', {x1: PAD.left, x2: right, y1: y(value), y2: y(value), class: 'chart-grid'}, root);
            svg('text', {x: PAD.left - 6, y: y(value) + 4, 'text-anchor': 'end', class: 'chart-tick'}, root).textContent = format(value);
        });
        timeAxis(root, start, end, x, bottom, width);

        if (bars) {
            const slot = (right - PAD.left) / times.length;
            const space = slot < 12 ? 0.5 : 2;
            const each = Math.max(1, Math.min(24, slot * 0.85 / spec.series.length - space));
            const group = spec.series.length * each + (spec.series.length - 1) * space;
            spec.series.forEach((series, order) => {
                series.values.forEach((value, index) => {
                    if (!value) return;
                    const left = x(times[index]) + (slot - group) / 2 + order * (each + space);
                    const top = y(value);
                    const r = Math.min(4, each / 2, bottom - top);
                    const d = `M${left},${bottom}V${top + r}Q${left},${top} ${left + r},${top}` +
                        `H${left + each - r}Q${left + each},${top} ${left + each},${top + r}V${bottom}Z`;
                    svg('path', {d, style: `fill:var(--${series.color})`}, root);
                });
            });
        } else {
            spec.series.forEach((series, order) => {
                // Only indexes of readings that are not null are ever in `run` below.
                const values = /** @type {number[]} */ (stacked ? tops[order].top : series.values);
                /** @type {number[]} */
                let run = [];
                const flush = () => {
                    if (!run.length) return;
                    const points = run.map(index => `${x(times[index])},${y(values[index])}`);
                    if (stacked) {
                        const base = run.map(index => `${x(times[index])},${y(tops[order].base[index])}`).reverse();
                        // A lone reading would be an area without width, so give it a visible sliver.
                        if (run.length === 1) {
                            const index = run[0];
                            const height = y(tops[order].base[index]) - y(values[index]);
                            svg('rect', {x: x(times[index]) - 2, y: y(values[index]), width: 4, height, style: `fill:var(--${series.color})`}, root);
                        } else {
                            svg('path', {d: `M${points.join('L')}L${base.join('L')}Z`, class: times.length > 100 ? 'chart-area dense' : 'chart-area', style: `fill:var(--${series.color})`}, root);
                        }
                    } else if (run.length === 1) {
                        svg('circle', {cx: x(times[run[0]]), cy: y(values[run[0]]), r: 4, class: 'chart-dot', style: `fill:var(--${series.color})`}, root);
                    } else {
                                                svg('path', {d: 'M' + points.join('L'), class: 'chart-line', style: `stroke:var(--${series.color})`}, root);
                    }
                    run = [];
                };
                values.forEach((/** @type {number | null} */ value, index) => {
                    if (value === null || (spec.gapMs && index && times[index] - times[index - 1] > spec.gapMs)) flush();
                    if (value !== null) run.push(index);
                });
                flush();
            });
        }

        const cross = svg('line', {y1: PAD.top, y2: bottom, class: 'chart-cross', visibility: 'hidden'}, root);
        const markers = svg('g', {}, root);
        let chosen = times.length - 1;
        /** @param {number} index */
        const show = index => {
            chosen = Math.max(0, Math.min(times.length - 1, index));
            const place = x(times[chosen] + (bars ? step / 2 : 0));
            cross.setAttribute('x1', place);
            cross.setAttribute('x2', place);
            cross.setAttribute('visibility', 'visible');
            markers.replaceChildren();
            /** @type {ChartTipLine[]} */
            const lines = spec.series.map((series, order) => {
                const value = series.values[chosen];
                if (!bars && value !== null) {
                    const height = /** @type {number} */ (stacked ? tops[order].top[chosen] : value);
                    svg('circle', {cx: place, cy: y(height), r: 4, class: 'chart-dot', style: `fill:var(--${series.color})`}, markers);
                }
                return {name: series.name, color: series.color, value: value === null ? 'no data' : format(value)};
            });
            if (stacked) lines.reverse(); // in the order they are stacked on screen
            if (spec.shade && spec.shade[chosen]) lines.push({name: 'in this interval', value: 'Offline'});
            tooltip(plot, place, PAD.top, spec.gapMs ? window.NetSentryTime.format(new Date(times[chosen]), 'datetime') : when(times[chosen]), lines);
        };
        const hide = () => {
            cross.setAttribute('visibility', 'hidden');
            markers.replaceChildren();
            hideTip(plot);
        };
        root.addEventListener('pointermove', event => {
            const at = start + (event.clientX - root.getBoundingClientRect().left - PAD.left) / (right - PAD.left) * (end - start);
            if (!spec.gapMs) {
                show((bars ? Math.floor : Math.round)((at - start) / step));
                return;
            }
            let left = 0;
            let last = times.length - 1;
            while (left < last) {
                const mid = Math.floor((left + last) / 2);
                if (times[mid] < at) left = mid + 1;
                else last = mid;
            }
            const nearest = left && at - times[left - 1] < times[left] - at ? left - 1 : left;
            if (Math.abs(times[nearest] - at) > spec.gapMs) hide();
            else show(nearest);
        });
        root.addEventListener('pointerleave', hide);
        root.addEventListener('focus', () => show(chosen));
        root.addEventListener('blur', hide);
        root.addEventListener('keydown', event => {
            /** @type {Record<string, number>} */
            const move = {ArrowLeft: chosen - 1, ArrowRight: chosen + 1, Home: 0, End: times.length - 1};
            if (event.key === 'Escape') hide();
            if (!(event.key in move)) return;
            event.preventDefault();
            show(move[event.key]);
        });
        plot.replaceChildren(root);
    }

    /**
     * @param {ChartHost} host
     * @param {ChartSeriesSpec} spec
     */
    function render(host, spec) {
        if (host.stopChart) host.stopChart();
        const wasOpen = Boolean(host.querySelector('.chart-table[open]'));
        const plot = frame(host, spec);
        plot.style.height = HEIGHT + 'px';
        if (!spec.series.some(series => series.values.some(value => value !== null))) {
            plot.append(el('p', 'chart-empty', spec.empty || 'No data in this period.'));
            host.stopChart = null;
            return;
        }
        host.stopChart = observe(plot, width => drawSeries(plot, spec, width));
        tableView(host, ['Time', ...spec.series.map(series => series.name)], () => spec.times
            .map((time, index) => /** @type {[string, (number | null)[]]} */ ([time, spec.series.map(series => series.values[index])]))
            .filter(([, values]) => values.some(value => value !== null))
            .reverse()
            .map(([time, values]) => [spec.gapMs ? window.NetSentryTime.format(new Date(time), 'datetime') : when(time), ...values.map(value => (value === null ? '–' : formats[spec.format](value)))]), wasOpen);
    }

    /* Rows of periods on one time axis. rows: [{label, hint, color, kind, spans: [[start, end, kind?, color?]]}];
     * a span's own kind and color win over the row's. columns: headings of the table (default: device, priority). */
    /**
     * @param {ChartHost} host
     * @param {ChartPeriodsSpec} spec
     */
    function periods(host, spec) {
        if (host.stopChart) host.stopChart();
        const wasOpen = Boolean(host.querySelector('.chart-table[open]'));
        const plot = frame(host, spec);
        if (!spec.rows.length) {
            plot.append(el('p', 'chart-empty', spec.empty));
            host.stopChart = null;
            return;
        }
        const rowHeight = 30;
        const height = spec.rows.length * rowHeight + PAD.bottom;
        plot.style.height = height + 'px';
        const start = Date.parse(spec.start);
        const end = Date.parse(spec.end);
        host.stopChart = observe(plot, width => {
            const left = Math.min(190, Math.floor(width * 0.4));
            const right = width - PAD.right;
            /** @param {number} time */
            const x = time => left + (time - start) / (end - start) * (right - left);
            const root = svg('svg', {width, height, viewBox: `0 0 ${width} ${height}`, 'aria-label': spec.title, role: 'group'});
            spec.rows.forEach((row, index) => {
                const middle = index * rowHeight + rowHeight / 2;
                const label = svg('text', {x: 0, y: middle + 4, class: 'chart-label'}, root);
                const room = Math.max(6, Math.floor((left - 8) / 7));
                label.textContent = row.label.length > room ? row.label.slice(0, room - 1) + '…' : row.label;
                svg('title', {}, label).textContent = row.hint;
                svg('line', {x1: left, x2: right, y1: middle, y2: middle, class: 'chart-grid'}, root);
                row.spans.forEach(([since, until, spanKind, spanColor]) => {
                    const kind = spanKind || row.kind;
                    const color = spanColor || row.color;
                    const from = x(Date.parse(since));
                    const wide = Math.max(4, x(Date.parse(until)) - from);
                    const bar = svg('rect', {
                        x: Math.min(from, right - wide), y: middle - 7, width: wide, height: 14, rx: 4, tabindex: 0,
                        class: 'chart-span', style: `fill:var(--${color})`,
                        'aria-label': `${row.hint}, ${kind}: ${when(since)} to ${when(until)}`,
                    }, root);
                    const show = () => tooltip(plot, from, middle + 10, row.hint, [
                        {name: kind, color, value: duration((Date.parse(until) - Date.parse(since)) / 1000)},
                        {name: 'start', value: when(since)},
                        {name: 'end', value: when(until)},
                    ]);
                    ['pointerenter', 'focus'].forEach(name => bar.addEventListener(name, show));
                    ['pointerleave', 'blur'].forEach(name => bar.addEventListener(name, () => hideTip(plot)));
                });
            });
            timeAxis(root, start, end, x, height - PAD.bottom, width);
            plot.replaceChildren(root);
        });
        tableView(host, spec.columns || ['Device', 'Priority', 'From', 'To'], () => spec.rows.flatMap(row =>
            row.spans.map(([since, until, kind]) => [row.hint, kind || row.kind, when(since), when(until)])), wasOpen);
    }

    /* A grid of values, e.g. weekdays by hours. values: rows of numbers or null; darker = more. */
    /**
     * @param {ChartHost} host
     * @param {ChartHeatmapSpec} spec
     */
    function heatmap(host, spec) {
        if (host.stopChart) host.stopChart();
        const wasOpen = Boolean(host.querySelector('.chart-table[open]'));
        const plot = frame(host, spec);
        const format = formats[spec.format];
        const all = spec.values.flat().filter(value => value !== null);
        if (!all.length) {
            plot.append(el('p', 'chart-empty', spec.empty || 'No data in this period.'));
            host.stopChart = null;
            return;
        }
        const high = Math.max(...all) || 1;
        const rows = spec.rows.length;
        const columns = spec.columns.length;
        const cellHeight = 22;
        const top = 4;
        const height = top + rows * cellHeight + PAD.bottom;
        plot.style.height = height + 'px';
        /** @type {[number, number]} */
        let chosen = [0, 0];
        host.stopChart = observe(plot, width => {
            const left = 40;
            const cell = (width - left - PAD.right) / columns;
            const root = svg('svg', {
                width, height, viewBox: `0 0 ${width} ${height}`, tabindex: 0, role: 'img',
                'aria-label': spec.title + '. Arrow keys read the values; a table follows.',
            });
            /** @type {SVGElement[]} */
            const cells = [];
            spec.values.forEach((line, row) => {
                svg('text', {x: 0, y: top + row * cellHeight + 15, class: 'chart-tick'}, root).textContent = spec.rows[row];
                line.forEach((value, column) => {
                    const share = value === null ? 0 : Math.round(8 + 87 * value / high);
                    const rect = svg('rect', {
                        x: left + column * cell + 1, y: top + row * cellHeight + 1, width: Math.max(1, cell - 2), height: cellHeight - 2, rx: 3,
                        class: value === null ? 'chart-heat empty' : 'chart-heat',
                        style: value === null ? '' : `fill:color-mix(in srgb, var(--${spec.color || 'chart-down'}) ${share}%, var(--chart-surface))`,
                    }, root);
                    cells.push(rect);
                });
            });
            const every = cell < 18 ? 3 : 1;
            spec.columns.forEach((label, column) => {
                if (column % every) return;
                svg('text', {x: left + column * cell + cell / 2, y: top + rows * cellHeight + 15, 'text-anchor': 'middle', class: 'chart-tick'}, root).textContent = label;
            });
            const focus = svg('rect', {class: 'chart-heat-focus', visibility: 'hidden', rx: 3}, root);
            /**
             * @param {number} row
             * @param {number} column
             */
            const show = (row, column) => {
                chosen = [Math.max(0, Math.min(rows - 1, row)), Math.max(0, Math.min(columns - 1, column))];
                const [r, c] = chosen;
                Object.entries({x: left + c * cell, y: top + r * cellHeight, width: cell, height: cellHeight}).forEach(([k, v]) => focus.setAttribute(k, v));
                focus.setAttribute('visibility', 'visible');
                const value = spec.values[r][c];
                tooltip(plot, left + c * cell + cell / 2, top + (r + 1) * cellHeight, `${spec.rows[r]} ${spec.columns[c]}`,
                    [{name: spec.unit || '', value: value === null ? 'no data' : format(value)}]);
            };
            const hide = () => { focus.setAttribute('visibility', 'hidden'); hideTip(plot); };
            root.addEventListener('pointermove', event => {
                const box = root.getBoundingClientRect();
                const column = Math.floor((event.clientX - box.left - left) / cell);
                const row = Math.floor((event.clientY - box.top - top) / cellHeight);
                if (column < 0 || column >= columns || row < 0 || row >= rows) hide();
                else show(row, column);
            });
            root.addEventListener('pointerleave', hide);
            root.addEventListener('focus', () => show(...chosen));
            root.addEventListener('blur', hide);
            root.addEventListener('keydown', event => {
                const [r, c] = chosen;
                /** @type {Record<string, [number, number]>} */
                const move = {ArrowLeft: [r, c - 1], ArrowRight: [r, c + 1], ArrowUp: [r - 1, c], ArrowDown: [r + 1, c]};
                if (event.key === 'Escape') hide();
                if (!(event.key in move)) return;
                event.preventDefault();
                show(...move[event.key]);
            });
            plot.replaceChildren(root);
        });
        tableView(host, ['', ...spec.columns], () => spec.values.map((line, row) =>
            [spec.rows[row], ...line.map(value => (value === null ? '–' : format(value)))]), wasOpen);
    }

    /* Points on two numeric axes. points: [{x, y, size, label}]; bigger dots stand for more readings. */
    /**
     * @param {ChartHost} host
     * @param {ChartScatterSpec} spec
     */
    function scatter(host, spec) {
        if (host.stopChart) host.stopChart();
        const wasOpen = Boolean(host.querySelector('.chart-table[open]'));
        const plot = frame(host, spec);
        plot.style.height = HEIGHT + 'px';
        const points = /** @type {ChartPoint[]} */ (spec.points.filter(point => point.x !== null && point.y !== null)).sort((a, b) => a.x - b.x);
        if (!points.length) {
            plot.append(el('p', 'chart-empty', spec.empty || 'No data in this period.'));
            host.stopChart = null;
            return;
        }
        const xFormat = formats[spec.x.format];
        const yFormat = formats[spec.y.format];
        const biggest = Math.max(...points.map(point => point.size || 1));
        host.stopChart = observe(plot, width => {
            const xs = points.map(point => point.x);
            const ys = points.map(point => point.y);
            const xTicks = ticks(Math.min(...xs) - 1, Math.max(...xs) + 1, true);
            const yTicks = ticks(spec.y.zero ? 0 : Math.min(...ys), Math.max(...ys) || 1, false);
            const [xLow, xHigh] = [xTicks[0], xTicks[xTicks.length - 1]];
            const [yLow, yHigh] = [yTicks[0], yTicks[yTicks.length - 1]];
            const right = width - PAD.right;
            const bottom = HEIGHT - PAD.bottom;
            /** @param {number} value */
            const x = value => PAD.left + (value - xLow) / ((xHigh - xLow) || 1) * (right - PAD.left);
            /** @param {number} value */
            const y = value => bottom - (value - yLow) / ((yHigh - yLow) || 1) * (bottom - PAD.top);
            const root = svg('svg', {
                width, height: HEIGHT, viewBox: `0 0 ${width} ${HEIGHT}`, tabindex: 0, role: 'img',
                'aria-label': spec.title + '. Arrow keys read the points; a table follows.',
            });
            yTicks.forEach(value => {
                svg('line', {x1: PAD.left, x2: right, y1: y(value), y2: y(value), class: 'chart-grid'}, root);
                svg('text', {x: PAD.left - 6, y: y(value) + 4, 'text-anchor': 'end', class: 'chart-tick'}, root).textContent = yFormat(value);
            });
            const every = Math.ceil(xTicks.length / Math.max(2, Math.floor(width / 70)));
            xTicks.forEach((value, index) => {
                if (index % every) return;
                svg('text', {x: x(value), y: bottom + 17, 'text-anchor': 'middle', class: 'chart-tick'}, root).textContent = xFormat(value);
            });
            points.forEach(point => {
                const radius = 2.5 + 4.5 * Math.sqrt((point.size || 1) / biggest);
                svg('circle', {cx: x(point.x), cy: y(point.y), r: radius, class: 'chart-point', style: `fill:var(--${spec.color || 'chart-down'})`}, root);
            });
            const ring = svg('circle', {r: 8, class: 'chart-point-focus', visibility: 'hidden'}, root);
            let chosen = 0;
            /** @param {number} index */
            const show = index => {
                chosen = Math.max(0, Math.min(points.length - 1, index));
                const point = points[chosen];
                ring.setAttribute('cx', x(point.x));
                ring.setAttribute('cy', y(point.y));
                ring.setAttribute('visibility', 'visible');
                /** @type {ChartTipLine[]} */
                const lines = [{name: spec.x.label, value: xFormat(point.x)}, {name: spec.y.label, value: yFormat(point.y)}];
                if ((point.size || 0) > 1) lines.push({name: spec.sizeLabel || 'readings', value: String(point.size)});
                tooltip(plot, x(point.x), PAD.top, point.label || '', lines);
            };
            const hide = () => { ring.setAttribute('visibility', 'hidden'); hideTip(plot); };
            root.addEventListener('pointermove', event => {
                const box = root.getBoundingClientRect();
                const px = event.clientX - box.left;
                const py = event.clientY - box.top;
                let best = 0;
                let distance = Infinity;
                points.forEach((point, index) => {
                    const d = (x(point.x) - px) ** 2 + (y(point.y) - py) ** 2;
                    if (d < distance) { distance = d; best = index; }
                });
                if (distance > 900) hide(); else show(best);
            });
            root.addEventListener('pointerleave', hide);
            root.addEventListener('focus', () => show(chosen));
            root.addEventListener('blur', hide);
            root.addEventListener('keydown', event => {
                /** @type {Record<string, number>} */
                const move = {ArrowLeft: chosen - 1, ArrowRight: chosen + 1, Home: 0, End: points.length - 1};
                if (event.key === 'Escape') hide();
                if (!(event.key in move)) return;
                event.preventDefault();
                show(move[event.key]);
            });
            plot.replaceChildren(root);
        });
        tableView(host, [...(points.some(point => point.label) ? ['Device'] : []), spec.x.label, spec.y.label, spec.sizeLabel || 'Readings'],
            () => points.map(point => [...(points.some(p => p.label) ? [point.label || ''] : []), xFormat(point.x), yFormat(point.y), String(point.size || 1)]), wasOpen);
    }

    /* Smooth curves over a numeric axis. x: rising positions; every series has one value per position. */
    /**
     * @param {ChartHost} host
     * @param {ChartCurvesSpec} spec
     */
    function curves(host, spec) {
        if (host.stopChart) host.stopChart();
        const wasOpen = Boolean(host.querySelector('.chart-table[open]'));
        const plot = frame(host, spec);
        plot.style.height = HEIGHT + 'px';
        if (!spec.x.length) {
            plot.append(el('p', 'chart-empty', spec.empty || 'No data in this period.'));
            host.stopChart = null;
            return;
        }
        const xFormat = formats[spec.xFormat];
        host.stopChart = observe(plot, width => {
            // The axis ends where the data does: rounding it out to nice numbers would squeeze the curves.
            const [xLow, xHigh] = [spec.x[0], spec.x[spec.x.length - 1]];
            const xTicks = Array.from({length: Math.floor(xHigh / 10) - Math.ceil(xLow / 10) + 1}, (_, i) => (Math.ceil(xLow / 10) + i) * 10);
            const yTicks = ticks(0, Math.max(...spec.series.flatMap(series => series.values.map(value => value || 0))) || 1, false);
            const yHigh = yTicks[yTicks.length - 1];
            const right = width - PAD.right;
            const bottom = HEIGHT - PAD.bottom;
            /** @param {number} value */
            const x = value => PAD.left + (value - xLow) / ((xHigh - xLow) || 1) * (right - PAD.left);
            /** @param {number} value */
            const y = value => bottom - value / yHigh * (bottom - PAD.top);
            const root = svg('svg', {
                width, height: HEIGHT, viewBox: `0 0 ${width} ${HEIGHT}`, tabindex: 0, role: 'img',
                'aria-label': spec.title + '. Arrow keys read the curves; a table follows.',
            });
            yTicks.forEach(value => {
                svg('line', {x1: PAD.left, x2: right, y1: y(value), y2: y(value), class: 'chart-grid'}, root);
                svg('text', {x: PAD.left - 6, y: y(value) + 4, 'text-anchor': 'end', class: 'chart-tick'}, root).textContent = number(value);
            });
            const every = Math.ceil(xTicks.length / Math.max(2, Math.floor(width / 70)));
            xTicks.forEach((value, index) => {
                if (index % every) return;
                svg('text', {x: x(value), y: bottom + 17, 'text-anchor': 'middle', class: 'chart-tick'}, root).textContent = xFormat(value);
            });
            spec.series.forEach(series => {
                // A step chart holds each value for the whole unit around its position.
                const offsets = spec.step ? [-0.5, 0.5] : [0];
                const line = series.values.flatMap((value, index) =>
                    offsets.map(offset => `${x(Math.max(xLow, Math.min(xHigh, spec.x[index] + offset)))},${y(value || 0)}`)).join(' ');
                svg('polyline', {points: line, class: 'chart-line', style: `stroke:var(--${series.color})`}, root);
            });
            const cursor = svg('line', {y1: PAD.top, y2: bottom, class: 'chart-cross', visibility: 'hidden'}, root);
            let chosen = 0;
            /** @param {number} index */
            const show = index => {
                chosen = Math.max(0, Math.min(spec.x.length - 1, index));
                const at = x(spec.x[chosen]);
                cursor.setAttribute('x1', at);
                cursor.setAttribute('x2', at);
                cursor.setAttribute('visibility', 'visible');
                tooltip(plot, at, PAD.top, `${spec.xLabel} ${xFormat(spec.x[chosen])}`,
                    spec.series.map(series => ({name: series.name, value: number(series.values[chosen] || 0), color: series.color})));
            };
            const hide = () => { cursor.setAttribute('visibility', 'hidden'); hideTip(plot); };
            root.addEventListener('pointermove', event => {
                const share = (event.clientX - root.getBoundingClientRect().left - PAD.left) / (right - PAD.left);
                show(Math.round(xLow + share * (xHigh - xLow) - spec.x[0]));  // positions are 1 apart
            });
            root.addEventListener('pointerleave', hide);
            root.addEventListener('focus', () => show(chosen));
            root.addEventListener('blur', hide);
            root.addEventListener('keydown', event => {
                /** @type {Record<string, number>} */
                const move = {ArrowLeft: chosen - 1, ArrowRight: chosen + 1, Home: 0, End: spec.x.length - 1};
                if (event.key === 'Escape') hide();
                if (!(event.key in move)) return;
                event.preventDefault();
                show(move[event.key]);
            });
            plot.replaceChildren(root);
        });
        tableView(host, [spec.xLabel, ...spec.series.map(series => `${series.name}, ${spec.yLabel}`)],
            () => spec.x.map((value, index) => [xFormat(value), ...spec.series.map(series => number(series.values[index] || 0))]), wasOpen);
    }

    window.NetSentryCharts = {curves, render, periods, heatmap, scatter, formats, duration, number, when};
})();
