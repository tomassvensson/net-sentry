/* Presence calendar: one row per week (local time, Monday first), coloured by presence state. */
(() => {
    const root = document.getElementById('presence-calendar');
    if (!root) return;

    const mac = root.dataset.mac;
    const grid = root.querySelector('.pc-grid');
    const status = root.querySelector('.pc-status');
    const rangeLabel = root.querySelector('.pc-range');
    const weeksSelect = root.querySelector('.pc-weeks');
    const STATE_LABELS = {
        present: 'Present',
        absent: 'Absent (collector running)',
        collector_off: 'Collector not running',
        no_data: 'No collector history',
    };
    const DAY_NAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    const WEEKS_KEY = 'net-sentry-calendar-weeks';
    let offset = 0; // in pages of `weeks` weeks, 0 = ending with the current week
    // Start an async task without awaiting it; unexpected failures are logged, never unhandled.
    const run = promise => promise.catch(error => console.error(error));

    try {
        const saved = localStorage.getItem(WEEKS_KEY);
        if (saved && [...weeksSelect.options].some(o => o.value === saved)) weeksSelect.value = saved;
    } catch (_) { /* storage unavailable */ }

    function addDays(date, days) {
        const copy = new Date(date);
        copy.setDate(copy.getDate() + days); // local calendar days, DST-safe
        return copy;
    }
    function mondayOf(date) {
        const d = new Date(date.getFullYear(), date.getMonth(), date.getDate());
        return addDays(d, -((d.getDay() + 6) % 7));
    }
    const dateFormats = {};  // created once: Intl formatters are expensive
    function fmtDate(date, withYear) {
        const key = withYear ? 'year' : 'day';
        if (!dateFormats[key]) {
            dateFormats[key] = new Intl.DateTimeFormat(undefined, withYear
                ? {day: 'numeric', month: 'short', year: 'numeric'}
                : {day: 'numeric', month: 'short'});
        }
        return dateFormats[key].format(date);
    }
    function fmtTime(date) {
        return window.NetSentryTime ? window.NetSentryTime.format(date, 'weekday') : date.toISOString();
    }
    function fmtDuration(ms) {
        const minutes = Math.round(ms / 60000);
        if (minutes < 1) return '< 1 min';
        const d = Math.floor(minutes / 1440), h = Math.floor((minutes % 1440) / 60), m = minutes % 60;
        return [d && d + 'd', h && h + 'h', m && !d && m + 'm'].filter(Boolean).join(' ');
    }
    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function headerRow() {
        const row = el('div', 'pc-row pc-head');
        row.append(el('div', 'pc-label'));
        const track = el('div', 'pc-days');
        DAY_NAMES.forEach(name => {
            const day = el('div', 'pc-dayname');
            day.append(el('span', '', name));
            const ticks = el('span', 'pc-ticks');
            ['0', '6', '12', '18'].forEach(t => ticks.append(el('span', '', t)));
            day.append(ticks);
            track.append(day);
        });
        row.append(track, el('div', 'pc-total', 'Present'));
        return row;
    }

    function render(weekStarts, segments, now) {
        grid.replaceChildren(headerRow());
        weekStarts.forEach(weekStartDate => {
            const weekStart = weekStartDate.getTime();
            const weekEnd = addDays(weekStartDate, 7).getTime();
            const span = weekEnd - weekStart;
            const row = el('div', 'pc-row');
            const label = el('div', 'pc-label', fmtDate(weekStartDate) + ' – ' + fmtDate(addDays(weekStartDate, 6)));
            const track = el('div', 'pc-track');
            track.setAttribute('role', 'img');
            let presentMs = 0;
            const described = [];

            segments.forEach(seg => {
                const s = Math.max(seg.startDate, weekStart), e = Math.min(seg.endDate, weekEnd);
                if (e < s || (e === s && seg.endDate - seg.startDate > 0) || s >= weekEnd) return;
                const bar = el('div', 'pc-seg pc-' + seg.state + (e === s ? ' pc-instant' : ''));
                bar.style.left = ((s - weekStart) / span * 100) + '%';
                bar.style.width = ((e - s) / span * 100) + '%';
                const text = STATE_LABELS[seg.state] + ': ' + fmtTime(new Date(s)) + ' – ' + fmtTime(new Date(e)) + ' (' + fmtDuration(e - s) + ')';
                bar.title = text;
                track.append(bar);
                if (seg.state === 'present') { presentMs += e - s; described.push(text); }
            });
            if (now < weekEnd) {
                const futureStart = Math.max(now, weekStart);
                const future = el('div', 'pc-seg pc-future');
                future.style.left = ((futureStart - weekStart) / span * 100) + '%';
                future.style.width = ((weekEnd - futureStart) / span * 100) + '%';
                future.title = 'Future';
                track.append(future);
            }
            for (let day = 1; day < 7; day += 1) {
                const line = el('div', 'pc-midnight');
                line.style.left = ((addDays(weekStartDate, day).getTime() - weekStart) / span * 100) + '%';
                track.append(line);
            }
            if (now >= weekStart && now < weekEnd) {
                const marker = el('div', 'pc-now');
                marker.style.left = ((now - weekStart) / span * 100) + '%';
                marker.title = 'Now';
                track.append(marker);
            }
            track.setAttribute('aria-label', 'Week of ' + fmtDate(weekStartDate, true) + ': '
                + (described.length ? described.join('; ') : 'not present'));
            row.append(label, track, el('div', 'pc-total', presentMs ? fmtDuration(presentMs) : '—'));
            grid.append(row);
        });
    }

    async function load() {
        const weeks = Number(weeksSelect.value);
        const lastWeek = addDays(mondayOf(new Date()), -offset * weeks * 7);
        const first = addDays(lastWeek, -(weeks - 1) * 7);
        const end = addDays(lastWeek, 7);
        const weekStarts = Array.from({length: weeks}, (_, i) => addDays(first, i * 7));
        rangeLabel.textContent = fmtDate(first, true) + ' – ' + fmtDate(addDays(end, -1), true);
        root.querySelector('.pc-next').disabled = offset === 0;
        status.textContent = 'Loading…';
        const url = '/api/v1/devices/' + encodeURIComponent(mac) + '/presence?start='
            + encodeURIComponent(first.toISOString()) + '&end=' + encodeURIComponent(end.toISOString());
        try {
            const body = await window.NetSentryRequests.fetchJson('Load presence calendar', url, {credentials: 'same-origin'});
            const segments = body.segments.map(seg => ({
                state: seg.state,
                startDate: new Date(seg.start).getTime(),
                endDate: new Date(seg.end).getTime(),
            }));
            render(weekStarts, segments, new Date(body.now).getTime());
            status.textContent = segments.some(s => s.state === 'present') ? '' : 'The device was not seen in this period.';
        } catch (error) {
            console.error(error);
            status.textContent = error.message;
        }
    }

    weeksSelect.addEventListener('change', () => {
        try { localStorage.setItem(WEEKS_KEY, weeksSelect.value); } catch (_) { /* ignore */ }
        offset = 0;
        run(load());
    });
    root.querySelector('.pc-prev').addEventListener('click', () => { offset += 1; run(load()); });
    root.querySelector('.pc-next').addEventListener('click', () => { if (offset > 0) { offset -= 1; run(load()); } });
    root.querySelector('.pc-today').addEventListener('click', () => { offset = 0; run(load()); });
    run(load());
})();
