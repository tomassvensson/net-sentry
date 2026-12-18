/* The server owns chain membership. Place individual windows on a shared local-time axis. */
/**
 * One sighting of an address. The server sends `start` and `end` as ISO strings; they become milliseconds below.
 * `id`, `values` and `prev` are added in the loop that follows the parse.
 * @typedef {object} BleWindow
 * @property {string} mac
 * @property {number} start
 * @property {number} end
 * @property {number | null} signal
 * @property {number | null} low
 * @property {number | null} high
 * @property {number} scans
 * @property {number | null} chain
 * @property {number} id
 * @property {string[]} values  What the address advertised, in the order of `fields`.
 * @property {BleWindow} [prev]  The previous sighting in the same chain.
 */
/** What one address advertised, by field name (`name`, `vendor`, `type`, `power`, `companies`, ...). @typedef {Record<string, string | number | string[] | null>} BleRecord */
(() => {
    'use strict';
    const foundRoot = document.getElementById('ble-timeline');
    if (!foundRoot) return;
    const root = foundRoot;  // not null inside the functions below, too
    /** @type {(name: string) => HTMLElement} */
    const get = name => /** @type {HTMLElement} */ (root.querySelector('[data-' + name + ']'));
    /** @param {string} name */
    const getButton = name => /** @type {HTMLButtonElement} */ (get(name));
    const {records, windows, gap, jump} = /** @type {{records: Record<string, BleRecord>, windows: BleWindow[], gap: number, jump: number}} */ (
        JSON.parse(/** @type {string} */ (/** @type {HTMLElement} */ (document.getElementById('ble-time-data')).textContent)));
    const target = /** @type {HTMLElement} */ (document.getElementById('lookalikes')).dataset.mac;
    const scope = /** @type {HTMLSelectElement} */ (get('scope')), reference = /** @type {HTMLSelectElement} */ (get('reference')), bars = get('bars');
    const fields = {name: 'Name', vendor: 'Vendor', type: 'Address type', power: 'TX power',
        companies: 'Companies', services: 'Services', kinds: 'Message types'};
    /** @param {number | string} value @param {string} [style] */
    const stamp = (value, style) => window.NetSentryTime.format(new Date(value), style);
    /** @param {number | null | undefined} value */
    const signal = value => value == null ? 'Unknown' : value + ' dBm';
    /**
     * @template {keyof HTMLElementTagNameMap} K
     * @param {K} tag
     * @param {string | null} [text]
     * @param {string} [cls]
     * @returns {HTMLElementTagNameMap[K]}
     */
    const node = (tag, text, cls) => {
        const element = document.createElement(tag);
        if (text != null) element.textContent = text;
        if (cls) element.className = cls;
        return element;
    };
    /** @param {number} value */
    const number = value => Math.round(value * 10) / 10;
    /** @param {number} ms */
    function duration(ms) {
        const sec = Math.round(ms / 1000);
        if (sec < 60) return sec + ' s';
        if (sec < 3600) return Math.floor(sec / 60) + 'm ' + sec % 60 + 's';
        if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor(sec / 60) % 60 + 'm';
        return Math.floor(sec / 86400) + 'd ' + Math.floor(sec / 3600) % 24 + 'h';
    }
    /** @param {BleWindow} w */
    function properties(w) {
        const record = records[w.mac];
        return Object.keys(fields).map(key => {
            const value = record[key];
            if (Array.isArray(value)) return value.join(' · ');
            if (key === 'power' && value != null) return signal(/** @type {number} */ (value));
            return /** @type {string} */ (value || '');
        });
    }
    /** @type {Map<number | null, BleWindow>} */
    const previous = new Map();
    for (const [index, w] of windows.entries()) {
        w.id = index;
        // The JSON carries ISO strings here, which the typedef describes as the milliseconds they become.
        w.start = Date.parse(/** @type {string} */ (/** @type {unknown} */ (w.start)));
        w.end = Date.parse(/** @type {string} */ (/** @type {unknown} */ (w.end)));
        w.values = properties(w);
        w.prev = previous.get(w.chain);
        if (w.chain) previous.set(w.chain, w);
    }
    // Only windows with a chain are stored in `previous`, so every key is a number.
    const groups = /** @type {number[]} */ ([...previous.keys()]).sort((a,b) => a-b);
    scope.add(new Option('All sightings', 'all'));
    for (const group of groups) {
        const items = windows.filter(w => w.chain === group);
        const count = new Set(items.map(w => w.mac)).size;
        scope.add(new Option('Chain ' + group + ' · ' + count + ' addresses', String(group)));
    }
    if (groups.length && windows.some(w => !w.chain)) scope.add(new Option('Unlinked', 'none'));
    scope.disabled = scope.length === 1;
    reference.add(new Option('Automatic', 'auto'));
    for (const w of windows) reference.add(new Option(stamp(w.start, 'short') + ' · ' + w.mac, String(w.id)));

    /** @type {BleWindow} */
    let selected;
    /** @type {BleWindow[]} */
    let visible;
    /** @type {BleWindow[]} */
    let differences;
    let zoomed = false;
    /** @param {BleWindow} a @param {BleWindow} b */
    const overlaps = (a,b) => a.mac !== b.mac && a.start <= b.end && b.start <= a.end;
    function baseline() {
        if (reference.value !== 'auto') return windows[Number(reference.value)];
        if (selected.prev) return selected.prev;
        const candidates = windows.filter(w => w.mac !== selected.mac && w.mac === target);
        /** @param {BleWindow} w */
        const distance = w => Math.max(selected.start - w.end, w.start - selected.end, 0);
        return candidates.sort((a,b) => distance(a) - distance(b))[0]
            || visible.find(w => w !== selected) || windows.find(w => w !== selected);
    }
    /** @param {BleWindow} w */
    function classify(w) {
        if (overlaps(w, selected) || (w.prev && overlaps(w, w.prev))) return 'clash';
        if (!w.prev) return 'neutral';
        if (w.values.slice(4).every(v => !v) || w.prev.values.slice(4).every(v => !v)) return 'check';
        const delta = w.start - w.prev.end;
        if (delta <= 0 || delta > gap || w.signal == null || w.prev.signal == null || w.mac === w.prev.mac) return 'check';
        return Math.abs(w.signal - w.prev.signal) > jump ? 'check' : 'fit';
    }
    /** @param {BleWindow} base */
    function range(base) {
        const shown = zoomed ? [base, selected] : visible;
        const first = Math.min(...shown.map(w => w.start));
        const last = Math.max(...shown.map(w => w.end));
        const padding = Math.max(1000, (last-first) * .03);
        return [first-padding, last+padding];
    }
    /** @param {number} start @param {number} end */
    function axis(start, end) {
        const style = new Date(start).toDateString() === new Date(end).toDateString() ? 'datetime' : 'short';
        const ticks = Array.from({length: 5}, (_,i) => {
            const formatted = stamp(start + (end-start)*i/4, style);
            return node('span', style === 'short' ? formatted : formatted.slice(-8));
        });
        get('axis').replaceChildren(...ticks);
    }
    /** @param {BleWindow} w @param {number} start @param {number} end */
    function track(w, start, end) {
        const lane = node('span', null, 'bt-track');
        /** @param {number} t */
        const pct = t => Math.max(0, Math.min(100, 100*(t-start)/(end-start)));
        /** @param {'b' | 'i'} tag @param {number} from @param {number} to */
        function segment(tag, from, to) {
            if (to < start || from > end) return;
            const mark = node(tag);
            mark.style.left = pct(from) + '%';
            mark.style.width = (pct(to)-pct(from)) + '%';
            lane.append(mark);
        }
        if (w.prev && w.prev.end < w.start) segment('b', w.prev.end, w.start);
        segment('i', w.start, w.end);
        return lane;
    }
    function summarize() {
        const labels = Object.values(fields);
        const varying = labels.filter((_,i) => new Set(visible.map(w => w.values[i])).size > 1);
        const shared = labels.filter((label,i) => visible[0].values[i] && !varying.includes(label));
        const summary = get('summary');
        summary.replaceChildren();
        if (shared.length) summary.append(node('span','Same throughout · ' + shared.join(', '),'bt-common'));
        if (varying.length) summary.append(node('span','Varies · ' + varying.join(', '),'bt-change'));
        differences = visible.filter(w => w.prev && w.values.some((v,i) => v !== /** @type {BleWindow} */ (w.prev).values[i]));
        getButton('difference').disabled = differences.length === 0;
    }
    get('difference').addEventListener('click',() => {
        reference.value = 'auto';
        choose(differences.find(w => w.id > selected.id) || differences[0]);
    });
    /** @param {BleWindow} w */
    function changes(w) {
        if (!w.prev) return '—';
        const changed = Object.values(fields).filter((_,i) => w.values[i] !== /** @type {BleWindow} */ (w.prev).values[i]);
        if (changed.length > 1) return changed.length + ' differ';
        return changed[0] || (w.values.some(Boolean) ? 'Same' : 'Unknown');
    }
    /** @param {BleWindow} w */
    function gapLabel(w) {
        if (!w.prev) return '—';
        const diff = w.start - w.prev.end;
        return diff <= 0 ? 'Overlap' : duration(diff);
    }
    function overview() {
        const scroll = get('overview').scrollTop;
        const first = Math.min(...visible.map(w => w.start));
        const last = Math.max(...visible.map(w => w.end));
        const period = Math.max(1, last-first);
        const box = get('overview');
        const dates = node('div',null,'bt-dates');
        dates.append(node('span',stamp(first,'minute')),node('span',stamp(last,'minute')));
        box.replaceChildren(dates);
        /** @type {Map<number | null, HTMLElement>} */
        const lanes = new Map();
        for (const w of visible) {
            if (!lanes.has(w.chain)) {
                const lane = node('div',null,'bt-spark');
                const line = node('div',null,'bt-lane');
                const title = w.chain ? 'Chain ' + w.chain : 'Unlinked';
                line.append(node('span',title),lane);
                box.append(line);
                lanes.set(w.chain,lane);
            }
            const point = node('button',null,'bt-' + classify(w));
            point.type = 'button';
            point.dataset.index = String(w.id);
            point.style.left = Math.min(99.6,100*(w.start-first)/period) + '%';
            point.style.width = 100*(w.end-w.start)/period + '%';
            const strength = w.signal == null ? 0 : Math.max(0, Math.min(1, (w.signal+100)/75));
            point.style.bottom = 5 + strength*72 + '%';
            if (w.signal == null) point.classList.add('bt-no-signal');
            point.title = w.mac + ' · ' + stamp(w.start) + ' · ' + signal(w.signal);
            point.setAttribute('aria-label',point.title);
            point.setAttribute('aria-pressed',String(w === selected));
            point.tabIndex = -1; // The same points are keyboard accessible in the table.
            /** @type {HTMLElement} */ (lanes.get(w.chain)).append(point);
        }
        box.scrollTop = scroll;
        const lane = /** @type {HTMLElement} */ (lanes.get(selected.chain));
        if (lane.offsetTop < box.scrollTop || lane.offsetTop + lane.offsetHeight > box.scrollTop + box.clientHeight) {
            box.scrollTop = lane.offsetTop - box.clientHeight/2;
        }
    }
    /** @param {BleWindow} w @param {number} start @param {number} end */
    function row(w, start, end) {
        const tone = classify(w);
        const button = node('button', null, 'bt-line bt-' + tone);
        button.type = 'button';
        button.dataset.index = String(w.id);
        button.setAttribute('aria-pressed', String(w === selected));
        const label = (w.chain || '–') + ' · ' + w.mac;
        const diff = changes(w);
        if (w.mac === target) button.classList.add('bt-target');
        const clash = overlaps(w, selected);
        const gapText = clash ? 'Overlap' : gapLabel(w);
        button.title = [label, stamp(w.start) + ' – ' + stamp(w.end), signal(w.signal), gapText, diff].join(' · ');
        button.setAttribute('aria-label', button.title);
        const code = node('code',label);
        code.dataset.short = (w.chain || '–') + ' · …' + w.mac.slice(-5);
        button.append(code, track(w, start, end), node('span', gapText, 'bt-gap'),
            node('span', signal(w.signal)), node('span', diff, ['—','Same','Unknown'].includes(diff) ? '' : 'bt-change'));
        return button;
    }
    /** @param {string} label @param {string} [left] @param {string} [right] @param {boolean} [same] */
    function valueRow(label, left, right, same = false) {
        const line = node('div', null, 'bt-values');
        line.append(node('span', label));
        if (same) line.append(node('span', left, 'bt-same'));
        else line.append(node('span', left || 'Unknown'), node('span', right || 'Unknown'));
        return line;
    }
    /** @param {BleWindow} w */
    function reading(w) {
        const value = signal(w.signal);
        return w.low != null && w.high != null && w.low !== w.high ? value + ' (' + w.low + ' to ' + w.high + ')' : value;
    }
    /** @param {BleWindow} a @param {BleWindow} b */
    function explain(a,b) {
        const interval = b.start-a.end;
        const missing = a.signal == null || b.signal == null;
        // Only shown when `missing` is false; with a missing signal the null still coerces to 0 as before.
        const change = number(/** @type {number} */ (b.signal) - /** @type {number} */ (a.signal));
        const reason = node('p', null, 'bt-reason');
        let timing = 'Gap ' + duration(Math.max(0, interval));
        let verdict = 'Separate chains or unlinked';
        let tone = 'check';
        if (a.mac === b.mac) verdict = 'Same address';
        else if (overlaps(a,b)) {
            verdict = 'Cannot merge';
            tone = 'clash';
            timing = 'Overlap ' + duration(Math.min(a.end,b.end)-b.start);
        } else if (a.chain && a.chain === b.chain && b.prev !== a) {
            verdict = 'Same chain · nonconsecutive';
        } else if (b.prev === a) {
            tone = classify(b);
            verdict = tone === 'fit' ? 'Likely handover' : 'Same chain · check evidence';
        }
        const difference = missing ? 'Signal change unknown' : 'Signal ' + (change > 0 ? '+' : '') + change + ' dB';
        reason.textContent = [verdict, timing, difference].join(' · ');
        reason.classList.add('bt-' + tone);
        return reason;
    }
    /** @param {BleWindow} base */
    function compare(base) {
        const [a,b] = [base,selected].sort((x,y) => x.start-y.start);
        const panel = get('comparison');
        const wasOpen = panel.querySelector('details')?.open;
        /** @param {BleWindow} w */
        const address = w => w.mac + (w.mac === target ? ' · this device' : '') + (w === selected ? ' · selected' : '');
        /** @param {BleWindow} w */
        const times = w => [stamp(w.start), stamp(w.end)].join(' → ');
        panel.replaceChildren(explain(a,b), valueRow('Address',address(a),address(b)),
            valueRow('Local time',times(a),times(b)),valueRow('Signal',reading(a),reading(b)),
            valueRow('Scans',String(a.scans),String(b.scans)));
        const same = node('details',null,'bt-details');
        const summary = node('summary');
        same.open = Boolean(wasOpen);
        same.append(summary);
        let matches = 0;
        Object.values(fields).forEach((label,i) => {
            const left = a.values[i], right = b.values[i];
            if (!left && !right) return;
            if (left === right) {
                matches++;
                same.append(valueRow(label,left,right,true));
            } else {
                const key = Object.keys(fields)[i];
                const oldList = records[a.mac][key], newList = records[b.mac][key];
                const line = valueRow(label,left,right);
                if (Array.isArray(oldList) && Array.isArray(newList)) {
                    const removed = oldList.filter(v => !newList.includes(v));
                    const added = newList.filter(v => !oldList.includes(v));
                    if (removed.length) line.children[1].append(node('small','Only here · ' + removed.join(', ')));
                    if (added.length) line.children[2].append(node('small','Only here · ' + added.join(', ')));
                }
                line.classList.add('bt-change');
                panel.append(line);
            }
        });
        summary.textContent = 'Matching properties (' + matches + ')';
        if (matches) panel.append(same);
        if (!a.values.some(Boolean) && !b.values.some(Boolean)) panel.append(node('p','No recorded properties to compare.'));
    }
    /** @param {boolean} [focus] */
    function render(focus = false) {
        const base = baseline();
        const [from,to] = range(base);
        axis(from,to);
        overview();
        const scroll = /** @type {HTMLElement} */ (root.querySelector('.bt-scroll'));
        const before = scroll.scrollTop;
        bars.replaceChildren(...visible.map(w => row(w,from,to)));
        const active = /** @type {HTMLElement} */ (bars.querySelector('[aria-pressed=true]'));
        scroll.scrollTop = before;
        if (active.offsetTop < scroll.scrollTop + 40 ||
            active.offsetTop + active.offsetHeight > scroll.scrollTop + scroll.clientHeight) {
            scroll.scrollTop = active.offsetTop - scroll.clientHeight/2;
        }
        if (focus) active.focus({preventScroll:true});
        const index = visible.indexOf(selected);
        get('position').textContent = (index+1) + ' / ' + visible.length;
        getButton('back').disabled = index === 0;
        getButton('next').disabled = index === visible.length-1;
        get('zoom').setAttribute('aria-pressed',String(zoomed));
        get('zoom').textContent = zoomed ? 'Show full time range' : 'Zoom to handover';
        reference.options[selected.id+1].disabled = true;
        compare(base);
    }
    /** @param {BleWindow} w @param {boolean} [focus] */
    function choose(w, focus = false) {
        if (selected) reference.options[selected.id+1].disabled = false;
        selected = w;
        if (reference.value === String(w.id)) reference.value = 'auto';
        render(focus);
    }
    function regroup() {
        visible = windows.filter(w => scope.value === 'all' || String(w.chain || 'none') === scope.value);
        reference.value = 'auto';
        zoomed = false;
        summarize();
        choose(visible.find(w => w.mac === target && w.prev) || visible.find(w => w.prev) || visible[0]);
    }
    scope.addEventListener('change',regroup);
    reference.addEventListener('change',() => render());
    /** @param {Event} event */
    function selectPoint(event) {
        const button = /** @type {HTMLElement | null} */ (/** @type {HTMLElement} */ (event.target).closest('[data-index]'));
        if (!button) return;
        const w = windows[Number(button.dataset.index)];
        // A red bar refers to the current selection. Keep the pair visible after the click.
        if (reference.value === 'auto' && overlaps(w,selected)) {
            reference.options[selected.id+1].disabled = false;
            reference.value = String(selected.id);
        }
        choose(w,event.currentTarget === bars);
    }
    get('overview').addEventListener('click',selectPoint);
    bars.addEventListener('click',selectPoint);
    get('back').addEventListener('click',() => choose(visible[visible.indexOf(selected)-1]));
    get('next').addEventListener('click',() => choose(visible[visible.indexOf(selected)+1]));
    get('zoom').addEventListener('click',() => { zoomed = !zoomed; render(); });
    root.hidden = false;
    regroup();
})();
