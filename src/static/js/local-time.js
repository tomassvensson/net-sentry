/* Show server timestamps (stored as UTC) in the browser's time zone, 24-hour clock.
 *  - <time class="local-time" datetime="ISO" data-style="datetime|minute|short">  -> text replaced
 *  - elements with data-local-title: "{t:ISO}" markers in the title are replaced
 *  - <time class="compact-age" datetime="ISO">  -> text replaced by the age, e.g. "2m", "5h", "3d" (kept current)
 * New content (table refreshes, pagination) is handled automatically. */
(() => {
    const pad = n => String(n).padStart(2, '0');
    // Intl formatters are expensive to create, so they are made once, and only when first needed
    // (pages without timestamps never pay for them).
    let weekdayNames = null;
    let zoneName = null;
    function weekday(date) {
        if (!weekdayNames) {
            // Seven names in the browser's language, indexed like Date.getDay() (2023-01-01 was a Sunday).
            const formatter = new Intl.DateTimeFormat(undefined, {weekday: 'short'});
            weekdayNames = Array.from({length: 7}, (_, day) => formatter.format(new Date(2023, 0, 1 + day)));
        }
        return weekdayNames[date.getDay()];
    }
    function zone() {
        if (zoneName === null) {
            try { zoneName = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { zoneName = ''; }
        }
        return zoneName;
    }
    function format(date, style = 'datetime') {
        const day = date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate());
        const minute = pad(date.getHours()) + ':' + pad(date.getMinutes());
        switch (style) {
            case 'short': return pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + ' ' + minute;
            case 'minute': return day + ' ' + minute;
            case 'weekday': return weekday(date) + ' ' + day + ' ' + minute;
            default: return day + ' ' + minute + ':' + pad(date.getSeconds());
        }
    }
    function localiseText(text) {
        return String(text).replace(/\{t:([^}]+)\}/g, (match, iso) => {
            const date = new Date(iso);
            return Number.isNaN(date.getTime()) ? iso : format(date, 'weekday');
        });
    }
    const AGE_UNITS = [[525600, 'y'], [43200, 'M'], [1440, 'd'], [60, 'h']];
    function compactAge(timestamp, now = Date.now()) {
        const minutes = Math.max(0, (now - timestamp) / 60000);
        const unit = AGE_UNITS.find(([size]) => minutes >= size) || [1, 'm'];
        return Math.floor(minutes / unit[0]) + unit[1];
    }
    function updateAges(root = document) {
        if (!root.querySelectorAll) return;
        const now = Date.now();
        root.querySelectorAll('time.compact-age').forEach(element => {
            const timestamp = Date.parse(element.dateTime);
            if (Number.isFinite(timestamp)) element.textContent = compactAge(timestamp, now);
        });
    }
    function localise(root) {
        if (!root.querySelectorAll) return;
        updateAges(root);
        root.querySelectorAll('time.local-time').forEach(element => {
            const date = new Date(element.dateTime);
            if (Number.isNaN(date.getTime())) return;
            element.textContent = format(date, element.dataset.style);
            element.dataset.localTitle = '';  // tooltip is built on first hover/focus (see below)
        });
        root.querySelectorAll('[data-local-title]').forEach(element => {
            if (element.dataset.titleTemplate === undefined) element.dataset.titleTemplate = element.title;
            delete element.dataset.titleDone;
        });
    }
    function buildTitle(element) {
        // Weekday names need Intl, which is slow to start: only pay for it when a tooltip is wanted.
        if (element.dataset.titleDone) return;
        element.dataset.titleDone = '1';
        if (element.matches('time.local-time')) {
            const date = new Date(element.dateTime);
            if (!Number.isNaN(date.getTime())) element.title = format(date, 'weekday') + (zone() ? ' (' + zone() + ')' : '');
        } else if (element.dataset.titleTemplate !== undefined) {
            element.title = localiseText(element.dataset.titleTemplate);
        }
    }
    for (const type of ['mouseover', 'focusin', 'touchstart']) {
        document.addEventListener(type, event => {
            const element = event.target.closest && event.target.closest('[data-local-title]');
            if (element) buildTitle(element);
        }, {passive: true});
    }
    window.NetSentryTime = {format, localiseText, zone, compactAge, updateAges};  // zone() returns the IANA time zone name
    function start() {
        localise(document);
        setInterval(() => updateAges(document), 30000);
        new MutationObserver(mutations => mutations.forEach(m => m.addedNodes.forEach(node => {
            if (node.nodeType !== 1) return;
            if (node.matches && (node.matches('time.local-time') || node.matches('[data-local-title]'))) localise(node.parentNode || node);
            else localise(node);
        }))).observe(document.body, {childList: true, subtree: true});
    }
    if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
})();
