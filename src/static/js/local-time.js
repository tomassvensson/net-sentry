/* Show server timestamps (stored as UTC) in the browser's time zone, 24-hour clock.
 *  - <time class="local-time" datetime="ISO" data-style="datetime|minute|short">  -> text replaced
 *  - elements with data-local-title: "{t:ISO}" markers in the title are replaced
 * New content (table refreshes, pagination) is handled automatically. */
(() => {
    const pad = n => String(n).padStart(2, '0');
    const zone = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { return ''; } })();
    function format(date, style = 'datetime') {
        const day = date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate());
        const minute = pad(date.getHours()) + ':' + pad(date.getMinutes());
        const weekday = date.toLocaleDateString(undefined, {weekday: 'short'});
        switch (style) {
            case 'short': return pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + ' ' + minute;
            case 'minute': return day + ' ' + minute;
            case 'weekday': return weekday + ' ' + day + ' ' + minute;
            default: return day + ' ' + minute + ':' + pad(date.getSeconds());
        }
    }
    function localiseText(text) {
        return String(text).replace(/\{t:([^}]+)\}/g, (match, iso) => {
            const date = new Date(iso);
            return Number.isNaN(date.getTime()) ? iso : format(date, 'weekday');
        });
    }
    function localise(root) {
        if (!root.querySelectorAll) return;
        root.querySelectorAll('time.local-time').forEach(element => {
            const date = new Date(element.dateTime);
            if (Number.isNaN(date.getTime())) return;
            element.textContent = format(date, element.dataset.style);
            element.title = format(date, 'weekday') + (zone ? ' (' + zone + ')' : '');
        });
        root.querySelectorAll('[data-local-title]').forEach(element => {
            if (!element.dataset.titleTemplate) element.dataset.titleTemplate = element.title;
            element.title = localiseText(element.dataset.titleTemplate);
        });
    }
    window.NetSentryTime = {format, localiseText, zone};
    function start() {
        localise(document);
        new MutationObserver(mutations => mutations.forEach(m => m.addedNodes.forEach(node => {
            if (node.nodeType !== 1) return;
            if (node.matches && (node.matches('time.local-time') || node.matches('[data-local-title]'))) localise(node.parentNode || node);
            else localise(node);
        }))).observe(document.body, {childList: true, subtree: true});
    }
    if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
})();
