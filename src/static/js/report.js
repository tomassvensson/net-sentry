/* "Report a problem": remembers this tab's errors and shows the whole report before anything leaves the browser.
 * Nothing is sent automatically, neither to this server nor to the Net Sentry project.
 * Loaded in <head> (not deferred) so that errors of the other scripts are caught. */
(() => {
    'use strict';
    const KEY = 'net-sentry-errors';
    const LIMIT = 20;
    const ISSUES = 'https://github.com/tomassvensson/net-sentry/issues/new';

    /** Removes what identifies devices or searches: addresses, MACs, query strings and device page names.
     * @param {string} text */
    function scrub(text) {
        return text
            .replace(/\/(devices|nearby|router-clients?)\/[^\s/?#):]+(?::[0-9A-Fa-f]{2}){0,5}/g, '/$1/[id]')
            .replace(/\?[^\s):]*/g, '')
            .replace(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, '[address]')
            .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[address]')
            .replace(/(?<![\w:.])(?=:{0,2}[0-9A-Fa-f])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![\w:])/g, '[address]');
    }

    /** @returns {string[]} */
    function errors() {
        try { return JSON.parse(sessionStorage.getItem(KEY) || '[]'); }
        catch (_) { return []; }
    }

    /** @param {string} text */
    function record(text) {
        const entry = `${new Date().toISOString()} ${scrub(location.pathname)} ${scrub(text).slice(0, 500)}`;
        try { sessionStorage.setItem(KEY, JSON.stringify([...errors(), entry].slice(-LIMIT))); }
        catch (_) { /* storage unavailable: the report has no error history */ }
    }

    window.addEventListener('error', event => {
        const file = String(event.filename || '').split('/').pop();
        record(`Script error: ${event.message} (${file}:${event.lineno})`);
    });
    window.addEventListener('unhandledrejection', event => {
        record(`Unhandled error: ${event.reason?.message || event.reason}`);
    });

    /** @param {string} context  where the user was when something was missing @param {string} description */
    function compose(context, description) {
        const version = document.querySelector('meta[name="net-sentry-version"]')?.getAttribute('content');
        const lines = [`Net Sentry ${version || ''}`.trim(), `Page: ${scrub(location.pathname)}`, `Browser: ${navigator.userAgent}`];
        if (context) lines.push(`Where: ${scrub(context)}`);
        if (description.trim()) lines.push('', 'What I was trying to do:', scrub(description.trim()));
        const found = errors();
        lines.push('', found.length ? 'Errors in this tab:' : 'No errors recorded in this tab.', ...found);
        return lines.join('\n');
    }

    /** @template {keyof HTMLElementTagNameMap} K @param {K} tag @param {Record<string, string>} [attributes] @param {string} [text] */
    function make(tag, attributes = {}, text = '') {
        const node = document.createElement(tag);
        Object.entries(attributes).forEach(([name, value]) => node.setAttribute(name, value));
        node.textContent = text;
        return node;
    }

    /** @param {string} context */
    function open(context) {
        const dialog = make('dialog', {class: 'report-dialog', 'aria-labelledby': 'report-title'});
        const description = make('textarea', {rows: '3', maxlength: '1000'});
        const label = make('label', {}, 'What were you trying to do?');
        label.append(description);
        const preview = make('pre', {tabindex: '0', 'aria-label': 'The report'});
        const agree = make('input', {type: 'checkbox'});
        const consent = make('label', {class: 'report-consent'});
        consent.append(agree, ' Send it to GitHub. Issues there are public.');
        const status = make('p', {role: 'status'});
        const copy = make('button', {type: 'button'}, 'Copy report');
        const issue = make('button', {type: 'button'}, 'Open GitHub issue');
        const close = make('button', {type: 'button'}, 'Close');
        issue.disabled = true;
        const update = () => { preview.textContent = compose(context, description.value); };
        description.addEventListener('input', update);
        agree.addEventListener('change', () => { issue.disabled = !agree.checked; });
        copy.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(preview.textContent || '');
                status.textContent = 'Copied.';
            } catch (_) {
                // Pages served over plain HTTP from another machine get no clipboard access.
                window.getSelection()?.selectAllChildren(preview);
                status.textContent = 'Press Ctrl+C to copy the selected text.';
            }
        });
        issue.addEventListener('click', () => {
            const query = new URLSearchParams({title: 'Problem report', body: (preview.textContent || '').slice(0, 6000)});
            window.open(`${ISSUES}?${query}`, '_blank', 'noopener,noreferrer');
        });
        close.addEventListener('click', () => dialog.close());
        dialog.addEventListener('close', () => dialog.remove());
        const buttons = make('div', {class: 'report-buttons'});
        buttons.append(copy, issue, close);
        dialog.append(make('h2', {id: 'report-title'}, 'Report a problem'),
            make('p', {}, 'Nothing is sent unless you send it. Addresses are removed, but check the text for device names.'),
            label, preview, consent, buttons, status);
        update();
        document.body.append(dialog);
        dialog.showModal();
    }

    document.addEventListener('click', event => {
        const link = /** @type {Element | null} */ (event.target)?.closest?.('[data-report]');
        if (link) open(link.getAttribute('data-report') || '');
    });
    document.addEventListener('DOMContentLoaded', () => {
        const footer = make('footer', {class: 'report-footer'});
        footer.append(make('button', {type: 'button', class: 'report-link', 'data-report': ''}, 'Report a problem'));
        document.body.append(footer);
    });

    window.NetSentryReport = {
        record,
        link: context => make('button', {type: 'button', class: 'report-link', 'data-report': context},
            'Didn’t find what you were looking for?'),
    };
})();
