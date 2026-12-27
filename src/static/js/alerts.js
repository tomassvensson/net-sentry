/* The Alerts page: switches save immediately, options and channels with their Save button.
 * Save also finishes switching on an alert that could not be switched on, or that lacked required settings. */
(() => {
    'use strict';
    const BASE = '/api/v1/alerts';
    let timezone = '';
    try {
        timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (error) { console.error(error); }

    /**
     * @param {Element} card
     * @param {string} text
     * @param {boolean} ok
     */
    function say(card, text, ok) {
        const message = /** @type {HTMLElement} */ (card.querySelector('.message'));
        message.textContent = text;
        message.classList.toggle('ok', ok);
        message.classList.toggle('bad', !ok);
    }
    /**
     * @param {Element} card
     * @param {string} action
     * @param {string} url
     * @param {string} method
     * @param {unknown} [body]
     */
    async function send(card, action, url, method, body) {
        try {
            return await window.NetSentryRequests.fetchJson(action, BASE + url, {
                method,
                headers: {'Content-Type': 'application/json'},
                body: body === undefined ? undefined : JSON.stringify(body),
            });
        } catch (error) {
            console.error(error);
            say(card, /** @type {Error} */ (error).message, false);
            return null;
        }
    }
    /** @param {Element} card */
    function channels(card) {
        const area = /** @type {HTMLElement} */ (card.querySelector('[data-channels]'));
        return {
            channels: Array.from(/** @type {NodeListOf<HTMLInputElement>} */ (area.querySelectorAll('[data-channel]:checked')), box => box.dataset.channel),
            ntfy_topic: /** @type {HTMLInputElement} */ (area.querySelector('[data-topic]')).value.trim(),
            timezone,
        };
    }
    /** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('[data-topic]')).forEach(topic => topic.addEventListener('input', () => {
        if (topic.value.trim()) /** @type {HTMLInputElement} */ (/** @type {HTMLElement} */ (topic.closest('[data-channels]')).querySelector('[data-channel="ntfy"]')).checked = true;
    }));

    /** @param {Element} card */
    function options(card) {
        /** @type {Record<string, any>} */
        const values = {};
        for (const row of /** @type {NodeListOf<HTMLElement>} */ (card.querySelectorAll('[data-option]'))) {
            const input = /** @type {HTMLInputElement} */ (row.querySelector('input, select, textarea'));
            const kind = row.dataset.kind;
            let value;
            if (kind === 'networks') {
                value = window.NetSentryNetworks.read(row);
            } else if (kind === 'flag') {
                value = input.checked;
            } else if (kind === 'number') {
                value = input.value.trim() === '' ? null : Number(input.value);
            } else if (kind === 'choice') {
                value = JSON.parse(input.value);
            } else if (kind === 'statuses') {
                value = Array.from(/** @type {NodeListOf<HTMLInputElement>} */ (row.querySelectorAll('input:checked')), box => box.value);
            } else {
                // Names can contain spaces and commas; ports and MACs cannot.
                const separator = kind === 'words' ? /\n/ : /[\s,;]+/;
                value = input.value.split(separator).map(item => item.trim()).filter(Boolean);
            }
            values[/** @type {string} */ (row.dataset.option)] = value;
        }
        return values;
    }

    const general = /** @type {HTMLElement} */ (document.getElementById('alerts-general'));
    const master = /** @type {HTMLInputElement} */ (document.getElementById('alerts-enabled'));
    const active = /** @type {HTMLElement} */ (document.getElementById('alerts-active'));
    const switches = Array.from(/** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('[data-alert] [data-enabled]')));
    function showActive() {
        active.textContent = master.checked
            ? switches.filter(box => box.checked).length + ' of ' + switches.length + ' switched on' : 'Paused';
    }
    master.addEventListener('change', async () => {
        master.disabled = true;
        const saved = await send(general, 'Pause or resume alerts', '/settings', 'PUT', {enabled: master.checked, timezone});
        master.disabled = false;
        if (saved) say(general, saved.enabled ? 'Alerts resumed.' : 'All alerts paused.', true);
        else master.checked = !master.checked;
        showActive();
    });
    /** @type {HTMLElement} */ (document.getElementById('alerts-save')).addEventListener('click', async () => {
        const body = channels(general);
        if (!body.channels.length) {
            say(general, 'Choose at least one way to notify.', false);
            return;
        }
        if (await send(general, 'Save alert channels', '/settings', 'PUT', body)) say(general, 'Saved.', true);
    });

    /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('[data-alert]')).forEach(card => {
        if (card.dataset.alert === 'long_return') {
            const follow = /** @type {HTMLInputElement} */ (card.querySelector('[data-option="follow"] input'));
            const syncFollow = () => {
                for (const name of ['follow_days', 'change_minutes']) {
                    const row = card.querySelector('[data-option="' + name + '"]');
                    if (row instanceof HTMLElement) row.hidden = !follow.checked;
                }
            };
            syncFollow();
            follow.addEventListener('change', syncFollow);
            if (location.hash === '#' + card.id) card.querySelector('details')?.setAttribute('open', '');
        }
        const path = '/events/' + card.dataset.alert;
        const toggle = /** @type {HTMLInputElement} */ (card.querySelector('[data-enabled]'));
        const own = /** @type {HTMLInputElement} */ (card.querySelector('[data-own]'));
        const area = /** @type {HTMLElement} */ (card.querySelector('[data-channels]'));
        const required = card.querySelector('[data-kind="networks"]');
        const complete = () => !required || window.NetSentryNetworks.read(required).length > 0;
        let savedComplete = complete();
        let waitingToSwitchOn = false;
        own.addEventListener('change', () => { area.hidden = !own.checked; });

        function settings() {
            /** @type {{options: Record<string, any>, channels: string[], timezone: string, enabled?: boolean}} */
            const body = {options: options(card), channels: [], timezone};
            if (own.checked) {
                Object.assign(body, channels(card));
                if (!body.channels.length) {
                    say(card, 'Choose at least one channel for this alert.', false);
                    return null;
                }
            }
            return body;
        }
        toggle.addEventListener('change', async () => {
            const wanted = toggle.checked;
            toggle.disabled = true;
            // Switching on also saves what is typed in the options; switching off must work whatever is typed.
            const body = wanted ? settings() : {timezone};
            waitingToSwitchOn = wanted;
            if (body && wanted && !complete()) {
                toggle.disabled = false;
                toggle.checked = false;
                /** @type {HTMLDetailsElement} */ (card.querySelector('details')).open = true;
                say(card, 'Choose or type at least one network below, then press Save options: that switches this alert on.', false);
                showActive();
                return;
            }
            const saved = body && await send(card, 'Switch alert', path, 'PUT', {...body, enabled: wanted});
            toggle.disabled = false;
            if (saved) {
                waitingToSwitchOn = false;
                if (wanted) savedComplete = true;
                else card.querySelector('[data-temporary-watches]')?.remove();
                say(card, wanted ? 'Switched on.' : 'Switched off.', true);
            } else {
                toggle.checked = !wanted;
                if (wanted) /** @type {HTMLDetailsElement} */ (card.querySelector('details')).open = true;
            }
            showActive();
        });
        const preview = /** @type {HTMLButtonElement} */ (card.querySelector('[data-preview]'));
        preview.addEventListener('click', async () => {
            const days = Number(/** @type {HTMLInputElement} */ (card.querySelector('[data-days]')).value);
            preview.disabled = true;
            const result = await send(card, 'Preview alert', path + '/preview', 'POST', {options: options(card), days});
            preview.disabled = false;
            if (!result) return;
            const mode = result.replay ? 'Dry run with fresh alert memory' : 'Recorded history';
            const frequency = result.samples
                ? result.total + ' alerts · ' + result.per_day + '/day over ' + days + ' day(s) · ' + result.samples + ' records'
                : 'No records in this period';
            say(card, [mode, frequency, result.note, ...result.latest, 'Nothing sent or saved.'].join(' · '), true);
        });
        /** @type {HTMLElement} */ (card.querySelector('[data-save]')).addEventListener('click', async () => {
            const body = settings();
            if (!body) return;
            const switchOn = !toggle.checked && complete() && (waitingToSwitchOn || !savedComplete);
            if (switchOn) body.enabled = true;
            toggle.disabled = true;
            const saved = await send(card, 'Save alert options', path, 'PUT', body);
            toggle.disabled = false;
            if (!saved) return;
            savedComplete = complete();
            toggle.checked = saved.enabled;
            if (!saved.enabled || !card.querySelector('[data-option="follow"] input:checked')) {
                card.querySelector('[data-temporary-watches]')?.remove();
            }
            showActive();
            if (switchOn && saved.enabled) {
                waitingToSwitchOn = false;
                say(card, master.checked ? 'Saved and switched on.' : 'Saved and switched on, but all alerts are paused.', true);
            } else {
                say(card, saved.enabled ? 'Saved.' : 'Saved. This alert is switched off.', true);
            }
        });
        /** @type {HTMLElement} */ (card.querySelector('[data-test]')).addEventListener('click', async () => {
            const body = channels(own.checked ? card : general);
            if (!body.channels.length) {
                say(card, 'Choose at least one way to notify.', false);
                return;
            }
            say(card, 'Sending…', true);
            const result = await send(card, 'Send test alert', path + '/test', 'POST', body);
            if (!result) return;
            const outcomes = Object.entries(result.results);
            const parts = outcomes.map(([channel, outcome]) => channel + ': ' + outcome);
            if (body.channels.includes('toast')) parts.unshift('pop-up: shown');
            say(card, 'Test sent. ' + parts.join(' · '), outcomes.every(([, outcome]) => outcome.startsWith('sent')));
            window.dispatchEvent(new Event('net-sentry:notifications-refresh'));
        });
        /** @type {HTMLElement} */ (card.querySelector('[data-forget]')).addEventListener('click', async () => {
            if (!window.confirm('Forget what this alert learned? It then accepts the state of the next scan as normal.')) return;
            if (await send(card, 'Reset alert', path + '/memory', 'DELETE')) {
                say(card, 'Forgotten. It learns again in the next scan.', true);
                card.querySelector('.learned')?.remove();
            }
        });
    });
})();
