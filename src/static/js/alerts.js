/* The Alerts page: switches save immediately, options and channels with their Save button. */
(() => {
    const BASE = '/api/v1/alerts';
    let timezone = '';
    try {
        timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (error) { console.error(error); }

    function say(card, text, ok) {
        const message = card.querySelector('.message');
        message.textContent = text;
        message.classList.toggle('ok', ok);
        message.classList.toggle('bad', !ok);
    }
    async function send(card, action, url, method, body) {
        try {
            return await window.NetSentryRequests.fetchJson(action, BASE + url, {
                method,
                headers: {'Content-Type': 'application/json'},
                body: body === undefined ? undefined : JSON.stringify(body),
            });
        } catch (error) {
            console.error(error);
            say(card, error.message, false);
            return null;
        }
    }
    function channels(card) {
        const area = card.querySelector('[data-channels]');
        return {
            channels: Array.from(area.querySelectorAll('[data-channel]:checked'), box => box.dataset.channel),
            ntfy_topic: area.querySelector('[data-topic]').value.trim(),
            timezone,
        };
    }
    document.querySelectorAll('[data-topic]').forEach(topic => topic.addEventListener('input', () => {
        if (topic.value.trim()) topic.closest('[data-channels]').querySelector('[data-channel="ntfy"]').checked = true;
    }));

    function options(card) {
        const values = {};
        for (const row of card.querySelectorAll('[data-option]')) {
            const input = row.querySelector('input, select, textarea');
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
                value = Array.from(row.querySelectorAll('input:checked'), box => box.value);
            } else {
                // Names can contain spaces and commas; ports and MACs cannot.
                const separator = kind === 'words' ? /\n/ : /[\s,;]+/;
                value = input.value.split(separator).map(item => item.trim()).filter(Boolean);
            }
            values[row.dataset.option] = value;
        }
        return values;
    }

    const general = document.getElementById('alerts-general');
    const master = document.getElementById('alerts-enabled');
    const active = document.getElementById('alerts-active');
    const switches = Array.from(document.querySelectorAll('[data-alert] [data-enabled]'));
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
    document.getElementById('alerts-save').addEventListener('click', async () => {
        const body = channels(general);
        if (!body.channels.length) {
            say(general, 'Choose at least one way to notify.', false);
            return;
        }
        if (await send(general, 'Save alert channels', '/settings', 'PUT', body)) say(general, 'Saved.', true);
    });

    document.querySelectorAll('[data-alert]').forEach(card => {
        const path = '/events/' + card.dataset.alert;
        const toggle = card.querySelector('[data-enabled]');
        const own = card.querySelector('[data-own]');
        const area = card.querySelector('[data-channels]');
        own.addEventListener('change', () => { area.hidden = !own.checked; });

        function settings() {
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
            const saved = body && await send(card, 'Switch alert', path, 'PUT', {...body, enabled: wanted});
            toggle.disabled = false;
            if (saved) {
                say(card, wanted ? 'Switched on.' : 'Switched off.', true);
            } else {
                toggle.checked = !wanted;
                if (wanted) card.querySelector('details').open = true;
            }
            showActive();
        });
        card.querySelector('[data-save]').addEventListener('click', async () => {
            const body = settings();
            if (body && await send(card, 'Save alert options', path, 'PUT', body)) say(card, 'Saved.', true);
        });
        card.querySelector('[data-test]').addEventListener('click', async () => {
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
        card.querySelector('[data-forget]').addEventListener('click', async () => {
            if (!window.confirm('Forget what this alert learned? It then accepts the state of the next scan as normal.')) return;
            if (await send(card, 'Reset alert', path + '/memory', 'DELETE')) {
                say(card, 'Forgotten. It learns again in the next scan.', true);
                card.querySelector('.learned')?.remove();
            }
        });
    });
})();
