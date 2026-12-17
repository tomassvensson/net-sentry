/* Notification settings on the Nearby devices page and on the page of one nearby device. */
(() => {
    const form = document.getElementById('nearby-notify');
    if (!form) return;
    const URL_BASE = form.dataset.url;
    const perDevice = 'perDevice' in form.dataset;
    const own = document.getElementById('nearby-own');
    const message = document.getElementById('nearby-notify-message');
    const topic = form.elements.ntfy_topic;
    const usesOwnSettings = () => form.querySelector('input[name="mode"]:checked')?.value === 'own';
    const boxes = () => Array.from(form.querySelectorAll('input[name="channels"]'));
    const say = (text, ok) => {
        message.textContent = text;
        message.className = ok ? 'ok' : 'bad';
    };
    try {
        form.elements.timezone.value = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (error) { console.error(error); }
    topic.addEventListener('input', () => {
        const ntfy = boxes().find(box => box.value === 'ntfy');
        if (topic.value.trim()) ntfy.checked = true;
    });
    if (perDevice) {
        const showOwn = () => { own.disabled = !usesOwnSettings(); };
        form.querySelectorAll('input[name="mode"]').forEach(radio => radio.addEventListener('change', showOwn));
        showOwn();  // the browser can restore another choice on Back
    }
    function chosenChannels() {
        const chosen = boxes().filter(box => box.checked).map(box => box.value);
        if (!chosen.length) {
            say('Choose at least one way to notify.', false);
            return null;
        }
        const name = topic.value.trim();
        if (chosen.includes('ntfy') && (name ? !/^[A-Za-z0-9_-]{1,64}$/.test(name) : !topic.dataset.defaultTopic)) {
            say('Enter the ntfy topic you subscribed to (letters, digits, - or _).', false);
            topic.focus();
            return null;
        }
        return chosen;
    }
    async function act(action, url, options, done) {
        try {
            done(await window.NetSentryRequests.fetchJson(action, url, options));
        } catch (error) {
            console.error(error);
            say(error.message, false);
        }
    }
    form.addEventListener('submit', event => {
        event.preventDefault();
        if ((!perDevice || usesOwnSettings()) && !chosenChannels()) return;
        const body = new FormData(form);
        if (!perDevice) {
            for (const name of ['notify_new', 'notify_return']) body.set(name, String(form.elements[name].checked));
        }
        act('Save nearby notifications', URL_BASE, {method: 'PUT', body}, () => {
            say('Saved.', true);
            setTimeout(() => window.location.reload(), 600);
        });
    });
    document.getElementById('nearby-notify-test').addEventListener('click', () => {
        const chosen = chosenChannels();
        if (!chosen) return;
        const body = new FormData();
        chosen.forEach(channel => body.append('channels', channel));
        body.append('ntfy_topic', topic.value.trim());
        body.append('timezone', form.elements.timezone.value);
        say('Sending…', true);
        act('Send nearby test notification', URL_BASE + '/test', {method: 'POST', body}, result => {
            const outcomes = Object.entries(result.results);
            const parts = outcomes.map(([channel, outcome]) => channel + ': ' + outcome);
            if (chosen.includes('toast')) parts.unshift('pop-up: shown');
            say('Test sent. ' + parts.join(' · '), outcomes.every(([, outcome]) => outcome.startsWith('sent')));
            window.dispatchEvent(new Event('net-sentry:notifications-refresh'));
        });
    });
    document.getElementById('nearby-notify-off')?.addEventListener('click', () => {
        act('Turn off nearby notifications', URL_BASE, {method: 'DELETE'}, () => window.location.reload());
    });
})();
