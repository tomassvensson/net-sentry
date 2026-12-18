/* Notification settings on the Nearby devices page and on the page of one nearby device. */
(() => {
    'use strict';
    const form = /** @type {HTMLFormElement | null} */ (document.getElementById('nearby-notify'));
    if (!form) return;
    const URL_BASE = /** @type {string} */ (form.dataset.url);
    const perDevice = 'perDevice' in form.dataset;
    const own = /** @type {HTMLFieldSetElement} */ (document.getElementById('nearby-own'));
    const message = /** @type {HTMLElement} */ (document.getElementById('nearby-notify-message'));
    const topic = /** @type {HTMLInputElement} */ (form.elements.namedItem('ntfy_topic'));
    const timezoneField = /** @type {HTMLInputElement} */ (form.elements.namedItem('timezone'));
    const usesOwnSettings = () => /** @type {HTMLInputElement | null} */ (form.querySelector('input[name="mode"]:checked'))?.value === 'own';
    const boxes = () => Array.from(/** @type {NodeListOf<HTMLInputElement>} */ (form.querySelectorAll('input[name="channels"]')));
    /**
     * @param {string} text
     * @param {boolean} ok
     */
    const say = (text, ok) => {
        message.textContent = text;
        message.className = ok ? 'ok' : 'bad';
    };
    try {
        timezoneField.value = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (error) { console.error(error); }
    topic.addEventListener('input', () => {
        const ntfy = /** @type {HTMLInputElement} */ (boxes().find(box => box.value === 'ntfy'));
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
    /**
     * @param {string} action
     * @param {string} url
     * @param {RequestInit} options
     * @param {(result: {results: Record<string, string>}) => void} done
     */
    async function act(action, url, options, done) {
        try {
            done(await window.NetSentryRequests.fetchJson(action, url, options));
        } catch (error) {
            console.error(error);
            say(/** @type {Error} */ (error).message, false);
        }
    }
    form.addEventListener('submit', event => {
        event.preventDefault();
        if ((!perDevice || usesOwnSettings()) && !chosenChannels()) return;
        const body = new FormData(form);
        if (!perDevice) {
            for (const name of ['notify_new', 'notify_return']) body.set(name, String(/** @type {HTMLInputElement} */ (form.elements.namedItem(name)).checked));
        }
        void act('Save nearby notifications', URL_BASE, {method: 'PUT', body}, () => {
            say('Saved.', true);
            setTimeout(() => window.location.reload(), 600);
        });
    });
    /** @type {HTMLElement} */ (document.getElementById('nearby-notify-test')).addEventListener('click', () => {
        const chosen = chosenChannels();
        if (!chosen) return;
        const body = new FormData();
        chosen.forEach(channel => body.append('channels', channel));
        body.append('ntfy_topic', topic.value.trim());
        body.append('timezone', timezoneField.value);
        say('Sending…', true);
        void act('Send nearby test notification', URL_BASE + '/test', {method: 'POST', body}, result => {
            const outcomes = Object.entries(result.results);
            const parts = outcomes.map(([channel, outcome]) => channel + ': ' + outcome);
            if (chosen.includes('toast')) parts.unshift('pop-up: shown');
            say('Test sent. ' + parts.join(' · '), outcomes.every(([, outcome]) => outcome.startsWith('sent')));
            window.dispatchEvent(new Event('net-sentry:notifications-refresh'));
        });
    });
    document.getElementById('nearby-notify-off')?.addEventListener('click', () => {
        void act('Turn off nearby notifications', URL_BASE, {method: 'DELETE'}, () => window.location.reload());
    });
})();
