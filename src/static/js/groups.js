/* The device groups page: save, test and delete presence rules. */
(() => {
    'use strict';
    document.querySelectorAll('form[data-group]').forEach(element => {
        const form = /** @type {HTMLFormElement} */ (element);
        const id = form.dataset.group;
        const message = /** @type {HTMLElement} */ (form.querySelector('[data-message]'));
        /** @param {string} name @returns {HTMLInputElement} */
        const field = name => /** @type {HTMLInputElement} */ (form.elements.namedItem(name));
        const count = field('at_least');
        const rule = field('rule');
        const showCount = () => { count.disabled = rule.value !== 'at_least'; };
        rule.addEventListener('change', showCount);
        showCount();
        field('timezone').value = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
        const find = /** @type {HTMLInputElement} */ (form.querySelector('[data-find]'));
        find.addEventListener('input', () => {
            const wanted = find.value.trim().toLowerCase();
            form.querySelectorAll('.members label').forEach(label => {
                /** @type {HTMLElement} */ (label).hidden = !(label.textContent || '').toLowerCase().includes(wanted);
            });
        });
        /**
         * @param {string} action
         * @param {string} url
         * @param {RequestInit} options
         * @param {(result: {results?: Record<string, string>}) => void} done
         */
        async function act(action, url, options, done) {
            try {
                done(await window.NetSentryRequests.fetchJson(action, url, options));
            } catch (error) {
                message.className = 'bad';
                message.textContent = /** @type {Error} */ (error).message;
            }
        }
        form.addEventListener('submit', event => {
            event.preventDefault();
            const body = new FormData(form);
            for (const name of ['notify_on', 'notify_off']) body.set(name, String(field(name).checked));
            void act('Save device group', '/api/v1/groups' + (id ? '/' + id : ''), {method: id ? 'PUT' : 'POST', body},
                () => window.location.reload());
        });
        form.querySelector('[data-test]')?.addEventListener('click', () => {
            void act('Send group test notification', `/api/v1/groups/${id}/test`, {method: 'POST'}, result => {
                const parts = Object.entries(result.results || {}).map(([channel, outcome]) => channel + ': ' + outcome);
                message.className = 'ok';
                message.textContent = 'Test sent to the saved channels. ' + parts.join(' · ');
                window.dispatchEvent(new Event('net-sentry:notifications-refresh'));
            });
        });
        form.querySelector('[data-delete]')?.addEventListener('click', () => {
            if (window.confirm('Delete this group?')) {
                void act('Delete device group', `/api/v1/groups/${id}`, {method: 'DELETE'}, () => window.location.reload());
            }
        });
    });
})();
