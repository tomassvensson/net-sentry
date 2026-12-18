(() => {
    'use strict';
    const form = /** @type {HTMLFormElement} */ (document.getElementById('radio-import'));
    const status = /** @type {HTMLElement} */ (document.getElementById('import-status'));
    const previous = sessionStorage.getItem('radio-import-result');
    if (previous) { status.textContent = previous; sessionStorage.removeItem('radio-import-result'); }
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = /** @type {HTMLButtonElement} */ (form.querySelector('button'));
        button.disabled = true;
        status.textContent = 'Importing…';
        try {
            const result = await NetSentryRequests.fetchJson('Import router radar log', '/api/v1/radio/events/import', {
                method: 'POST', body: new FormData(form)
            });
            sessionStorage.setItem('radio-import-result', 'Imported ' + result.imported + ' new radar reports.');
            window.location.reload();
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
            button.disabled = false;
        }
    });
})();
