(() => {
    const savedTheme = localStorage.getItem('net-sentry-theme');
    if (savedTheme) document.documentElement.dataset.theme = savedTheme;
    const form = document.getElementById('radio-import');
    const status = document.getElementById('import-status');
    const previous = sessionStorage.getItem('radio-import-result');
    if (previous) { status.textContent = previous; sessionStorage.removeItem('radio-import-result'); }
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = form.querySelector('button');
        button.disabled = true;
        status.textContent = 'Importing…';
        try {
            const result = await NetSentryRequests.fetchJson('Import router radar log', '/api/v1/radio/events/import', {
                method: 'POST', body: new FormData(form)
            });
            sessionStorage.setItem('radio-import-result', 'Imported ' + result.imported + ' new radar reports.');
            window.location.reload();
        } catch (error) {
            status.textContent = error.message;
            button.disabled = false;
        }
    });
})();
