(() => {
    const form = document.getElementById('policy-settings');
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const fields = form.elements;
        const settings = {
            profile: fields.profile.value, minimum: fields.minimum.valueAsNumber,
            scale: fields.scale.valueAsNumber, battery: fields.battery?.checked ?? false,
            threshold: fields.threshold?.valueAsNumber ?? 0
        };
        try {
            await window.NetSentryRequests.fetchJson('Save device settings',
                '/api/v1/devices/' + encodeURIComponent(form.dataset.mac) + '/preferences',
                {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(settings)});
            location.reload();
        } catch (error) {
            form.querySelector('output').textContent = error.message;
        }
    });
})();
