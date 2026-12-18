(() => {
    'use strict';
    const form = /** @type {HTMLFormElement} */ (document.getElementById('policy-settings'));
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const fields = /** @type {Record<string, HTMLInputElement>} */ (/** @type {unknown} */ (form.elements));
        const settings = {
            profile: fields.profile.value, minimum: fields.minimum.valueAsNumber,
            scale: fields.scale.valueAsNumber, battery: fields.battery?.checked ?? false,
            threshold: fields.threshold?.valueAsNumber ?? 0
        };
        try {
            await window.NetSentryRequests.fetchJson('Save device settings',
                '/api/v1/devices/' + encodeURIComponent(/** @type {string} */ (form.dataset.mac)) + '/preferences',
                {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(settings)});
            location.reload();
        } catch (error) {
            /** @type {HTMLOutputElement} */ (form.querySelector('output')).textContent = /** @type {Error} */ (error).message;
        }
    });
})();
