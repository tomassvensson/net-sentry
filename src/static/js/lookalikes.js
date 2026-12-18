/* Merge Bluetooth look-alike records into the device whose page this is. */
(() => {
    'use strict';
    const foundSection = document.getElementById('lookalikes');
    if (!foundSection) return;
    const section = foundSection;  // not null inside the functions below, too
    const status = /** @type {HTMLElement} */ (section.querySelector('[data-merge-status]'));
    const foundButton = /** @type {HTMLButtonElement | null} */ (section.querySelector('[data-merge-selected]'));
    const picks = () => /** @type {HTMLInputElement[]} */ ([...section.querySelectorAll('[data-merge-pick]')]);
    const all = /** @type {HTMLInputElement | null} */ (section.querySelector('[data-merge-all]'));

    if (!foundButton) return;
    const selectedButton = foundButton;

    function update() {
        const chosen = picks().filter(box => box.checked).length;
        selectedButton.disabled = !chosen;
        selectedButton.textContent = chosen ? `Merge ${chosen} selected into this device` : 'Merge selected into this device';
        if (all) {
            all.checked = chosen > 0 && chosen === picks().length;
            all.indeterminate = chosen > 0 && chosen < picks().length;
        }
    }
    /** @param {string[]} sources */
    async function merge(sources) {
        const n = sources.length;
        if (!window.confirm(`Merge ${n} record${n === 1 ? '' : 's'} into ${section.dataset.mac}?\n\nTheir sightings move to this device and they leave the device table. The records are kept, marked as merged, but their sightings are not split off again.`)) return;
        section.querySelectorAll('button').forEach(button => { button.disabled = true; });
        status.textContent = 'Merging…';
        try {
            const result = await NetSentryRequests.fetchJson('Merge records', '/api/v1/devices/' + encodeURIComponent(/** @type {string} */ (section.dataset.mac)) + '/merge', {
                method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({sources}),
            });
            status.textContent = `Merged ${result.merged}. Reloading…`;
            const url = new URL(window.location.href);
            if (url.searchParams.has('compare')) {
                url.searchParams.delete('compare');
                url.hash = 'merged-records';
                window.location.replace(url.href);
            } else {
                window.location.reload();
            }
        } catch (error) {
            status.textContent = /** @type {Error} */ (error).message;
            section.querySelectorAll('button').forEach(button => { button.disabled = false; });
            update();
        }
    }
    section.addEventListener('change', event => {
        if (all && event.target === all) picks().forEach(box => { box.checked = all.checked; });
        update();
    });
    section.addEventListener('click', async event => {
        const chain = /** @type {HTMLElement | null} */ (/** @type {Element} */ (event.target).closest('[data-merge]'));
        if (chain) await merge(/** @type {string} */ (chain.dataset.merge).split(' '));
        if (event.target === selectedButton) await merge(picks().filter(box => box.checked).map(box => box.value));
    });
    update();
})();
