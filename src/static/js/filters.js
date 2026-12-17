/* Device table filter: tidy URLs, apply on change, and saved filters (save, open, delete, make default). */
(() => {
    const form = document.getElementById('device-filter');
    if (!form) return;
    const FILTER_KEYS = ['q', 'status', 'type', 'category', 'seen', 'ports', 'ip', 'watched', 'hidden'];  // as src/device_filter.py
    const select = document.getElementById('saved-filter');
    const defaultButton = document.getElementById('saved-filter-default');
    const deleteButton = document.getElementById('saved-filter-delete');
    const saveBox = document.getElementById('saved-filter-new');
    const saveForm = document.getElementById('saved-filter-form');
    const message = document.getElementById('saved-filter-message');
    const request = (action, url, options) => window.NetSentryRequests.fetchJson(action, url, options);

    // Only the filter's own fields, without empty ones: this is also what gets saved.
    function filterQuery() {
        const params = new URLSearchParams();
        new FormData(form).forEach((value, key) => {
            const text = String(value).trim();
            if (FILTER_KEYS.includes(key) && text) params.append(key, text);
        });
        return params.toString();
    }
    function ordering() {
        const current = new URLSearchParams(location.search);
        const params = new URLSearchParams();
        ['sort', 'order'].forEach(key => { if (current.get(key)) params.set(key, current.get(key)); });
        return params.toString();
    }
    function go(query) {
        // An empty filter must say so, or the saved default filter would come back.
        const parts = [query || (form.dataset.hasDefault ? 'show=all' : ''), ordering()].filter(Boolean);
        location.assign('/' + (parts.length ? '?' + parts.join('&') : ''));
    }

    form.addEventListener('submit', event => {
        event.preventDefault();
        go(filterQuery());
    });
    form.querySelectorAll('[data-filter-auto]').forEach(field => field.addEventListener('change', () => go(filterQuery())));

    // A checkbox list applies when it closes, if it changed: no reload per tick.
    const picks = [...form.querySelectorAll('[data-filter-pick]')];
    const startQuery = filterQuery();
    picks.forEach(pick => {
        pick.addEventListener('toggle', () => {
            if (pick.open) picks.forEach(other => { if (other !== pick) other.open = false; });
            else if (filterQuery() !== startQuery) go(filterQuery());
        });
        pick.querySelector('[data-pick-clear]')?.addEventListener('click', () => {
            pick.querySelectorAll('input[type=checkbox]').forEach(box => { box.checked = false; });
        });
    });
    document.addEventListener('click', event => {
        picks.forEach(pick => { if (pick.open && !pick.contains(event.target)) pick.open = false; });
        if (saveBox.open && !saveBox.contains(event.target)) saveBox.open = false;
    });
    document.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        [...picks, saveBox].forEach(box => {
            if (box.open) { box.open = false; box.querySelector('summary').focus(); }
        });
    });

    // Saved filters.
    const chosen = () => select.selectedOptions[0];
    function showButtons() {
        const option = chosen();
        const has = Boolean(option && option.value);
        defaultButton.hidden = deleteButton.hidden = !has;
        if (has) {
            const isDefault = Boolean(option.dataset.default);
            defaultButton.textContent = isDefault ? 'Stop opening with this' : 'Open the table with this';
            defaultButton.title = isDefault ?
                'The table will open with all devices' : 'The table will open with this filter instead of all devices';
        }
    }
    select.addEventListener('change', () => {
        const option = chosen();
        showButtons();
        if (option && option.value) go(option.dataset.query);
    });
    defaultButton.addEventListener('click', async () => {
        const option = chosen();
        try {
            await request('Change the default filter', '/api/v1/filters/' + option.value, {
                method: 'PATCH', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({default: !option.dataset.default}),
            });
            location.reload();
        } catch (error) {
            message.textContent = error.message;
        }
    });
    deleteButton.addEventListener('click', async () => {
        const option = chosen();
        if (!window.confirm(`Delete the saved filter “${option.textContent.replace(' ★ default', '').trim()}”?`)) return;
        try {
            await request('Delete the filter', '/api/v1/filters/' + option.value, {method: 'DELETE'});
            option.remove();
            select.value = '';
            showButtons();
            message.textContent = 'Deleted.';
            if (option.dataset.default) form.dataset.hasDefault = '';
        } catch (error) {
            message.textContent = error.message;
        }
    });
    saveBox.querySelector('summary').addEventListener('click', event => {
        if (!startQuery) {
            event.preventDefault();
            message.textContent = 'Choose something to filter first, then save it.';
        }
    });
    saveBox.addEventListener('toggle', () => { if (saveBox.open) saveForm.elements.name.focus(); });
    saveForm.addEventListener('submit', async event => {
        event.preventDefault();
        try {
            const saved = await request('Save the filter', '/api/v1/filters', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({
                    name: saveForm.elements.name.value, query: startQuery, default: saveForm.elements.default.checked,
                }),
            });
            message.textContent = `Saved as “${saved.name}”.`;
            setTimeout(() => location.reload(), 600);
        } catch (error) {
            message.textContent = error.message;
        }
    });
    showButtons();
})();
