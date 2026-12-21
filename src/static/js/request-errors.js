/* Small, actionable request errors: local time, operation, method, and API path. */
(() => {
    'use strict';
    function timestamp() {
        const now = new Date();
        const pad = /** @param {unknown} value */ value => String(value).padStart(2, '0');
        return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
    }
    /** @param {string | URL} url */
    function path(url) {
        try { return new URL(url, window.location.href).pathname; }
        catch (_) { return String(url).split(/[?#]/)[0].slice(0, 200); }
    }
    /**
     * @param {string} action
     * @param {string | URL} url
     * @param {string} method
     * @param {string} [detail]
     * @param {number} [status]
     */
    function message(action, url, method, detail, status) {
        const reason = String(detail || 'Network request failed').replace(/\s+/g, ' ').slice(0, 200);
        const failure = `${action} failed (${method.toUpperCase()} ${path(url)}${status ? ', HTTP ' + status : ''}): ${reason}`;
        window.NetSentryReport?.record(failure);
        return `${timestamp()} — ${failure}`;
    }
    /**
     * @param {string} action
     * @param {string} url
     * @param {RequestInit} [options]
     */
    async function fetchJson(action, url, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        let response;
        try {
            const headers = new Headers(options.headers);
            if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && new URL(url, location.href).origin === location.origin) {
                const csrf = document.cookie.split('; ').find(part => part.startsWith('csrftoken='));
                if (csrf && !headers.has('X-CSRFToken')) headers.set('X-CSRFToken', decodeURIComponent(csrf.substring(10)));
            }
            response = await fetch(url, {...options, headers});
        } catch (error) {
            throw new Error(message(action, url, method, /** @type {Error} */ (error).message), {cause: error});
        }
        let body;
        try { body = await response.json(); }
        catch (parseError) {
            throw new Error(message(action, url, method, 'Server returned an unexpected response format', response.status), {cause: parseError});
        }
        if (body === null || typeof body !== 'object') {
            throw new Error(message(action, url, method, 'Server returned an unexpected response format', response.status));
        }
        if (!response.ok) {
            const detail = typeof body.detail === 'string' ? body.detail : response.statusText || 'Request rejected';
            throw new Error(message(action, url, method, detail, response.status));
        }
        return body;
    }
    /** @param {string | URL} url */
    function fragmentAction(url) {
        if (path(url).endsWith('/devices-table')) return 'Refresh device list';
        if (path(url).endsWith('/windows-table')) return 'Load visibility history';
        return 'Update page';
    }
    /** @param {any} detail  htmx event detail (htmx has no bundled types) */
    function requestInfo(detail) {
        return {
            url: detail.requestConfig?.path || detail.pathInfo?.requestPath || detail.xhr?.responseURL || '/api/v1/',
            method: (detail.requestConfig?.verb || 'GET').toUpperCase()
        };
    }
    function messageArea() {
        let area = document.getElementById('page-messages');
        if (!area) {
            area = document.createElement('div');
            area.id = 'page-messages';
            area.className = 'page-messages';
            document.body.append(area);
        }
        return area;
    }
    for (const eventName of ['htmx:sendError', 'htmx:timeout', 'htmx:responseError']) {
        document.addEventListener(eventName, /** @param {Event} raw */ raw => {
            const event = /** @type {CustomEvent} */ (raw);
            const detail = event.detail || {};
            const request = requestInfo(detail);
            let banner = document.getElementById('request-error');
            if (!banner) {
                banner = document.createElement('p');
                banner.id = 'request-error';
                banner.setAttribute('role', 'alert');
                const box = document.createElement('div');
                box.className = 'page-message';
                const close = document.createElement('button');
                close.type = 'button';
                close.textContent = '\u00d7';
                close.title = 'Dismiss error';
                close.setAttribute('aria-label', close.title);
                close.addEventListener('click', () => box.remove());
                box.append(banner, close);
                messageArea().append(box);
            }
            banner.dataset.requestKey = request.method + ' ' + path(request.url);
            banner.textContent = message(fragmentAction(request.url), request.url, request.method,
                eventName === 'htmx:timeout' ? 'Request timed out' : detail.xhr?.status ? 'Server rejected the request' : 'Network request failed',
                detail.xhr?.status);
        });
    }
    document.addEventListener('htmx:afterRequest', /** @param {Event} raw */ raw => {
        const event = /** @type {CustomEvent} */ (raw);
        if (!event.detail?.successful) return;
        const banner = document.getElementById('request-error');
        const request = requestInfo(event.detail);
        if (banner?.dataset.requestKey === request.method + ' ' + path(request.url)) banner.parentElement?.remove();
    });
    window.NetSentryRequests = {fetchJson, message};
})();
