/* The main page's buttons share the heading's line; when they do not fit there, they move into a menu. */
(() => {
    'use strict';
    const header = /** @type {HTMLElement} */ (document.querySelector('.header'));
    const controls = /** @type {HTMLElement} */ (header.querySelector('.controls'));
    const toggle = /** @type {HTMLButtonElement} */ (header.querySelector('.menu-toggle'));

    /** @param {boolean} open */
    function show(open) {
        header.classList.toggle('menu-open', open);
        toggle.setAttribute('aria-expanded', String(open));
    }
    function fit() {
        header.classList.remove('collapsed');
        header.classList.add('measuring');  // everything on one line at its natural width
        const collapse = header.scrollWidth > header.clientWidth;
        header.classList.remove('measuring');
        header.classList.toggle('collapsed', collapse);
        if (!collapse) show(false);
    }
    toggle.addEventListener('click', () => show(!header.classList.contains('menu-open')));
    document.addEventListener('click', event => {
        const target = /** @type {Node} */ (event.target);
        if (!toggle.contains(target) && !controls.contains(target)) show(false);
    });
    header.addEventListener('keydown', event => {
        if (event.key === 'Escape' && header.classList.contains('menu-open')) { show(false); toggle.focus(); }
    });
    new ResizeObserver(fit).observe(header);
    fit();
})();
