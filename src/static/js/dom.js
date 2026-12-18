/* Shared by the scripts that build their page with the DOM API (never with innerHTML, since much of the text is untrusted). */
(() => {
    'use strict';
    /**
     * Create an element with an optional class and text. The text is set as text, never parsed as HTML.
     * @template {keyof HTMLElementTagNameMap} K
     * @param {K} tag
     * @param {string | null} [className]  nothing is set when empty
     * @param {string | null} [text]  nothing is set when null or undefined (an empty string still sets it)
     * @returns {HTMLElementTagNameMap[K]}
     */
    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = text;
        return node;
    }
    window.NetSentryDom = {el};
})();
