/* Asks whether a port scan replaces the stored open ports or is added to them, before the scan starts. */
(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    /**
     * Resolves to 'merge' or 'replace', or null when cancelled.
     * @param {string} subject  what is scanned, e.g. "this device" or "3 devices"
     * @param {{warning?: string, choose?: boolean}} [options]  a warning shown above the buttons (a full scan);
     *   with choose false there are no ports to keep, so it only asks to go on and the answer is 'replace'
     * @returns {Promise<'merge' | 'replace' | null>}
     */
    function ask(subject, options = {}) {
        const choose = options.choose !== false;
        return new Promise(resolve => {
            const dialog = el('dialog', 'port-mode');
            dialog.setAttribute('aria-labelledby', 'port-mode-title');
            const title = el('h2', '', choose ? 'Keep the ports found earlier?' : 'Start the scan?');
            title.id = 'port-mode-title';
            const intro = el('p', '', choose
                ? `The open ports already on record for ${subject} can be kept or replaced by what this scan finds.`
                : `Scan ${subject}.`);
            const list = el('ul');
            if (choose) {
                list.append(
                    el('li', '', 'Merge: keep the known ports and add new ones. A port that has since closed stays listed until a scan replaces the list.'),
                    el('li', '', 'Replace: only the ports this scan finds remain. Known ports it does not find, or that a quick scan does not even check, are deleted.'),
                );
            }
            const warning = options.warning ? el('p', 'port-mode-warning', options.warning) : null;
            const buttons = el('div', 'port-mode-buttons');
            /** @type {'merge' | 'replace' | null} */
            let choice = null;
            /** @param {string} label @param {'merge' | 'replace' | null} value @param {string} [className] */
            const button = (label, value, className = 'btn') => {
                const node = el('button', className, label);
                node.type = 'button';
                node.addEventListener('click', () => { choice = value; dialog.close(); });
                buttons.append(node);
            };
            if (choose) {
                button('Merge', 'merge', 'btn');
                button('Replace', 'replace');
            } else {
                button('Scan', 'replace');
            }
            button('Cancel', null);
            dialog.append(title, intro, list);
            if (warning) dialog.append(warning);
            dialog.append(buttons);
            dialog.addEventListener('close', () => { dialog.remove(); resolve(choice); });
            document.body.append(dialog);
            dialog.showModal();
        });
    }
    window.NetSentryPortMode = {ask};
})();
