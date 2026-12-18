/* Asks whether a port scan replaces the stored open ports or is added to them, before the scan starts. */
(() => {
    'use strict';
    const {el} = window.NetSentryDom;
    /**
     * Resolves to 'merge' or 'replace', or null when cancelled.
     * @param {string} subject  what is scanned, e.g. "this device" or "3 devices"
     * @returns {Promise<'merge' | 'replace' | null>}
     */
    function ask(subject) {
        return new Promise(resolve => {
            const dialog = el('dialog', 'port-mode');
            dialog.setAttribute('aria-labelledby', 'port-mode-title');
            const title = el('h2', '', 'Keep the ports found earlier?');
            title.id = 'port-mode-title';
            const intro = el('p', '', `The open ports already on record for ${subject} can be kept or replaced by what this scan finds.`);
            const list = el('ul');
            list.append(
                el('li', '', 'Merge: keep the known ports and add new ones. A port that has since closed stays listed until a scan replaces the list.'),
                el('li', '', 'Replace: only the ports this scan finds remain. Known ports it does not find, or that a quick scan does not even check, are deleted.'),
            );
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
            button('Merge', 'merge', 'btn');
            button('Replace', 'replace');
            button('Cancel', null);
            dialog.append(title, intro, list, buttons);
            dialog.addEventListener('close', () => { dialog.remove(); resolve(choice); });
            document.body.append(dialog);
            dialog.showModal();
        });
    }
    window.NetSentryPortMode = {ask};
})();
