# Notes for coding agents

These rules apply to Claude Code, Codex and any other agent. `CLAUDE.md` imports this file.

- Refer to devices by the name shown in the Name column of the device table (add the MAC address if the name is ambiguous), never by an index or position such as "device 3" or "the sixth device": those numbers are not visible in the UI. This includes the synthetic demo devices, e.g. **Demo Unknown 003** and **Demo Tv 006** for the two that keep coming and going.
- The checks that CI runs are the rules: `ruff check`, `mypy src/`, `npm run check` (tsc and ESLint over `src/static/js`) and the `pre-commit` hooks. Run the relevant ones before finishing a change. In `src/static/js`, every script is wrapped in a function whose first statement is `'use strict';`, and types are written as JSDoc (shared `window` objects go in `globals.d.ts`); ESLint and `tsc` fail the build otherwise, so do not silence them with `@ts-ignore` or `eslint-disable` without a reason in a comment.
