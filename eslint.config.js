import js from '@eslint/js';
import globals from 'globals';

export default [
    { ignores: ['src/static/js/htmx.min.js', 'node_modules/**'] },
    js.configs.recommended,
    {
        files: ['src/static/js/**/*.js'],
        languageOptions: {
            ecmaVersion: 2022,
            sourceType: 'script',
            globals: {
                ...globals.browser,
                htmx: 'readonly',
                // Shared between scripts through window (typed in src/static/js/globals.d.ts).
                NetSentryRequests: 'readonly',
                NetSentryDom: 'readonly',
            },
        },
        rules: {
            // Every script is wrapped in a function that starts with 'use strict'.
            strict: ['error', 'function'],
            'no-shadow': 'error',
            'no-implicit-globals': 'error',
            'no-eval': 'error',
            'no-implied-eval': 'error',
            'no-throw-literal': 'error',
            'consistent-return': 'error',
            'no-await-in-loop': 'error',
            'no-loop-func': 'error',
            eqeqeq: ['error', 'always', { null: 'ignore' }],
            'no-var': 'error',
            'prefer-const': 'error',
            // `catch (_)` and `(_, index)` mark a value that is deliberately ignored.
            'no-unused-vars': ['error', { argsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_' }],
        },
    },
];
