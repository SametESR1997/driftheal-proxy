import tseslint from 'typescript-eslint'

export default [
  {
    ignores: [
      'dist/**',
      'node_modules/**',
      'web/public/**',
      // Vendored upstream WebGL2 components from bilalgursen/liquid-glass; kept unmodified for upstream parity.
      'web/src/components/liquid-glass/**',
    ],
  },
  ...tseslint.configs.recommended,
  {
    rules: {
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
    },
  },
]
