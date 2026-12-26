import js from '@eslint/js'
import prettier from 'eslint-config-prettier'
import tseslint from 'typescript-eslint'

export default tseslint.config(
    { ignores: ['lib/', 'example/', 'node_modules/', 'test/'] },
    js.configs.recommended,
    ...tseslint.configs.strict,
    {
        files: ['src/__tests__/**'],
        rules: {
            '@typescript-eslint/no-non-null-assertion': 'off',
            // jest.isolateModules needs require().
            '@typescript-eslint/no-require-imports': 'off',
        },
    },
    prettier
)
