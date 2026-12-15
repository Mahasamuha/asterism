// @ts-check
import starlight from '@astrojs/starlight';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'astro/config';
import starlightLinksValidator from 'starlight-links-validator';
import starlightTypeDoc, { typeDocSidebarGroup } from 'starlight-typedoc';

// Published to GitHub Pages at https://mahasamuha.github.io/asterism-proxy/ (see .github/workflows/docs.yml).
// The /asterism-proxy base is deliberate: a future combined site at docs.mahasamuha.dev will serve
// this one at /asterism-proxy/ unchanged, so absolute links with the base keep working.
export default defineConfig({
  site: 'https://mahasamuha.github.io',
  base: '/asterism-proxy',
  integrations: [
    starlight({
      title: 'asterism-verify',
      description: 'Verifying asterism access tokens in an MCP resource server',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/Mahasamuha/asterism-proxy' }],
      customCss: ['./src/styles/custom.css'],
      plugins: [
        // Fails the build on broken internal links and anchors.
        starlightLinksValidator(),
        // API reference generated from the package's JSDoc into src/content/docs/api (gitignored).
        starlightTypeDoc({
          entryPoints: ['../../packages/asterism-verify/src/index.ts'],
          tsconfig: '../../packages/asterism-verify/tsconfig.json',
          output: 'api',
          sidebar: { label: 'API reference', collapsed: true },
          typeDoc: {
            excludePrivate: true,
            excludeInternal: true,
            treatWarningsAsErrors: true,
            // Hide members inherited from outside the package (Error's stack, cause, captureStackTrace...).
            plugin: [
              fileURLToPath(new URL('./typedoc/hide-external-inherited.mjs', import.meta.url)),
              // Runs TypeDoc's validation, which starlight-typedoc skips, and fails on warnings.
              fileURLToPath(new URL('./typedoc/validate.mjs', import.meta.url)),
            ],
            // Every public item needs a doc comment; with treatWarningsAsErrors a gap fails the build.
            validation: { notDocumented: true },
            // TypeDoc's default kinds plus class constructors. Parameters are left out: their types
            // are documented, and @param is used where a meaning isn't clear from the type.
            requiredToBeDocumented: [
              'Enum',
              'EnumMember',
              'Variable',
              'Function',
              'Class',
              'Interface',
              'Property',
              'Method',
              'Accessor',
              'TypeAlias',
              'Constructor',
            ],
            intentionallyNotDocumented: [],
          },
        }),
      ],
      sidebar: [
        { label: 'Overview', link: '/' },
        {
          label: 'Guide',
          items: [
            { label: 'Verifying tokens', slug: 'guide/verifying' },
            { label: 'Express helpers', slug: 'guide/express' },
            { label: 'Scopes and step-up', slug: 'guide/scopes' },
            { label: 'Delegated tokens', slug: 'guide/delegated-tokens' },
            { label: 'Linking accounts', slug: 'guide/linking' },
            { label: 'Errors', slug: 'guide/errors' },
          ],
        },
        typeDocSidebarGroup,
        { label: 'Working on these docs', slug: 'contributing' },
      ],
    }),
  ],
});
