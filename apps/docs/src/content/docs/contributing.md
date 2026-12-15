---
title: Working on these docs
description: How this site is built, where pages live, and how it is deployed.
---

The site is an Astro Starlight app in `apps/docs`, part of the pnpm workspace.

## Commands

Run these from the repo root:

```sh
pnpm docs         # dev server with live reload
pnpm docs:build   # production build into apps/docs/dist
```

`pnpm docs:build` is what CI runs. It fails on broken internal links and anchors (`starlight-links-validator`) and on TypeDoc warnings (`treatWarningsAsErrors`, with every public item required to have a doc comment), so run it before pushing a docs change.

The root `pnpm build` deliberately skips the docs app; it builds only the packages.

## Where things live

- Guide pages are Markdown in `apps/docs/src/content/docs/guide/`, and this page is `apps/docs/src/content/docs/contributing.md`. Each starts with frontmatter (`title`, `description`). Starlight renders the title as the page heading, so a page does not start with a `# ` heading.
- The sidebar is defined in `apps/docs/astro.config.mjs`. A new page needs an entry there.
- Link between pages with absolute paths that include the base, for example `/asterism-proxy/guide/linking/`. Anchors follow Starlight's heading slugs, for example `/asterism-proxy/guide/linking/#local-development`.
- The base is `/asterism-proxy` on purpose: a future combined site at docs.mahasamuha.dev will serve this one at `/asterism-proxy/` unchanged.

## The API reference is generated

The API reference under `apps/docs/src/content/docs/api/` is generated at build time by `starlight-typedoc` from the JSDoc in `packages/asterism-verify` (entry point `src/index.ts`). The directory is gitignored. To change what the reference says, edit the JSDoc in the code. TypeDoc warnings, such as a missing doc comment or an unresolved `{@link}` target, fail the build.

Generated page slugs are the lowercased file path without `.md`. After a build, check `apps/docs/src/content/docs/api/` for the exact slug before linking to a symbol, for example `/asterism-proxy/api/functions/createverifier/`.

## Deployment

`.github/workflows/docs.yml` builds the site on pull requests and pushes to `main` that touch the docs, the verifier's source or the workspace config, and deploys to GitHub Pages from `main` only (also runnable by hand with `workflow_dispatch`). The site is published at `https://mahasamuha.github.io/asterism-proxy/`.

In the repository settings, Pages must use "GitHub Actions" as its source. With any other source the deploy job has nothing to publish to.
