# LatticeZero web app

The Next.js 16 (App Router) front end of [LatticeZero](../../README.md). It talks to the API only through same-origin `/api/*` requests, which `next.config.ts` rewrites to `LZ_API_ORIGIN` (default `http://127.0.0.1:8000`).

```bash
npm ci
npm run dev          # http://localhost:3000, bound to 127.0.0.1 (start the API first)
npm run typecheck    # tsc --noEmit
npm run lint         # ESLint
npm test             # Vitest unit and component tests
npm run test:e2e     # Playwright, against a running stack (see playwright.config.ts)
npm run build && npm run start
```

| Path | Contents |
|---|---|
| `src/app/(app)/` | One route per page (lab, assessment, research, resources) |
| `src/components/lz/` | App shell, navigation, command menu and shared LatticeZero components |
| `src/components/ui/` | shadcn/ui primitives |
| `src/lib/api/` | Typed API client and response types (mirrors `docs/API.md`) |
| `src/lib/nav.ts` | Navigation groups, breadcrumbs and command-menu entries |
| `tests/e2e/` | Playwright specs |

Design tokens, type, motion and component rules are in [docs/DESIGN.md](../../docs/DESIGN.md).
