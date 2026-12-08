# LatticeZero design system

**Brand:** LatticeZero · **Tagline:** *Post-quantum security, measured — not imagined.*
Voice: precise, calm, honest. Sentence case everywhere. Name things by what users do ("Encrypt a message", "Run handshake"), never by internals. Errors say what happened and how to fix it; they don't apologise.

## 1. Concept — "the instrument bench"

LatticeZero is a lab instrument, not a marketing dashboard. Two ideas carry the identity:

1. **The lattice** (the one bold element). A skewed 2-D lattice of points — the geometric object behind ML-KEM/ML-DSA — appears as the brand mark and as a quiet animated field behind the dashboard hero and the playground. Points breathe subtly; one short basis vector glows violet→cyan. It is *the* memorable visual; nothing else competes with it.
2. **The operation trace.** Every real cryptographic action renders as a step in a vertical trace (timeline): icon, operation name, real duration badge, byte sizes, and an expandable "What happened" panel. Lab pages are split workbenches: **controls left, live trace/output right** (stacked on mobile). This is how "measured, not imagined" becomes visible.

Avoid the templated tells: no all-caps eyebrow labels, no `A · B · C` meta strings, no `→` glued to every button, no identical card grids with the same shadow, no gradient washes as decoration, no mono for decorative labels (mono is reserved for real cryptographic material: keys, hex, base64, group names, cipher suites, measurements).

## 2. Color tokens (CSS variables, Tailwind v4 `@theme inline`)

Dark is default (`class="dark"` on `<html>` via next-themes). Contrast checked ≥ 4.5:1 for text.

| Token | Dark | Light | Use |
|---|---|---|---|
| `--background` | `#09090F` (graphite void) | `#F6F6FA` | page |
| `--surface` | `#101018` | `#FFFFFF` | panels |
| `--surface-2` | `#171722` | `#F0F0F6` | inset wells, code blocks, inputs |
| `--border` | `#262636` | `#E2E2EC` | hairlines |
| `--foreground` | `#ECECF4` | `#0F0F1A` | text |
| `--muted-foreground` | `#9A9AB2` | `#5A5A70` | secondary text |
| `--primary` (lattice violet) | `#8B5CF6` | `#6D3BE8` | primary actions, focus |
| `--primary-foreground` | `#FFFFFF` | `#FFFFFF` | |
| `--primary-text` | `#B9A2FF` | `#5B2BD6` | violet text on surfaces |
| `--accent` (qubit cyan) | `#22D3EE` | `#0B8FA8` | secondary emphasis, data series 2, links |
| `--success` (verified) | `#3DDC97` | `#108A57` | verified, hybrid confirmed |
| `--warning` (signal) | `#F5B544` | `#A86400` | partial, inconclusive |
| `--danger` (breach) | `#F47174` | `#C4303A` | failed, critical |
| `--ring` | `#A78BFA` | `#6D3BE8` | focus ring |

Signature gradient (use sparingly — brand mark, primary CTA hover sheen, score ring, lattice vector): `linear-gradient(135deg, #8B5CF6 0%, #22D3EE 100%)`.

Chart series order: violet `#8B5CF6`, cyan `#22D3EE`, mint `#3DDC97`, amber `#F5B544`, rose `#F47174`, slate `#8C8CA8`. PQC algorithms → violet family; classical → slate/cyan. Always pair color with text labels/patterns.

Severity (never colour-only; always icon + text): critical = `ShieldAlert` + danger, high = `AlertTriangle` + danger/80, medium = `AlertCircle` + warning, low = `Info` + accent, info = `CircleDot` + muted.

## 3. Typography (next/font/google, self-hosted at build)

| Role | Family | Notes |
|---|---|---|
| Display / headings / wordmark | **Sora** (600, 700) | `letter-spacing: -0.02em` for h1/h2; h1 `clamp(1.9rem, 1.4rem + 1.6vw, 2.6rem)` |
| Body / UI | **IBM Plex Sans** (400, 500, 600) | base 16px / 1.55; UI labels 14px |
| Cryptographic material & measurements | **JetBrains Mono** (400, 500) | keys, hex, base64, timings, group names; `font-variant-numeric: tabular-nums` |

Scale: 12 / 14 / 16 / 18 / 22 / 28 / 36. Line length ≤ 75ch for prose. Wordmark: "Lattice" in foreground + "Zero" in `--primary-text`, Sora 700.

## 4. Shape, depth, spacing

- **Rounded, with hierarchy** (user requirement): app panels `rounded-[20px]`, nested blocks `rounded-2xl` (16px), inputs/buttons `rounded-xl` (12px), chips/badges/toggles `rounded-full`. `--radius: 0.875rem` base for shadcn.
- Depth by luminance, not shadow: panels are `--surface` with 1px `--border`; elevated overlays (dialogs, popovers) add `shadow-[0_24px_64px_-24px_rgba(0,0,0,.6)]` in dark. No drop shadows on every card.
- Spacing scale 4/8/12/16/24/32/48/64. Page padding `px-4 sm:px-6 lg:px-10`; content max width 1280px; left aligned.

## 5. Motion (library: `motion/react`)

- Durations: micro 150ms, standard 220–280ms, choreography ≤ 600ms. Exit faster than enter. Easing `[0.22, 1, 0.36, 1]` (easeOutQuint-like); springs `{type:"spring", stiffness: 380, damping: 32}` for layout/toggles.
- **One orchestrated moment per page**: page header + first content block fade/rise (y: 8px, 240ms, stagger 50ms). Not every section.
- **Action-driven motion** is where motion lives: trace steps slide in as operations complete; packets travel between Alice/Bob; score ring sweeps to value; numbers count up once; tamper demo flashes the changed byte; handshake comparison bars grow from zero.
- `layoutId` shared-element highlight for active nav item and segmented controls.
- Lattice field: `<canvas>`, ≤ 60 points on mobile/≤ 160 desktop, `requestAnimationFrame` paused when off-screen (IntersectionObserver) or tab hidden, static frame when `prefers-reduced-motion`.
- All motion respects `useReducedMotion()` → instant state changes, no transforms. No infinite heavy loops, no particles, no glow beyond a 1-layer soft `box-shadow` on the primary CTA focus.

## 6. Layout & navigation

- Desktop: fixed left sidebar (272px, collapsible to 76px icon rail) with brand mark, 5 groups, footer showing engine status (OpenSSL version + green/amber dot) and theme toggle. Top bar inside content: page breadcrumb + command search (`⌘K`) that jumps to pages.
- Mobile/tablet (< 1024px): top bar with menu button → sheet drawer containing the same nav. Touch targets ≥ 44px.
- Routes (every item must be a working page):

| Group | Label | Route | Lucide icon |
|---|---|---|---|
| Overview | Dashboard | `/` | `LayoutDashboard` |
| | Getting started | `/getting-started` | `Compass` |
| Cryptographic lab | PQC encryption | `/lab/encryption` | `KeyRound` |
| | File encryption | `/lab/files` | `FileLock2` |
| | Digital signatures | `/lab/signatures` | `PenLine` |
| | Hybrid TLS lab | `/lab/tls` | `Network` |
| | Interactive playground | `/lab/playground` | `Sparkles` |
| Security assessment | Website scanner | `/assess/scanner` (+ `/assess/scans/[id]`) | `Radar` |
| | Quantum readiness | `/assess/readiness` (`?scan=`) | `Gauge` |
| | Migration roadmap | `/assess/roadmap` (`?scan=`) | `Route` |
| | Scan history | `/assess/history` | `History` |
| Research | Algorithm explorer | `/research/algorithms` (+ `/research/algorithms/[id]`) | `BookOpenText` |
| | Benchmarking | `/research/benchmarks` | `Timer` |
| | Quantum threat simulator | `/research/threats` | `Atom` |
| Resources | Reports | `/reports` | `FileText` |
| | Documentation | `/docs` | `LibraryBig` |
| | Settings | `/settings` | `Settings2` |
| | About LatticeZero | `/about` | `Info` |

## 7. Shared components (`apps/web/src/components/`)

`ui/*` shadcn primitives (button, card, input, textarea, label, select, tabs, dialog, sheet, tooltip, badge, switch, slider, progress, separator, skeleton, scroll-area, dropdown-menu, collapsible, sonner toasts, table, command, radio-group, checkbox, accordion).

Product components (`components/lz/*`):
- `AppShell`, `SidebarNav`, `MobileNav`, `CommandMenu`, `ThemeToggle`, `EngineStatus`
- `BrandMark` (SVG lattice glyph, animatable), `Wordmark`, `LatticeField` (canvas)
- `PageHeader` (title, description, optional actions; plays the page's one entrance)
- `Panel` (rounded-[20px] surface with optional title/actions), `Inset` (surface-2 well)
- `TraceList` / `TraceStep` (operation trace; props: icon, title, status `pending|running|done|error`, `timingMs`, `bytes`, children = "What happened" explanation in `ExplainPanel`)
- `ExplainPanel` (expandable educational panel, `Collapsible`, chevron rotates)
- `CryptoBlock` (mono, wraps/truncates long base64/hex/PEM with expand, `CopyButton`, `DownloadButton`, secret variant: blurred until "Reveal" with warning)
- `TimingBadge` (`0.142 ms`, tabular), `SizeBadge` (`1,088 B`), `AlgorithmSelect`, `SeverityBadge`, `StatusPill`, `ConfidenceBadge`
- `FileDropzone` (drag & drop + keyboard-accessible button, multiple, size validation, per-file progress)
- `StatTile` (value with one-time count-up, label, optional delta), `ScoreRing` (animated SVG gauge with band label text), `EmptyState` (icon, sentence, one action), `ErrorState`, `ProcessingNotice` ("Runs in the LatticeZero engine on this machine — not end-to-end encrypted").
- `ChartFrame` (Recharts wrapper: title, legend, accessible table toggle).

## 8. Accessibility

WCAG 2.2 AA target: semantic landmarks (`nav`, `main`, `header`), skip-to-content link, visible focus ring (`outline-2 outline-offset-2 outline-[--ring]`), labels on every input (no placeholder-only labels), errors next to fields with `aria-describedby` and `aria-invalid`, live region (`aria-live="polite"`) for operation results, icon buttons with `aria-label`, charts with text/table alternatives, no colour-only meaning, 44px touch targets, no horizontal scroll at 375px.
