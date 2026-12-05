# adctl web UI: design system

The adctl web UI (`admin/adctl-server`) is server-rendered (axum + askama)
with one hand-written stylesheet, two small scripts and inline SVG icons.
No build step, no external fonts, CDNs or frameworks: the host only has
Node 16 and the CSP is `default-src 'self'` (no inline styles, no inline
scripts, no `data:` images).

```
admin/adctl-server/
  static/style.css          tokens + every component (≈700 lines)
  static/theme.js           applies the saved theme before first paint (in <head>)
  static/app.js             progressive behaviour: menu, theme toggle, dialogs,
                            flash → toast, disclosure deep links, live job log (SSE)
  templates/base.html       app shell (sidebar / top bar, page header, flash, dialog)
  templates/partials/icons.html   SVG <symbol> sprite, used as <use href="#i-…">
  templates/*.html          one template per page; login.html and error.html are standalone
  tests/ui-shots.js         Playwright sweep: screenshots + overflow/console/target checks
  screenshots/              reference renders (desktop + phone, light + dark)
```

## Direction

A calm operations console: neutral slate surfaces, one indigo accent used
only for the primary action, the active nav item and links; semantic colour
reserved for state (badges, alerts, stat tiles). Dense enough for admins,
readable on a phone. Everything the user can click looks clickable, every
destructive action asks first, and the viewer role sees the same pages with
the actions greyed out and explained.

## Tokens (`:root` in `style.css`)

| Group | Tokens |
|---|---|
| Spacing (4 px base) | `--s-1` 4 · `--s-2` 8 · `--s-3` 12 · `--s-4` 16 · `--s-5` 20 · `--s-6` 24 · `--s-7` 32 · `--s-8` 48 |
| Type scale | `--t-xs` 12 · `--t-sm` 13 · `--t-md` 14 (body) · `--t-lg` 16 · `--t-xl` 20 · `--t-2xl` 26; line-height 1.5 |
| Fonts | `--font` system stack (`system-ui, -apple-system, "Segoe UI", Roboto, …`), `--mono` (`ui-monospace, SFMono-Regular, Menlo, Consolas, …`) |
| Radii | `--r-sm` 6 (controls) · `--r-md` 10 (cards) · `--r-lg` 14 (dialogs) · `--r-pill` |
| Shadows | `--sh-1` resting card · `--sh-2` toast/popover · `--sh-3` dialog / drawer |
| Neutrals | `--bg`, `--surface`, `--surface-2`, `--surface-3`, `--border`, `--border-strong`, `--text`, `--text-2`, `--text-3`, `--text-inverse` |
| Accent | `--accent`, `--accent-hover`, `--accent-soft` (tint), `--accent-ring` (focus) |
| Semantic | `--ok`/`--ok-bg`/`--ok-border`, `--warn…`, `--danger…` (+ `--danger-hover`), `--info…` |
| Terminal | `--term-bg`, `--term-fg`, `--term-dim` (identical in both themes) |
| Layout | `--sidebar-w` 248 · `--topbar-h` 56 · `--content-max` 1280 · `--tap` 40 (44 below 1024 px and on coarse pointers) |

Light values: background `#f4f5f8`, surface `#fff`, text `#171c27`,
muted text `#626b7d` (5.1:1 on white), accent `#2f4fd0` (6.4:1 on white),
success `#167a46`, warning `#8a5300`, danger `#b4231b`, info `#1d55a8`
(all ≥ 4.5:1 on their tint backgrounds and on white).
Dark values: background `#0f1218`, surface `#171b24`, text `#e8ebf1`,
muted `#98a1b2` (6.3:1 on surface), accent `#8ea2ff` (7.6:1), success
`#5fd39a`, warning `#f0c060`, danger `#ff8a7f`, info `#7fb2ff`.

**Themes.** Light is the default; dark applies through
`@media (prefers-color-scheme: dark)` unless `<html data-theme="light">`,
and always with `data-theme="dark"`. The toggle (sidebar footer, top bar,
login page) writes `localStorage["adctl-theme"]`; `theme.js` reapplies it in
`<head>` so there is no flash. Without JavaScript the system preference is
used and the toggle is hidden (`html.no-js`). `color-scheme` is set so native
controls follow.

## Layout rules

- **App shell** (`base.html`): skip link → `header.topbar` (≤ 1023 px only:
  menu button, brand, theme toggle) → `.shell` = `aside.sidebar#nav`
  (brand + tagline, grouped `nav` with `aria-current="page"`, user card with
  avatar initial, role badge and theme toggle, log-out form) + `.main-col`
  (`main#main` + `footer.site-footer`).
- **Sidebar** is sticky at ≥ 1024 px and an off-canvas drawer below:
  `#nav:target` opens it without JavaScript (`href="#nav"`), `app.js`
  upgrades that to a class toggle with focus trap, Escape and backdrop
  close, `aria-expanded` on the button.
- **Page header** on every page: breadcrumbs (`nav[aria-label=Breadcrumb]`
  → `ol.breadcrumbs`), `h1` (optionally with a `.count` pill or a state
  badge), one `.lede` paragraph, and `.page-actions` on the right. Templates
  fill `{% block crumbs %}`, `heading`, `lede`, `actions`, `content`.
- Content width is capped at 1280 px; vertical rhythm between top-level
  blocks is `--s-4` (margin-bottom on `main > .card / .grid-2 / .table-wrap /
  details.disclosure / …`).
- A stacked table cell (`td[data-label]`) is a 2-column grid on phones, so
  cells with several inline children (badge + code + text) wrap their content
  in one element (`div.cell`, `.tags`, `.cmd-list`); otherwise each child
  becomes its own grid row.
- Breakpoints: **≤ 767 px** phone (tables stack, stepper 2×2, actions
  full-width), **≤ 1023 px** tablet/drawer, **≥ 1024 px** desktop sidebar.
  Nothing may scroll the page horizontally; wide content scrolls inside
  `.table-wrap` or `pre.output`.

## Components

| Component | Markup / class | Rules |
|---|---|---|
| Button | `.btn` + `.btn-primary` / `.btn-danger` (`.btn-solid` for the dialog's confirm) / `.btn-ghost`; `.btn-sm`, `.btn-icon`, `.btn-block` | One primary per page header. Min-height `--tap`. Viewers get the same button `disabled` with a `title="Read-only: viewers cannot …"` tooltip; the form itself is not rendered. |
| Form field | `.field` → `label[for]`, control, optional `.help`, optional `.error` | Labels are always visible (`.visually-hidden` only for single-input inline forms). Required marked with `.req` `*`. Validation is the platform's (`required`, `pattern`, `maxlength`); `.error` shows on `:user-invalid` and, with JS, once the user leaves an invalid field. Server errors arrive as a flash. `.form-grid` lays fields out responsively; `.form-actions` holds the submit. |
| Card | `.card` (`.card-flush` for tables/lists that bleed to the edge), `.card-head` with `h2`/`h3` | One `h2` per card, `aria-labelledby` on the section. |
| Disclosure | `details.disclosure > summary` (card-like) · `details.inline-details` (text-like) | Create forms live in a `details.disclosure` with an id; the page-header primary action links to `#id` and `app.js` opens + focuses it. Works without JS as a plain disclosure. |
| Host cards + toolbar | `section.host-list > details.disclosure.host-card[data-filter-row][data-name][data-state]` (summary = icon, name, state badge, group tags, chevron; body = `dl.kv` + `.host-actions`), above it `.toolbar[data-js-only]` with the search form, state chips `button.chip[data-filter-state="ok"\|"warn bad"\|""]` (`aria-pressed`, separate from the text box) and `button[data-toggle-all=open\|close][data-toggle-target]` | Servers page. Up to 4 hosts start expanded, more start collapsed. Windows rows join the same filter. Status dots use `--ok` / `--warn` / `--danger`. |
| Collapsible section | `details.section-fold[data-remember] > summary` (icon, `h2` + `.count`, `.chev`) wrapping a `.host-list` of host cards | Servers page: "Linux hosts" and "Windows machines" fold as a whole; Windows machines are `details.host-card` cards like the Linux hosts (`data-name`/`data-state`, a "Select to move" checkbox for the bulk move form). Open/closed state of sections and cards is remembered per browser (`data-remember`, localStorage). |
| Badge | `.badge` + `.badge-ok` / `-warn` / `-danger` / `-info` / neutral; `.badge-plain` (no dot), `.badge-running` (pulsing dot) | Joined/healthy/succeeded = ok; not joined/unknown/disabled/running = warn; unreachable/unhealthy/failed/denied = danger; informational states = info. |
| Tag | `.tag` inside `.tags` | Monospace chips for group names; admins get an `.icon-x` remove button inside the tag (its own confirm form). |
| Stat tile | `a.stat` + `.stat-ok/-warn/-danger/-info` top border, `.stat-label`, `.stat-value` (+ `small`), `.stat-foot` | Dashboard only; each tile links to its page. |
| Table | `.table-wrap(.stackable) > table.data(.compact)(.stackable)`, `th[scope=col]`, `td[data-label]`, `td.row-title`, `td.actions`, `td.num` | `.stackable` tables become one card per row below 768 px; `data-label` becomes the row label, `.row-title` the card title, `.actions` a full-width button row. Non-stackable tables scroll inside `.table-wrap`. |
| Empty state | `.empty` (in a `td` or a card) with an icon, `strong` title, one line of help | Every list has one. |
| Alert / flash / toast | `.alert.alert-ok/-danger/-warn/-info` with `role=status` (ok) or `role=alert` (error) | Server renders `?ok=` / `?err=` into `#flash` under the page header; `app.js` moves them into a fixed `.toast-region[aria-live=polite]`, adds a dismiss button, auto-hides success after 7 s and strips the query string. |
| Confirmation | `form[data-confirm="Question?"][data-confirm-action="Remove"]` + shared `dialog#confirm` | Required for disable, remove, apply + commit. Native `<dialog>`, Escape/backdrop/Cancel close, confirm button focused. Without JS the form submits directly (the CSP already blocked the old inline `confirm()`). |
| Stepper | `ol.stepper > li.step(.step-done/.step-current/.step-failed)` | SSH onboarding: Scan → Confirm key → Prepare → Join; classes come from `OnboardState`. |
| Terminal | `.terminal > .terminal-bar + pre.output` | Job log: dark in both themes, line count, auto-scroll toggle (`aria-pressed`), live status badge (`role=status aria-live=polite`), duration ticking while running. |
| Key/value | `dl.kv` | Facts (OS details, FSMO roles). |
| Icons | `<svg class="icon" aria-hidden="true"><use href="#i-name"></use></svg>` | Hand-written 24-px stroke symbols in `partials/icons.html`; always decorative with a text label next to them, except `.btn-icon` which carries `aria-label`. |
| Help link | `a.btn.btn-ghost.btn-icon.help-link` with `#i-help`, in `{% block help %}` (rendered first in `.page-actions`) | Every main page header links to its Help topic (`/help/<page>#<anchor>`); `aria-label="Help: …"`. |
| Search / filter | `form.search-form[role=search]` (GET, `?q=`) with `input[type=search][data-filter="[row selector]"]`, `data-filter-count`, `data-filter-empty` | Works without JS where the page filters by `q` on the server (Group permissions); the Servers page has no server-side filter, so its whole toolbar is `data-js-only` (hidden until JS runs; the cards stay usable as native `<details>`); `app.js` filters rows live by `data-name`, updates the count and hides the submit button. |
| Docs layout | `.docs-layout` = `aside.docs-nav.card` (`.docs-pages`, `.docs-toc`) + `article.card.prose` | Rendered Markdown (`.prose`): tables scroll inside themselves, `pre` scrolls, headings carry ids; sidebar collapses above the article below 1024 px. |
| Tree | `ul.tree` of `li > details[open] > summary.tree-row` (branches) or `div.tree-row.tree-leaf`; each row = `a.tree-link[aria-current]` + `.tree-meta` (badges, `.tree-counts`) | Organization page. Rendered server-side as nested `<details>`, so it collapses without JS; rows are `--tap` high, the meta wraps under the name on phones. Built in Rust (`web_org::tree_html`, every value escaped) because askama has no recursion. |
| OU picker | macro `ou::picker(p, id, name, label, help)` in `partials/ou_picker.html`: a `.field` with a `<select>` of containers (path labels `Computers / Linux`) and, when allowed, a second `.field` *…or create a new OU inside it* (`new_ou`) | On every create form and every move form. No JS. |
| Bulk bar | `form.form-grid.bulk-bar` under a table; the row check boxes live in the table and point at it with `form="<id>"` | Bulk move on Users, Groups, Servers (Windows) and Organization; always behind the confirm dialog. |
| Video | `.video-card > video[controls][preload=metadata][poster]` + transcript `details` | Help "Getting started" only; media from `'self'`. |

## Accessibility

Landmarks: `header`, `aside[aria-label]`, `nav[aria-label=Main]`,
`nav[aria-label=Breadcrumb]`, `main#main`, `footer`; skip link first in the
DOM. Focus: `:focus-visible` 2 px accent outline everywhere, 3 px ring on
fields. Colour contrast ≥ 4.5:1 for text in both themes (values above).
Touch targets ≥ 44 px below 1024 px and on coarse pointers (buttons, nav,
tags' remove buttons, breadcrumbs, list links). Dialogs and the drawer are
keyboard usable (focus trap, Escape). Job status and toasts are `aria-live`.
`prefers-reduced-motion` disables transitions.

## Adding a page

1. Extend `base.html`; fill `title`, `crumbs`, `heading`, `lede`, `actions`,
   `content`; set `page.active` in the handler.
2. Lists: `.table-wrap.stackable > table.data.stackable` with `data-label`
   on every `td`, a `.row-title` first cell and an `.empty` row.
3. Admin actions: forms with the CSRF field, `.btn` classes, `data-confirm`
   for anything destructive; wrap in `{% if page.can_write %}` and render the
   disabled button with a tooltip in the `else` branch of `actions`.
4. Run `node admin/tests/ui-shots.js /tmp/shots` (Node ≥ 20 with
   `playwright` on `NODE_PATH`) and look at the PNGs; it fails on horizontal
   overflow, console errors, failed requests and small touch targets.
