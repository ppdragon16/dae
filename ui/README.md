<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Dashboard

Static dashboard for the JSON control API. Plain HTML/CSS/JS: no build step, no
package manager, no vendor bundle. Serve the directory with `api.ui_dir` and it is
readable without a token under `/ui/` (the scripts then call `/api/*`, which needs
the token/cookie).

```
api {
    listen: '192.168.1.1:1112'
    token: 'change-me'
    ui_dir: '/etc/dae/ui'    # copy this directory there
}
```

## Layout

| File | Purpose |
|---|---|
| `index.html` | overview: live counters, per-outbound latency, 5m-48h trends (memory, connections, outbound latency, traffic), connections & traffic pies |
| `dae_log.html` | parsed log table and raw log viewer (`[table \| raw]` switch, regex find/filter, pagination, streamed follow) |
| `dae_conn.html` | live connections (streamed deltas, per-connection `RTT` column, space-separated AND keyword filter) + per-group connection trend; click the outbound cell for a routing explanation (`/api/explain`: the matched rule, the trace, and where each input came from); a cell whose dialer wrapper is draining is marked retired; the rightmost action column has a ✕ to close that one connection (`DELETE /api/connections/<id>`, click twice within 3s) |
| `dae_traffic.html` | live rate canvas, per-outbound rate trend, traffic pie, dialer ranking |
| `dae_dns.html` | DNS: query rate by cache outcome, hit rate, qtype mix, rejects, upstream share and latency, cache size, top domains table (from `/api/dns`, 1h/6h/24h), and the foldable static-DNS editor |
| `dae_dialer.html` | dialers per group with priority/latency, latency trend of selected rows, foldable outbound-redirects editor, per-line priority editor (popup writes back to the config), plus a read-only retired-dialers card from `/api/dialers/retired` |
| `dae_buffer.html` | buffer pool statistics (half-step classes with compact units, `L1`/`L2` cache occupancy & hit% breakdown popup, QUIC rings, and shared budget) |
| `dae_conf.html` | multi-file config editor (entry + include fragments) |

Shared assets:

| File | Purpose |
|---|---|
| `favicon.svg` | title icon for every page (a goose head -- the project's nickname -- in white on the theme blue) |

Shared scripts (loaded by every page):

| File | Purpose |
|---|---|
| `api.js` | token/cookie session, `api()`/`apiText()`/`apiJSON()`, `apiStream()` for NDJSON, the client labels (`loadClients()`/`clientLabel()`), and the one popup the log and connection panels share (`attachSrcCell`/`attachDstCell` -> device info or a reverse-DNS lookup) |
| `i18n.js` | zh (source) + en dictionary, `t()`, `I18N.apply()` |
| `theme.js` | auto/light/dark, `?theme=` and localStorage |
| `nav.js` | top navigation (shared by every page): status/uptime probe, command menu (reload / update-* / restart), language/theme switches |
| `chart.js` | metrics-history parser, SVG line/donut, toggleable legend, `RANGE` control, and `fmtBytes`/`fmtRate` (the only place sizes and rates are formatted) |
| `cards.js` | shared drag-to-reorder, half-width insert, touch long-press, resizable chart cards, and layout persistence/reset across panels |
| `explain.js` | the shared routing-explanation modal behind `EXPLAIN.open()`: one overlay for `/api/explain` answers of any kind (traffic, DNS request/response), plus the circled-? marker (`.explain-mark`) that pages put on a cell |

Conventions worth keeping:

- One `:root` token block per page (light) plus `:root[data-theme="dark"]`; a page
  must define every variable it uses, including the `--chart-1..8` palette.
- Byte sizes and rates go through `CHART.fmtBytes` / `CHART.fmtRate`, which are
  1024-based (B, KiB, MiB, GiB, TiB). Pages must not format these themselves: memory,
  traffic, buffer pools and config sizes read the same way everywhere, and
  `tests/check_units.js` fails on a hand-rolled "MB"/"M" suffix.
- Text goes through `data-i18n*` attributes or `t()`. Markup that a script inserts
  needs its own `I18N.apply(root)`.
- Pages with a time range call `RANGE.init(containerId, onChange)` on an empty
  element and get the shared dropdown back (Grafana-style quick ranges, 5m to 48h --
  the server caps `?window=` at 48h). One control drives every chart on the page, the
  choice is remembered in `dae.rangeWindow`, and `RANGE.label()` renders the text.
- Every page ends its `<style>` with an `@media (max-width: 620px)` block (the same
  threshold nav.js uses for its two-row bar): toolbars wrap, form rows stack, and
  wide tables get a `min-width` so they scroll inside their card instead of
  squeezing columns into unreadable slivers. `tests/check_narrow.js` fails when a
  page is missing the block or a known-wide structure is not covered.

## Tests

```
make check-ui        # or: sh ui/tests/run.sh
```

Three kinds of checks, all dependency-free (Node + Python 3):

- **audits**: dictionary parity and placeholders (`check_i18n`, `check_keys`), theme
  token parity and contrast (`check_theme`), CSS variables each page uses
  (`check_vars`), dynamically inserted `data-i18n` markup (`check_dynamic_i18n`), and
  the shared byte units (`check_units`)
- **smoke tests**: the page scripts run under small Node stubs, asserting behaviour
  such as the language/theme switches, the metrics-history parsing, the pie
  window selection, legend toggling, follow state persistence and the log stream
  reader
- `tests/palette.py` is the single source of the light/dark token table used by
  `check_theme`
