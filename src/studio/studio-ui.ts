/**
 * Studio workbench UI.
 * Layout: sticky identity bar with workspace tabs, one centered column, soft grey trays holding
 * white panels. Every workspace leads with a side-by-side comparison: the usual browser path on
 * the left, webrail on the right, then one strip with the speed-up and what the run saved.
 * Security invariants:
 * - Zero raw innerHTML injection of untrusted page content (all remote fields rendered via textContent / createElement).
 * - Only http: and https: URLs allowed in href attributes via window.safeHttpUrl.
 * - Zero external image loading in the Inspector (image URL + alt text are shown as text only).
 */
import { WEBRAIL } from "../config/own-command.js";
import { VERSION } from "../version.js";

export const STUDIO_HTML: string = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>webrail studio</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%236c47ff'/%3E%3Ctext x='16' y='22' text-anchor='middle' font-family='system-ui,sans-serif' font-size='18' font-weight='700' fill='%23ffffff'%3EW%3C/text%3E%3C/svg%3E" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600;700&family=Geist+Mono:wght@400;500;600&display=swap" />
  <style>
    :root {
      --bg: #ffffff;
      --chrome: #fafafa;
      --tray: #fafafa;
      --hover: #f2f2f4;
      --line: #ececee;
      --line-2: #dfdfe4;
      --ink: #131316;
      --ink-2: #2f3037;
      --muted: #5e5f6e;
      --faint: #9394a1;
      --ghost: #c9cad3;
      --accent: #6c47ff;
      --accent-top: #8667ff;
      --accent-soft: #f4f1ff;
      --ok: #15803d;
      --err: #d92d20;
      --err-soft: #fef3f2;
      --err-line: #fecdca;
      --warn: #b54708;
      --sans: "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
      --mono: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --ring: 0 0 0 1px rgba(19, 19, 22, 0.1), 0 1px 1px rgba(19, 19, 22, 0.05), 0 1px 3px rgba(19, 19, 22, 0.04);
      --ring-hover: 0 0 0 1px rgba(19, 19, 22, 0.16), 0 1px 1px rgba(19, 19, 22, 0.05), 0 2px 5px rgba(19, 19, 22, 0.06);
      --ring-focus: 0 0 0 1px var(--accent), 0 0 0 4px rgba(108, 71, 255, 0.16);
      --header-h: 99px;
      color-scheme: light;
    }

    * { box-sizing: border-box; }
    [hidden] { display: none !important; }

    html { scrollbar-gutter: stable; }

    body {
      margin: 0;
      min-height: 100vh;
      background: var(--bg);
      color: var(--ink);
      font: 400 14px/20px var(--sans);
      -webkit-font-smoothing: antialiased;
      text-rendering: optimizeLegibility;
    }

    ::selection { background: rgba(108, 71, 255, 0.16); }

    h1, h2, h3, h4, p, dl, dd, ol, ul { margin: 0; padding: 0; }
    ol, ul { list-style: none; }
    button, input, select, textarea { font: inherit; color: inherit; }
    code, pre, kbd { font-family: var(--mono); }
    a { color: inherit; }

    :focus { outline: none; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

    .mono { font-family: var(--mono); font-size: 13px; }
    .num { font-variant-numeric: tabular-nums; }
    .nowrap { white-space: nowrap; }
    .t-right { text-align: right; }
    .ui-icon { display: block; flex: none; }

    /* ---------- Top bar: identity row + workspace tabs ---------- */
    header.topbar {
      position: sticky;
      top: 0;
      z-index: 20;
      background: var(--chrome);
      border-bottom: 1px solid var(--line);
    }

    .bar-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      height: 53px;
      padding: 0 20px;
      border-bottom: 1px solid var(--line);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .brand-mark {
      display: grid;
      place-items: center;
      width: 22px;
      height: 22px;
      border-radius: 6px;
      background: var(--ink);
      color: #ffffff;
      flex: none;
    }

    .brand-name { font-weight: 500; white-space: nowrap; }

    .tag {
      display: inline-flex;
      align-items: center;
      height: 20px;
      padding: 0 6px;
      border-radius: 5px;
      background: #efeff2;
      color: var(--muted);
      font: 500 12px/16px var(--sans);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }

    .tag.mono { font-family: var(--mono); }

    .tag.is-crit {
      background: var(--err-soft);
      color: var(--err);
      box-shadow: inset 0 0 0 1px var(--err-line);
    }

    .bar-right {
      display: flex;
      align-items: center;
      gap: 14px;
      flex: none;
    }

    .version { font-size: 13px; color: var(--faint); font-variant-numeric: tabular-nums; }

    .watch-toggle {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 0;
      border: 0;
      background: none;
      color: var(--muted);
      font: 400 13px/20px var(--sans);
      white-space: nowrap;
      cursor: pointer;
      border-radius: 4px;
    }

    .watch-toggle:hover { color: var(--ink); }
    .watch-toggle:disabled { cursor: default; }

    .switch {
      position: relative;
      display: inline-block;
      width: 26px;
      height: 16px;
      border-radius: 999px;
      background: #d9d9de;
      box-shadow: inset 0 0 0 1px rgba(19, 19, 22, 0.04);
      flex: none;
      transition: background-color 140ms ease;
    }

    .switch::after {
      content: "";
      position: absolute;
      top: 2px;
      left: 2px;
      width: 12px;
      height: 12px;
      border-radius: 50%;
      background: #ffffff;
      box-shadow: 0 1px 2px rgba(19, 19, 22, 0.25);
      transition: transform 140ms ease;
    }

    .watch-toggle.on .switch,
    .switch-row input:checked + .switch { background: var(--accent); }

    .watch-toggle.on .switch::after,
    .switch-row input:checked + .switch::after { transform: translateX(10px); }

    .switch-row {
      position: relative;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      color: var(--ink);
      cursor: pointer;
      user-select: none;
    }

    .switch-row input {
      position: absolute;
      top: 2px;
      left: 0;
      width: 26px;
      height: 16px;
      margin: 0;
      opacity: 0;
      cursor: pointer;
      z-index: 1;
    }

    .switch-row input:focus-visible + .switch { outline: 2px solid var(--accent); outline-offset: 2px; }

    .mode-tabs {
      display: flex;
      gap: 27px;
      height: 45px;
      padding: 0 20px;
    }

    .mode-tab,
    .itab {
      appearance: none;
      position: relative;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      margin: 0;
      padding: 0;
      border: 0;
      background: none;
      color: var(--muted);
      font: 400 14px/20px var(--sans);
      white-space: nowrap;
      cursor: pointer;
      transition: color 120ms ease;
    }

    .mode-tab:hover,
    .itab:hover { color: var(--ink); }

    .mode-tab.active,
    .itab.active { color: var(--ink); font-weight: 500; }

    .mode-tab.active::after,
    .itab.active::after {
      content: "";
      position: absolute;
      left: 0;
      right: 0;
      bottom: -1px;
      height: 1.5px;
      background: var(--ink);
    }

    /* Reserve the medium-weight width so tabs never shift when selected */
    .tab-label {
      display: inline-flex;
      flex-direction: column;
      align-items: center;
    }

    .tab-label::after {
      content: attr(data-label);
      height: 0;
      overflow: hidden;
      visibility: hidden;
      font-weight: 500;
      pointer-events: none;
      user-select: none;
    }

    /* ---------- Page frame ---------- */
    main.workbench {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      max-width: 1146px;
      margin: 0 auto;
      padding: 18px 24px 72px;
    }

    main.workbench.has-sidebar {
      grid-template-columns: 252px minmax(0, 1fr);
      column-gap: 38px;
    }

    section.stage { min-width: 0; }

    /* ---------- Controls ---------- */
    .btn {
      appearance: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      height: 32px;
      padding: 0 12px;
      border: 0;
      border-radius: 6px;
      background: var(--bg);
      color: var(--ink);
      font: 500 14px/20px var(--sans);
      white-space: nowrap;
      cursor: pointer;
      box-shadow: var(--ring);
      transition: background-color 120ms ease, box-shadow 120ms ease, color 120ms ease, opacity 120ms ease;
    }

    .btn:hover:not(:disabled) { background: var(--chrome); box-shadow: var(--ring-hover); }
    .btn:active:not(:disabled) { background: var(--hover); }
    .btn:disabled { color: var(--faint); cursor: default; }

    .btn-primary {
      background: linear-gradient(180deg, var(--accent-top) 0%, var(--accent) 100%);
      color: #ffffff;
      box-shadow: 0 0 0 1px var(--accent), 0 1px 2px rgba(108, 71, 255, 0.4), inset 0 1px 0 rgba(255, 255, 255, 0.16);
    }

    .btn-primary:hover:not(:disabled) {
      background: linear-gradient(180deg, #7d5dff 0%, #6038f5 100%);
      box-shadow: 0 0 0 1px #6038f5, 0 2px 5px rgba(108, 71, 255, 0.4), inset 0 1px 0 rgba(255, 255, 255, 0.16);
    }

    .btn-primary:active:not(:disabled) { background: #5a34ea; }
    .btn-primary:disabled { color: #ffffff; opacity: 0.6; }

    .btn-sm { height: 28px; padding: 0 10px; font-size: 13px; }

    .link-btn {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 0;
      border: 0;
      background: none;
      color: var(--accent);
      font: 500 13px/20px var(--sans);
      white-space: nowrap;
      cursor: pointer;
      border-radius: 3px;
    }

    .link-btn:hover { color: #5632e0; }

    .icon-btn {
      appearance: none;
      display: inline-grid;
      place-items: center;
      width: 24px;
      height: 24px;
      padding: 0;
      border: 0;
      border-radius: 5px;
      background: none;
      color: var(--muted);
      cursor: pointer;
      flex: none;
      transition: background-color 120ms ease, color 120ms ease;
    }

    .icon-btn:hover { background: var(--hover); color: var(--ink); }
    .icon-btn .i-done { display: none; color: var(--ok); }
    .icon-btn.is-copied .i-copy { display: none; }
    .icon-btn.is-copied .i-done { display: block; }

    input[type="text"],
    input[type="number"] {
      width: 100%;
      height: 32px;
      padding: 0 10px;
      border: 0;
      border-radius: 6px;
      background: var(--bg);
      color: var(--ink);
      font: 400 14px/20px var(--sans);
      box-shadow: var(--ring);
      transition: box-shadow 120ms ease;
    }

    input[type="text"]::placeholder,
    input[type="number"]::placeholder { color: var(--faint); }

    input[type="text"]:hover,
    input[type="number"]:hover { box-shadow: var(--ring-hover); }

    input[type="text"]:focus,
    input[type="number"]:focus { outline: none; box-shadow: var(--ring-focus); }

    input.mono { font: 400 13px/20px var(--mono); }

    /* ---------- Page head: tile, title, actions ---------- */
    .page-head {
      display: flex;
      align-items: center;
      gap: 14px;
      min-height: 46px;
      margin-bottom: 24px;
    }

    .tile {
      display: grid;
      place-items: center;
      width: 46px;
      height: 46px;
      border-radius: 50%;
      background: linear-gradient(145deg, #f1eeff 0%, #e4defe 100%);
      color: var(--accent);
      font: 600 17px/1 var(--sans);
      letter-spacing: -0.01em;
      flex: none;
    }

    .page-head-text { flex: 1; min-width: 0; }

    .page-title {
      font: 600 24px/30px var(--sans);
      letter-spacing: -0.015em;
      color: var(--ink);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .page-title.mono { font: 600 20px/30px var(--mono); letter-spacing: -0.02em; }

    .page-sub {
      margin-top: 1px;
      color: var(--muted);
      font-size: 13px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .page-sub a { text-decoration: none; }
    .page-sub a:hover { color: var(--ink); text-decoration: underline; text-underline-offset: 3px; }

    .page-head-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex: none;
    }

    .page-tabs {
      display: flex;
      gap: 23px;
      height: 34px;
      margin-bottom: 30px;
      border-bottom: 1px solid var(--line);
      overflow-x: auto;
      scrollbar-width: none;
    }

    .page-tabs::-webkit-scrollbar { display: none; }
    .page-tabs .itab { align-items: flex-start; height: 34px; }

    .itab-count {
      color: var(--faint);
      font-size: 13px;
      font-weight: 400;
      font-variant-numeric: tabular-nums;
    }

    /* ---------- Tray: soft grey shelf holding a white panel ---------- */
    .tray {
      padding: 0 4px 4px;
      border-radius: 12px;
      background: var(--tray);
    }

    .tray + .tray,
    .stack > * + * { margin-top: 20px; }

    .tray.is-bare { padding-top: 4px; }

    .tray-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      min-height: 54px;
      padding: 0 16px 0 19px;
    }

    .tray-title {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      font: 500 16px/24px var(--sans);
      letter-spacing: -0.005em;
      color: var(--ink);
    }

    .tray-title.is-code { font: 500 14px/24px var(--mono); overflow-wrap: anywhere; }

    .tray-meta {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      color: var(--muted);
      font-size: 13px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }

    .panel {
      border-radius: 9px;
      background: var(--bg);
      box-shadow: 0 0 0 1px rgba(19, 19, 22, 0.07), 0 1px 2px rgba(19, 19, 22, 0.05);
      overflow: hidden;
    }

    .panel-pad { padding: 20px; }

    .prow {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      min-height: 56px;
      padding: 14px 20px;
      border-top: 1px solid var(--line);
    }

    .prow:first-child { border-top: 0; }
    .prow-main { min-width: 0; }
    .row-title { font-weight: 500; color: var(--ink); overflow-wrap: anywhere; }
    .row-title a { text-decoration: none; }
    .row-title a:hover { text-decoration: underline; text-underline-offset: 3px; }
    .row-sub { color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }

    .row-desc {
      display: -webkit-box;
      -webkit-box-orient: vertical;
      -webkit-line-clamp: 2;
      overflow: hidden;
      color: var(--muted);
      font-size: 13px;
    }

    .row-aside {
      flex: none;
      color: var(--ink);
      font-weight: 500;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }

    .row-aside.is-muted { color: var(--muted); font-weight: 400; }

    .state {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      white-space: nowrap;
    }

    .state.is-ok .ui-icon { color: var(--ok); }
    .state.is-err { color: var(--err); }
    .state.is-warn .ui-icon { color: var(--warn); }

    .empty-tile {
      display: grid;
      place-items: center;
      gap: 10px;
      min-height: 168px;
      padding: 28px;
      border: 1px dashed var(--line-2);
      border-radius: 12px;
      color: var(--muted);
      text-align: center;
    }

    .empty-tile .ui-icon { color: var(--ghost); margin: 0 auto; }
    .empty-line { padding: 18px 20px; color: var(--faint); }

    /* Stat panel: four figures split by hairlines */
    .stats > .panel:not(.vs-bars) {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }

    .stats > .panel.vs-bars {
      display: block;
    }

    .stat {
      min-width: 0;
      padding: 16px 20px 17px;
      border-left: 1px solid var(--line);
    }

    .stat:first-child { border-left: 0; }
    .stat-label { color: var(--muted); font-size: 13px; }

    .stat-value {
      position: relative;
      margin-top: 2px;
      font: 600 22px/30px var(--sans);
      letter-spacing: -0.02em;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .stat-sub {
      min-height: 20px;
      color: var(--muted);
      font-size: 13px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .stats.is-idle .stat-value { color: transparent; }

    .stats.is-idle .stat-value::after {
      content: "";
      position: absolute;
      top: 10px;
      left: 0;
      width: 64px;
      height: 10px;
      border-radius: 5px;
      background: var(--line);
    }

    .stats.is-idle .stat-sub { visibility: hidden; }

    /* Comparison bars: the longer the bar, the slower the run */
    .bar-row {
      display: grid;
      grid-template-columns: 204px minmax(0, 1fr) 116px;
      align-items: center;
      gap: 18px;
      min-height: 64px;
      padding: 13px 20px;
      border-top: 1px solid var(--line);
    }

    .bar-row:first-child { border-top: 0; }
    .bar-name { font-weight: 500; color: var(--ink); }
    .bar-cap { color: var(--muted); font-size: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

    .bar-track {
      height: 8px;
      border-radius: 4px;
      background: #f0f0f3;
      overflow: hidden;
    }

    .bar-fill {
      width: 0;
      height: 100%;
      border-radius: 4px;
      background: #b9bac6;
      transition: width 520ms cubic-bezier(0.2, 0.7, 0.2, 1);
    }

    .bar-fill.is-fast { background: var(--accent); }

    .bar-value {
      text-align: right;
      font: 600 18px/24px var(--sans);
      letter-spacing: -0.015em;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }

    .bar-value.is-empty { color: var(--faint); font: 400 14px/24px var(--sans); letter-spacing: 0; }
    .bar-row.is-blocked .bar-value { color: var(--err); font-size: 15px; }

    /* Fact rail: label over value, hairline between */
    .fact {
      padding: 13px 0 12px;
      border-bottom: 1px solid var(--line);
    }

    .fact:first-child { padding-top: 2px; }
    .fact-label { color: var(--muted); font-size: 13px; }

    .fact-value {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      min-height: 24px;
      color: var(--ink);
      font-size: 15px;
      line-height: 24px;
    }

    .fact-value > span:first-child,
    .fact-value > code:first-child {
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .fact-value code { font: 400 13px/24px var(--mono); }

    /* Tables inside panels */
    .table-wrap { overflow-x: auto; }

    .tbl {
      width: 100%;
      border-collapse: collapse;
    }

    .tbl th {
      padding: 11px 20px 10px;
      border-bottom: 1px solid var(--line);
      background: var(--chrome);
      color: var(--muted);
      font: 400 13px/18px var(--sans);
      text-align: left;
      white-space: nowrap;
    }

    .tbl td {
      padding: 13px 20px;
      border-top: 1px solid var(--line);
      color: var(--ink-2);
      vertical-align: top;
      overflow-wrap: anywhere;
    }

    .tbl tbody tr:first-child td { border-top: 0; }
    .tbl th.t-right, .tbl td.t-right { text-align: right; }
    .tbl td.mono { color: var(--ink); }
    .tbl td.is-muted { color: var(--muted); }
    .tbl td.is-strong { color: var(--ink); font-weight: 500; }
    .tbl a { text-decoration: none; }
    .tbl a:hover { text-decoration: underline; text-underline-offset: 3px; }
    .cell-sub { color: var(--muted); font-size: 12px; }

    .endpoint {
      display: flex;
      align-items: baseline;
      gap: 8px;
      min-width: 0;
      font: 400 13px/20px var(--mono);
      color: var(--ink);
    }

    .method {
      flex: none;
      font: 500 12px/20px var(--mono);
      color: var(--muted);
    }

    .endpoint .path { min-width: 0; overflow-wrap: anywhere; }

    /* JSON viewer */
    .code-body {
      margin: 0;
      padding: 16px 20px 18px;
      overflow: auto;
      max-height: 560px;
      color: var(--ink);
      font: 400 13px/20px var(--mono);
      white-space: pre;
      tab-size: 2;
    }

    .code-body.is-wrap { white-space: pre-wrap; overflow-wrap: anywhere; }

    .jt-line {
      display: flex;
      align-items: flex-start;
      min-height: 20px;
      white-space: pre;
    }

    .jt-gutter,
    .jt-toggle {
      flex: none;
      width: 16px;
      height: 20px;
    }

    .jt-toggle {
      appearance: none;
      display: grid;
      place-items: center;
      padding: 0;
      border: 0;
      border-radius: 3px;
      background: none;
      color: var(--faint);
      cursor: pointer;
    }

    .jt-toggle:hover { color: var(--ink); background: var(--hover); }
    .jt-toggle .ui-icon { transition: transform 110ms ease; }
    .jt-node.collapsed > .jt-line .jt-toggle .ui-icon { transform: rotate(-90deg); }
    .jt-node.collapsed > .jt-children,
    .jt-node.collapsed > .jt-close { display: none; }
    .jt-node:not(.collapsed) > .jt-line .jt-summary { display: none; }
    .jt-key { color: var(--ink); }
    .jt-punct { color: var(--faint); }
    .jt-str { color: #0f7b52; }
    .jt-str.is-wrapped { white-space: pre-wrap; overflow-wrap: anywhere; }
    .jt-num { color: var(--accent); }
    .jt-lit { color: #b54708; }
    .jt-summary { color: var(--faint); }

    .jt-more {
      appearance: none;
      margin-left: 6px;
      padding: 0 5px;
      border: 0;
      border-radius: 4px;
      background: var(--hover);
      color: var(--muted);
      font: 500 12px/18px var(--sans);
      cursor: pointer;
    }

    .jt-more:hover { color: var(--ink); }

    /* Notice */
    .notice {
      display: grid;
      grid-template-columns: 18px minmax(0, 1fr) auto;
      gap: 0 12px;
      align-items: start;
      margin-bottom: 20px;
      padding: 16px 20px;
      border-radius: 12px;
      background: var(--tray);
      box-shadow: inset 0 0 0 1px var(--line);
    }

    .notice-icon { margin-top: 1px; color: var(--warn); }
    .notice.is-blocked .notice-icon { color: var(--err); }
    .notice-head { display: flex; align-items: baseline; flex-wrap: wrap; gap: 0 10px; }
    .notice-title { font-weight: 500; color: var(--ink); }
    .notice-code { font: 400 12px/20px var(--mono); color: var(--faint); }
    .notice-msg { color: var(--ink-2); }
    .notice-hint { color: var(--muted); font-size: 13px; }
    .notice-actions { align-self: center; }

    /* ---------- Mode 1: Live Inspector ---------- */
    .ask {
      display: flex;
      align-items: center;
      gap: 10px;
      height: 48px;
      padding: 0 8px 0 14px;
      border-radius: 10px;
      background: var(--bg);
      box-shadow: var(--ring);
      transition: box-shadow 120ms ease;
      cursor: text;
    }

    .ask:hover { box-shadow: var(--ring-hover); }
    .ask:focus-within { box-shadow: var(--ring-focus); }
    .ask > .ui-icon { color: var(--faint); }

    .ask input[type="text"] {
      flex: 1;
      min-width: 0;
      height: 44px;
      padding: 0;
      border-radius: 0;
      background: transparent;
      box-shadow: none;
      font: 400 14px/20px var(--mono);
    }

    .ask input[type="text"]:hover,
    .ask input[type="text"]:focus { box-shadow: none; }

    .ask-meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px 16px;
      margin: 8px 2px 14px;
    }

    .chips { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }

    .chip {
      appearance: none;
      display: inline-flex;
      align-items: center;
      height: 26px;
      padding: 0 10px;
      border: 0;
      border-radius: 999px;
      background: #f2f2f4;
      color: var(--muted);
      font: 400 13px/18px var(--sans);
      white-space: nowrap;
      cursor: pointer;
      transition: background-color 120ms ease, color 120ms ease, box-shadow 120ms ease;
    }

    .chip:hover { background: #e9e9ed; color: var(--ink); }

    .chip.active {
      background: var(--accent-soft);
      color: var(--accent);
      font-weight: 500;
    }

    .ask-meta .switch-row { color: var(--muted); font-size: 13px; }

    .progress {
      display: flex;
      align-items: center;
      gap: 8px;
      margin: -14px 2px 18px;
      color: var(--muted);
      font-size: 13px;
    }

    .spinner {
      width: 13px;
      height: 13px;
      border: 1.5px solid var(--line-2);
      border-top-color: var(--accent);
      border-radius: 50%;
      animation: spin 700ms linear infinite;
      flex: none;
    }

    @keyframes spin { to { transform: rotate(360deg); } }

    .results { transition: opacity 140ms ease; }
    .results.is-loading { opacity: 0.45; }
    .results > .page-head { margin-bottom: 12px; }

    .editorial-split {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 232px;
      column-gap: 36px;
      align-items: start;
    }

    .editorial-main { min-width: 0; }
    .editorial-rail { min-width: 0; }

    .prose-section + .prose-section { margin-top: 18px; }
    .prose-sec-title { margin-bottom: 3px; font: 500 14px/20px var(--sans); color: var(--ink); }
    .prose-plain p { color: var(--ink-2); line-height: 22px; max-width: 78ch; }
    .prose-plain p + p { margin-top: 8px; }

    .cand { display: block; }
    .cand-top { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
    .cand-id { font: 500 13px/20px var(--mono); color: var(--ink); overflow-wrap: anywhere; }
    .cand .endpoint { margin-top: 4px; }
    .cand .link-btn { margin-top: 8px; }
    .cand-json { margin: 12px -20px -14px; border-top: 1px solid var(--line); background: var(--chrome); }
    .cand-json .code-body { max-height: 300px; }
    .link-btn .ui-icon { transition: transform 110ms ease; transform: rotate(-90deg); }
    .link-btn.is-open .ui-icon { transform: none; }

    /* ---------- Mode 2: Form AP-402 ---------- */
    .cols {
      display: grid;
      grid-template-columns: minmax(0, 448px) minmax(0, 1fr);
      column-gap: 24px;
      align-items: start;
    }

    .field-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 16px 16px;
      padding: 20px;
    }

    .field { min-width: 0; }
    .field.is-full { grid-column: 1 / -1; }

    .field-label {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 6px;
    }

    .field-label label,
    .field > label {
      display: block;
      font: 500 14px/20px var(--sans);
      color: var(--ink);
    }

    .field > label { margin-bottom: 6px; }

    .opt-row {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      padding: 15px 20px;
      border-top: 1px solid var(--line);
      cursor: pointer;
    }

    .opt-row:first-child { border-top: 0; }
    .opt-row.switch-row { display: flex; }
    .opt-row .switch { margin-top: 2px; }
    .opt-row input { top: 17px; left: 20px; }
    .opt-title { font-weight: 500; color: var(--ink); }
    .opt-desc { color: var(--muted); font-size: 13px; }

    .receipt-body { padding: 14px 20px 16px; border-bottom: 1px solid var(--line); }
    .receipt-text { color: var(--muted); overflow-wrap: anywhere; }
    .receipt-restore { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    .receipt .tray-title .ui-icon { color: var(--faint); }
    .receipt.is-ok .tray-title .ui-icon { color: var(--ok); }
    .receipt.is-warn .tray-title .ui-icon { color: var(--warn); }
    .receipt.is-danger .tray-title { color: var(--err); }
    .receipt.is-danger .tray-title .ui-icon { color: var(--err); }
    #ap402ReceiptIcon:empty { display: none; }

    .guards {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .guard {
      display: flex;
      align-items: center;
      gap: 9px;
      min-height: 50px;
      padding: 12px 20px;
      border-top: 1px solid var(--line);
      color: var(--muted);
    }

    .guard:nth-child(-n + 2) { border-top: 0; }
    .guard:nth-child(even) { border-left: 1px solid var(--line); }
    .guard .ui-icon { color: var(--ghost); }
    .guard.is-pass { color: var(--ink); }
    .guard.is-pass .ui-icon { color: var(--ok); }
    .guard.is-fail { color: var(--err); font-weight: 500; }
    .guard.is-fail .ui-icon { color: var(--err); }
    .guard.is-warn { color: var(--ink); }
    .guard.is-warn .ui-icon { color: var(--warn); }

    /* ---------- Mode 3: Catalog and Race ---------- */
    aside.sidebar {
      position: sticky;
      top: calc(var(--header-h) + 32px);
      display: flex;
      flex-direction: column;
      min-width: 0;
      height: calc(100vh - var(--header-h) - 56px);
    }

    .search {
      position: relative;
      display: block;
      flex: none;
    }

    .search .ui-icon {
      position: absolute;
      top: 9px;
      left: 10px;
      color: var(--faint);
      pointer-events: none;
    }

    .search input[type="text"] { padding-left: 32px; }

    .side-label {
      flex: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin: 18px 10px 8px;
      color: var(--muted);
      font-size: 13px;
      font-variant-numeric: tabular-nums;
    }

    .catalog-list {
      flex: 1;
      min-height: 0;
      overflow-y: auto;
      margin-right: -8px;
      padding-right: 8px;
    }

    .domain-row {
      appearance: none;
      display: flex;
      align-items: center;
      gap: 7px;
      width: 100%;
      height: 32px;
      padding: 0 10px 0 8px;
      border: 0;
      border-radius: 6px;
      background: none;
      color: var(--ink-2);
      font: 400 14px/20px var(--sans);
      text-align: left;
      cursor: pointer;
    }

    .domain-row:hover { background: var(--hover); }
    .domain-row .ui-icon { color: var(--faint); transform: rotate(-90deg); transition: transform 110ms ease; }
    .domain-row.is-open { color: var(--ink); font-weight: 500; }
    .domain-row.is-open .ui-icon { transform: none; }
    .domain-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .domain-count { color: var(--faint); font-size: 12px; font-weight: 400; font-variant-numeric: tabular-nums; }

    .domain-kids {
      margin: 2px 0 8px 13px;
      padding-left: 7px;
      border-left: 1px solid var(--line);
    }

    .action-item {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      height: 32px;
      padding: 0 10px 0 12px;
      border-radius: 6px;
      color: var(--ink-2);
      cursor: pointer;
    }

    .action-item:hover { background: var(--hover); }

    .action-item.active {
      background: #ededf0;
      color: var(--ink);
    }

    .action-item.active::before {
      content: "";
      position: absolute;
      top: 7px;
      bottom: 7px;
      left: 0;
      width: 2px;
      border-radius: 1px;
      background: var(--ink);
    }

    .action-id {
      min-width: 0;
      font: 400 13px/20px var(--mono);
      letter-spacing: -0.01em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .action-item.active .action-id { font-weight: 500; }

    .action-ms {
      flex: none;
      color: var(--faint);
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }

    .list-more { padding: 10px 12px; color: var(--faint); font-size: 13px; }

    .inline-fields {
      display: flex;
      align-items: flex-end;
      gap: 12px;
      margin-bottom: 20px;
    }

    .inline-fields .field { flex: 1; max-width: 340px; }
    .inline-fields .field.is-narrow { flex: none; width: 84px; }

    .run-note { padding: 14px 20px 16px; }
    .run-note ol { counter-reset: step; }

    .run-note li {
      position: relative;
      padding: 3px 0 3px 26px;
      color: var(--ink-2);
      counter-increment: step;
    }

    .run-note li::before {
      content: counter(step);
      position: absolute;
      top: 4px;
      left: 0;
      display: grid;
      place-items: center;
      width: 18px;
      height: 18px;
      border-radius: 50%;
      background: #efeff2;
      color: var(--muted);
      font-size: 11px;
      font-weight: 500;
    }

    .run-note.is-error { color: var(--err); }

    /* A repair: one line per thing that changed, before on the left, after on the right */
    .repair-row {
      display: grid;
      grid-template-columns: 132px minmax(0, 1fr) minmax(0, 1fr);
      gap: 4px 20px;
      padding: 10px 20px 11px;
      border-top: 1px solid var(--line);
    }

    .repair-row > :first-child { color: var(--muted); }
    .repair-row.is-head { color: var(--muted); font-size: 13px; }
    .repair-row.is-head > :last-child { color: var(--accent); }
    .repair-code { font: 400 13px/20px var(--mono); overflow-wrap: anywhere; }
    .repair-count { font-weight: 600; }
    .repair-item { display: flex; justify-content: space-between; gap: 12px; color: var(--ink-2); font-size: 13px; }
    @media (max-width: 720px) {
      .repair-row { grid-template-columns: minmax(0, 1fr); }
      .repair-row > :last-child { color: var(--accent); }
    }

    .item-card .row-aside { font-size: 15px; }

    .trace-row {
      display: grid;
      grid-template-columns: 16px minmax(0, 1fr) auto auto;
      gap: 0 12px;
      align-items: center;
      min-height: 46px;
      padding: 0 20px;
      border-top: 1px solid var(--line);
    }

    .trace-row:first-child { border-top: 0; }
    .trace-row .ui-icon { color: var(--ok); }
    .trace-row.is-fail .ui-icon { color: var(--err); }

    .trace-id {
      font: 400 13px/20px var(--mono);
      color: var(--ink);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .trace-mode { color: var(--muted); font-size: 13px; white-space: nowrap; }
    .trace-ms { min-width: 72px; text-align: right; color: var(--ink); font-weight: 500; font-variant-numeric: tabular-nums; white-space: nowrap; }

    /* ---------- Versus: the usual way on the left, webrail on the right ---------- */
    .versus {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      gap: 10px 20px;
      align-items: stretch;
      margin-bottom: 20px;
    }

    .versus > .tray { margin-top: 0; min-width: 0; }
    .versus > .vs-side { display: flex; flex-direction: column; }
    .versus > .vs-side > .panel { flex: 1; display: flex; flex-direction: column; min-width: 0; }
    .versus .tray-head { min-height: 44px; }
    .versus .tray-title { white-space: nowrap; flex: none; }
    .versus .tray-meta { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
    .versus > .vs-wide { grid-column: 1 / -1; }
    .vs-new .tray-title { color: var(--accent); }
    .vs-old .tray-title { color: var(--ink-2); }
    .tray-title .tag { font-weight: 400; }

    .vs-hero { padding: 11px 20px 9px; min-width: 0; }

    .vs-big {
      font: 600 40px/44px var(--sans);
      letter-spacing: -0.04em;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .vs-big small { margin-left: 6px; font: 500 15px/22px var(--sans); letter-spacing: -0.01em; color: var(--muted); }
    .vs-new .vs-big { color: var(--accent); }
    .vs-new .vs-big small { color: var(--accent); opacity: 0.75; }
    .vs-big.is-empty { font: 500 18px/44px var(--sans); letter-spacing: -0.01em; color: var(--faint); }
    .vs-big.is-live { color: var(--ink-2); }
    .is-blocked .vs-big { color: var(--err); font-size: 30px; }

    .vs-unit {
      margin-top: 2px;
      min-height: 19px;
      color: var(--muted);
      font-size: 13px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .vs-meter { padding: 0 20px 14px; }
    .vs-meter .bar-track { height: 6px; }

    .vs-specs {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      border-top: 1px solid var(--line);
    }

    .vs-spec { min-width: 0; padding: 8px 16px 9px 20px; border-left: 1px solid var(--line); }
    .vs-spec:first-child { border-left: 0; }
    .vs-spec-label { color: var(--muted); font-size: 13px; }

    .vs-spec-val {
      font: 600 18px/26px var(--sans);
      letter-spacing: -0.015em;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .vs-spec-sub {
      color: var(--faint);
      font-size: 12px;
      line-height: 16px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .vs-new .vs-spec-val { color: var(--accent); }

    .vs-body { position: relative; flex: 1; min-height: 0; border-top: 1px solid var(--line); }

    .vs-pane { height: 94px; margin: 0; overflow: auto; overscroll-behavior: contain; }

    /* Raw markup, shown as the dense wall it is */
    .vs-raw {
      padding: 12px 16px 28px;
      background: #fbfbfc;
      color: #8a8b98;
      font: 400 10.5px/14px var(--mono);
      white-space: pre-wrap;
      word-break: break-all;
    }

    .vs-body.has-fade::after {
      content: "";
      position: absolute;
      left: 0;
      right: 12px;
      bottom: 0;
      height: 44px;
      background: linear-gradient(to bottom, rgba(251, 251, 252, 0), #fbfbfc 82%);
      pointer-events: none;
    }

    .vs-clean .code-body { max-height: none; padding: 12px 16px 16px; font-size: 12.5px; line-height: 19px; }
    .vs-clean .jt-line { min-height: 19px; }

    .vs-placeholder {
      display: grid;
      place-items: center;
      height: 100%;
      padding: 20px;
      color: var(--faint);
      text-align: center;
    }

    .vs-foot {
      display: flex;
      align-items: center;
      gap: 8px;
      min-height: 38px;
      padding: 6px 16px;
      border-top: 1px solid var(--line);
      color: var(--muted);
      font-size: 13px;
      overflow: hidden;
      white-space: nowrap;
    }

    .vs-foot .tag { font-family: var(--mono); font-size: 12px; }
    .versus.is-idle .vs-specs,
    .versus.is-idle .vs-foot,
    .versus.is-idle .vs-meter { display: none; }

    .stats.is-3 > .panel:not(.vs-bars) { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .stat-value.is-accent { color: var(--accent); }
    .stat-value.is-muted { color: var(--faint); font-weight: 500; }

    #vsVerdict .stat { padding: 11px 18px 12px; }
    .vs-bars { display: block; margin-top: 4px; }
    .vs-bars .bar-row {
      display: grid;
      grid-template-columns: minmax(200px, 280px) minmax(0, 1fr) 88px;
      align-items: center;
      gap: 14px;
      min-height: 34px;
      padding: 5px 18px;
    }
    .vs-bars .bar-row > div:first-child { min-width: 0; }
    .vs-bars .bar-name { font-size: 13px; line-height: 17px; }
    .vs-bars .bar-cap { font-size: 12px; line-height: 15px; }
    .vs-bars .bar-value { font-size: 15px; line-height: 20px; white-space: nowrap; }

    /* Steps of a timed run, and the picture of the browser that did it */
    .step-list { padding: 6px 0; }

    .step-row {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: 16px;
      align-items: center;
      min-height: 34px;
      padding: 0 20px;
      color: var(--ink-2);
    }

    .step-row .step-ms { color: var(--ink); font-weight: 500; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .step-row code { font-size: 12.5px; color: var(--muted); }

    .vs-shot {
      display: block;
      width: calc(100% - 32px);
      margin: 14px 16px 6px;
      border-radius: 6px;
      box-shadow: 0 0 0 1px rgba(19, 19, 22, 0.1);
    }

    /* Page outline: one line per section, text on demand */
    .editorial-prose { padding: 0; }
    .outline-item { border-top: 1px solid var(--line); }
    .outline-item:first-child { border-top: 0; }

    .outline-head {
      appearance: none;
      display: grid;
      grid-template-columns: 14px minmax(0, 210px) minmax(0, 1fr);
      gap: 10px;
      align-items: center;
      width: 100%;
      min-height: 44px;
      padding: 0 20px;
      border: 0;
      background: none;
      text-align: left;
      cursor: pointer;
    }

    .outline-head:hover { background: var(--chrome); }
    .outline-head .ui-icon { color: var(--faint); transition: transform 110ms ease; transform: rotate(-90deg); }
    .outline-item.is-open .outline-head .ui-icon { transform: none; }
    .outline-title { font-weight: 500; color: var(--ink); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .outline-snip { color: var(--muted); font-size: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .outline-item.is-open .outline-snip { visibility: hidden; }
    .outline-body { padding: 2px 20px 16px 44px; }
    .outline-body p { color: var(--ink-2); line-height: 22px; max-width: 74ch; }
    .outline-body p + p { margin-top: 8px; }
    .prose-plain { padding: 18px 20px 20px; }
    .prose-foot { margin: 0; padding: 10px 20px 12px; border-top: 1px solid var(--line); }
    .prose-plain .prose-foot { padding: 12px 0 0; border-top: 0; }

    .vs-win { color: var(--accent); font-weight: 600; font-size: 14px; }
    .vs-placeholder { font: 400 14px/20px var(--sans); white-space: normal; word-break: normal; }
    .vs-body.has-shot { display: grid; grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr); align-items: center; }
    .vs-body.has-shot .vs-shot { width: calc(100% - 16px); margin: 14px 0 14px 16px; }
    .vs-body.has-shot .step-row { padding: 0 20px 0 18px; }

    .trace-saved { min-width: 96px; text-align: right; color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .trace-row { grid-template-columns: 16px minmax(0, 1fr) auto auto auto; }

    /* ---------- Project & policy surfaces: Inspector bar, AP-402 policy strip, Traces & Project ---------- */
    .tag.is-ok { background: #ecfdf3; color: var(--ok); }
    .tag.is-warn { background: #fffaeb; color: var(--warn); }
    .tag.is-accent { background: var(--accent-soft); color: var(--accent); }

    .save-bar .prow { min-height: 42px; padding: 7px 16px; gap: 12px; }
    .save-bar-text { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1; flex-wrap: nowrap; overflow: hidden; }
    .save-bar-text .row-sub { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .save-bar-actions { display: flex; align-items: center; gap: 6px; flex: none; }
    .btn.is-ci-active {
      background: #ecfdf3;
      color: var(--ok);
      box-shadow: inset 0 0 0 1px #bbf7d0;
    }
    .btn.is-ci-active:hover:not(:disabled) {
      background: #dcfce7;
      box-shadow: inset 0 0 0 1px #86efac;
    }

    .trace-pill {
      appearance: none;
      border: 0;
      height: 24px;
      padding: 0 8px;
      cursor: pointer;
      transition: background-color 120ms ease, color 120ms ease;
    }
    .trace-pill:hover { background: var(--accent-soft); color: var(--accent); }

    .trace-link {
      display: inline-flex;
      margin-top: 2px;
      font: 500 12px/18px var(--mono);
    }

    .policy-strip {
      min-height: 44px;
      padding: 10px 20px;
      background: var(--chrome);
      font-size: 13px;
      align-items: flex-start;
      gap: 12px;
    }
    .policy-strip .state {
      white-space: normal;
      align-items: flex-start;
      min-width: 0;
      flex: 1;
      line-height: 18px;
    }
    .policy-strip .state .ui-icon { margin-top: 2px; }
    .policy-strip .link-btn { flex: none; margin-top: -1px; }

    .promote-files { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 14px; font-size: 13px; }
    .promote-sdk {
      margin: 0;
      padding: 14px 20px 16px;
      border-top: 1px solid var(--line);
      background: var(--chrome);
      color: var(--ink);
      font: 400 12.5px/19px var(--mono);
      overflow-x: auto;
      white-space: pre;
    }

    .project-grid {
      display: grid;
      grid-template-columns: minmax(0, 1.44fr) minmax(320px, 0.88fr);
      column-gap: 22px;
      align-items: start;
      margin-top: 20px;
    }

    .trace-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 10px 16px;
      border-bottom: 1px solid var(--line);
      background: var(--chrome);
    }

    .trace-search { width: 220px !important; height: 28px !important; font-size: 13px !important; }
    #replayDetailTray .tray-head {
      flex-wrap: wrap;
      gap: 8px 12px;
      min-height: 50px;
      padding: 10px 14px 10px 16px;
    }
    #replayDetailTray .tray-title {
      white-space: nowrap;
      flex: 0 1 auto;
      min-width: 0;
    }
    #replayDetailTray .tray-meta {
      gap: 6px;
      flex: none;
    }
    #replayTraceBadge {
      display: inline-block;
      max-width: 132px;
      overflow: hidden;
      text-overflow: ellipsis;
      line-height: 20px;
      vertical-align: middle;
    }
    #replayOutputBody .code-body { max-height: 250px; }
    #flightTraceTable .table-wrap { overflow-x: hidden; }
    #flightTraceTable .tbl { table-layout: fixed; width: 100%; }
    #flightTraceTable .tbl th,
    #flightTraceTable .tbl td { padding: 10px 7px; vertical-align: middle; }
    #flightTraceTable .tbl th:first-child,
    #flightTraceTable .tbl td:first-child { padding-left: 16px; }
    #flightTraceTable .tbl th:last-child,
    #flightTraceTable .tbl td:last-child { padding-right: 16px; }
    #flightTraceTable .tag { font-size: 11.5px; padding: 0 5px; }
    .trace-target-cell { min-width: 0; overflow: hidden; }
    .trace-target-title { display: flex; align-items: center; min-width: 0; font-weight: 500; color: var(--ink); }
    .trace-target-title .state { display: flex; align-items: center; gap: 6px; min-width: 0; max-width: 100%; }
    .trace-target-title .state > span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .trace-target-sub { display: flex; align-items: center; gap: 5px; min-width: 0; margin-top: 2px; color: var(--muted); font-size: 12px; white-space: nowrap; }
    .trace-target-id { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
    .trace-target-rel { flex: none; }
    .trace-pin-pill { flex: none; height: 17px; padding: 0 5px; font-size: 11px; line-height: 15px; }

    .replay-meta-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 12px 20px;
      border-bottom: 1px solid var(--line);
      background: var(--chrome);
      font-size: 13px;
    }

    .replay-facts {
      display: grid;
      grid-template-columns: minmax(0, 1.45fr) minmax(0, 0.92fr) minmax(0, 0.86fr) minmax(0, 1.18fr);
      border-bottom: 1px solid var(--line);
    }

    .replay-fact { padding: 11px 16px; border-left: 1px solid var(--line); min-width: 0; }
    .replay-fact:first-child { border-left: 0; }
    .replay-fact-label { color: var(--muted); font-size: 12px; }
    .replay-fact-val {
      margin-top: 2px;
      color: var(--ink);
      font-size: 13px;
      font-weight: 500;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .policy-form {
      display: grid;
      gap: 12px;
      padding: 16px 20px;
      border-top: 1px solid var(--line);
    }

    .policy-row-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
    .policy-field { min-width: 0; }
    .policy-field label { display: block; margin-bottom: 4px; color: var(--muted); font-size: 12px; }

    .policy-select {
      width: 100%;
      height: 32px;
      padding: 0 8px;
      border: 0;
      border-radius: 6px;
      background: var(--bg);
      color: var(--ink);
      font: 400 13px/20px var(--sans);
      box-shadow: var(--ring);
    }

    .policy-select:focus { outline: none; box-shadow: var(--ring-focus); }

    .policy-check-row {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 74px 70px auto;
      gap: 8px;
      align-items: center;
      padding: 12px 20px;
      border-top: 1px solid var(--line);
      background: var(--chrome);
    }

    .policy-err {
      padding: 10px 12px;
      border-radius: 6px;
      background: var(--err-soft);
      color: var(--err);
      font-size: 13px;
      box-shadow: inset 0 0 0 1px var(--err-line);
    }

    .policy-warn-banner {
      padding: 10px 12px;
      border-radius: 6px;
      background: #fffaeb;
      color: var(--warn);
      font-size: 12.5px;
      line-height: 18px;
      box-shadow: inset 0 0 0 1px #fde68a;
    }

    .policy-ok-msg { color: var(--ok); font-size: 13px; font-weight: 500; }

    .tool-row { display: block; }
    .tool-row-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
    .tool-row-top .prow-main { min-width: 0; flex: 1; }
    .tool-row-top .row-title,
    .tool-row-top .row-sub { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .tool-row-actions { display: flex; align-items: center; gap: 8px; flex: none; }
    .tool-sdk-wrap { margin: 10px -20px -14px; border-top: 1px solid var(--line); background: var(--chrome); }
    .tool-sdk-wrap .promote-sdk { border-top: 0; }

    /* ---------- Dialog to share a report, all of it local ---------- */
    .share-view-backdrop {
      position: fixed;
      inset: 0;
      z-index: 90;
      display: grid;
      place-items: center;
      padding: 20px 16px;
      background: rgba(19, 19, 22, 0.44);
      backdrop-filter: blur(2px);
    }

    .share-view-dialog {
      width: 100%;
      max-width: 820px;
      max-height: calc(100vh - 40px);
      display: flex;
      flex-direction: column;
      border-radius: 14px;
      background: var(--bg);
      box-shadow: 0 0 0 1px rgba(19, 19, 22, 0.08), 0 24px 48px -12px rgba(19, 19, 22, 0.24);
      overflow: hidden;
    }

    .share-view-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 13px 20px;
      border-bottom: 1px solid var(--line);
      background: var(--chrome);
      flex: none;
    }

    .share-view-head-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .share-view-title {
      font: 600 16px/22px var(--sans);
      letter-spacing: -0.01em;
      color: var(--ink);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .share-view-body {
      padding: 16px 20px 18px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .share-view-canvas-wrap {
      padding: 6px;
      border-radius: 12px;
      background: var(--tray);
      box-shadow: inset 0 0 0 1px var(--line);
    }

    .share-view-canvas {
      display: block;
      width: 100%;
      height: auto;
      border-radius: 8px;
      background: #ffffff;
    }

    .share-view-proof-strip {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 6px 12px;
      padding: 9px 14px;
      border-radius: 9px;
      background: #ecfdf3;
      color: var(--ok);
      font-size: 12.5px;
      font-weight: 500;
      box-shadow: inset 0 0 0 1px #bbf7d0;
    }

    .share-view-actions {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }

    .share-view-actions-note {
      margin-left: auto;
      color: var(--faint);
      font-size: 12px;
      white-space: nowrap;
    }

    .share-view-owner-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 11px 14px;
      border-radius: 10px;
      background: var(--chrome);
      box-shadow: inset 0 0 0 1px var(--line);
      font-size: 13px;
      color: var(--ink-2);
    }

    .share-view-owner-bar code {
      font-size: 12px;
      padding: 1px 5px;
      border-radius: 4px;
      background: #efeff2;
      color: var(--ink);
    }

    .share-view-details {
      border-radius: 10px;
      background: var(--tray);
      box-shadow: inset 0 0 0 1px var(--line);
      overflow: hidden;
    }

    .share-view-details summary {
      cursor: pointer;
      list-style: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 10px 14px;
      font: 500 13px/18px var(--sans);
      color: var(--muted);
      user-select: none;
    }

    .share-view-details summary::-webkit-details-marker { display: none; }
    .share-view-details summary:hover { color: var(--ink); }

    .share-view-details-body {
      border-top: 1px solid var(--line);
      background: var(--bg);
    }

    .share-view-details-body .code-body {
      max-height: 220px;
      font-size: 12px;
      line-height: 18px;
    }

    .share-view-checklist {
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding: 10px 14px;
      border-bottom: 1px solid var(--line);
      background: var(--chrome);
      font-size: 12.5px;
    }

    .replay-share-note {
      min-height: 36px;
      padding: 8px 20px;
      background: var(--chrome);
      font-size: 12.5px;
      color: var(--muted);
    }

    /* ---------- Home ---------- */
    #homePanel .versus { margin-bottom: 20px; }
    #homePanel .vs-hero { padding: 16px 20px 12px; }
    #homePanel .vs-big { font-size: 48px; line-height: 54px; }
    #homePanel .stats { margin-bottom: 20px; }
    .home-need .prow { min-height: 52px; padding: 11px 20px; }
    .home-need .row-aside { display: flex; align-items: center; gap: 6px; font-weight: 400; }
    .home-need code { font-size: 12.5px; color: var(--ink-2); }
    .home-site { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .home-site .tile { width: 32px; height: 32px; font-size: 13px; }
    .home-site > div { min-width: 0; }
    .home-sites .tbl td { vertical-align: middle; padding: 11px 16px; white-space: nowrap; }
    .home-sites .tbl td:first-child { white-space: normal; padding-left: 20px; }
    .home-sites .tbl th { padding-left: 16px; padding-right: 16px; }
    .home-sites .tbl th:first-child { padding-left: 20px; }
    .home-sites tr.is-new td { animation: home-row 1.1s ease-out; }
    @keyframes home-row { from { background: var(--accent-soft); } to { background: transparent; } }
    .home-fix { color: var(--accent); }
    @media (max-width: 720px) {
      #homePanel .page-sub { white-space: normal; }
      .home-need .prow { flex-direction: column; align-items: stretch; gap: 4px; }
      .home-need .row-aside { justify-content: space-between; min-width: 0; }
      .home-need code { overflow: hidden; text-overflow: ellipsis; }
      .home-sites .tbl th:nth-child(n + 3), .home-sites .tbl td:nth-child(n + 3) { display: none; }
      .home-sites .tbl td:first-child { padding-right: 8px; }
    }

    @media (prefers-reduced-motion: reduce) {
      * { transition: none !important; animation-duration: 0.001ms !important; }
    }

    @media (max-width: 1040px) {
      .mode-tabs { gap: 18px; overflow-x: auto; scrollbar-width: none; }
      .mode-tabs::-webkit-scrollbar { display: none; }
      main.workbench.has-sidebar { grid-template-columns: minmax(0, 1fr); }
      aside.sidebar { position: static; height: 300px; margin-bottom: 28px; }
      .cols, .editorial-split, .versus, .project-grid { grid-template-columns: minmax(0, 1fr); row-gap: 20px; }
      .stats.is-3 > .panel:not(.vs-bars) { grid-template-columns: minmax(0, 1fr); }
      .replay-facts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .replay-fact:nth-child(odd) { border-left: 0; }
      .replay-fact:nth-child(n + 3) { border-top: 1px solid var(--line); }
      .policy-check-row { grid-template-columns: minmax(0, 1fr) 84px; }
      .trace-search { width: 100% !important; }
      .editorial-rail { order: -1; }
      .stats > .panel:not(.vs-bars) { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .stat:nth-child(odd) { border-left: 0; }
      .stat:nth-child(n + 3) { border-top: 1px solid var(--line); }
      .page-head { flex-wrap: wrap; }
      .bar-row { grid-template-columns: 132px minmax(0, 1fr) 104px; gap: 12px; }
      .version { display: none; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="bar-top">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5.5 1.5V14.5M10.5 1.5V14.5M2.5 4.5H13.5M2.5 8H13.5M2.5 11.5H13.5"/></svg>
        </span>
        <span class="brand-name">webrail studio</span>
        <span id="originChip" class="tag">localhost</span>
      </div>
      <div class="bar-right">
        <span class="version">v${VERSION}</span>
        <button id="watchToggleBtn" class="watch-toggle" type="button" role="switch" aria-checked="false" aria-pressed="false" title="Show a visible browser window whenever a run needs one. Applies to Studio, the CLI and MCP.">
          <span>Watch in browser</span>
          <span class="switch" aria-hidden="true"></span>
        </button>
      </div>
    </div>
    <nav class="mode-tabs" role="tablist" aria-label="Workspace">
      <button type="button" class="mode-tab" role="tab" aria-selected="false" data-studio-mode="home"><span class="tab-label" data-label="Home">Home</span></button>
      <button type="button" class="mode-tab active" role="tab" aria-selected="true" data-studio-mode="inspector"><span class="tab-label" data-label="Live Inspector">Live Inspector</span></button>
      <button type="button" class="mode-tab" role="tab" aria-selected="false" data-studio-mode="ap402"><span class="tab-label" data-label="Form AP-402">Form AP-402</span></button>
      <button type="button" class="mode-tab" role="tab" aria-selected="false" data-studio-mode="catalog"><span class="tab-label" data-label="Catalog &amp; Race">Catalog &amp; Race</span></button>
      <button type="button" class="mode-tab" role="tab" aria-selected="false" data-studio-mode="project"><span class="tab-label" data-label="Traces &amp; Project">Traces &amp; Project</span></button>
    </nav>
  </header>

  <main id="workbench" class="workbench">
    <aside id="catalogSidebar" class="sidebar" hidden>
      <label class="search">
        <svg class="ui-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="7" cy="7" r="4.25"/><path d="M10.2 10.2L13.5 13.5"/></svg>
        <input id="filterInput" type="text" placeholder="Find..." aria-label="Filter compiled actions" autocomplete="off" spellcheck="false" />
      </label>
      <div class="side-label">
        <span>Actions</span>
        <span id="statCount">0</span>
      </div>
      <div id="catalogList" class="catalog-list"></div>
    </aside>

    <section class="stage">
      <div id="sessionNotice" class="notice" role="alert" hidden>
        <svg class="ui-icon notice-icon" width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2.2L14.3 13.2H1.7L8 2.2Z"/><path d="M8 6.6V9.4M8 11.2H8.01"/></svg>
        <div>
          <div class="notice-head"><span class="notice-title">Open Studio from its launch link</span></div>
          <p class="notice-msg">This page is read-only because it was not opened from the link for the current launch.</p>
          <p class="notice-hint">Open the full link that webrail studio printed in the terminal.</p>
        </div>
      </div>
      <!-- HOME: what this person has built up -->
      <div id="homePanel" class="view" hidden>
        <div class="page-head">
          <span class="tile" aria-hidden="true">W</span>
          <div class="page-head-text">
            <h1 class="page-title">Your sites</h1>
            <div id="homeSub" class="page-sub">Saved on this machine. Checked by themselves while your agent is open.</div>
          </div>
          <div class="page-head-actions">
            <button id="homeCheckBtn" type="button" class="btn btn-primary">Check all now</button>
          </div>
        </div>
        <div id="homeBody"></div>
      </div>

      <!-- MODE 1: Live Inspector -->
      <div id="inspectorPanel" class="view">
        <form id="inspectForm" class="ask">
          <svg class="ui-icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="M2 8H14M8 2C6 4 6 12 8 14M8 2C10 4 10 12 8 14"/></svg>
          <input id="inspectUrlInput" type="text" placeholder="https://" value="https://en.wikipedia.org/wiki/HTTP" autocomplete="off" spellcheck="false" aria-label="Public URL to inspect" />
          <button id="inspectBtn" class="btn btn-primary" type="submit">Inspect</button>
        </form>

        <div class="ask-meta">
          <div class="chips" role="group" aria-label="Sample pages">
            <button type="button" class="chip" data-preset-url="https://en.wikipedia.org/wiki/HTTP">Wikipedia: HTTP</button>
            <button type="button" class="chip" data-preset-url="https://www.bbc.com/news/technology">BBC Technology</button>
            <button type="button" class="chip" data-preset-url="https://arxiv.org/list/cs.AI/recent">arXiv: cs.AI</button>
            <button type="button" class="chip" data-preset-url="https://dev.to/">DEV Community</button>
          </div>
          <label class="switch-row">
            <input id="inspectActionBotToggle" type="checkbox" checked />
            <span class="switch" aria-hidden="true"></span>
            <span>Discover actions</span>
          </label>
        </div>

        <div id="inspectProgress" class="progress" role="status" hidden>
          <span class="spinner" aria-hidden="true"></span>
          <span id="progLabel">Fetching page</span>
        </div>

        <div id="inspectRecoveryCard" class="notice" hidden>
          <svg class="ui-icon notice-icon" width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2.2L14.3 13.2H1.7L8 2.2Z"/><path d="M8 6.6V9.4M8 11.2H8.01"/></svg>
          <div>
            <div class="notice-head">
              <span class="notice-title" id="recoveryTitle">Notice</span>
              <span class="notice-code" id="recoveryKind"></span>
            </div>
            <p class="notice-msg" id="recoveryMsg"></p>
            <p class="notice-hint" id="recoveryHint"></p>
          </div>
          <div id="recoveryActions" class="notice-actions" hidden>
            <button id="escalateBrowserBtn" type="button" class="btn" hidden>Open in local browser</button>
          </div>
        </div>

        <div id="inspectResults" class="results">
          <div id="resultHead" class="page-head" hidden>
            <span id="resultTile" class="tile" aria-hidden="true"></span>
            <div class="page-head-text">
              <h1 id="resultTitle" class="page-title"></h1>
              <div id="resultSub" class="page-sub"></div>
            </div>
            <div class="page-head-actions">
              <button id="showJsonBtn" type="button" class="btn">Show JSON</button>
            </div>
          </div>

          <div id="inspectMetrics" class="versus is-idle">
            <section class="tray vs-side vs-old">
              <header class="tray-head">
                <h2 class="tray-title">Standard browser <span class="tag">raw HTML</span></h2>
                <button id="raceBrowserBtn" type="button" class="btn btn-sm" disabled>Race real browser</button>
              </header>
              <div class="panel">
                <div class="vs-hero">
                  <div id="vsRawTokens" class="vs-big is-empty">Raw page</div>
                  <div id="vsRawUnit" class="vs-unit">What a browser agent has to read</div>
                </div>
                <div class="vs-specs">
                  <div class="vs-spec">
                    <div class="vs-spec-label">Time</div>
                    <div class="vs-spec-val" id="vsOldTime">0</div>
                    <div class="vs-spec-sub" id="vsOldTimeSub"></div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">Browser RAM</div>
                    <div class="vs-spec-val" id="vsOldRam">0</div>
                    <div class="vs-spec-sub" id="vsOldRamSub"></div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">LLM cost</div>
                    <div class="vs-spec-val" id="vsOldCost">$0.00</div>
                    <div class="vs-spec-sub" id="vsOldCostSub">per run, est.</div>
                  </div>
                </div>
                <div class="vs-body has-fade">
                  <pre id="vsRawCode" class="vs-pane vs-raw" tabindex="0" aria-label="Raw HTML as served"></pre>
                </div>
                <div id="vsRawFoot" class="vs-foot" hidden></div>
              </div>
            </section>

            <section class="tray vs-side vs-new">
              <header class="tray-head">
                <h2 class="tray-title">webrail <span class="tag">direct HTTP</span></h2>
                <span class="tray-meta vs-win"><span id="mCompLabel" hidden>Compression</span><span id="mCompVal"></span></span>
              </header>
              <div class="panel">
                <div class="vs-hero">
                  <div id="vsOutTokens" class="vs-big is-empty">Structured result</div>
                  <div id="mCompSub" class="vs-unit">What webrail returns instead</div>
                </div>
                <div class="vs-specs">
                  <div class="vs-spec" id="mLatencyTile">
                    <div class="vs-spec-label">Time</div>
                    <div class="vs-spec-val" id="mLatencyVal">0 ms</div>
                    <div class="vs-spec-sub" id="mLatencySub">measured</div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">Browser RAM</div>
                    <div class="vs-spec-val" id="mRamVal">0 MB</div>
                    <div class="vs-spec-sub" id="mRamSub">no browser</div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">LLM cost</div>
                    <div class="vs-spec-val" id="vsNewCost">$0.00</div>
                    <div class="vs-spec-sub">0 LLM calls</div>
                  </div>
                </div>
                <div class="vs-body">
                  <div id="vsCleanData" class="vs-pane vs-clean"></div>
                </div>
                <div id="vsActions" class="vs-foot" hidden></div>
              </div>
            </section>

            <section id="vsVerdict" class="tray is-bare stats vs-wide" hidden>
              <div class="panel">
                <div class="stat">
                  <div class="stat-label">Tokens</div>
                  <div class="stat-value is-accent" id="vsTokX"></div>
                  <div class="stat-sub" id="vsTokSub"></div>
                </div>
                <div class="stat">
                  <div class="stat-label">Speed</div>
                  <div class="stat-value" id="vsTimeX"></div>
                  <div class="stat-sub" id="vsTimeSub"></div>
                </div>
                <div class="stat">
                  <div class="stat-label">Saved this run</div>
                  <div class="stat-value" id="vsSaved">$0.00</div>
                  <div class="stat-sub" id="vsSavedSub"></div>
                </div>
                <div class="stat">
                  <div class="stat-label">Saved in total</div>
                  <div class="stat-value" id="vsLifetime">$0.00</div>
                  <div class="stat-sub" id="vsLifetimeSub">this machine, est.</div>
                </div>
              </div>
              <div id="vsRaceBars" class="panel vs-bars" hidden>
                <div class="bar-row">
                  <div>
                    <div class="bar-name">Chromium</div>
                    <div id="vsBarOldCap" class="bar-cap">measured</div>
                  </div>
                  <div class="bar-track"><div id="vsBarOld" class="bar-fill"></div></div>
                  <div id="vsBarOldVal" class="bar-value"></div>
                </div>
                <div class="bar-row">
                  <div>
                    <div class="bar-name">webrail</div>
                    <div class="bar-cap">direct HTTP, measured</div>
                  </div>
                  <div class="bar-track"><div id="vsBarNew" class="bar-fill is-fast"></div></div>
                  <div id="vsBarNewVal" class="bar-value"></div>
                </div>
              </div>
            </section>

            <div id="inspectSaveBar" class="tray is-bare vs-wide save-bar" hidden>
              <div class="panel">
                <div class="prow">
                  <div class="save-bar-text">
                    <button id="inspectTraceBtn" type="button" class="tag mono trace-pill" title="Replay this trace with 0 network calls"></button>
                    <span id="inspectSaveHint" class="row-sub"></span>
                  </div>
                  <div class="save-bar-actions">
                    <button id="inspectShareCardBtn" type="button" class="btn btn-sm">Share card</button>
                    <button id="inspectPinBtn" type="button" class="btn btn-sm">Pin to project</button>
                    <button id="inspectAddCiBtn" type="button" class="btn btn-sm">Add 0ms CI</button>
                  </div>
                </div>
              </div>
            </div>

            <section id="inspectPromoteCard" class="tray vs-wide" hidden>
              <header class="tray-head">
                <h3 class="tray-title">Pinned to project <span id="inspectPromoteSlug" class="tag mono"></span></h3>
                <span class="tray-meta">
                  <button id="inspectCopySdkBtn" type="button" class="btn btn-sm">Copy SDK</button>
                  <button id="inspectPromoteCloseBtn" type="button" class="btn btn-sm">Dismiss</button>
                </span>
              </header>
              <div class="panel">
                <div id="inspectPromoteFiles" class="prow"></div>
                <pre id="inspectPromoteSdk" class="promote-sdk"></pre>
              </div>
            </section>
          </div>

          <div id="browserEscalationCard" class="tray" style="margin-bottom:30px" hidden></div>

          <div id="inspectTabsWrap" hidden>
            <div class="page-tabs" role="tablist" aria-label="Inspection result">
              <button type="button" class="itab active" role="tab" aria-selected="true" data-itab="overview"><span class="tab-label" data-label="Overview">Overview</span></button>
              <button type="button" class="itab" role="tab" aria-selected="false" data-itab="forms"><span class="tab-label" data-label="Forms &amp; Tables">Forms &amp; Tables</span><span class="itab-count" id="cntForms">0</span></button>
              <button type="button" class="itab" role="tab" aria-selected="false" data-itab="images"><span class="tab-label" data-label="Images (0 KB fetched)">Images (0 KB fetched)</span><span class="itab-count" id="cntImages">0</span></button>
              <button type="button" class="itab" role="tab" aria-selected="false" data-itab="actionbot"><span class="tab-label" data-label="Actions">Actions</span><span class="itab-count" id="cntBot">0</span></button>
              <button type="button" class="itab" role="tab" aria-selected="false" data-itab="raw"><span class="tab-label" data-label="Raw JSON">Raw JSON</span></button>
            </div>
            <div id="inspectTabBody"></div>
          </div>
        </div>
      </div>

      <!-- MODE 2: Form AP-402 -->
      <div id="ap402Panel" class="view" hidden>
        <div class="page-head">
          <span class="tile" aria-hidden="true">AP</span>
          <div class="page-head-text">
            <h1 class="page-title">Form AP-402</h1>
            <div class="page-sub">Supplier invoice · local portal sandbox</div>
          </div>
          <div class="page-head-actions">
            <button id="ap402ResetBtn" type="button" class="btn">Reset</button>
            <button id="ap402Run1Btn" type="button" class="btn">Run 1: Compile</button>
            <button id="ap402Run2Btn" type="button" class="btn btn-primary">Run 2+: Replay</button>
          </div>
        </div>

        <div id="apVersus" class="versus">
          <section class="tray vs-side vs-old">
            <header class="tray-head">
              <h2 class="tray-title">Run 1 <span class="tag">real browser</span></h2>
              <span id="apRun1Meta" class="tray-meta"></span>
            </header>
            <div class="panel">
              <div class="vs-hero">
                <div id="apRun1Ms" class="vs-big is-empty">Ready to compile</div>
                <div id="apRun1Sub" class="vs-unit">Chromium opens the portal form, fills it and submits</div>
              </div>
              <div class="vs-meter"><div class="bar-track"><div id="apRun1Bar" class="bar-fill"></div></div></div>
              <div id="apRun1Body" class="vs-body" hidden></div>
            </div>
          </section>

          <section id="apRun2Card" class="tray vs-side vs-new">
            <header class="tray-head">
              <h2 class="tray-title">Run 2+ <span class="tag">direct HTTP</span></h2>
              <span id="ap402SpeedupBar" class="tray-meta vs-win" hidden></span>
            </header>
            <div class="panel">
              <div class="vs-hero">
                <div id="apRun2Ms" class="vs-big is-empty">Ready to run</div>
                <div id="apRun2Sub" class="vs-unit">Two HTTP requests to the same form, no browser</div>
              </div>
              <div class="vs-meter"><div class="bar-track"><div id="apRun2Bar" class="bar-fill is-fast"></div></div></div>
              <div id="apRun2Body" class="vs-body" hidden></div>
            </div>
          </section>
        </div>

        <div class="cols">
          <div class="stack">
            <section class="tray">
              <header class="tray-head">
                <h2 class="tray-title">Invoice</h2>
                <button id="ap402InjectCardBtn" type="button" class="link-btn">Insert test card</button>
              </header>
              <div class="panel">
                <div class="field-grid">
                  <div class="field">
                    <label for="apVendor">Vendor</label>
                    <input id="apVendor" type="text" value="Apex Components LLC" autocomplete="off" />
                  </div>
                  <div class="field">
                    <label for="apInvoice">Invoice number</label>
                    <input id="apInvoice" class="mono" type="text" value="INV-2026-0402" autocomplete="off" spellcheck="false" />
                  </div>
                  <div class="field">
                    <label for="apAmount">Amount (USD)</label>
                    <input id="apAmount" class="num" type="number" step="0.01" value="1480.00" />
                  </div>
                  <div class="field">
                    <label for="apCostCenter">Cost center</label>
                    <input id="apCostCenter" class="mono" type="text" value="OPS-US-01" autocomplete="off" spellcheck="false" />
                  </div>
                  <div class="field is-full">
                    <div class="field-label">
                      <label for="apIdemKey">Idempotency key</label>
                      <button id="ap402DupBtn" type="button" class="link-btn">Retry same key</button>
                    </div>
                    <input id="apIdemKey" class="mono" type="text" value="ap402_demo_001" autocomplete="off" spellcheck="false" />
                  </div>
                  <div class="field is-full">
                    <label for="apNotes">Approval notes</label>
                    <input id="apNotes" type="text" value="Q4 approved hardware replenishment" autocomplete="off" />
                  </div>
                </div>
              </div>
            </section>

            <section class="tray is-bare">
              <div class="panel">
                <label class="opt-row switch-row">
                  <input id="apDryRun" type="checkbox" />
                  <span class="switch" aria-hidden="true"></span>
                  <span>
                    <span class="opt-title">Dry run</span><br />
                    <span class="opt-desc">Validate only. Nothing is written.</span>
                  </span>
                </label>
                <label class="opt-row switch-row">
                  <input id="apAutoSubmit" type="checkbox" />
                  <span class="switch" aria-hidden="true"></span>
                  <span>
                    <span class="opt-title">Auto-submit</span><br />
                    <span class="opt-desc">Skip the review pause when Watch in browser is on.</span>
                  </span>
                </label>
              </div>
            </section>
          </div>

          <div class="stack">
            <section id="ap402ResultBanner" class="tray receipt">
              <header class="tray-head">
                <h2 class="tray-title"><span id="ap402ReceiptIcon"></span><span id="ap402ReceiptTitle">Write guards</span></h2>
                <span id="ap402ReceiptIdBadge" class="tag mono">Idle</span>
              </header>
              <div class="panel">
                <div id="ap402ReceiptBody" class="receipt-body" hidden>
                  <p id="ap402ReceiptText" class="receipt-text"></p>
                  <div id="ap402RestoreRow" class="receipt-restore" hidden>
                    <button id="ap402RestoreNotesBtn" type="button" class="btn btn-sm">Restore clean notes</button>
                  </div>
                  <div id="ap402PolicyRecoveryRow" class="receipt-restore" hidden>
                    <button id="ap402LowerAmtBtn" type="button" class="btn btn-sm">Lower amount</button>
                    <button id="ap402OpenPolicyBtn" type="button" class="btn btn-sm">Open Policy</button>
                  </div>
                </div>
                <div id="ap402Guardrails" class="guards">
                  <div class="guard" data-guard="csrf"><svg class="ui-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5.25"/></svg><span>CSRF pre-flight</span></div>
                  <div class="guard" data-guard="pci"><svg class="ui-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5.25"/></svg><span>Zero-PCI guard</span></div>
                  <div class="guard" data-guard="idem"><svg class="ui-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5.25"/></svg><span>Idempotency lock</span></div>
                  <div class="guard" data-guard="tokens"><svg class="ui-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5.25"/></svg><span>0 LLM tokens</span></div>
                </div>
                <div id="ap402PolicyRow" class="prow policy-strip">
                  <span id="ap402PolicyState" class="state"></span>
                  <button id="ap402PolicyLinkBtn" type="button" class="link-btn">Policy</button>
                </div>
              </div>
            </section>

            <section class="tray">
              <header class="tray-head">
                <h2 class="tray-title">Ledger</h2>
                <span class="tray-meta" id="ap402LedgerMeta"></span>
              </header>
              <div class="panel">
                <div id="ap402Ledger"></div>
              </div>
            </section>
          </div>
        </div>
      </div>

      <!-- MODE 3: Catalog and Race -->
      <div id="catalogRunnerPanel" class="view" hidden>
        <div class="page-head">
          <span id="activeTile" class="tile" aria-hidden="true"></span>
          <div class="page-head-text">
            <h1 id="activeId" class="page-title mono">Select an action</h1>
            <div id="activeDesc" class="page-sub"></div>
          </div>
          <div class="page-head-actions">
            <button id="healBtn" class="btn" type="button">Self-heal demo</button>
            <button id="raceBtn" class="btn" type="button">Race</button>
            <button id="runBtn" class="btn btn-primary" type="button">Run</button>
          </div>
        </div>

        <div class="inline-fields">
          <div class="field" id="queryField">
            <label for="queryInput">Query</label>
            <input id="queryInput" type="text" value="wool" autocomplete="off" />
          </div>
          <div class="field is-narrow">
            <label for="limitInput">Limit</label>
            <input id="limitInput" class="num" type="number" value="5" min="1" max="20" />
          </div>
        </div>

        <div class="stack">
          <section id="healBox" class="tray" hidden></section>

          <div id="raceGrid" class="versus">
            <section class="tray vs-side vs-old">
              <header class="tray-head">
                <h2 class="tray-title">Standard browser</h2>
                <span id="baseTarget" class="tray-meta"></span>
              </header>
              <div class="panel">
                <div class="vs-hero">
                  <div id="baseMs" class="vs-big is-empty">Not raced</div>
                  <div id="baseSub" class="vs-unit">Press Race to time local Chromium</div>
                </div>
                <div class="vs-meter"><div class="bar-track"><div id="baseBar" class="bar-fill"></div></div></div>
                <div class="vs-specs">
                  <div class="vs-spec">
                    <div class="vs-spec-label">Tokens to read</div>
                    <div class="vs-spec-val" id="baseTok">0</div>
                    <div class="vs-spec-sub" id="baseTokSub"></div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">Browser RAM</div>
                    <div class="vs-spec-val" id="baseRam">0</div>
                    <div class="vs-spec-sub" id="baseRamSub"></div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">LLM cost</div>
                    <div class="vs-spec-val" id="baseCost">$0.00</div>
                    <div class="vs-spec-sub" id="baseCostSub">per run, est.</div>
                  </div>
                </div>
              </div>
            </section>

            <section class="tray vs-side vs-new">
              <header class="tray-head">
                <h2 class="tray-title">webrail <span id="wrMode" class="tag">direct</span></h2>
                <span id="raceMeta" class="tray-meta vs-win"></span>
              </header>
              <div class="panel">
                <div class="vs-hero">
                  <div id="wrMs" class="vs-big is-empty">Ready</div>
                  <div id="wrSub" class="vs-unit">Direct HTTP, no browser</div>
                </div>
                <div class="vs-meter"><div class="bar-track"><div id="wrBar" class="bar-fill is-fast"></div></div></div>
                <div class="vs-specs">
                  <div class="vs-spec">
                    <div class="vs-spec-label">LLM tokens</div>
                    <div class="vs-spec-val" id="wrTok">0</div>
                    <div class="vs-spec-sub">to fetch data</div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">Browser RAM</div>
                    <div class="vs-spec-val">0 MB</div>
                    <div class="vs-spec-sub">no browser</div>
                  </div>
                  <div class="vs-spec">
                    <div class="vs-spec-label">LLM cost</div>
                    <div class="vs-spec-val" id="wrCost">$0.00</div>
                    <div class="vs-spec-sub">per run</div>
                  </div>
                </div>
              </div>
            </section>

            <section id="raceVerdict" class="tray is-bare stats is-3 vs-wide">
              <div class="panel">
                <div class="stat">
                  <div class="stat-label">Speed</div>
                  <div class="stat-value is-muted" id="raceSpeedX">Not raced</div>
                  <div class="stat-sub" id="raceSpeedSub"></div>
                </div>
                <div class="stat">
                  <div class="stat-label">Saved this run</div>
                  <div class="stat-value is-muted" id="raceSaved">$0.00</div>
                  <div class="stat-sub" id="raceSavedSub"></div>
                </div>
                <div class="stat">
                  <div class="stat-label">Saved in total</div>
                  <div class="stat-value" id="hudSavings">$0.00</div>
                  <div class="stat-sub"><span id="hudDirectRuns">0</span> runs · <span id="hudSavingsTime">0ms</span> saved<span id="hudHealedSpan" hidden> · <span id="hudHealedCount">0</span> self-healed</span></div>
                </div>
              </div>
            </section>
          </div>

          <section class="tray">
            <header class="tray-head">
              <h2 class="tray-title">Result</h2>
              <span class="tray-meta">
                <span id="itemsMeta"></span>
                <button id="jsonToggleBtn" type="button" class="btn btn-sm" hidden>Show JSON</button>
              </span>
            </header>
            <div class="panel">
              <div id="itemsGrid"></div>
              <div id="resultsEmpty" class="empty-line">Run the action to see rows here.</div>
              <div id="rawJson" hidden></div>
              <div id="rawJsonEmpty" hidden></div>
            </div>
          </section>

          <section class="tray">
            <header class="tray-head">
              <h2 class="tray-title">Recent runs</h2>
            </header>
            <div class="panel">
              <div id="traceTimeline"></div>
            </div>
          </section>
        </div>
      </div>

      <!-- MODE 4: Traces & Project -->
      <div id="projectPanel" class="view" hidden>
        <div class="page-head">
          <span class="tile" aria-hidden="true">TP</span>
          <div class="page-head-text">
            <h1 class="page-title">Traces &amp; Project</h1>
            <div id="projectSub" class="page-sub">Flight traces, pinned project tools and policy rules</div>
          </div>
          <div class="page-head-actions">
            <button id="projectShareReceiptBtn" type="button" class="btn">Share receipt</button>
            <button id="projectRefreshBtn" type="button" class="btn">Refresh</button>
          </div>
        </div>

        <section class="tray is-bare stats">
          <div class="panel">
            <div class="stat">
              <div class="stat-label">Saved in total</div>
              <div class="stat-value" id="projSavedUsd">$0.00</div>
              <div class="stat-sub" id="projSavedTokens">0 tokens saved</div>
            </div>
            <div class="stat">
              <div class="stat-label">Runs accelerated</div>
              <div class="stat-value" id="projTotalRuns">0</div>
              <div class="stat-sub" id="projDirectRuns">0 direct HTTP</div>
            </div>
            <div class="stat">
              <div class="stat-label">Time saved</div>
              <div class="stat-value" id="projSavedTime">0ms</div>
              <div class="stat-sub">this machine, est.</div>
            </div>
            <div class="stat">
              <div class="stat-label">Pinned tools</div>
              <div class="stat-value" id="projToolsCount">0</div>
              <div class="stat-sub" id="projLockCount">0 locked contracts</div>
            </div>
          </div>
        </section>

        <div class="project-grid">
          <div class="stack">
            <section id="replayDetailTray" class="tray" hidden>
              <header class="tray-head">
                <h2 class="tray-title"><span class="nowrap">Deterministic replay</span> <span id="replayTraceBadge" class="tag mono"></span></h2>
                <span class="tray-meta">
                  <button id="replayShareBtn" type="button" class="btn btn-sm" disabled title="Select a verified public read trace to share">Share replay</button>
                  <button id="replayPromoteBtn" type="button" class="btn btn-sm">Pin to project</button>
                  <span id="replayCopyWrap"></span>
                  <button id="replayCloseBtn" type="button" class="btn btn-sm">Close</button>
                </span>
              </header>
              <div class="panel">
                <div id="replayVerifyRow" class="replay-meta-row"></div>
                <div id="replayFacts" class="replay-facts"></div>
                <div id="replayPromoteNote" class="prow" hidden></div>
                <div id="replayShareNote" class="prow replay-share-note" hidden></div>
                <div id="replayOutputBody"></div>
              </div>
            </section>

            <section id="flightRecorderTray" class="tray">
              <header class="tray-head">
                <h2 class="tray-title">Flight recorder <span id="flightTraceCount" class="tag">0</span></h2>
                <span class="tray-meta">0-network deterministic replay</span>
              </header>
              <div class="panel">
                <div class="trace-bar">
                  <input id="traceSearchInput" class="trace-search" type="text" placeholder="Search domain, intent or wr_tr_..." aria-label="Search flight traces" autocomplete="off" spellcheck="false" />
                  <div class="chips" role="group" aria-label="Trace filter">
                    <button type="button" class="chip active" data-trace-filter="all">All</button>
                    <button type="button" class="chip" data-trace-filter="inspector">Inspector</button>
                    <button type="button" class="chip" data-trace-filter="ap402">AP-402</button>
                    <button type="button" class="chip" data-trace-filter="blocked">Blocked</button>
                  </div>
                </div>
                <div id="flightTraceTable"></div>
              </div>
            </section>
          </div>

          <div class="stack">
            <section id="projectAssetsTray" class="tray">
              <header class="tray-head">
                <h2 class="tray-title">Project assets</h2>
                <span id="projectNameBadge" class="tag mono">project</span>
              </header>
              <div class="panel">
                <div id="projectAssetRows"></div>
                <div id="projectToolsList"></div>
              </div>
            </section>

            <section id="projectPolicyTray" class="tray">
              <header class="tray-head">
                <h2 class="tray-title">Policy-as-Code</h2>
                <span id="policySourceTag" class="tag mono">default</span>
              </header>
              <div class="panel">
                <div id="policyStatusRows"></div>
                <div id="policyEditorBox" class="policy-form" hidden></div>
                <div class="policy-check-row">
                  <input id="polCheckDomain" class="mono" type="text" placeholder="ap402.local" aria-label="Domain to test policy" autocomplete="off" spellcheck="false" />
                  <select id="polCheckKind" class="policy-select" aria-label="Action kind">
                    <option value="read">read</option>
                    <option value="write">write</option>
                  </select>
                  <input id="polCheckUsd" class="num" type="number" step="1" min="0" placeholder="USD" aria-label="Amount USD" />
                  <button id="polCheckBtn" type="button" class="btn btn-sm">Check</button>
                </div>
                <div id="polCheckResult" class="prow" hidden></div>
              </div>
            </section>
          </div>
        </div>
      </div>
    </section>
  </main>
  <div id="shareViewModal" class="share-view-backdrop" role="dialog" aria-modal="true" aria-labelledby="shareViewModalTitle" hidden>
    <div class="share-view-dialog">
      <header class="share-view-head">
        <div class="share-view-head-left">
          <h2 id="shareViewModalTitle" class="share-view-title">Share</h2>
          <span id="shareViewModalBadge" class="tag" hidden></span>
        </div>
        <button id="shareViewModalCloseBtn" type="button" class="icon-btn" aria-label="Close dialog" title="Close"></button>
      </header>
      <div id="shareViewModalBody" class="share-view-body"></div>
    </div>
  </div>
  <script>
    let actions = [];
    let selected = null;
    let watchInBrowser = false;
    let prefGeneration = 0;
    let activeStudioMode = 'inspector';
    let lastInspectData = null;
    let lastInspectRace = null;
    const DEFAULT_BROWSER_RAM_MB = 300;
    let cachedProjectImpact = {
      totalCalls: 0,
      directCalls: 0,
      vcrReplayCalls: 0,
      browserCalls: 0,
      totalLatencyMs: 0,
      estimatedTokensSaved: 0,
      estimatedUsdSaved: 0,
      estimatedMsSaved: 0,
      estimatedTimeSavedLabel: '0ms',
      receipt: null,
    };
    let activeInspectSeq = 0;
    let committedInspectSeq = 0;
    let activeInspectTab = 'overview';
    let inspectBusy = false;
    let progressTimers = [];
    let lastRunJson = null;
    const expandedDomains = new Set();
    let apLastRun1Ms = null;
    let apLastRun2Ms = null;
    const AP_RUN1_IDLE_SUB = 'Chromium opens the portal form, fills it and submits';
    const AP_RUN2_IDLE_SUB = 'Two HTTP requests to the same form, no browser';
    let apLastRun1Sub = AP_RUN1_IDLE_SUB;
    let apLastRun2Sub = AP_RUN2_IDLE_SUB;
    let apLastRun1Measured = null;
    let apLastRun2Measured = null;
    let apBlockedActive = false;
    let ap402PolicySummary = null;
    let apLastCommittedKey = null;
    let apSuggestedSafeAmount = 480;
    let projectCiActive = false;
    const DEFAULT_AP_NOTES = 'Q4 approved hardware replenishment';

    function byId(id) {
      return document.getElementById(id);
    }

    function safeHttpUrl(u) {
      const s = String(u ?? '').trim();
      if (!s) return '';
      try {
        const parsed = new URL(s);
        return (parsed.protocol === 'http:' || parsed.protocol === 'https:') ? parsed.href : '';
      } catch {
        return '';
      }
    }
    window.safeHttpUrl = safeHttpUrl;

    /* Actions need the cookie set by the launch link. Without it, say so once above the workspace. */
    function setSessionLocked(locked) {
      byId('sessionNotice').hidden = !locked;
    }
    const plainFetch = window.fetch.bind(window);
    window.fetch = async (...args) => {
      const res = await plainFetch(...args);
      if (res.status === 401) setSessionLocked(true);
      return res;
    };

    /* Keeps server supplied messages in the same plain vocabulary as the rest of the UI. */
    function publicText(value) {
      return String(value === undefined || value === null ? '' : value)
        .replace(/Action\\s?Bot/gi, 'Site scan')
        .replace(/PageState/g, 'page data')
        .replace(/Open in Local Browser/g, 'Open in local browser')
        .replace(/\\s*\\u2014\\s*/g, ', ');
    }

    function fmtNum(n) {
      return Number(n || 0).toLocaleString('en-US');
    }

    function plural(n, singular, pluralForm) {
      const count = Number(n || 0);
      return fmtNum(count) + ' ' + (count === 1 ? singular : (pluralForm || (singular + 's')));
    }

    function fmtUsd(n) {
      return '$' + Number(n || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    }

    function fmtBytes(n) {
      const size = Number(n || 0);
      if (size >= 1024 * 1024) return (size / 1024 / 1024).toFixed(1) + ' MB';
      return size >= 1024 ? ((size / 1024).toFixed(1) + ' KB') : (fmtNum(size) + ' B');
    }

    function fmtMs(n) {
      const ms = Number(n || 0);
      if (ms > 0 && ms < 10) return (Math.round(ms * 10) / 10).toFixed(1).replace(/\\.0$/, '') + ' ms';
      return fmtNum(Math.round(ms)) + ' ms';
    }

    function fmtSecs(n) {
      const s = Number(n || 0) / 1000;
      return (s >= 10 ? Math.round(s) : Math.round(s * 10) / 10) + ' s';
    }

    /* Consistent 2-decimal currency precision across Inspector and Flight Recorder */
    function fmtUsdFine(n) {
      const v = Number(n || 0);
      if (v > 0 && v < 0.005) return '<$0.01';
      return fmtUsd(v);
    }

    function fmtRatio(x) {
      const v = Number(x || 0);
      if (v >= 100) return fmtNum(Math.round(v)) + 'x';
      return v.toFixed(1).replace(/\\.0$/, '') + 'x';
    }

    function fmtTimes(a, b) {
      return fmtRatio(Number(a || 0) / Math.max(Number(b || 0), 0.0001));
    }

    function isLocalHostName(value) {
      let host = String(value || '').trim().toLowerCase();
      if (!host) return false;
      host = host.replace(/^[a-z][a-z0-9+.-]*:\\/\\//, '').split('/')[0].split('?')[0].split('#')[0];
      if (host.startsWith('[')) {
        host = host.slice(1).split(']')[0];
      } else {
        const firstColon = host.indexOf(':');
        const lastColon = host.lastIndexOf(':');
        if (firstColon > 0 && firstColon === lastColon) {
          host = host.replace(/:\\d+$/, '');
        }
      }
      host = host.replace(/\\.+$/, '');
      if (!host) return false;
      if (host === 'localhost' || host === '::1' || host === '::' || host === '0.0.0.0') return true;
      if (/^127(\\.\\d{1,3}){3}$/.test(host)) return true;
      return /(^|\\.)(localhost|test|invalid|local)$/.test(host);
    }

    function shellQuoteSafe(val) {
      const cleaned = String(val === undefined || val === null ? '' : val)
        .replace(/\\x1b\\[[0-9;?]*[ -/]*[@-~]/g, '')
        .replace(/[\\x00-\\x1f\\x7f\\u2028\\u2029]/g, '')
        .trim();
      if (!cleaned) return "''";
      if (/^[A-Za-z0-9._:/-]+$/.test(cleaned)) return cleaned;
      return "'" + cleaned.replace(/'/g, "'\\\\''") + "'";
    }

    const SENSITIVE_SHARE_QUERY_KEYS = new Set([
      'token', 'access_token', 'access-token', 'refresh_token', 'refresh-token', 'id_token',
      'api_key', 'api-key', 'apikey', 'sig', 'signature', 'secret', 'client_secret', 'client-secret',
      'auth', 'jwt', 'sid', 'session', 'session_id', 'sessionid', 'key', 'password', 'passwd',
      'credential', 'credentials', 'oauth', 'email', 'user_email', 'mail',
    ]);

    const BENIGN_AUTH_DOC_SEGMENTS = new Set([
      'overview', 'docs', 'guide', 'reference', 'login', 'oauth', 'callback',
      'saml', 'sso', 'getting-started', 'quickstart', 'concepts', 'introduction',
    ]);

    const SENSITIVE_SHARE_PATH_PREFIX_RE =
      /^(?:token|tokens|auth|reset-password|reset_password|verify-email|verify_email|magic-link|magic_link|invite|invites|session|sessions|secret|secrets|apikey|api-key|api_key|oauth-callback)$/i;

    function safeDecodeShareValue(val) {
      let cur = String(val === undefined || val === null ? '' : val);
      for (let i = 0; i < 3; i++) {
        try {
          const dec = decodeURIComponent(cur);
          if (dec === cur) break;
          cur = dec;
        } catch {
          break;
        }
      }
      return cur;
    }

    function hasEmbeddedShareSecret(rawVal) {
      const raw = String(rawVal === undefined || rawVal === null ? '' : rawVal);
      if (!raw) return false;
      const dec = safeDecodeShareValue(raw);
      const cands = raw === dec ? [raw] : [raw, dec];
      for (let i = 0; i < cands.length; i++) {
        const s = cands[i];
        if (/https?:\\/\\//i.test(s) || /%3a%2f%2f/i.test(s)) return true;
        if (s.indexOf('@') !== -1) return true;
        if (/(?:^|[^a-zA-Z0-9])(?:sk_|sk-|gh[pousr]_|github_pat_|xox|AKIA|ASIA|AIza)/i.test(s)) return true;
        if (/(?:^|[^a-zA-Z0-9])eyJ[A-Za-z0-9_-]{3,}/.test(s)) return true;
        if (/(?:^|[?&#\\s,;'"(\\[{])(?:api[_-]?key|apikey|token|access[_-]?token|refresh[_-]?token|secret|sig|signature|password|passwd|jwt|sid|session[_-]?id|auth)\\s*=/i.test(s)) return true;
      }
      return false;
    }

    function sanitizePublicShareUrl(rawUrl, fallbackDomain) {
      const cleanDom = String(fallbackDomain || '').trim().replace(/^www\\./i, '').replace(/\\.+$/, '');
      const fallback = cleanDom ? ('https://' + cleanDom + '/') : '';
      const raw = String(rawUrl || '').trim();
      if (!raw || /[\\x00-\\x1f\\x7f]/.test(raw)) return fallback;
      try {
        const u = new URL(raw);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return fallback;
        u.username = '';
        u.password = '';
        u.hash = '';

        const rawSegs = (u.pathname || '/').split('/');
        const cleanSegs = [];
        let prevLower = '';
        for (let i = 0; i < rawSegs.length; i++) {
          const seg = rawSegs[i];
          if (!seg) {
            cleanSegs.push('');
            continue;
          }
          const segDec = safeDecodeShareValue(seg).trim();
          const segLow = segDec.toLowerCase();
          if (!segDec || segDec === '[REDACTED]' || segDec === '[REDACTED_PCI]') {
            cleanSegs.push(seg);
            prevLower = segLow;
            continue;
          }
          if (hasEmbeddedShareSecret(seg)) {
            cleanSegs.push('[REDACTED]');
            prevLower = segLow;
            continue;
          }
          if (prevLower && SENSITIVE_SHARE_PATH_PREFIX_RE.test(prevLower)) {
            if (BENIGN_AUTH_DOC_SEGMENTS.has(segLow)) {
              cleanSegs.push(seg);
            } else {
              cleanSegs.push('[REDACTED]');
            }
            prevLower = segLow;
            continue;
          }
          cleanSegs.push(seg);
          prevLower = segLow;
        }

        const cleanParams = new URLSearchParams();
        u.searchParams.forEach((v, k) => {
          const kDec = safeDecodeShareValue(k).trim();
          const low = kDec.toLowerCase();
          if (
            SENSITIVE_SHARE_QUERY_KEYS.has(low) ||
            /(?:token|api[_-]?key|apikey|sig|signature|secret|auth|jwt|sid|session|key|password|passwd|credential|oauth|email)/i.test(low) ||
            hasEmbeddedShareSecret(k) ||
            hasEmbeddedShareSecret(v)
          ) {
            return;
          }
          cleanParams.append(k, v);
        });

        const joinedPath = cleanSegs.join('/');
        const finalPath = joinedPath.startsWith('/') ? joinedPath : ('/' + joinedPath);
        const cleanQuery = cleanParams.toString();
        return u.origin + finalPath + (cleanQuery ? ('?' + cleanQuery) : '');
      } catch {
        return fallback;
      }
    }

    /* One savings model, served by Studio and used for every figure on this page */
    let savingsModel = null;
    let browserRamEstimate = null;

    function costBasisText(short) {
      const perM = savingsModel && Number(savingsModel.usdPerMillionInputTokens);
      if (!perM) return 'per run, est.';
      return short ? ('est. $' + perM + ' / 1M') : ('est. at $' + perM + ' / 1M tokens');
    }

    function setBig(id, text, state, unit) {
      const node = byId(id);
      node.className = 'vs-big' + (state === 'empty' ? ' is-empty' : state === 'live' ? ' is-live' : '');
      node.textContent = text;
      if (unit) node.appendChild(el('small', '', unit));
    }

    function setStatValue(id, text, tone) {
      const node = byId(id);
      node.className = 'stat-value' + (tone === 'accent' ? ' is-accent' : tone === 'muted' ? ' is-muted' : '');
      node.textContent = text;
    }

    function growBar(id, pct) {
      const bar = byId(id);
      bar.style.transition = '';
      bar.style.width = '0';
      requestAnimationFrame(() => requestAnimationFrame(() => { bar.style.width = pct + '%'; }));
    }

    function makeStepList(steps) {
      const list = el('div', 'step-list');
      (Array.isArray(steps) ? steps : []).forEach((st) => {
        const row = el('div', 'step-row');
        row.appendChild(el('span', '', st.label));
        row.appendChild(el('span', 'step-ms', fmtMs(st.ms)));
        list.appendChild(row);
      });
      return list;
    }

    function makeSvgIcon(kind, size) {
      const ns = 'http://www.w3.org/2000/svg';
      const px = String(size || 14);
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('class', 'ui-icon');
      svg.setAttribute('width', px);
      svg.setAttribute('height', px);
      svg.setAttribute('viewBox', '0 0 16 16');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.75');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      svg.setAttribute('aria-hidden', 'true');
      const addNode = (tag, attrs) => {
        const n = document.createElementNS(ns, tag);
        Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v)));
        svg.appendChild(n);
      };
      if (kind === 'check') {
        addNode('path', { d: 'M3.2 8.4L6.5 11.6L12.8 4.6' });
      } else if (kind === 'cross') {
        addNode('path', { d: 'M4.2 4.2L11.8 11.8M11.8 4.2L4.2 11.8' });
      } else if (kind === 'warn') {
        svg.setAttribute('stroke-width', '1.5');
        addNode('path', { d: 'M8 2.2L14.3 13.2H1.7L8 2.2Z' });
        addNode('path', { d: 'M8 6.6V9.4M8 11.2H8.01' });
      } else if (kind === 'caret') {
        addNode('path', { d: 'M4 6L8 10L12 6' });
      } else if (kind === 'copy') {
        svg.setAttribute('stroke-width', '1.5');
        addNode('path', { d: 'M5.5 3.5H4.5A1 1 0 0 0 3.5 4.5V12.5A1 1 0 0 0 4.5 13.5H11.5A1 1 0 0 0 12.5 12.5V4.5A1 1 0 0 0 11.5 3.5H10.5' });
        addNode('rect', { x: '5.5', y: '2', width: '5', height: '3', rx: '1' });
      } else {
        svg.setAttribute('stroke-width', '1.5');
        addNode('circle', { cx: '8', cy: '8', r: '5.25' });
      }
      return svg;
    }

    function el(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    function makeSafeLink(url, label) {
      const safe = safeHttpUrl(url);
      if (!safe) return el('span', '', label || String(url || ''));
      const a = document.createElement('a');
      a.href = safe;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = label || safe;
      return a;
    }

    function makeState(kind, text) {
      const wrap = el('span', 'state' + (kind === 'ok' ? ' is-ok' : kind === 'err' ? ' is-err' : kind === 'warn' ? ' is-warn' : ''));
      wrap.appendChild(makeSvgIcon(kind === 'ok' ? 'check' : kind === 'err' ? 'cross' : kind === 'warn' ? 'warn' : 'idle'));
      wrap.appendChild(el('span', '', text));
      return wrap;
    }

    function makeTray(title, meta, isCode) {
      const tray = el('section', 'tray');
      const head = el('header', 'tray-head');
      const titleNode = el('h3', 'tray-title' + (isCode ? ' is-code' : ''));
      if (title instanceof Node) titleNode.appendChild(title);
      else titleNode.textContent = String(title);
      const metaNode = el('span', 'tray-meta');
      if (meta instanceof Node) metaNode.appendChild(meta);
      else if (meta) metaNode.textContent = String(meta);
      const panel = el('div', 'panel');
      head.appendChild(titleNode);
      head.appendChild(metaNode);
      tray.appendChild(head);
      tray.appendChild(panel);
      return { tray, head, panel, meta: metaNode };
    }

    function makeEmptyTile(text) {
      const tile = el('div', 'empty-tile');
      tile.appendChild(el('div', '', text));
      return tile;
    }

    function makeFact(label, value, copyValue) {
      const fact = el('div', 'fact');
      fact.appendChild(el('div', 'fact-label', label));
      const row = el('div', 'fact-value');
      if (value instanceof Node) row.appendChild(value);
      else row.appendChild(el('span', '', value));
      if (copyValue) row.appendChild(makeCopyButton(copyValue, 'Copy'));
      fact.appendChild(row);
      return fact;
    }

    function makeTable(headers, rows) {
      const wrap = el('div', 'table-wrap');
      const tbl = el('table', 'tbl');
      if (headers && headers.length > 0) {
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        headers.forEach((h) => {
          const isObj = h && typeof h === 'object';
          hr.appendChild(el('th', isObj ? h.cls : '', isObj ? h.label : h));
        });
        thead.appendChild(hr);
        tbl.appendChild(thead);
      }
      const tbody = document.createElement('tbody');
      rows.forEach((cells) => {
        const tr = document.createElement('tr');
        cells.forEach((cell) => {
          if (cell instanceof Node) tr.appendChild(cell);
          else tr.appendChild(el('td', '', cell));
        });
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      return wrap;
    }

    function humanize(name) {
      if (!name) return '';
      const map = {
        mediawiki: 'MediaWiki',
        nextjs: 'Next.js',
        nuxt: 'Nuxt',
        shopify: 'Shopify',
        wordpress: 'WordPress',
        woocommerce: 'WooCommerce',
        drupal: 'Drupal',
        ghost: 'Ghost',
        github: 'GitHub',
        arxiv: 'arXiv',
        discourse: 'Discourse',
        greenhouse: 'Greenhouse',
        ashby: 'Ashby',
        lever: 'Lever',
        forem: 'Forem',
        sveltekit: 'SvelteKit',
        astro: 'Astro',
        webflow: 'Webflow',
        squarespace: 'Squarespace',
        wix: 'Wix',
        docusaurus: 'Docusaurus',
        mintlify: 'Mintlify',
        mkdocs: 'MkDocs',
        sphinx: 'Sphinx',
        json_ld: 'JSON-LD',
        next_data: 'Next.js data',
        nuxt_data: 'Nuxt data',
        opengraph: 'OpenGraph',
        api_json: 'API JSON',
        rss: 'RSS feed',
        atom: 'Atom feed',
        og: 'OpenGraph',
        hero: 'Lead image',
        dom_attr: 'alt attribute',
        structured_title: 'Page title',
        aria_label: 'aria-label',
        title_attr: 'title attribute',
      };
      const key = String(name).toLowerCase().trim();
      if (map[key]) return map[key];
      const words = String(name).replace(/[_-]+/g, ' ').trim();
      return words.charAt(0).toUpperCase() + words.slice(1);
    }

    function humanizeBoundary(boundary) {
      switch (boundary) {
        case 'public_ok': return { label: 'Public HTML', kind: 'ok' };
        case 'spa_shell': return { label: 'Client-side app', kind: 'warn' };
        case 'robots_disallowed': return { label: 'Disallowed by robots.txt', kind: 'warn' };
        case 'login_wall': return { label: 'Login required', kind: 'warn' };
        case 'bot_or_waf_block': return { label: 'Bot or WAF wall', kind: 'warn' };
        case 'rate_limited': return { label: 'Rate limited', kind: 'warn' };
        case 'http_error': return { label: 'HTTP error', kind: 'err' };
        default: return { label: 'Public', kind: 'idle' };
      }
    }

    function humanizeSource(src) {
      const map = {
        platform: 'Platform API',
        platform_template: 'Platform API',
        form: 'HTML form',
        html_form: 'HTML form',
        feed: 'Feed',
        feed_spec: 'Feed or API spec',
        js_bundle: 'Site script',
        external_bundle: 'Site script',
        inline_script: 'Site script',
        json_ld: 'JSON-LD',
        static: 'Page markup',
      };
      return map[String(src || '').toLowerCase()] || humanize(src || 'Page markup');
    }

    function makeEndpoint(method, target) {
      const line = el('span', 'endpoint');
      line.appendChild(el('span', 'method', String(method || 'GET').toUpperCase()));
      line.appendChild(el('span', 'path', target));
      return line;
    }

    /* First letter of the site name: en.wikipedia.org gives W, bbc.co.uk gives B. */
    function tileLetter(text) {
      const host = String(text || '').toLowerCase().split('/')[0];
      const labels = host.replace(/^www\\./, '').split('.').filter(Boolean);
      if (labels.length === 0) return '?';
      let idx = labels.length >= 2 ? labels.length - 2 : 0;
      if (labels.length >= 3 && /^(co|com|org|net|ac|gov|edu)$/.test(labels[idx])) idx -= 1;
      return (labels[idx].charAt(0) || '?').toUpperCase();
    }

    async function copyText(text, btn) {
      const value = String(text === undefined || text === null ? '' : text);
      try {
        await navigator.clipboard.writeText(value);
      } catch {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.setAttribute('readonly', '');
        ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      if (!btn) return;
      clearTimeout(btn._t);
      btn.classList.add('is-copied');
      btn._t = setTimeout(() => btn.classList.remove('is-copied'), 1400);
    }

    function makeCopyButton(getText, label) {
      const btn = el('button', 'icon-btn');
      btn.type = 'button';
      btn.title = label || 'Copy';
      btn.setAttribute('aria-label', label || 'Copy');
      const copyIcon = makeSvgIcon('copy', 16);
      copyIcon.classList.add('i-copy');
      const doneIcon = makeSvgIcon('check', 16);
      doneIcon.classList.add('i-done');
      btn.appendChild(copyIcon);
      btn.appendChild(doneIcon);
      btn.onclick = () => copyText(typeof getText === 'function' ? getText() : getText, btn);
      return btn;
    }

    /* ---------- JSON viewer (DOM text nodes only, built lazily) ---------- */
    function jsonStringNode(value) {
      const full = JSON.stringify(String(value));
      const span = el('span', 'jt-str');
      const limit = 96;
      if (full.length <= limit) {
        span.textContent = full;
        return span;
      }
      span.textContent = full.slice(0, limit);
      const more = el('button', 'jt-more', '+' + fmtNum(full.length - limit) + ' chars');
      more.type = 'button';
      more.onclick = () => {
        span.textContent = full;
        span.classList.add('is-wrapped');
      };
      span.appendChild(more);
      return span;
    }

    function jsonPrimitiveNode(value) {
      if (value === null || value === undefined) return el('span', 'jt-lit', 'null');
      if (typeof value === 'string') return jsonStringNode(value);
      if (typeof value === 'number') return el('span', 'jt-num', String(value));
      if (typeof value === 'boolean') return el('span', 'jt-lit', String(value));
      return jsonStringNode(String(value));
    }

    function buildJsonNode(key, value, depth, isLast, openDepth) {
      const pad = (depth * 16) + 'px';
      const comma = isLast ? '' : ',';
      const startLine = () => {
        const line = el('div', 'jt-line');
        line.style.paddingLeft = pad;
        return line;
      };
      const appendKey = (line) => {
        if (key === null) return;
        line.appendChild(el('span', 'jt-key', JSON.stringify(String(key))));
        line.appendChild(el('span', 'jt-punct', ': '));
      };
      const isContainer = value !== null && typeof value === 'object';
      if (!isContainer) {
        const line = startLine();
        line.appendChild(el('span', 'jt-gutter'));
        appendKey(line);
        line.appendChild(jsonPrimitiveNode(value));
        if (comma) line.appendChild(el('span', 'jt-punct', comma));
        return line;
      }

      const isArr = Array.isArray(value);
      const keys = isArr ? null : Object.keys(value);
      const count = isArr ? value.length : keys.length;
      const openChar = isArr ? '[' : '{';
      const closeChar = isArr ? ']' : '}';
      if (count === 0) {
        const line = startLine();
        line.appendChild(el('span', 'jt-gutter'));
        appendKey(line);
        line.appendChild(el('span', 'jt-punct', openChar + closeChar + comma));
        return line;
      }

      const node = el('div', 'jt-node');
      const line = startLine();
      const toggle = el('button', 'jt-toggle');
      toggle.type = 'button';
      toggle.setAttribute('aria-label', 'Toggle ' + (key === null ? 'value' : String(key)));
      toggle.appendChild(makeSvgIcon('caret', 12));
      line.appendChild(toggle);
      appendKey(line);
      line.appendChild(el('span', 'jt-punct', openChar));
      line.appendChild(el('span', 'jt-summary', ' ' + (isArr ? plural(count, 'item') : plural(count, 'key')) + ' ' + closeChar + comma));
      const children = el('div', 'jt-children');
      const close = el('div', 'jt-line jt-close');
      close.style.paddingLeft = pad;
      close.appendChild(el('span', 'jt-gutter'));
      close.appendChild(el('span', 'jt-punct', closeChar + comma));

      let built = false;
      const cap = 200;
      const renderRange = (from, to) => {
        for (let i = from; i < to; i++) {
          children.appendChild(buildJsonNode(isArr ? null : keys[i], isArr ? value[i] : value[keys[i]], depth + 1, i === count - 1, openDepth));
        }
      };
      const build = () => {
        if (built) return;
        built = true;
        renderRange(0, Math.min(count, cap));
        if (count > cap) {
          const moreLine = el('div', 'jt-line');
          moreLine.style.paddingLeft = ((depth + 1) * 16 + 16) + 'px';
          const moreBtn = el('button', 'jt-more', 'Show ' + fmtNum(count - cap) + ' more');
          moreBtn.type = 'button';
          moreBtn.style.marginLeft = '0';
          moreBtn.onclick = () => {
            moreLine.remove();
            renderRange(cap, count);
          };
          moreLine.appendChild(moreBtn);
          children.appendChild(moreLine);
        }
      };
      const setOpen = (open) => {
        node.classList.toggle('collapsed', !open);
        toggle.setAttribute('aria-expanded', String(open));
        if (open) build();
      };
      toggle.onclick = () => setOpen(node.classList.contains('collapsed'));
      node.appendChild(line);
      node.appendChild(children);
      node.appendChild(close);
      setOpen(depth === 0 || (depth < openDepth && count <= 40));
      return node;
    }

    function makeJsonBody(data, openDepth) {
      const body = el('div', 'code-body');
      body.appendChild(buildJsonNode(null, data, 0, true, openDepth === undefined ? 2 : openDepth));
      return body;
    }

    function makeJsonTray(title, data, openDepth) {
      const jsonText = JSON.stringify(data, null, 2) || 'null';
      const meta = el('span', 'tray-meta');
      meta.appendChild(el('span', '', fmtBytes(jsonText.length)));
      meta.appendChild(makeCopyButton(jsonText, 'Copy JSON'));
      const t = makeTray(title, meta);
      t.panel.appendChild(makeJsonBody(data, openDepth));
      return t.tray;
    }

    /* ---------- Workspace modes ---------- */
    function setStudioMode(mode) {
      activeStudioMode = mode;
      document.querySelectorAll('[data-studio-mode]').forEach((btn) => {
        const active = btn.dataset.studioMode === mode;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      const workbench = byId('workbench');
      const sidebar = byId('catalogSidebar');
      const inspector = byId('inspectorPanel');
      const ap402 = byId('ap402Panel');
      const catalog = byId('catalogRunnerPanel');
      const project = byId('projectPanel');
      const showCatalog = mode === 'catalog';

      workbench.classList.toggle('has-sidebar', showCatalog);
      sidebar.hidden = !showCatalog;
      inspector.hidden = mode !== 'inspector';
      ap402.hidden = mode !== 'ap402';
      catalog.hidden = !showCatalog;
      if (project) project.hidden = mode !== 'project';
      byId('homePanel').hidden = mode !== 'home';
      window.scrollTo(0, 0);

      if (mode === 'ap402') {
        loadAp402State();
      }
      if (mode === 'home') {
        loadHome(false);
      }
      if (mode === 'project') {
        loadProjectWorkspace();
      }
      if (showCatalog) {
        requestAnimationFrame(scrollActiveActionIntoView);
      }
    }

    function scrollActiveActionIntoView() {
      const list = byId('catalogList');
      const activeEl = list.querySelector('.action-item.active');
      if (!activeEl) return;
      const target = activeEl.offsetTop - list.offsetTop - (list.clientHeight / 2) + (activeEl.offsetHeight / 2);
      list.scrollTop = Math.max(0, target);
    }

    document.querySelectorAll('[data-studio-mode]').forEach((btn) => {
      btn.addEventListener('click', () => setStudioMode(btn.dataset.studioMode));
    });

    /* ---------- Watch in browser toggle and local telemetry ---------- */
    function applyWatchToggleUi(enabled) {
      watchInBrowser = Boolean(enabled);
      const btn = byId('watchToggleBtn');
      if (!btn) return;
      btn.classList.toggle('on', watchInBrowser);
      btn.setAttribute('aria-pressed', watchInBrowser ? 'true' : 'false');
      btn.setAttribute('aria-checked', watchInBrowser ? 'true' : 'false');
    }

    async function loadPerception() {
      const reqGen = prefGeneration;
      try {
        const res = await fetch('/api/perception');
        if (!res.ok) return;
        const data = await res.json();
        setSessionLocked(data.unlocked === false);
        if (reqGen === prefGeneration) {
          applyWatchToggleUi(data.watchInBrowser);
        }
        const totalUsd = Number(data.estimatedUsdSaved || 0);
        const exactUsd = Number(data.estimatedUsdSavedExact !== undefined ? data.estimatedUsdSavedExact : totalUsd);
        ['hudSavings', 'vsLifetime'].forEach((id) => {
          byId(id).textContent = fmtUsd(totalUsd);
          byId(id).title = '$' + exactUsd.toFixed(4) + ' by the same per-run estimate';
        });
        byId('hudSavingsTime').textContent = data.estimatedTimeSavedLabel || '0ms';
        byId('hudDirectRuns').textContent = fmtNum(data.totalRuns || 0);
        const rec = data.receipt || null;
        cachedProjectImpact = Object.assign({}, cachedProjectImpact, {
          totalCalls: Number(data.totalRuns || 0),
          directCalls: Number(data.directRuns || 0),
          vcrReplayCalls: rec ? Number(rec.vcrReplayCalls || 0) : cachedProjectImpact.vcrReplayCalls,
          browserCalls: rec ? Number(rec.browserFallbackCalls || 0) : cachedProjectImpact.browserCalls,
          estimatedTokensSaved: Number(data.estimatedTokensSaved || 0),
          estimatedUsdSaved: exactUsd,
          estimatedMsSaved: Number(data.estimatedMsSaved || 0),
          estimatedTimeSavedLabel: String(data.estimatedTimeSavedLabel || '0ms'),
          receipt: rec || cachedProjectImpact.receipt,
        });
        if (data.savingsModel) savingsModel = data.savingsModel;
        if (data.browserEstimate) browserRamEstimate = data.browserEstimate;
        const healedCount = Number(data.autoHealedCount || 0);
        byId('hudHealedSpan').hidden = !(healedCount > 0);
        byId('hudHealedCount').textContent = fmtNum(healedCount);
      } catch {}
    }

    byId('watchToggleBtn').onclick = async () => {
      const btn = byId('watchToggleBtn');
      const next = !watchInBrowser;
      const toggleGen = ++prefGeneration;
      btn.disabled = true;
      try {
        const res = await fetch('/api/preferences', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ watchInBrowser: next }),
        });
        if (res.ok && toggleGen === prefGeneration) {
          const data = await res.json();
          applyWatchToggleUi(data.watchInBrowser);
        }
      } catch {
      } finally {
        btn.disabled = false;
      }
    };

    /* ---------- Live Inspector ---------- */
    function clearProgressTimers() {
      for (const t of progressTimers) clearTimeout(t);
      progressTimers = [];
    }

    function showInspectProgress(active) {
      const box = byId('inspectProgress');
      const label = byId('progLabel');
      clearProgressTimers();
      box.hidden = !active;
      byId('inspectResults').classList.toggle('is-loading', Boolean(active));
      if (!active) return;
      label.textContent = 'Fetching page';
      progressTimers.push(setTimeout(() => { label.textContent = 'Extracting structure'; }, 240));
      if (byId('inspectActionBotToggle').checked) {
        progressTimers.push(setTimeout(() => { label.textContent = 'Discovering actions'; }, 620));
      }
    }

    function cleanSectionText(raw) {
      const lines = String(raw || '').split(/\\n+/).map((l) => l.trim()).filter(Boolean);
      if (lines.length === 0) return [];
      const isStubLine = (line) => line === '...' || (line.length < 44 && !/[.!?。！？]/.test(line));
      const stubCount = lines.filter(isStubLine).length;
      if (lines.length >= 6 && stubCount / lines.length > 0.72) {
        // Predominantly a nav/language-link block; keep only genuine complete sentences if any
        return lines.filter((l) => l.length >= 65 && /^[A-Z0-9"'\u00C0-\u024F\u3040-\u9FFF\uAC00-\uD7AF]/.test(l) && /[.!?。！？]/.test(l));
      }
      const cleaned = [];
      let afterEllipsis = false;
      let skipNextHatnoteTarget = false;
      for (const line of lines) {
        if (line === '...') {
          if (cleaned.length > 0) {
            const prev = cleaned[cleaned.length - 1];
            if (!/[.!?。！？](?:\\[\\d+\\])?$/.test(prev)) {
              const sentEnd = prev.match(/^([\\s\\S]{60,}[.!?。！？](?:\\[\\d+\\])?)\\s+/);
              if (sentEnd && sentEnd[1]) {
                cleaned[cleaned.length - 1] = sentEnd[1].trim();
              } else {
                const trimmedWord = prev.replace(/\\s+\\S*$/, '').trim();
                if (trimmedWord.length >= 20) cleaned[cleaned.length - 1] = trimmedWord + '...';
              }
            }
          }
          afterEllipsis = true;
          continue;
        }
        if (skipNextHatnoteTarget) {
          skipNextHatnoteTarget = false;
          if (line.length < 70 && !/[.!?。！？]/.test(line)) continue;
        }
        if (/^From Wikipedia, the free encyclopedia$/i.test(line)) {
          continue;
        }
        if (/^(?:See also|Main article|Main articles|Further information|For other uses):?$/i.test(line)) {
          skipNextHatnoteTarget = true;
          continue;
        }
        if (/^(?:See also|Main article|Main articles|Further information):\\s+.{1,80}$/i.test(line) && !/[.!?。！？]/.test(line)) {
          continue;
        }
        if (afterEllipsis) {
          afterEllipsis = false;
          // Skip mid-word truncated tail fragments like "tor (URL), using..."
          if (/^[a-z,;:]/.test(line)) {
            const nextSentence = line.match(/[.!?]\\s+([A-Z][^]+)$/);
            if (nextSentence && nextSentence[1]) cleaned.push(nextSentence[1].trim());
            continue;
          }
        }
        if (line.length <= 2) continue;
        cleaned.push(line);
      }
      return cleaned;
    }

    function extractEditorialSections(ps) {
      const secs = Array.isArray(ps.sections) ? ps.sections : [];
      const out = [];
      const pageTitleNorm = String(ps.title || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
      for (let i = 0; i < secs.length; i++) {
        const s = secs[i];
        const heading = String(s.heading || '').trim();
        const paras = cleanSectionText(s.text);
        if (paras.length === 0) continue;
        // Skip boilerplate footer/reference headings when real body sections exist
        if (/^(references|external links|see also|hidden categories|further reading|notes|navigation)$/i.test(heading)) continue;
        const totalLen = paras.reduce((acc, p) => acc + p.length, 0);
        if (totalLen < 35) continue;
        const hNorm = heading.toLowerCase().replace(/[^a-z0-9]+/g, '');
        const isLeadHeading =
          i === 0 &&
          Number(s.level || 0) === 1 &&
          hNorm.length > 0 &&
          (pageTitleNorm === hNorm || pageTitleNorm.startsWith(hNorm));
        out.push({ heading: isLeadHeading ? '' : heading, paras });
      }
      return out;
    }

    function splitReadableParagraphs(text, limit) {
      const clean = String(text || '').trim();
      if (!clean) return { paragraphs: [], truncated: false, totalChars: 0 };
      const cleanedLines = cleanSectionText(clean);
      const relevantText = (cleanedLines.length > 0 ? cleanedLines : clean.split(/\\n+/).map((p) => p.trim()).filter(Boolean)).join('\\n');
      const slice = limit && relevantText.length > limit ? relevantText.slice(0, limit) : relevantText;
      const truncated = Boolean(limit && relevantText.length > limit);
      const rawParas = slice.split(/\\n+/).map((p) => p.trim()).filter(Boolean);
      const paragraphs = [];
      for (const para of rawParas) {
        if (para.length <= 420) {
          paragraphs.push(para);
        } else {
          const sentences = para.match(/[^.!?]+[.!?]+(?:\\s+|$)|[^.!?]+$/g) || [para];
          let buf = '';
          for (const s of sentences) {
            if (buf && (buf.length + s.length) > 360) {
              paragraphs.push(buf.trim());
              buf = s;
            } else {
              buf += s;
            }
          }
          if (buf.trim()) paragraphs.push(buf.trim());
        }
      }
      return { paragraphs, truncated, totalChars: clean.length };
    }

    function buildItemRow(it) {
      const row = el('div', 'prow');
      const main = el('div', 'prow-main');
      const titleNode = el('div', 'row-title');
      if (it.url) titleNode.appendChild(makeSafeLink(it.url, it.title || it.url));
      else titleNode.textContent = it.title || 'Untitled item';
      main.appendChild(titleNode);
      if (it.summary) main.appendChild(el('div', 'row-desc', it.summary));
      row.appendChild(main);
      if (it.price !== undefined && it.price !== null && String(it.price) !== '') {
        row.appendChild(el('div', 'row-aside', String(it.currency ? it.currency + ' ' : '') + String(it.price)));
      }
      return row;
    }

    function renderInspectTab(tabName) {
      activeInspectTab = tabName;
      document.querySelectorAll('[data-itab]').forEach((b) => {
        const on = b.dataset.itab === tabName;
        b.classList.toggle('active', on);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
      });

      const body = byId('inspectTabBody');
      body.textContent = '';
      if (!lastInspectData || !lastInspectData.pageState) {
        body.appendChild(makeEmptyTile('Nothing was extracted from this response'));
        return;
      }
      const ps = lastInspectData.pageState;
      const ab = lastInspectData.actionBot;
      const m = ps.metrics || {};

      if (tabName === 'overview') {
        const items = Array.isArray(ps.items) ? ps.items : [];
        const headings = Array.isArray(ps.headings) ? ps.headings : [];

        const normStr = (v) => String(v || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
        const isSingleSelfStub =
          items.length === 1 &&
          !items[0].summary &&
          (items[0].price === undefined || items[0].price === null || items[0].price === '') &&
          (normStr(items[0].title) === normStr(ps.title) || normStr(ps.title).startsWith(normStr(items[0].title)));
        const meaningfulItems = isSingleSelfStub ? [] : items;

        /* Readable content on the left, page facts on the right */
        const split = el('div', 'editorial-split');
        const mainCol = el('div', 'editorial-main stack');

        const addItemsTray = (list) => {
          const t = makeTray('Items', fmtNum(meaningfulItems.length));
          list.forEach((it) => t.panel.appendChild(buildItemRow(it)));
          mainCol.appendChild(t.tray);
        };

        if (meaningfulItems.length >= 3) addItemsTray(meaningfulItems.slice(0, 20));

        const editorialSecs = extractEditorialSections(ps);
        if (editorialSecs.length > 0 || ps.mainText) {
          const outTok = Number(m.pageStateEstimatedTokens || 0);
          const t = makeTray(editorialSecs.length > 0 ? 'Sections' : 'Text', editorialSecs.length > 0 ? fmtNum(editorialSecs.length) : (outTok > 0 ? (fmtNum(outTok) + ' tokens') : ''));
          const proseBox = el('div', 'editorial-prose');
          if (editorialSecs.length > 0) {
            /* An outline, one line per section. Text opens on demand. */
            const renderOutline = (showAll) => {
              proseBox.textContent = '';
              const shown = showAll ? editorialSecs : editorialSecs.slice(0, 6);
              shown.forEach((s, idx) => {
                const paras = Array.isArray(s.paras) ? s.paras : [];
                const item = el('div', 'outline-item');
                const head = el('button', 'outline-head');
                head.type = 'button';
                head.setAttribute('aria-expanded', 'false');
                head.appendChild(makeSvgIcon('caret', 12));
                head.appendChild(el('span', 'outline-title', s.heading || ('Section ' + (idx + 1))));
                head.appendChild(el('span', 'outline-snip', paras[0] || ''));
                let bodyNode = null;
                head.onclick = () => {
                  const open = !item.classList.contains('is-open');
                  item.classList.toggle('is-open', open);
                  head.setAttribute('aria-expanded', String(open));
                  if (open && !bodyNode) {
                    bodyNode = el('div', 'outline-body');
                    paras.slice(0, 12).forEach((p) => bodyNode.appendChild(el('p', '', p)));
                    item.appendChild(bodyNode);
                  }
                  if (bodyNode) bodyNode.hidden = !open;
                };
                item.appendChild(head);
                proseBox.appendChild(item);
              });
              if (editorialSecs.length > 6) {
                const foot = el('div', 'prose-foot');
                const btn = el('button', 'link-btn', showAll ? 'Show fewer' : ('Show all ' + plural(editorialSecs.length, 'section')));
                btn.type = 'button';
                btn.onclick = () => renderOutline(!showAll);
                foot.appendChild(btn);
                proseBox.appendChild(foot);
              }
            };
            renderOutline(false);
          } else {
            const plain = el('div', 'prose-plain');
            const renderProse = (expanded) => {
              plain.textContent = '';
              const res = splitReadableParagraphs(ps.mainText, expanded ? 0 : 520);
              res.paragraphs.forEach((p, idx) => {
                const isLastTrunc = res.truncated && idx === res.paragraphs.length - 1;
                plain.appendChild(el('p', '', isLastTrunc ? (p + '...') : p));
              });
              if (res.truncated || expanded) {
                const foot = el('div', 'prose-foot');
                const btn = el('button', 'link-btn', expanded ? 'Show less' : 'Show full text');
                btn.type = 'button';
                btn.onclick = () => renderProse(!expanded);
                foot.appendChild(btn);
                plain.appendChild(foot);
              }
            };
            renderProse(false);
            proseBox.appendChild(plain);
          }
          t.panel.appendChild(proseBox);
          mainCol.appendChild(t.tray);
        }

        if (meaningfulItems.length > 0 && meaningfulItems.length < 3) addItemsTray(meaningfulItems);

        if (!ps.mainText && meaningfulItems.length === 0) {
          mainCol.appendChild(makeEmptyTile('No readable text or items on this page'));
        }

        /* Right rail: page facts, then the same call from a terminal */
        const rail = el('aside', 'editorial-rail');
        const code = Number(ps.status || 0);
        const bInfo = humanizeBoundary(ps.accessBoundary);
        if (code > 0) rail.appendChild(makeFact('Status', makeState(code >= 200 && code < 400 ? 'ok' : 'err', String(code))));
        if (bInfo.kind === 'warn' || bInfo.kind === 'err') rail.appendChild(makeFact('Access', makeState(bInfo.kind, bInfo.label)));
        if (ps.pageType && ps.pageType !== 'generic') rail.appendChild(makeFact('Type', humanize(ps.pageType)));
        if (ab && ab.platform) rail.appendChild(makeFact('Platform', humanize(ab.platform)));
        const cli = lastInspectData.cliCommands || {};
        const fallbackUrl = sanitizePublicShareUrl(lastInspectData.finalUrl || lastInspectData.url || '');
        const readCmd = cli.read || ('npx -y webrail read ' + shellQuoteSafe(fallbackUrl));
        const mcpCmd = cli.playwrightMcp || 'claude mcp add webrail -- npx -y webrail playwright-mcp';
        const railCmds = [['CLI', readCmd, readCmd], ['MCP', mcpCmd, mcpCmd]];
        const tracePersisted = lastInspectData.persisted !== false && lastInspectData.tracePersisted !== false;
        if (lastInspectData.traceId && tracePersisted) {
          const replayCmd = lastInspectData.replayCommand || ('webrail replay ' + lastInspectData.traceId);
          railCmds.push(['Trace', String(lastInspectData.traceId), replayCmd]);
        }
        railCmds.forEach(([label, displayVal, copyCmd]) => {
          const codeNode = el('code', '', displayVal);
          codeNode.title = copyCmd;
          rail.appendChild(makeFact(label, codeNode, copyCmd));
        });

        split.appendChild(mainCol);
        split.appendChild(rail);
        body.appendChild(split);
        return;
      }

      if (tabName === 'forms') {
        const forms = Array.isArray(ps.forms) ? ps.forms : [];
        const tables = Array.isArray(ps.tables) ? ps.tables : [];
        if (forms.length === 0 && tables.length === 0) {
          body.appendChild(makeEmptyTile('No forms or tables on this page'));
          return;
        }
        const stack = el('div', 'stack');
        forms.forEach((f) => {
          const metaParts = [humanize(f.purpose || 'form')];
          if (f.hasCsrfToken) metaParts.push('CSRF token redacted');
          const t = makeTray(makeEndpoint(f.method || 'GET', f.action || '(current URL)'), metaParts.join(' · '), true);
          const inputs = Array.isArray(f.inputs) ? f.inputs : [];
          if (inputs.length > 0) {
            t.panel.appendChild(makeTable(['Name', 'Type', 'Label', 'Required'], inputs.map((inp) => {
              const inputType = String(inp.type || 'text');
              return [
                el('td', 'mono', inp.name || '(unnamed)'),
                el('td', 'mono', inp.hidden && inputType.toLowerCase() !== 'hidden' ? (inputType + ' (hidden)') : inputType),
                el('td', '', inp.label || inp.placeholder || ''),
                el('td', 'is-muted', inp.required ? 'Yes' : 'No'),
              ];
            })));
          } else {
            t.panel.appendChild(el('div', 'empty-line', 'No fields'));
          }
          stack.appendChild(t.tray);
        });
        tables.forEach((tbl, idx) => {
          const rows = Array.isArray(tbl.rows) ? tbl.rows : [];
          const t = makeTray(tbl.caption ? String(tbl.caption) : ('Table ' + (idx + 1)), rows.length > 15 ? ('15 of ' + plural(rows.length, 'row')) : plural(rows.length, 'row'));
          t.panel.appendChild(makeTable(
            Array.isArray(tbl.headers) ? tbl.headers : [],
            rows.slice(0, 15).map((row) => (Array.isArray(row) ? row : []).map((cell) => el('td', '', cell))),
          ));
          stack.appendChild(t.tray);
        });
        body.appendChild(stack);
        return;
      }

      if (tabName === 'images') {
        const imgs = Array.isArray(ps.images) ? ps.images : [];
        if (imgs.length === 0) {
          body.appendChild(makeEmptyTile('No images referenced on this page'));
          return;
        }
        const t = makeTray('Image references', '0 KB fetched');
        t.panel.appendChild(makeTable(['Alt text', 'Role', 'URL'], imgs.map((img) => {
          const urlTd = el('td', 'mono');
          urlTd.appendChild(makeSafeLink(img.imageUrl, img.imageUrl));
          return [
            el('td', img.alt ? 'is-strong' : 'is-muted', img.alt || 'No alt text'),
            el('td', 'is-muted nowrap', humanize(img.role || 'content')),
            urlTd,
          ];
        })));
        body.appendChild(t.tray);
        return;
      }

      if (tabName === 'actionbot') {
        if (!ab) {
          body.appendChild(makeEmptyTile('Discovery is off'));
          return;
        }
        const cands = Array.isArray(ab.candidates) ? ab.candidates : [];
        const eps = Array.isArray(ab.jsEndpoints) ? ab.jsEndpoints : [];
        const stack = el('div', 'stack');

        const meta = el('span', 'tray-meta');
        meta.appendChild(makeState(ab.robotsAllowed ? 'ok' : 'warn', ab.robotsAllowed ? 'robots.txt allowed' : 'robots.txt disallowed'));
        const t = makeTray('Callable actions', meta);
        if (cands.length === 0) {
          t.panel.appendChild(el('div', 'empty-line', ab.error ? publicText(ab.error) : 'None found on this page'));
        }
        cands.forEach((c) => {
          const bp = c.blueprint || {};
          const row = el('div', 'prow cand');
          const top = el('div', 'cand-top');
          top.appendChild(el('span', 'cand-id', bp.id || (bp.domain + '/' + bp.intent)));
          top.appendChild(el('span', 'row-sub', humanizeSource(c.source || 'static') + ' · ' + Math.round(Number(c.confidence || 0) * 100) + '%'));
          row.appendChild(top);
          if (bp.description) row.appendChild(el('div', 'row-sub', bp.description));
          if (bp.tier1_http && bp.tier1_http.urlTemplate) {
            row.appendChild(makeEndpoint(bp.tier1_http.method || 'GET', bp.tier1_http.urlTemplate));
          }
          const toggleBtn = el('button', 'link-btn');
          toggleBtn.type = 'button';
          toggleBtn.setAttribute('aria-expanded', 'false');
          toggleBtn.appendChild(makeSvgIcon('caret', 12));
          toggleBtn.appendChild(el('span', '', 'Definition'));
          const jsonBox = el('div', 'cand-json');
          jsonBox.hidden = true;
          let built = false;
          toggleBtn.onclick = () => {
            const open = jsonBox.hidden;
            if (open && !built) {
              built = true;
              jsonBox.appendChild(makeJsonBody(bp, 3));
            }
            jsonBox.hidden = !open;
            toggleBtn.classList.toggle('is-open', open);
            toggleBtn.setAttribute('aria-expanded', String(open));
          };
          row.appendChild(toggleBtn);
          row.appendChild(jsonBox);
          t.panel.appendChild(row);
        });
        stack.appendChild(t.tray);

        if (eps.length > 0) {
          const te = makeTray('Endpoints', eps.length > 25 ? ('25 of ' + fmtNum(eps.length)) : fmtNum(eps.length));
          te.panel.appendChild(makeTable(['Method', 'Endpoint', 'Source'], eps.slice(0, 25).map((ep) => [
            el('td', 'mono is-muted', String(ep.method || 'GET').toUpperCase()),
            el('td', 'mono', ep.urlTemplate || ep.rawMatch || ''),
            el('td', 'is-muted nowrap', ep.informationalOnly ? 'Lead only' : humanizeSource(ep.source || 'js_bundle')),
          ])));
          stack.appendChild(te.tray);
        }
        body.appendChild(stack);
        return;
      }

      if (tabName === 'raw') {
        body.appendChild(makeJsonTray('Raw JSON', lastInspectData.pageState, 2));
      }
    }

    document.querySelectorAll('[data-itab]').forEach((btn) => {
      btn.addEventListener('click', () => renderInspectTab(btn.dataset.itab));
    });

    byId('showJsonBtn').addEventListener('click', () => {
      renderInspectTab('raw');
      byId('inspectTabsWrap').scrollIntoView({ block: 'start', behavior: 'smooth' });
    });

    function setResultHead(data) {
      const head = byId('resultHead');
      const ps = data && data.pageState;
      if (!ps) {
        head.hidden = true;
        return;
      }
      const target = ps.finalUrl || ps.url || data.finalUrl || data.url || '';
      let host = '';
      let pathText = '';
      try {
        const u = new URL(target);
        host = u.hostname.replace(/^www\\./i, '');
        pathText = u.pathname === '/' ? '' : u.pathname;
      } catch {}
      head.hidden = false;
      byId('resultTile').textContent = tileLetter(host);
      byId('resultTitle').textContent = ps.title || host || 'Untitled page';
      const sub = byId('resultSub');
      sub.textContent = '';
      sub.appendChild(makeSafeLink(target, (host + pathText) || target));
    }

    function renderInspectResponse(data, inspectSeq) {
      lastInspectData = Object.assign({}, data || {}, { mode: (data && data.mode) || 'direct' });
      lastInspectRace = null;
      committedInspectSeq = typeof inspectSeq === 'number' ? inspectSeq : activeInspectSeq;
      const metrics = byId('inspectMetrics');
      const tabsWrap = byId('inspectTabsWrap');
      const recCard = byId('inspectRecoveryCard');
      const escBtn = byId('escalateBrowserBtn');
      const browserCard = byId('browserEscalationCard');
      browserCard.hidden = true;
      browserCard.textContent = '';

      const recActions = byId('recoveryActions');
      if (data.recovery) {
        recCard.hidden = false;
        recCard.classList.toggle('is-blocked', !data.recovery.canEscalateBrowser);
        const rTitle = publicText(data.recovery.title || 'Inspection notice').trim();
        const rMsg = publicText(data.recovery.message || '').trim();
        byId('recoveryTitle').textContent = rTitle;
        byId('recoveryKind').textContent = String(data.recovery.kind || 'notice').toLowerCase();
        const msgEl = byId('recoveryMsg');
        if (!rMsg || rMsg.toLowerCase() === rTitle.toLowerCase()) {
          msgEl.hidden = true;
          msgEl.textContent = '';
        } else {
          msgEl.hidden = false;
          msgEl.textContent = rMsg;
        }
        const hintEl = byId('recoveryHint');
        const canEsc = Boolean(data.recovery.canEscalateBrowser);
        hintEl.textContent = canEsc ? '' : publicText(data.recovery.hint || '');
        hintEl.hidden = !hintEl.textContent;
        escBtn.hidden = !canEsc;
        escBtn.disabled = !canEsc;
        if (canEsc) {
          escBtn.dataset.inspectSeq = String(committedInspectSeq);
        } else {
          delete escBtn.dataset.inspectSeq;
        }
        escBtn.textContent = 'Open in local browser';
        if (recActions) recActions.hidden = !canEsc;
      } else {
        recCard.hidden = true;
        escBtn.hidden = true;
        escBtn.disabled = true;
        delete escBtn.dataset.inspectSeq;
        if (recActions) recActions.hidden = true;
      }

      setResultHead(data);

      if (!data.pageState) {
        resetVersus();
        tabsWrap.hidden = true;
        return;
      }

      metrics.classList.remove('is-idle');
      tabsWrap.hidden = false;

      const ps = data.pageState;
      const m = ps.metrics || {};
      const ab = data.actionBot;
      const isPublicOk = ps.accessBoundary === 'public_ok';

      byId('mLatencyVal').textContent = fmtMs(data.httpLatencyMs || 0);
      byId('mLatencySub').textContent = 'direct HTTP, measured';

      const compLabel = byId('mCompLabel');
      const ratio = Number(m.compressionRatio || 0);
      const rawTok = Number(m.rawHtmlEstimatedTokens || 0);
      const outTok = Number(m.pageStateEstimatedTokens || 0);
      if (ps.accessBoundary === 'robots_disallowed') {
        compLabel.textContent = 'Access policy';
        byId('mCompVal').textContent = 'Respected';
        byId('mCompSub').textContent = 'robots.txt · nothing read';
      } else if (!isPublicOk && ps.accessBoundary !== 'spa_shell') {
        compLabel.textContent = 'Access policy';
        byId('mCompVal').textContent = 'Stopped';
        byId('mCompSub').textContent = humanizeBoundary(ps.accessBoundary).label;
      } else if (ratio >= 1.05) {
        compLabel.textContent = 'Compression';
        byId('mCompVal').textContent = fmtRatio(ratio) + ' smaller';
        byId('mCompSub').textContent = fmtNum(rawTok) + ' → ' + fmtNum(outTok) + ' tokens';
      } else if (rawTok > 0 && ratio > 0) {
        compLabel.textContent = 'Compression';
        byId('mCompVal').textContent = 'Compact JSON';
        byId('mCompSub').textContent = fmtNum(rawTok) + ' → ' + fmtNum(outTok) + ' tokens';
      } else {
        compLabel.textContent = 'Compression';
        byId('mCompVal').textContent = isPublicOk ? 'Structured' : 'Bounded';
        byId('mCompSub').textContent = fmtNum(outTok) + ' tokens';
      }

      byId('mRamVal').textContent = fmtNum(data.browserRamMb || 0) + ' MB';
      byId('mRamSub').textContent = 'no browser';

      const candCount = ab && Array.isArray(ab.candidates) ? ab.candidates.length : 0;
      renderVersus(data);

      const formsCount = (ps.forms?.length || 0) + (ps.tables?.length || 0);
      const imagesCount = ps.images?.length || 0;
      const botCount = candCount + (ab?.endpointsDiscovered || 0);
      byId('cntForms').textContent = fmtNum(formsCount);
      byId('cntImages').textContent = fmtNum(imagesCount);
      byId('cntBot').textContent = fmtNum(botCount);

      renderInspectTab(activeInspectTab);
    }

    async function runInspect(targetUrl) {
      if (inspectBusy) return;
      const input = byId('inspectUrlInput');
      const raw = String(targetUrl !== undefined ? targetUrl : input.value).trim();
      if (!raw) return;
      input.value = raw;
      const inspectSeq = ++activeInspectSeq;

      document.querySelectorAll('[data-preset-url]').forEach((p) => {
        p.classList.toggle('active', p.dataset.presetUrl === raw);
      });

      const btn = byId('inspectBtn');
      const escBtn = byId('escalateBrowserBtn');
      const recActions = byId('recoveryActions');
      inspectBusy = true;
      btn.disabled = true;
      btn.textContent = 'Inspecting...';
      if (escBtn) {
        escBtn.disabled = true;
        escBtn.hidden = true;
        delete escBtn.dataset.inspectSeq;
      }
      if (recActions) recActions.hidden = true;
      stopVsRaceTimer();
      byId('raceBrowserBtn').disabled = true;
      showInspectProgress(true);

      try {
        const includeActionBot = byId('inspectActionBotToggle').checked;
        const res = await fetch('/api/inspect', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url: raw, includeActionBot }),
        });
        const data = await res.json();
        if (inspectSeq !== activeInspectSeq) return;
        if (!res.ok && !data.recovery) {
          renderInspectResponse({
            ok: false,
            url: raw,
            recovery: {
              kind: data.errorCode || 'http_error',
              title: 'Inspection blocked or rejected',
              message: data.error || ('HTTP ' + res.status),
              hint: 'Enter a valid public https:// URL.',
              canEscalateBrowser: false,
            },
          }, inspectSeq);
        } else {
          renderInspectResponse(data, inspectSeq);
          if (data && data.savings) loadPerception();
        }
      } catch (err) {
        if (inspectSeq !== activeInspectSeq) return;
        renderInspectResponse({
          ok: false,
          url: raw,
          recovery: {
            kind: 'network_error',
            title: 'Local Studio request failed',
            message: String(err && err.message ? err.message : 'Network error'),
            hint: 'Check that webrail studio is still running, then try again.',
            canEscalateBrowser: false,
          },
        }, inspectSeq);
      } finally {
        inspectBusy = false;
        btn.disabled = false;
        btn.textContent = 'Inspect';
        showInspectProgress(false);
      }
    }

    byId('inspectForm').addEventListener('submit', (e) => {
      e.preventDefault();
      runInspect();
    });

    document.querySelectorAll('[data-preset-url]').forEach((pill) => {
      pill.addEventListener('click', () => runInspect(pill.dataset.presetUrl));
    });

    document.addEventListener('keydown', (e) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target;
      const tag = t && t.tagName ? String(t.tagName).toLowerCase() : '';
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || (t && t.isContentEditable)) return;
      if (activeStudioMode !== 'inspector') return;
      e.preventDefault();
      const input = byId('inspectUrlInput');
      input.focus();
      input.select();
    });

    function fillEscalationCard(title, meta, text, snippet) {
      const card = byId('browserEscalationCard');
      card.hidden = false;
      card.textContent = '';
      const t = makeTray(title, meta);
      while (t.tray.firstChild) card.appendChild(t.tray.firstChild);
      const panel = card.querySelector('.panel');
      if (text) panel.appendChild(el('div', 'empty-line', text));
      if (snippet) panel.appendChild(el('pre', 'code-body is-wrap', snippet));
    }

    byId('escalateBrowserBtn').addEventListener('click', async () => {
      const btn = byId('escalateBrowserBtn');
      if (inspectBusy || btn.disabled) return;
      const escSeq = Number(btn.dataset.inspectSeq || committedInspectSeq || 0);
      if (!escSeq || escSeq !== committedInspectSeq || escSeq !== activeInspectSeq) return;
      const url = (lastInspectData && (lastInspectData.finalUrl || lastInspectData.url)) || byId('inspectUrlInput').value.trim();
      if (!url) return;
      btn.disabled = true;
      btn.textContent = 'Opening...';
      try {
        const res = await fetch('/api/inspect-browser', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url, showBrowser: watchInBrowser }),
        });
        const data = await res.json();
        if (escSeq !== activeInspectSeq || escSeq !== committedInspectSeq) return;
        if (!res.ok || !data.ok) {
          fillEscalationCard('Local browser', 'Failed', publicText(data.error || ('HTTP ' + res.status)), '');
          return;
        }
        const ax = data.axSnapshot || {};
        fillEscalationCard(
          'Local browser',
          fmtNum(data.latencyMs) + ' ms · ' + plural(ax.nodesCount || ax.nodeCount || 0, 'element') + ' · closed',
          '',
          ax.visibleTextSnippet || '',
        );
        if (data.pageState) {
          const prevUrl = lastInspectData && (lastInspectData.finalUrl || lastInspectData.url);
          const nextUrl = data.finalUrl || prevUrl || url;
          const nextInspect = Object.assign({}, lastInspectData || {}, {
            mode: data.mode || 'accelerated_browser_fallback',
            finalUrl: nextUrl,
            pageState: data.pageState,
            httpLatencyMs: data.latencyMs,
            recovery: null,
            ...(data.agentGrade ? { agentGrade: data.agentGrade } : {}),
            ...(typeof data.shareEligible === 'boolean' ? { shareEligible: data.shareEligible } : {}),
            ...(data.shareUrl ? { shareUrl: data.shareUrl } : {}),
            ...(data.shareCliCommand ? { shareCliCommand: data.shareCliCommand } : {}),
            ...(data.cliCommands ? { cliCommands: data.cliCommands } : {}),
          });
          if (!data.shareUrl && nextUrl !== prevUrl) delete nextInspect.shareUrl;
          if (!data.shareCliCommand && nextUrl !== prevUrl) delete nextInspect.shareCliCommand;
          lastInspectData = nextInspect;
          setResultHead(lastInspectData);
          byId('mCompLabel').textContent = 'Compression';
          byId('mLatencyVal').textContent = fmtMs(data.latencyMs);
          byId('mRamVal').textContent = 'Local';
          byId('mRamSub').textContent = 'session closed';
          byId('inspectMetrics').classList.remove('is-idle');
          renderVersus(lastInspectData);
          byId('mLatencySub').textContent = 'local browser';
          byId('raceBrowserBtn').disabled = true;
          byId('inspectTabsWrap').hidden = false;
          renderInspectTab(activeInspectTab);
        }
      } catch (err) {
        if (escSeq !== activeInspectSeq || escSeq !== committedInspectSeq) return;
        fillEscalationCard('Local browser', 'Failed', String(err && err.message ? err.message : 'Unknown error'), '');
      } finally {
        if (escSeq === activeInspectSeq && escSeq === committedInspectSeq) {
          btn.disabled = false;
          btn.textContent = 'Open in local browser';
        }
      }
    });

    /* ---------- Side by side: the raw page against the structured result ---------- */
    let vsRaceTimer = null;

    function stopVsRaceTimer() {
      if (vsRaceTimer) {
        clearInterval(vsRaceTimer);
        vsRaceTimer = null;
      }
    }

    function resetVersus() {
      stopVsRaceTimer();
      lastInspectRace = null;
      byId('inspectMetrics').classList.add('is-idle');
      setBig('vsRawTokens', 'Raw page', 'empty');
      byId('vsRawUnit').textContent = 'What a browser agent has to read';
      setBig('vsOutTokens', 'Structured result', 'empty');
      byId('mCompVal').textContent = '';
      byId('mCompSub').textContent = 'What webrail returns instead';
      const code = byId('vsRawCode');
      code.textContent = '';
      code.appendChild(el('div', 'vs-placeholder', 'Inspect a URL to see the markup it serves'));
      const clean = byId('vsCleanData');
      clean.textContent = '';
      clean.appendChild(el('div', 'vs-placeholder', 'and the structured data webrail returns for it'));
      byId('vsActions').hidden = true;
      byId('vsRawFoot').hidden = true;
      byId('vsVerdict').hidden = true;
      byId('vsRaceBars').hidden = true;
      byId('inspectSaveBar').hidden = true;
      byId('inspectPromoteCard').hidden = true;
      const raceBtn = byId('raceBrowserBtn');
      raceBtn.disabled = true;
      raceBtn.textContent = 'Race real browser';
    }

    function renderVersus(data) {
      stopVsRaceTimer();
      const ps = data.pageState;
      const m = ps.metrics || {};
      const sv = data.savings || null;
      const preview = data.rawPreview || null;
      const rawTok = Number(m.rawHtmlEstimatedTokens || 0);
      const outTok = Number(m.pageStateEstimatedTokens || 0);
      const rawBytes = Number(m.rawHtmlBytes || (preview && preview.bytes) || 0);

      /* Left: the page exactly as served */
      if (rawTok > 0) {
        setBig('vsRawTokens', fmtNum(rawTok), '', 'tokens');
        byId('vsRawUnit').textContent = fmtBytes(rawBytes) + ' of raw HTML for an agent to read';
      } else {
        setBig('vsRawTokens', 'Nothing read', 'empty');
        byId('vsRawUnit').textContent = '';
      }
      byId('vsOldTime').textContent = sv ? ('~' + fmtSecs(sv.browserMs)) : 'n/a';
      byId('vsOldTimeSub').textContent = sv ? 'browser + LLM step, est.' : 'not estimated';
      const ram = browserRamEstimate;
      byId('vsOldRam').textContent = ram && ram.ramMb ? ('~' + fmtNum(ram.ramMb) + ' MB') : 'n/a';
      byId('vsOldRamSub').textContent = ram && ram.ramMb ? (ram.measured ? 'last measured here' : 'typical Chromium, est.') : '';
      byId('vsOldCost').textContent = sv ? ('~' + fmtUsdFine(sv.browserUsd)) : 'n/a';
      byId('vsOldCostSub').textContent = sv ? costBasisText() : '';

      const code = byId('vsRawCode');
      const rawFoot = byId('vsRawFoot');
      code.textContent = '';
      if (preview && preview.excerpt) {
        code.textContent = preview.excerpt;
        rawFoot.hidden = false;
        rawFoot.textContent = preview.truncated
          ? ('First ' + fmtBytes(preview.excerpt.length) + ' shown. ' + fmtNum(Math.max(0, preview.chars - preview.excerpt.length)) + ' more characters follow.')
          : 'Whole response shown';
      } else {
        code.appendChild(el('div', 'vs-placeholder', 'Markup preview is not available for this response'));
        rawFoot.hidden = false;
        rawFoot.textContent = rawBytes > 0 ? (fmtBytes(rawBytes) + ' served') : 'Nothing served';
      }
      code.scrollTop = 0;

      /* Right: what webrail hands back */
      setBig('vsOutTokens', fmtNum(outTok), '', 'tokens');
      byId('vsNewCost').textContent = fmtUsd(sv ? sv.webrailUsd : 0);
      const clean = byId('vsCleanData');
      clean.textContent = '';
      clean.appendChild(makeJsonBody(ps, 1));
      clean.scrollTop = 0;

      const ab = data.actionBot;
      const cands = ab && Array.isArray(ab.candidates) ? ab.candidates : [];
      const foot = byId('vsActions');
      foot.textContent = '';
      foot.hidden = false;
      if (cands.length > 0) {
        foot.appendChild(el('span', '', plural(cands.length, 'action') + ' found'));
        cands.slice(0, 3).forEach((c) => {
          const bp = (c && c.blueprint) || {};
          foot.appendChild(el('span', 'tag', String(bp.intent || bp.id || 'action')));
        });
        if (cands.length > 3) foot.appendChild(el('span', '', '+' + fmtNum(cands.length - 3)));
      } else {
        foot.appendChild(el('span', '', ab ? 'No callable actions found' : 'Action discovery is off'));
      }

      /* Verdict strip */
      const verdict = byId('vsVerdict');
      verdict.hidden = !(sv && rawTok > 0 && outTok > 0);
      byId('vsRaceBars').hidden = true;
      if (!verdict.hidden) {
        const compRatio = Number(m.compressionRatio || 0);
        const effRatio = compRatio >= 1.05 ? compRatio : (rawTok / Math.max(outTok, 1));
        const fewer = effRatio >= 1.05;
        setStatValue('vsTokX', fewer ? (fmtRatio(effRatio) + ' fewer') : 'Same size', fewer ? 'accent' : 'muted');
        byId('vsTokSub').textContent = fmtNum(rawTok) + ' vs ' + fmtNum(outTok) + ' tokens';
        setStatValue('vsTimeX', fmtMs(data.httpLatencyMs || 0), '');
        byId('vsTimeSub').textContent = 'webrail · click Race for browser';
        byId('vsSaved').textContent = fmtUsdFine(sv.savedUsd);
        byId('vsSavedSub').textContent = 'Browser ~' + fmtUsdFine(sv.browserUsd) + ' vs webrail ' + fmtUsd(sv.webrailUsd);
      }

      const raceBtn = byId('raceBrowserBtn');
      raceBtn.disabled = !(data.url || data.finalUrl);
      raceBtn.textContent = 'Race real browser';

      if (typeof data.projectCiActive === 'boolean') {
        projectCiActive = data.projectCiActive;
      }

      /* Project action bar: 1-click Pin to project, Add 0ms CI, and 0-network Trace Replay */
      const saveBar = byId('inspectSaveBar');
      const promoteCard = byId('inspectPromoteCard');
      const traceBtn = byId('inspectTraceBtn');
      const tracePersisted = data.persisted !== false && data.tracePersisted !== false;
      promoteCard.hidden = true;
      if (data.traceId && tracePersisted) {
        saveBar.hidden = false;
        traceBtn.hidden = false;
        traceBtn.disabled = false;
        traceBtn.textContent = 'Trace ' + String(data.traceId).slice(0, 14) + '... · Replay';
        traceBtn.dataset.traceId = String(data.traceId);
        const alreadyPinned = Boolean(data.promote && data.promote.alreadyPinned);
        byId('inspectSaveHint').textContent = alreadyPinned
          ? 'Pinned in webrail.lock'
          : '0-network replay ready';
        const pinBtn = byId('inspectPinBtn');
        pinBtn.disabled = false;
        pinBtn.textContent = alreadyPinned ? 'Update pin' : 'Pin to project';
        renderInspectorCiButton(projectCiActive);
        const shareBtn = byId('inspectShareCardBtn');
        if (shareBtn) {
          const shareUrlCandidate = (ps && (ps.finalUrl || ps.url)) || data.finalUrl || data.url || '';
          let shareHost = '';
          try { shareHost = new URL(shareUrlCandidate).hostname; } catch {}
          const isLoginWall = Boolean(ps && ps.accessBoundary === 'login_wall');
          const isPrivateTarget = data.shareEligible === false || isLocalOrPrivateReplayDomain(shareHost, shareUrlCandidate);
          if (isLoginWall) {
            shareBtn.disabled = true;
            shareBtn.title = 'Login-walled pages cannot be shared publicly';
          } else if (isPrivateTarget) {
            shareBtn.disabled = true;
            shareBtn.title = 'Local or internal pages cannot be shared publicly';
          } else {
            shareBtn.disabled = false;
            shareBtn.title = 'Preview and export a 2x Agent Cost Report Card PNG';
          }
        }
      } else {
        traceBtn.hidden = true;
        traceBtn.disabled = true;
        traceBtn.dataset.traceId = '';
        saveBar.hidden = true;
      }
    }

    function renderInspectorCiButton(ciActive) {
      const ciBtn = byId('inspectAddCiBtn');
      if (!ciBtn) return;
      ciBtn.textContent = '';
      if (ciActive) {
        ciBtn.className = 'btn btn-sm is-ci-active';
        ciBtn.appendChild(makeSvgIcon('check', 13));
        ciBtn.appendChild(el('span', '', '0ms CI active'));
        ciBtn.title = '.github/workflows/webrail-check.yml is active';
      } else {
        ciBtn.className = 'btn btn-sm';
        ciBtn.textContent = 'Add 0ms CI';
        ciBtn.title = 'Pin tool and generate .github/workflows/webrail-check.yml';
      }
      ciBtn.disabled = false;
    }

    let lastPromotedSdk = '';
    let activePromoteSeq = 0;

    async function promoteFromInspector(withCi) {
      if (!lastInspectData || !lastInspectData.traceId || lastInspectData.persisted === false || lastInspectData.tracePersisted === false) return;
      const promoteSeq = ++activePromoteSeq;
      const inspectSeq = committedInspectSeq;
      const targetTraceId = lastInspectData.traceId;
      const pinBtn = byId('inspectPinBtn');
      const ciBtn = byId('inspectAddCiBtn');
      const activeBtn = withCi ? ciBtn : pinBtn;
      pinBtn.disabled = true;
      ciBtn.disabled = true;
      activeBtn.textContent = withCi ? 'Adding CI...' : 'Pinning...';
      try {
        const res = await fetch('/api/promote', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            traceId: targetTraceId,
            saveFixture: true,
            withCi: Boolean(withCi),
          }),
        });
        const out = await readJsonSafe(res);
        if (promoteSeq !== activePromoteSeq || inspectSeq !== activeInspectSeq) return;
        if (!res.ok || !out.ok) {
          byId('inspectSaveHint').textContent = publicText(out.error || ('Promote failed (' + res.status + ')'));
          pinBtn.textContent = 'Pin to project';
          renderInspectorCiButton(projectCiActive);
          return;
        }
        if (out.ciWorkflowPath || (out.projectStatus && out.projectStatus.ciWorkflow && out.projectStatus.ciWorkflow.exists)) {
          projectCiActive = true;
        }
        pinBtn.textContent = 'Pinned';
        renderInspectorCiButton(projectCiActive);
        byId('inspectSaveHint').textContent = 'Pinned to webrail.lock + .webrail/generated.d.ts';
        const card = byId('inspectPromoteCard');
        card.hidden = false;
        byId('inspectPromoteSlug').textContent = String(out.slug || '');
        const filesRow = byId('inspectPromoteFiles');
        filesRow.textContent = '';
        const filesWrap = el('div', 'promote-files');
        const createdLabels = [
          'webrail.lock',
          '.webrail/generated.d.ts',
          '.webrail/tools/' + String(out.slug || '') + '.json',
        ];
        if (out.fixturePath) createdLabels.push('.webrail/fixtures/');
        if (out.ciWorkflowPath) createdLabels.push('.github/workflows/webrail-check.yml');
        createdLabels.forEach((f) => filesWrap.appendChild(makeState('ok', f)));
        filesRow.appendChild(filesWrap);
        lastPromotedSdk = String(out.sdkSnippet || '');
        byId('inspectPromoteSdk').textContent = lastPromotedSdk;
      } catch (err) {
        if (promoteSeq !== activePromoteSeq || inspectSeq !== activeInspectSeq) return;
        byId('inspectSaveHint').textContent = String(err && err.message ? err.message : 'Promote request failed');
        pinBtn.textContent = 'Pin to project';
        renderInspectorCiButton(projectCiActive);
      } finally {
        if (promoteSeq === activePromoteSeq && inspectSeq === activeInspectSeq) {
          pinBtn.disabled = false;
          ciBtn.disabled = false;
        }
      }
    }

    byId('inspectTraceBtn').addEventListener('click', () => {
      if (lastInspectData && (lastInspectData.persisted === false || lastInspectData.tracePersisted === false)) return;
      const tid = byId('inspectTraceBtn').dataset.traceId || (lastInspectData && lastInspectData.traceId);
      if (tid) openTraceReplay(tid);
    });
    byId('inspectPinBtn').addEventListener('click', () => promoteFromInspector(false));
    byId('inspectAddCiBtn').addEventListener('click', () => promoteFromInspector(true));
    byId('inspectCopySdkBtn').addEventListener('click', () => {
      if (!lastPromotedSdk) return;
      const btn = byId('inspectCopySdkBtn');
      copyText(lastPromotedSdk, null);
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = 'Copy SDK'; }, 1400);
    });
    byId('inspectPromoteCloseBtn').addEventListener('click', () => {
      byId('inspectPromoteCard').hidden = true;
    });

    function applyInspectRace(data) {
      lastInspectRace = data || null;
      const b = data.browser;
      const wrMs = Number(data.webrailMs || (lastInspectData && lastInspectData.httpLatencyMs) || 0);
      byId('vsOldTime').textContent = fmtMs(b.latencyMs);
      byId('vsOldTimeSub').textContent = b.loadTimedOut ? 'Chromium, timed out' : 'Chromium, measured';
      if (b.ramMb) {
        byId('vsOldRam').textContent = fmtNum(b.ramMb) + ' MB';
        byId('vsOldRamSub').textContent = 'Chromium, measured';
      }
      const faster = b.latencyMs > wrMs;
      setStatValue('vsTimeX', faster ? (fmtTimes(b.latencyMs, wrMs) + ' faster') : (fmtTimes(wrMs, b.latencyMs) + ' slower'), faster ? 'accent' : '');
      byId('vsTimeSub').textContent = fmtMs(b.latencyMs) + ' vs ' + fmtMs(wrMs) + ', both measured';
      byId('vsRaceBars').hidden = false;
      byId('vsBarOldVal').textContent = fmtMs(b.latencyMs);
      byId('vsBarNewVal').textContent = fmtMs(wrMs);
      const capBits = ['page load'];
      if (b.coldStartMs) capBits.push('+' + fmtMs(b.coldStartMs) + ' start-up excl.');
      else if (b.snapshotTokens) capBits.push(fmtNum(b.snapshotTokens) + ' snapshot tokens');
      const fullCapBits = ['page load only'];
      if (b.coldStartMs) fullCapBits.push('start-up +' + fmtMs(b.coldStartMs) + ' excluded');
      if (b.snapshotTokens) fullCapBits.push('page snapshot: ' + fmtNum(b.snapshotTokens) + ' tokens');
      byId('vsBarOldCap').textContent = capBits.join(' · ');
      byId('vsBarOldCap').title = fullCapBits.join(' · ');
      const max = Math.max(b.latencyMs, wrMs, 1);
      growBar('vsBarOld', Math.max(0.7, (b.latencyMs / max) * 100));
      growBar('vsBarNew', Math.max(0.7, (wrMs / max) * 100));
      if (data.savings) {
        const sv = data.savings;
        if (lastInspectData) lastInspectData.savings = sv;
        const bUsdText = fmtUsdFine(sv.browserUsd);
        const wUsdText = fmtUsd(sv.webrailUsd);
        const sUsdText = fmtUsdFine(sv.savedUsd);
        const perM = savingsModel && Number(savingsModel.usdPerMillionInputTokens);
        const measuredTok = Number(sv.browserTokens || b.agentInputTokens || b.snapshotTokens || 0);
        const tokCompact = measuredTok >= 1000
          ? ('~' + Math.round(measuredTok / 1000) + 'k')
          : (measuredTok > 0 ? fmtNum(measuredTok) : '');
        const tokKind = b.snapshotTokens ? 'snapshot' : 'measured';
        byId('vsOldCost').textContent = '~' + bUsdText;
        byId('vsOldCostSub').textContent = tokCompact
          ? (tokCompact + ' ' + tokKind + (perM ? (' · $' + perM + '/1M') : ''))
          : ('measured' + (perM ? (', $' + perM + ' / 1M') : ''));
        byId('vsOldCostSub').title = (b.snapshotTokens ? 'Measured browser page snapshot' : 'Measured browser DOM')
          + (measuredTok > 0 ? (': ' + fmtNum(measuredTok) + ' input tokens') : '')
          + (perM ? (', est. at $' + perM + ' / 1M tokens') : '');
        byId('vsSaved').textContent = sUsdText;
        byId('vsSavedSub').textContent = 'Browser ~' + bUsdText + ' vs webrail ' + wUsdText;
      }
      loadPerception();
    }

    byId('raceBrowserBtn').addEventListener('click', async () => {
      const btn = byId('raceBrowserBtn');
      if (inspectBusy || btn.disabled || !lastInspectData || !lastInspectData.pageState) return;
      const raceSeq = committedInspectSeq;
      if (!raceSeq || raceSeq !== activeInspectSeq) return;
      const url = lastInspectData.url || lastInspectData.finalUrl;
      if (!url) return;
      btn.disabled = true;
      btn.textContent = 'Racing...';
      const t0 = performance.now();
      const timeNode = byId('vsOldTime');
      byId('vsOldTimeSub').textContent = 'Chromium is loading the page';
      stopVsRaceTimer();
      const myTimer = setInterval(() => {
        timeNode.textContent = fmtNum(Math.round(performance.now() - t0)) + ' ms';
      }, 50);
      vsRaceTimer = myTimer;
      try {
        const res = await fetch('/api/inspect-race', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            url,
            ...(lastInspectData && lastInspectData.traceId ? { traceId: lastInspectData.traceId } : {}),
          }),
        });
        const data = await res.json();
        if (raceSeq !== activeInspectSeq || raceSeq !== committedInspectSeq) return;
        stopVsRaceTimer();
        if (!res.ok || !data.ok || !data.browser) {
          timeNode.textContent = 'Not timed';
          byId('vsOldTimeSub').textContent = publicText(data.error || 'Chromium could not load the page');
          return;
        }
        applyInspectRace(data);
      } catch (err) {
        if (raceSeq !== activeInspectSeq || raceSeq !== committedInspectSeq) return;
        stopVsRaceTimer();
        timeNode.textContent = 'Not timed';
        byId('vsOldTimeSub').textContent = 'Local Studio request failed';
      } finally {
        if (vsRaceTimer === myTimer) stopVsRaceTimer();
        else clearInterval(myTimer);
        if (raceSeq === activeInspectSeq && raceSeq === committedInspectSeq) {
          btn.disabled = false;
          btn.textContent = 'Race again';
        }
      }
    });

    /* ---------- Form AP-402 write sandbox ---------- */
    const GUARD_DEFAULTS = [
      { key: 'csrf', fallback: 'CSRF pre-flight' },
      { key: 'pci', fallback: 'Zero-PCI guard' },
      { key: 'idem', fallback: 'Idempotency lock' },
      { key: 'tokens', fallback: '0 LLM tokens' },
    ];

    function setGuardrailPills(states) {
      const box = byId('ap402Guardrails');
      if (!box) return;
      GUARD_DEFAULTS.forEach(({ key, fallback }) => {
        const pill = box.querySelector('[data-guard="' + key + '"]');
        if (!pill) return;
        const st = states[key] || { state: 'idle', label: fallback };
        pill.className = 'guard' + (st.state === 'pass' ? ' is-pass' : st.state === 'fail' ? ' is-fail' : st.state === 'warn' ? ' is-warn' : '');
        pill.textContent = '';
        const iconKind = st.state === 'pass' ? 'check' : st.state === 'fail' ? 'cross' : st.state === 'warn' ? 'warn' : 'idle';
        pill.appendChild(makeSvgIcon(iconKind));
        pill.appendChild(el('span', '', st.label || fallback));
      });
    }

    function setReceiptState(state, title, badgeText, badgeCrit, detail) {
      const panel = byId('ap402ResultBanner');
      panel.className = 'tray receipt' + (state ? (' is-' + state) : '');
      const icon = byId('ap402ReceiptIcon');
      icon.textContent = '';
      if (state === 'ok') icon.appendChild(makeSvgIcon('check', 16));
      else if (state === 'danger') icon.appendChild(makeSvgIcon('cross', 16));
      else if (state === 'warn') icon.appendChild(makeSvgIcon('warn', 16));
      byId('ap402ReceiptTitle').textContent = title;
      const badge = byId('ap402ReceiptIdBadge');
      badge.className = 'tag mono' + (badgeCrit ? ' is-crit' : '');
      badge.textContent = badgeText;
      byId('ap402ReceiptText').textContent = detail || '';
      byId('ap402ReceiptBody').hidden = !detail;
    }

    function updateAp402Bars() {
      const r1 = apLastRun1Ms;
      const r2 = apLastRun2Ms;
      const max = Math.max(r1 || 0, r2 || 0, 0.0001);
      byId('apRun1Bar').style.width = r1 !== null ? (Math.max(0.7, (r1 / max) * 100) + '%') : '0';
      byId('apRun2Bar').style.width = (r2 !== null && !apBlockedActive) ? (Math.max(0.7, (r2 / max) * 100) + '%') : '0';
      const meta = byId('ap402SpeedupBar');
      if (!apBlockedActive && r1 !== null && r2 !== null && r2 > 0 && r1 > r2) {
        meta.hidden = false;
        meta.textContent = fmtTimes(r1, r2) + ' faster · ' + fmtMs(r1) + ' → ' + fmtMs(r2);
      } else {
        meta.hidden = true;
      }
    }

    /* What a timed run did: the browser's own screenshot where there is one, then each step */
    function renderAp402RunBody(bodyId, measured) {
      const body = byId(bodyId);
      body.textContent = '';
      body.className = 'vs-body';
      if (!measured || !measured.ok) {
        body.hidden = true;
        return;
      }
      body.hidden = false;
      const shot = String(measured.screenshot || '');
      if (/^data:image\\/jpeg;base64,[A-Za-z0-9+\\/=]+$/.test(shot)) {
        body.className = 'vs-body has-shot';
        const img = document.createElement('img');
        img.className = 'vs-shot';
        img.alt = 'Chromium with the portal form filled in, just before submit';
        img.src = shot;
        body.appendChild(img);
      }
      body.appendChild(makeStepList(measured.steps));
    }

    function renderAp402Policy(policyObj, overrideKind, overrideText) {
      const box = byId('ap402PolicyState');
      if (!box) return;
      box.textContent = '';
      if (overrideText) {
        box.className = 'state' + (overrideKind === 'ok' ? ' is-ok' : overrideKind === 'err' ? ' is-err' : overrideKind === 'warn' ? ' is-warn' : '');
        box.appendChild(makeSvgIcon(overrideKind === 'ok' ? 'check' : overrideKind === 'err' ? 'cross' : overrideKind === 'warn' ? 'warn' : 'idle'));
        box.appendChild(el('span', '', overrideText));
        return;
      }
      if (!policyObj || !policyObj.exists) {
        box.className = 'state is-ok';
        box.appendChild(makeSvgIcon('check'));
        box.appendChild(el('span', '', 'Policy: default rules · Zero-PCI locked on'));
        return;
      }
      if (policyObj.error) {
        box.className = 'state is-err';
        box.appendChild(makeSvgIcon('cross'));
        box.appendChild(el('span', '', 'Policy error: ' + publicText(policyObj.error)));
        return;
      }
      const lim = policyObj.effectiveLimits || {};
      const polMode = String(policyObj.mode || 'enforce');
      const isAudit = polMode === 'audit';
      const parts = [isAudit ? 'Policy: Audit mode (logging only)' : ('Policy: webrail.policy.json (' + polMode + ')')];
      if (lim.requireWatchInBrowserAboveUsd !== undefined) {
        parts.push('review > ' + fmtUsd(lim.requireWatchInBrowserAboveUsd));
      }
      if (lim.maxWriteUsd !== undefined) {
        parts.push('max ' + fmtUsd(lim.maxWriteUsd));
      }
      box.className = 'state ' + (isAudit ? 'is-warn' : 'is-ok');
      box.appendChild(makeSvgIcon(isAudit ? 'warn' : 'check'));
      box.appendChild(el('span', '', parts.join(' · ')));
    }

    byId('ap402PolicyLinkBtn').addEventListener('click', () => setStudioMode('project'));

    function renderAp402Ledger(submissions) {
      const box = byId('ap402Ledger');
      const meta = byId('ap402LedgerMeta');
      box.textContent = '';
      const list = Array.isArray(submissions) ? submissions : [];
      if (meta) meta.textContent = list.length > 0 ? plural(list.length, 'write') : '';
      if (list.length === 0) {
        box.appendChild(el('div', 'empty-line', 'No writes yet'));
        return;
      }
      box.appendChild(makeTable(
        ['Receipt', 'Invoice', { label: 'Amount', cls: 't-right' }, { label: 'Run', cls: 't-right' }],
        list.map((s) => {
          const recTd = el('td', 'nowrap');
          recTd.appendChild(el('div', 'mono', s.receiptId));
          if (s.traceId && s.persisted !== false && s.tracePersisted !== false) {
            const trBtn = el('button', 'link-btn trace-link', 'Replay · ' + String(s.traceId).slice(0, 12));
            trBtn.type = 'button';
            trBtn.title = 'Replay trace ' + String(s.traceId) + ' with 0 network calls';
            trBtn.onclick = () => openTraceReplay(String(s.traceId));
            recTd.appendChild(trBtn);
          }
          const invTd = el('td', '');
          invTd.appendChild(el('div', 'mono', s.invoiceNumber));
          invTd.appendChild(el('div', 'cell-sub', s.vendor));
          const isRun1 = s.mode === 'compiled_run1';
          const timing = s.measured ? fmtMs(s.latencyMs) : 'not timed';
          return [
            recTd,
            invTd,
            el('td', 'num nowrap t-right is-strong', fmtUsd(s.amountUsd)),
            el('td', 'num nowrap t-right is-muted', (isRun1 ? 'Browser' : 'HTTP') + ' · ' + timing),
          ];
        }),
      ));
    }

    async function loadAp402State() {
      try {
        const res = await fetch('/api/demo-ap402');
        if (!res.ok) return;
        const data = await res.json();
        ap402PolicySummary = data.policy || null;
        renderAp402Policy(ap402PolicySummary);
        const subs = Array.isArray(data.submissions) ? data.submissions : [];
        if (subs.length > 0 && subs[0].idempotencyKey && !apLastCommittedKey) {
          apLastCommittedKey = String(subs[0].idempotencyKey);
        }
        renderAp402Ledger(subs);
      } catch {}
    }

    function showAp402PolicyRecovery(data, isMaxExceeded) {
      const row = byId('ap402PolicyRecoveryRow');
      const lowerBtn = byId('ap402LowerAmtBtn');
      if (!row || !lowerBtn) return;
      const lim = (data && data.policy && data.policy.effectiveLimits) || (ap402PolicySummary && ap402PolicySummary.effectiveLimits) || {};
      const threshold = Number(
        isMaxExceeded
          ? (lim.maxWriteUsd !== undefined ? lim.maxWriteUsd : 500)
          : (lim.requireWatchInBrowserAboveUsd !== undefined ? lim.requireWatchInBrowserAboveUsd : (lim.maxWriteUsd !== undefined ? lim.maxWriteUsd : 500)),
      );
      if (Number.isFinite(threshold) && threshold > 1) {
        let safeAmt = Math.min(480, Math.floor(threshold * 0.5));
        if (safeAmt < 10) safeAmt = Math.max(1, Math.floor(threshold - 1));
        if (safeAmt >= threshold) safeAmt = Math.max(1, Math.floor(threshold - 1));
        apSuggestedSafeAmount = safeAmt;
        lowerBtn.hidden = false;
        lowerBtn.textContent = 'Lower to ' + fmtUsd(safeAmt);
      } else {
        lowerBtn.hidden = true;
      }
      row.hidden = false;
    }

    let apBusy = false;

    async function submitAp402(runMode, opts) {
      if (apBusy) return;
      apBusy = true;
      const isRun1 = runMode === 'compile_run1';
      const reuseSameKey = Boolean(opts && opts.reuseSameKey);
      const restoreRow = byId('ap402RestoreRow');
      const policyRecRow = byId('ap402PolicyRecoveryRow');
      setReceiptState('', 'Checking...', 'Pending', false, '');
      restoreRow.hidden = true;
      if (policyRecRow) policyRecRow.hidden = true;
      const runBtn = byId(isRun1 ? 'ap402Run1Btn' : 'ap402Run2Btn');
      const runBtnLabel = isRun1 ? 'Run 1: Compile' : 'Run 2+: Replay';
      runBtn.disabled = true;

      const idemInput = byId('apIdemKey');
      if (reuseSameKey && apLastCommittedKey) {
        idemInput.value = apLastCommittedKey;
      }

      if (isRun1) {
        setBig('apRun1Ms', 'Running in Chromium', 'empty');
        byId('apRun1Sub').textContent = 'A real local browser is filling the form';
      }

      try {
        const payload = {
          action: 'submit',
          runMode,
          realBrowserRun1: isRun1,
          realHttpRun2: !isRun1,
          vendor: byId('apVendor').value,
          invoiceNumber: byId('apInvoice').value,
          amountUsd: Number(byId('apAmount').value || 0),
          costCenter: byId('apCostCenter').value,
          idempotencyKey: idemInput.value,
          notes: byId('apNotes').value,
          dryRun: byId('apDryRun').checked,
          autoSubmit: byId('apAutoSubmit').checked,
        };
        const res = await fetch('/api/demo-ap402', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          const isPci = data.errorCode === 'ZERO_PCI_BLOCKED';
          const isIdemConflict = data.errorCode === 'IDEMPOTENCY_KEY_CONFLICT';
          const isPolicy = res.status === 403 || String(data.errorCode || '').indexOf('POLICY_') === 0;
          const isRunExecFail =
            data.errorCode === 'AP402_BROWSER_RUN_FAILED' ||
            data.errorCode === 'AP402_HTTP_RUN_FAILED' ||
            Boolean(data.measured && data.measured.ok === false);
          const errDetail = publicText(
            data.error ||
              (data.measured && data.measured.error) ||
              (isRunExecFail
                ? (isRun1 ? 'Local Chromium did not complete Run 1.' : 'Direct HTTP round trip did not complete.')
                : 'Rejected by a write guard.'),
          );
          if (isRunExecFail) {
            apBlockedActive = false;
            updateAp402Bars();
            if (isRun1) {
              apLastRun1Sub = errDetail;
              restoreRun1Stat('Run failed');
              restoreRun2Stat();
            } else {
              byId('apRun2Card').className = 'tray vs-side vs-new is-blocked';
              setBig('apRun2Ms', 'Run failed', '');
              byId('apRun2Sub').textContent = errDetail;
              byId('apRun2Body').hidden = true;
            }
            setReceiptState(
              'danger',
              isRun1 ? 'Browser run failed' : 'Direct HTTP run failed',
              data.errorCode || 'FAILED',
              true,
              errDetail,
            );
            setGuardrailPills({
              csrf: { state: 'idle', label: 'CSRF pre-flight' },
              pci: { state: 'pass', label: 'Zero-PCI guard' },
              idem: { state: 'fail', label: 'Run failed' },
              tokens: { state: 'pass', label: '0 LLM tokens' },
            });
            renderAp402Policy(ap402PolicySummary);
            if (Array.isArray(data.submissions)) renderAp402Ledger(data.submissions);
            restoreRow.hidden = true;
            return;
          }
          apBlockedActive = true;
          updateAp402Bars();
          if (isRun1) restoreRun1Stat();
          byId('apRun2Card').className = 'tray vs-side vs-new is-blocked';
          setBig('apRun2Ms', isIdemConflict ? 'Conflict (409)' : 'Blocked', '');
          byId('apRun2Sub').textContent = isIdemConflict
            ? 'Same key, different payload'
            : isPolicy
              ? 'Stopped by webrail.policy.json'
              : 'Stopped before anything was typed or sent';
          byId('apRun2Body').hidden = true;
          setReceiptState(
            'danger',
            isPci
              ? 'Blocked by Zero-PCI'
              : isPolicy
                ? 'Blocked by policy'
                : isIdemConflict
                  ? 'Idempotency key conflict'
                  : 'Rejected',
            data.errorCode || 'BLOCKED',
            true,
            errDetail,
          );
          setGuardrailPills({
            csrf: { state: 'pass', label: 'CSRF pre-flight' },
            pci: { state: isPci ? 'fail' : 'pass', label: isPci ? 'Zero-PCI Blocked' : 'Zero-PCI guard' },
            idem: { state: isIdemConflict ? 'fail' : 'idle', label: isIdemConflict ? 'Key conflict (409)' : 'No write committed' },
            tokens: { state: 'pass', label: '0 LLM tokens' },
          });
          if (isPolicy) {
            renderAp402Policy(null, 'err', 'Policy blocked: ' + publicText(data.error || data.errorCode));
            if (data.errorCode === 'POLICY_MAX_WRITE_USD_EXCEEDED' || data.errorCode === 'POLICY_WATCH_REQUIRED') {
              showAp402PolicyRecovery(data, data.errorCode === 'POLICY_MAX_WRITE_USD_EXCEEDED');
            }
          } else {
            renderAp402Policy(ap402PolicySummary);
          }
          restoreRow.hidden = !isPci;
          return;
        }

        apBlockedActive = false;
        byId('apRun2Card').className = 'tray vs-side vs-new';
        const measured = data.measured || null;
        const timed = Boolean(measured && measured.ok);
        const runFailed = Boolean(measured && measured.ok === false);
        const notSent = data.dryRun ? 'Dry run' : data.pausedBeforeSubmit ? 'Paused' : '';

        if (isRun1) {
          if (timed) {
            apLastRun1Ms = Number(measured.totalMs);
            apLastRun1Sub = measured.coldStartMs
              ? ('Chromium, measured. Start-up +' + fmtMs(measured.coldStartMs) + ' not counted')
              : 'Chromium, measured on this machine';
            apLastRun1Measured = measured;
          } else if (notSent) {
            apLastRun1Sub = data.dryRun ? 'Dry run, the browser was not started' : 'Paused before the browser was started';
          } else {
            apLastRun1Sub = publicText((measured && measured.error) || 'Local Chromium did not complete Run 1.');
          }
          restoreRun1Stat(notSent && !timed ? notSent : (runFailed ? 'Run failed' : (!timed ? 'Not timed' : '')));
          restoreRun2Stat();
        } else {
          if (timed) {
            apLastRun2Ms = Number(measured.totalMs);
            apLastRun2Sub = data.deduplicated ? 'Duplicate prevented, measured' : 'Direct HTTP, measured on this machine';
            apLastRun2Measured = measured;
            restoreRun2Stat();
          } else {
            apLastRun2Sub = data.dryRun
              ? 'Dry run, nothing was sent'
              : data.pausedBeforeSubmit
                ? 'Paused before the request was sent'
                : publicText((measured && measured.error) || 'Run 2 was not timed');
            setBig('apRun2Ms', notSent || (runFailed ? 'Run failed' : 'Not timed'), 'empty');
            byId('apRun2Sub').textContent = apLastRun2Sub;
            byId('apRun2Body').hidden = true;
            apLastRun2Sub = apLastRun2Ms !== null ? 'Direct HTTP, measured on this machine' : AP_RUN2_IDLE_SUB;
          }
        }
        updateAp402Bars();

        const receiptId = data.receiptId || 'PREVIEW';
        if (data.dryRun) {
          setReceiptState('warn', 'Dry run: nothing written', receiptId, false, '');
          renderAp402Policy(ap402PolicySummary);
        } else if (data.pausedByPolicy) {
          setReceiptState(
            'warn',
            'Paused by policy',
            receiptId,
            false,
            publicText(data.reason || 'Amount exceeds policy review threshold. Lower the amount or adjust webrail.policy.json.'),
          );
          renderAp402Policy(null, 'warn', 'Policy review required: ' + publicText(data.reason || 'Exceeds watch threshold'));
          showAp402PolicyRecovery(data, false);
        } else if (data.pausedBeforeSubmit) {
          setReceiptState('warn', 'Paused for review', receiptId, false, 'Watch in browser is on. Turn on Auto-submit to commit.');
          renderAp402Policy(ap402PolicySummary);
        } else if (runFailed) {
          const failTitle = isRun1 ? 'Browser run failed' : 'Direct HTTP run failed';
          const failNote = publicText((measured && measured.error) || (isRun1 ? 'Local Chromium did not complete Run 1.' : 'Direct HTTP round trip did not complete.'));
          setReceiptState('danger', failTitle, data.receiptId ? ('UNVERIFIED · ' + receiptId) : 'FAILED', true, failNote);
          renderAp402Policy(ap402PolicySummary);
        } else if (data.deduplicated) {
          setReceiptState('ok', 'Duplicate prevented', receiptId, false, '');
          renderAp402Policy(ap402PolicySummary);
        } else {
          const committedKey = String(payload.idempotencyKey || '').trim();
          if (committedKey) apLastCommittedKey = committedKey;
          setReceiptState('ok', 'Committed and verified', receiptId, false, '');
          renderAp402Policy(ap402PolicySummary);
        }

        setGuardrailPills({
          csrf: { state: runFailed ? 'idle' : (data.csrfVerified ? 'pass' : 'fail'), label: 'CSRF pre-flight' },
          pci: { state: 'pass', label: 'Zero-PCI guard' },
          idem: {
            state: runFailed ? 'fail' : (data.pausedBeforeSubmit || data.dryRun ? 'warn' : 'pass'),
            label: runFailed
              ? (isRun1 ? 'Browser run failed' : 'HTTP run failed')
              : data.deduplicated
                ? 'Duplicate prevented'
                : (data.dryRun ? 'Dry run only' : (data.pausedBeforeSubmit ? 'Paused before write' : 'Idempotency lock')),
          },
          tokens: { state: 'pass', label: '0 LLM tokens' },
        });
        renderAp402Ledger(data.submissions || []);
      } catch (err) {
        if (isRun1) restoreRun1Stat();
        setReceiptState('danger', 'Request failed', 'ERROR', true, String(err && err.message ? err.message : 'failed'));
      } finally {
        apBusy = false;
        runBtn.disabled = false;
        runBtn.textContent = runBtnLabel;
      }
    }

    function restoreRun1Stat(emptyText) {
      if (apLastRun1Ms !== null && !emptyText) {
        setBig('apRun1Ms', fmtMs(apLastRun1Ms), '');
        byId('apRun1Sub').textContent = apLastRun1Sub;
        renderAp402RunBody('apRun1Body', apLastRun1Measured);
      } else if (emptyText) {
        setBig('apRun1Ms', emptyText, 'empty');
        byId('apRun1Sub').textContent = apLastRun1Sub;
        byId('apRun1Body').hidden = true;
      } else {
        setBig('apRun1Ms', 'Ready to compile', 'empty');
        byId('apRun1Sub').textContent = AP_RUN1_IDLE_SUB;
        byId('apRun1Body').hidden = true;
      }
    }

    function restoreRun2Stat() {
      byId('apRun2Card').className = 'tray vs-side vs-new';
      if (apLastRun2Ms !== null) {
        setBig('apRun2Ms', fmtMs(apLastRun2Ms), '');
        byId('apRun2Sub').textContent = apLastRun2Sub;
        renderAp402RunBody('apRun2Body', apLastRun2Measured);
      } else {
        setBig('apRun2Ms', 'Ready to run', 'empty');
        byId('apRun2Sub').textContent = AP_RUN2_IDLE_SUB;
        byId('apRun2Body').hidden = true;
      }
    }

    byId('ap402InjectCardBtn').onclick = () => {
      byId('apNotes').value = 'Card 4111-1111-1111-1111 (Visa test card)';
      submitAp402('direct_run2');
    };

    byId('ap402RestoreNotesBtn').onclick = () => {
      byId('apNotes').value = DEFAULT_AP_NOTES;
      byId('ap402RestoreRow').hidden = true;
      byId('ap402PolicyRecoveryRow').hidden = true;
      apBlockedActive = false;
      restoreRun2Stat();
      updateAp402Bars();
      setReceiptState('', 'Write guards', 'Ready', false, '');
      setGuardrailPills({});
      renderAp402Policy(ap402PolicySummary);
    };

    byId('ap402LowerAmtBtn').onclick = () => {
      byId('apAmount').value = Number(apSuggestedSafeAmount || 480).toFixed(2);
      byId('ap402PolicyRecoveryRow').hidden = true;
      apBlockedActive = false;
      restoreRun1Stat();
      restoreRun2Stat();
      updateAp402Bars();
      setReceiptState('', 'Write guards', 'Ready', false, 'Amount updated to ' + fmtUsd(apSuggestedSafeAmount) + '. Click Run 1 or Run 2+ to submit.');
      setGuardrailPills({});
      renderAp402Policy(ap402PolicySummary);
    };

    byId('ap402OpenPolicyBtn').onclick = () => setStudioMode('project');

    byId('ap402Run1Btn').onclick = () => submitAp402('compile_run1');
    byId('ap402Run2Btn').onclick = () => submitAp402('direct_run2');
    byId('ap402DupBtn').onclick = () => submitAp402('direct_run2', { reuseSameKey: true });
    byId('ap402ResetBtn').onclick = async () => {
      const res = await fetch('/api/demo-ap402', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'reset' }),
      });
      const resetData = await readJsonSafe(res);
      if (resetData && resetData.policy) ap402PolicySummary = resetData.policy;
      apLastRun1Ms = null;
      apLastRun2Ms = null;
      apLastRun1Sub = AP_RUN1_IDLE_SUB;
      apLastRun2Sub = AP_RUN2_IDLE_SUB;
      apLastRun1Measured = null;
      apLastRun2Measured = null;
      apBlockedActive = false;
      apLastCommittedKey = null;
      restoreRun1Stat();
      restoreRun2Stat();
      updateAp402Bars();
      byId('apIdemKey').value = 'ap402_demo_001';
      byId('apNotes').value = DEFAULT_AP_NOTES;
      byId('ap402RestoreRow').hidden = true;
      byId('ap402PolicyRecoveryRow').hidden = true;
      setReceiptState('', 'Write guards', 'Fresh CSRF', false, '');
      setGuardrailPills({});
      renderAp402Policy(ap402PolicySummary);
      renderAp402Ledger([]);
    };

    /* ---------- Catalog and race ---------- */
    async function loadCatalog() {
      const res = await fetch('/api/catalog');
      const data = await res.json();
      actions = data.actions || [];
      byId('statCount').textContent = fmtNum(actions.length);
      renderList('');
      const preferred = actions.find((a) => a.id === 'allbirds.com/search_products') || actions[0];
      if (preferred) selectAction(preferred, false);
    }

    function actionDomain(a) {
      return String(a.domain || String(a.id || '').split('/')[0] || '');
    }

    /* Sites as collapsible groups, their actions nested underneath. */
    function renderList(q) {
      const elList = byId('catalogList');
      const needle = String(q || '').toLowerCase().trim();
      const prevScroll = elList.scrollTop;
      elList.textContent = '';
      const groups = new Map();
      actions.forEach((a) => {
        if (needle && !(a.id.toLowerCase().includes(needle) || a.description.toLowerCase().includes(needle))) return;
        const key = actionDomain(a);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(a);
      });
      if (groups.size === 0) {
        elList.appendChild(el('div', 'list-more', actions.length === 0 ? 'No actions' : 'No match'));
        return;
      }
      const openAll = Boolean(needle) && groups.size <= 12;
      groups.forEach((list, domain) => {
        const isOpen = openAll || expandedDomains.has(domain);
        const head = el('button', 'domain-row' + (isOpen ? ' is-open' : ''));
        head.type = 'button';
        head.setAttribute('aria-expanded', String(isOpen));
        head.appendChild(makeSvgIcon('caret', 12));
        head.appendChild(el('span', 'domain-name', domain));
        head.appendChild(el('span', 'domain-count', fmtNum(list.length)));
        head.onclick = () => {
          if (expandedDomains.has(domain)) expandedDomains.delete(domain);
          else expandedDomains.add(domain);
          renderList(byId('filterInput').value);
        };
        elList.appendChild(head);
        if (!isOpen) return;
        const kids = el('div', 'domain-kids');
        list.forEach((a) => {
          const item = el('div', 'action-item' + (selected && selected.id === a.id ? ' active' : ''));
          item.dataset.id = a.id;
          item.title = a.id;
          item.appendChild(el('span', 'action-id', a.intent || String(a.id).split('/').slice(1).join('/') || a.id));
          item.appendChild(el('span', 'action-ms', a.avgDirectMs ? (fmtNum(a.avgDirectMs) + ' ms') : ''));
          item.onclick = () => selectAction(a, true);
          kids.appendChild(item);
        });
        elList.appendChild(kids);
      });
      elList.scrollTop = prevScroll;
    }

    function showCatalogRawJson(data) {
      lastRunJson = data;
      const box = byId('rawJson');
      const btn = byId('jsonToggleBtn');
      box.textContent = '';
      box.hidden = true;
      btn.hidden = false;
      btn.textContent = 'Show JSON';
    }

    byId('jsonToggleBtn').onclick = () => {
      const box = byId('rawJson');
      const btn = byId('jsonToggleBtn');
      const open = box.hidden;
      if (open && !box.firstChild && lastRunJson !== null) {
        box.style.borderTop = '1px solid var(--line)';
        box.appendChild(makeJsonBody(lastRunJson, 3));
      }
      box.hidden = !open;
      btn.textContent = open ? 'Hide JSON' : 'Show JSON';
    };

    function selectAction(a, shouldFocus) {
      if (!selected || selected.id !== a.id) resetRaceLanes();
      selected = a;
      expandedDomains.add(actionDomain(a));
      byId('activeId').textContent = a.id;
      byId('activeId').title = a.id;
      byId('activeDesc').textContent = a.description;
      byId('activeDesc').title = a.description;
      byId('activeTile').textContent = tileLetter(a.domain || a.id);
      const hasQuery = a.inputs && a.inputs.query;
      byId('queryField').hidden = !hasQuery;
      if (hasQuery && a.inputs.query.default) {
        byId('queryInput').value = a.inputs.query.default;
      }
      renderList(byId('filterInput').value);
      if (!shouldFocus && activeStudioMode === 'catalog') scrollActiveActionIntoView();
      if (shouldFocus && activeStudioMode !== 'catalog') {
        setStudioMode('catalog');
      }
    }

    function renderItems(items, note) {
      const grid = byId('itemsGrid');
      const list = Array.isArray(items) ? items : [];
      grid.textContent = '';
      byId('resultsEmpty').hidden = list.length > 0;
      if (list.length === 0) byId('resultsEmpty').textContent = 'No rows returned';
      byId('itemsMeta').textContent = [list.length > 0 ? plural(list.length, 'row') : '', note || ''].filter(Boolean).join(' · ');
      list.forEach((item) => {
        const row = el('div', 'prow item-card');
        const main = el('div', 'prow-main');
        const safeUrl = safeHttpUrl(item.url);
        const title = el('div', 'row-title');
        if (safeUrl) title.appendChild(makeSafeLink(safeUrl, item.title || safeUrl));
        else title.textContent = item.title || 'Untitled';
        main.appendChild(title);
        const facts = [];
        Object.entries(item).forEach(([k, v]) => {
          if (k === 'title' || k === 'price' || k === 'url' || v === null || v === undefined || typeof v === 'object') return;
          const text = String(v).trim();
          if (!text || text.length > 40 || /^https?:/i.test(text)) return;
          if (facts.length < 3) facts.push(text === 'true' ? k : text === 'false' ? ('not ' + k) : text);
        });
        if (facts.length > 0) main.appendChild(el('div', 'row-sub', facts.join(' · ')));
        row.appendChild(main);

        const price = item.price !== undefined && item.price !== null ? ('$' + item.price) : (item.stars ? (fmtNum(item.stars) + ' stars') : '');
        if (price) row.appendChild(el('div', 'row-aside', price));
        grid.appendChild(row);
      });
    }

    function showRunNote(title, lines, isError) {
      const box = byId('healBox');
      box.hidden = false;
      box.textContent = '';
      const t = makeTray(title, '');
      while (t.tray.firstChild) box.appendChild(t.tray.firstChild);
      const panel = box.querySelector('.panel');
      const note = el('div', 'run-note' + (isError ? ' is-error' : ''));
      if (lines.length === 1) {
        note.textContent = lines[0];
      } else {
        const ol = document.createElement('ol');
        lines.forEach((line) => ol.appendChild(el('li', '', line)));
        note.appendChild(ol);
      }
      panel.appendChild(note);
    }

    /* What a repair changed: address, places on the page, and the rows before and after */
    function appendRepair(repair) {
      const panel = byId('healBox').querySelector('.panel');
      if (!panel || !repair || !repair.change) return;
      const change = repair.change;
      const addRow = (label, before, after, isHead) => {
        const row = el('div', 'repair-row' + (isHead ? ' is-head' : ''));
        [label, before, after].forEach((cell) => {
          row.appendChild(cell instanceof Node ? cell : el('div', '', String(cell)));
        });
        panel.appendChild(row);
      };
      const code = (text) => el('div', 'repair-code', text || 'not there');
      const rowsCell = (items, note) => {
        const cell = el('div', '');
        const list = Array.isArray(items) ? items : [];
        cell.appendChild(el('div', 'repair-count', note || plural(list.length, 'row')));
        list.slice(0, 3).forEach((item) => {
          const line = el('div', 'repair-item');
          line.appendChild(el('span', '', item.title || 'Untitled'));
          if (item.price !== undefined && item.price !== null) line.appendChild(el('span', '', fmtUsd(item.price)));
          cell.appendChild(line);
        });
        return cell;
      };
      addRow('', 'Before the repair', 'After the repair', true);
      if (change.address) {
        /* The site itself is the same on both sides, so only what follows it is worth reading */
        const from = String(change.address.from || '');
        const to = String(change.address.to || '');
        const site = (from.match(/https?:[/][/][^/]+/) || [''])[0];
        const isSameSite = site && to.indexOf(site) !== -1;
        const shorten = (text) => (isSameSite ? text.replace(site, '') : text);
        addRow('Address', code(shorten(from)), code(shorten(to)));
      }
      if (change.list) addRow('Rows found at', code(change.list.from), code(change.list.to));
      (change.fields || []).forEach((field) => addRow('Field ' + field.name, code(field.from), code(field.to)));
      const before = Array.isArray(repair.itemsBefore) ? repair.itemsBefore : [];
      const broken = Array.isArray(repair.itemsBroken) ? repair.itemsBroken.length : 0;
      addRow(
        'Result',
        rowsCell(before, before.length > 0 ? plural(before.length, 'row') + ', then ' + broken + ' after the change' : 'No usable rows'),
        rowsCell(repair.itemsAfter),
      );
    }

    /* ---------- Race lanes: local Chromium on the left, webrail on the right ---------- */
    const RACE_SCALE_MS = 4000;
    let raceTick = null;

    function stopRaceTick() {
      if (raceTick) {
        clearInterval(raceTick);
        raceTick = null;
      }
    }

    function resetRaceLanes() {
      stopRaceTick();
      setBig('baseMs', 'Not raced', 'empty');
      byId('baseSub').textContent = 'Press Race to time local Chromium';
      byId('baseTarget').textContent = '';
      byId('baseBar').style.width = '0';
      byId('baseTok').textContent = 'n/a';
      byId('baseTokSub').textContent = '';
      byId('baseRam').textContent = 'n/a';
      byId('baseRamSub').textContent = '';
      byId('baseCost').textContent = 'n/a';
      byId('baseCostSub').textContent = '';
      setBig('wrMs', 'Ready', 'empty');
      byId('wrSub').textContent = 'Direct HTTP, no browser';
      byId('wrBar').style.width = '0';
      byId('wrCost').textContent = fmtUsd(0);
      byId('wrTok').textContent = '0';
      byId('raceMeta').textContent = '';
      setStatValue('raceSpeedX', 'Not raced', 'muted');
      byId('raceSpeedSub').textContent = '';
      setStatValue('raceSaved', fmtUsd(0), 'muted');
      byId('raceSavedSub').textContent = '';
    }

    function showWebrailLane(run, sv) {
      setBig('wrMs', fmtMs(run.latencyMs), '');
      byId('wrMode').textContent = run.fromCache ? 'cache' : String(run.mode || 'direct');
      byId('wrSub').textContent = run.fromCache
        ? 'Served from the 30 s read cache'
        : (plural((run.items || []).length, 'row') + ' over live HTTP, no browser');
      byId('wrTok').textContent = fmtNum(run.llmTokensUsed || 0);
      byId('wrCost').textContent = fmtUsd(sv ? sv.webrailUsd : (run.estimatedCostUsd || 0));
    }

    /* No browser was run: show what the savings model assumes, labelled as an estimate */
    function showBrowserEstimate(sv) {
      setBig('baseMs', '~' + fmtSecs(sv.browserMs), 'empty');
      byId('baseSub').textContent = 'Estimate for one browser + LLM step. Press Race to measure.';
      byId('baseTarget').textContent = '';
      byId('baseBar').style.width = '0';
      byId('baseTok').textContent = '~' + fmtNum(sv.browserTokens);
      byId('baseTokSub').textContent = 'est.';
      const ram = browserRamEstimate;
      byId('baseRam').textContent = ram && ram.ramMb ? ('~' + fmtNum(ram.ramMb) + ' MB') : 'n/a';
      byId('baseRamSub').textContent = ram && ram.ramMb ? (ram.measured ? 'last measured' : 'typical, est.') : '';
      byId('baseCost').textContent = '~' + fmtUsdFine(sv.browserUsd);
      byId('baseCostSub').textContent = costBasisText(true);
    }

    function showSavedThisRun(sv) {
      if (!sv) return;
      setStatValue('raceSaved', fmtUsdFine(sv.savedUsd), sv.counted ? '' : 'muted');
      byId('raceSavedSub').textContent =
        'Browser ~' + fmtUsdFine(sv.browserUsd) + (sv.browserTokensMeasured ? '' : ' est.') + ' vs webrail ' + fmtUsd(sv.webrailUsd);
    }

    function showBrowserLane(b) {
      if (!b || b.failed) {
        setBig('baseMs', 'Did not load', 'empty');
        byId('baseSub').textContent = publicText((b && b.error) || 'Chromium could not load the page');
        return;
      }
      setBig('baseMs', fmtMs(b.latencyMs), '');
      const target = String(b.target || '');
      const host = target.split('/')[0];
      byId('baseSub').textContent = (b.targetKind === 'site_home'
        ? ('Opening ' + host + ' only, before any search')
        : ('Loading ' + target)) + (b.loadTimedOut ? ' (load timed out)' : '');
      byId('baseSub').title = target;
      byId('baseTarget').textContent = b.coldStartMs ? 'start-up excluded' : 'warm, measured';
      byId('baseTarget').title = b.coldStartMs
        ? ('Chromium start-up of ' + fmtMs(b.coldStartMs) + ' is not counted')
        : 'Chromium was already running';
      byId('baseRam').textContent = b.ramMb ? (fmtNum(b.ramMb) + ' MB') : 'n/a';
      byId('baseRamSub').textContent = b.ramMb ? 'measured' : '';
      if (b.agentInputTokens) {
        byId('baseTok').textContent = fmtNum(b.agentInputTokens);
        byId('baseTokSub').textContent = b.snapshotTokens ? 'page snapshot' : 'page text';
      }
    }

    function showRaceResult(data) {
      stopRaceTick();
      const b = data.baseline || {};
      const wr = data.webrail || {};
      const sv = data.savings || null;
      showBrowserLane(b);
      showWebrailLane(wr, sv);
      ['baseBar', 'wrBar'].forEach((id) => { byId(id).style.transition = ''; });
      if (sv) {
        byId('baseTok').textContent = (sv.browserTokensMeasured ? '' : '~') + fmtNum(sv.browserTokens);
        byId('baseTokSub').textContent = sv.browserTokensMeasured ? (b.snapshotTokens ? 'page snapshot' : 'page text') : 'est.';
        byId('baseTokSub').title = 'What the browser hands an agent to read for this page, plus a 2,500-token prompt';
        byId('baseCost').textContent = '~' + fmtUsdFine(sv.browserUsd);
        byId('baseCostSub').textContent = costBasisText(true);
      }
      if (b.failed || !(b.latencyMs > 0) || !(wr.latencyMs > 0)) {
        byId('baseBar').style.width = '0';
        byId('wrBar').style.width = '0.7%';
        byId('raceMeta').textContent = '';
        setStatValue('raceSpeedX', 'Not compared', 'muted');
        byId('raceSpeedSub').textContent = '';
      } else {
        const max = Math.max(b.latencyMs, wr.latencyMs, 1);
        byId('baseBar').style.width = Math.max(0.7, (b.latencyMs / max) * 100) + '%';
        byId('wrBar').style.width = Math.max(0.7, (wr.latencyMs / max) * 100) + '%';
        const faster = b.latencyMs > wr.latencyMs;
        const label = faster ? (fmtTimes(b.latencyMs, wr.latencyMs) + ' faster') : (fmtTimes(wr.latencyMs, b.latencyMs) + ' slower');
        byId('raceMeta').textContent = faster ? label : '';
        setStatValue('raceSpeedX', label, faster ? 'accent' : '');
        byId('raceSpeedSub').textContent = fmtMs(b.latencyMs) + ' vs ' + fmtMs(wr.latencyMs) + ', both live';
      }
      showSavedThisRun(sv);
    }

    byId('filterInput').oninput = (e) => renderList(e.target.value);

    async function refreshTraces() {
      try {
        const res = await fetch('/api/traces?limit=15&hideLocal=1');
        const data = await res.json();
        const box = byId('traceTimeline');
        box.textContent = '';
        const list = (Array.isArray(data.traces) ? data.traces : [])
          .filter((t) => !isLocalHostName(t.domain || t.blueprintId));
        if (list.length === 0) {
          box.appendChild(el('div', 'empty-line', 'No runs yet'));
          return;
        }
        list.slice(0, 6).forEach((t) => {
          const row = el('div', 'trace-row' + (t.ok ? '' : ' is-fail'));
          row.appendChild(makeSvgIcon(t.ok ? 'check' : 'cross'));
          const idNode = el('span', 'trace-id', t.blueprintId);
          idNode.title = String(t.blueprintId || '');
          row.appendChild(idNode);
          row.appendChild(el('span', 'trace-mode', String(t.mode || '') + ' · ' + plural(t.itemCount, 'item')));
          row.appendChild(el('span', 'trace-ms', fmtMs(t.latencyMs)));
          const savedUsd = Number(t.estimatedSavedUsd || 0);
          row.appendChild(el('span', 'trace-saved', savedUsd > 0 ? ('saved ' + fmtUsdFine(savedUsd)) : 'not counted'));
          box.appendChild(row);
        });
      } catch {}
    }

    async function readJsonSafe(res) {
      try {
        return await res.json();
      } catch {
        return {};
      }
    }

    byId('runBtn').onclick = async () => {
      if (!selected) return;
      const btn = byId('runBtn');
      btn.disabled = true; btn.textContent = 'Running...';
      byId('healBox').hidden = true;
      try {
        const res = await fetch('/api/run', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            domain: selected.domain,
            intent: selected.intent,
            query: byId('queryInput').value,
            limit: Number(byId('limitInput').value || 5),
          }),
        });
        const data = await readJsonSafe(res);
        if (!res.ok || data.ok === false) {
          showRunNote('Run failed', [publicText(data.error || ('HTTP ' + res.status))], true);
          return;
        }
        stopRaceTick();
        showWebrailLane(data, data.savings);
        byId('wrBar').style.width = '0.7%';
        byId('raceMeta').textContent = '';
        setStatValue('raceSpeedX', 'Not raced', 'muted');
        byId('raceSpeedSub').textContent = 'Race to time Chromium on the same site';
        if (data.savings) {
          showBrowserEstimate(data.savings);
          showSavedThisRun(data.savings);
        }
        renderItems(data.items, fmtMs(data.latencyMs) + ' · ' + (data.fromCache ? 'cache' : data.mode) + ' · 0 LLM tokens');
        if (data.repair) {
          showRunNote('The site changed, and the action was repaired', [
            data.repair.whatChanged + '. Saved as v' + data.repair.toVersion + '.',
          ], false);
          appendRepair(data.repair);
        }
        showCatalogRawJson(data);
        refreshTraces();
        loadPerception();
      } catch (err) {
        showRunNote('Run failed', [String(err && err.message ? err.message : 'Network error')], true);
      } finally {
        btn.disabled = false; btn.textContent = 'Run';
      }
    };

    byId('raceBtn').onclick = async () => {
      if (!selected) return;
      const btn = byId('raceBtn');
      btn.disabled = true; btn.textContent = 'Racing...';
      byId('healBox').hidden = true;
      let wrDone = false;
      let baseDone = false;
      let finished = false;
      let failure = null;

      const handle = (ev) => {
        if (!ev || typeof ev !== 'object') return;
        if (ev.type === 'start') {
          /* Both lanes leave the same start line and count up live */
          const t0 = performance.now();
          resetRaceLanes();
          setBig('baseMs', '0 ms', 'live');
          setBig('wrMs', '0 ms', 'live');
          ['baseTok', 'baseRam', 'baseCost'].forEach((id) => { byId(id).textContent = '...'; });
          byId('baseSub').textContent = 'Chromium is opening ' + (String(ev.browserTarget || '').split('?')[0] || 'the site');
          byId('wrSub').textContent = 'Live HTTP request sent, cache bypassed';
          ['baseBar', 'wrBar'].forEach((id) => { byId(id).style.transition = 'none'; });
          raceTick = setInterval(() => {
            const elapsed = performance.now() - t0;
            const width = Math.min(100, (elapsed / RACE_SCALE_MS) * 100) + '%';
            if (!baseDone) {
              byId('baseMs').textContent = fmtNum(Math.round(elapsed)) + ' ms';
              byId('baseBar').style.width = width;
            }
            if (!wrDone) {
              byId('wrMs').textContent = fmtNum(Math.round(elapsed)) + ' ms';
              byId('wrBar').style.width = width;
            }
          }, 33);
        } else if (ev.type === 'webrail' && ev.webrail) {
          wrDone = true;
          showWebrailLane(ev.webrail, null);
          byId('wrBar').style.width = Math.max(0.7, Math.min(100, (Number(ev.webrail.latencyMs || 0) / RACE_SCALE_MS) * 100)) + '%';
          if (ev.webrail.ok !== false) {
            renderItems(ev.webrail.items, fmtMs(ev.webrail.latencyMs) + ' · ' + ev.webrail.mode + ' · 0 LLM tokens');
            showCatalogRawJson(ev.webrail);
          }
        } else if (ev.type === 'browser' && ev.baseline) {
          baseDone = true;
          showBrowserLane(ev.baseline);
        } else if (ev.type === 'result' || (ev.baseline && ev.webrail)) {
          finished = true;
          showRaceResult(ev);
        } else if (ev.type === 'error' || ev.ok === false) {
          failure = ev;
        }
      };

      try {
        const res = await fetch('/api/race', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            domain: selected.domain,
            intent: selected.intent,
            query: byId('queryInput').value,
            limit: Number(byId('limitInput').value || 5),
            stream: true,
          }),
        });
        const kind = String(res.headers.get('content-type') || '');
        if (!res.ok || !res.body || kind.indexOf('ndjson') === -1) {
          handle(await readJsonSafe(res));
        } else {
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buf = '';
          for (;;) {
            const chunk = await reader.read();
            if (chunk.done) break;
            buf += decoder.decode(chunk.value, { stream: true });
            let nl = buf.indexOf('\\n');
            while (nl >= 0) {
              const line = buf.slice(0, nl).trim();
              buf = buf.slice(nl + 1);
              if (line) {
                try { handle(JSON.parse(line)); } catch {}
              }
              nl = buf.indexOf('\\n');
            }
          }
          const tail = buf.trim();
          if (tail) {
            try { handle(JSON.parse(tail)); } catch {}
          }
        }
        stopRaceTick();
        if (!finished) {
          resetRaceLanes();
          showRunNote('Race failed', [publicText((failure && failure.error) || ('HTTP ' + res.status))], true);
          return;
        }
        refreshTraces();
        loadPerception();
      } catch (err) {
        stopRaceTick();
        resetRaceLanes();
        showRunNote('Race failed', [String(err && err.message ? err.message : 'Network error')], true);
      } finally {
        stopRaceTick();
        btn.disabled = false; btn.textContent = 'Race';
      }
    };

    byId('healBtn').onclick = async () => {
      const btn = byId('healBtn');
      btn.disabled = true; btn.textContent = 'Healing...';
      showRunNote('Self-heal demo', [
        'Save an action that lists the invoices of the built-in supplier portal',
        'Give the portal a new address and a new design',
        'Run again, notice the failure, read the page again and repair the action',
      ], false);
      try {
        const res = await fetch('/api/demo-heal', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        const data = await readJsonSafe(res);
        if (
          !res.ok ||
          !data ||
          data.ok !== true ||
          !data.healRun ||
          data.healRun.ok !== true ||
          data.healRun.healed !== true ||
          !data.postHealRun ||
          data.postHealRun.ok !== true
        ) {
          const reason =
            (data && (data.error || (data.healRun && data.healRun.error) || (data.postHealRun && data.postHealRun.error))) ||
            (!res.ok ? ('HTTP ' + res.status) : 'Self-heal verification did not succeed');
          showRunNote('Self-heal demo failed', [publicText(reason)], true);
          if (data && (data.healRun || data.postHealRun)) {
            showCatalogRawJson(data);
          }
          return;
        }
        const postItems = Array.isArray(data.postHealRun.items) ? data.postHealRun.items : [];
        showRunNote('Self-heal demo: healed', [
          'The built-in supplier portal moved and got a new design',
          'Failure noticed and repaired as v' + data.healRun.version + ' in ' + fmtNum(data.healRun.latencyMs) + ' ms' +
            (data.repair ? ', because the saved action found ' + data.repair.itemsBroken.length + ' of ' + plural(data.repair.itemsBefore.length, 'row') : ''),
          'Next call: ' + data.postHealRun.mode + ', ' + fmtNum(data.postHealRun.latencyMs) + ' ms, 0 LLM tokens, ' + plural(postItems.length, 'item'),
        ], false);
        appendRepair(data.repair);
        renderItems(postItems, 'Built-in supplier portal');
        showCatalogRawJson(data.postHealRun);
        refreshTraces();
        loadPerception();
      } catch (err) {
        showRunNote('Self-heal demo failed', [String(err && err.message ? err.message : 'Network error')], true);
      } finally {
        btn.disabled = false; btn.textContent = 'Self-heal demo';
      }
    };

    /* ---------- Traces & Project workspace ---------- */
    let activeTraceFilter = 'all';
    let traceSearchTimer = null;
    let activeReplayData = null;
    let activeReplaySeq = 0;
    let activeReplayShareSeq = 0;
    let activeTracesSeq = 0;
    let cachedPolicyData = null;
    let cachedPolicyMeta = { revision: 'default', source: 'default', writable: true, policyError: null };

    function humanizeFrontDoor(fd) {
      const map = {
        studio_inspect: 'Inspector',
        studio_ap402: 'AP-402',
        studio_run: 'Catalog',
        cli_read: 'CLI read',
        cli_scan: 'CLI scan',
        cli_run: 'CLI run',
        cli_compile: 'CLI compile',
        mcp_run: 'MCP run',
        mcp_page_state: 'MCP read',
        mcp_scan_site: 'MCP scan',
        mcp_learn: 'MCP learn',
        mcp_act: 'MCP act',
        playwright_mcp: 'Playwright MCP',
        sdk: 'SDK',
      };
      return map[String(fd || '')] || String(fd || 'unknown');
    }

    function fmtRelTime(iso) {
      const ts = Date.parse(String(iso || ''));
      if (!Number.isFinite(ts)) return '';
      const diffSec = Math.max(0, Math.round((Date.now() - ts) / 1000));
      if (diffSec < 60) return diffSec + 's ago';
      if (diffSec < 3600) return Math.floor(diffSec / 60) + 'm ago';
      if (diffSec < 86400) return Math.floor(diffSec / 3600) + 'h ago';
      return Math.floor(diffSec / 86400) + 'd ago';
    }

    async function loadFlightTraces() {
      const tracesSeq = ++activeTracesSeq;
      const params = new URLSearchParams();
      params.set('limit', '50');
      const q = (byId('traceSearchInput') ? byId('traceSearchInput').value : '').trim();
      if (q) params.set('q', q);
      if (activeTraceFilter === 'inspector') params.set('frontDoor', 'studio_inspect');
      else if (activeTraceFilter === 'ap402') params.set('frontDoor', 'studio_ap402');
      else if (activeTraceFilter === 'blocked') params.set('ok', 'false');

      try {
        const res = await fetch('/api/traces?' + params.toString());
        if (!res.ok) return;
        const data = await res.json();
        if (tracesSeq !== activeTracesSeq) return;
        const list = Array.isArray(data.flightTraces) ? data.flightTraces : [];
        renderFlightTraces(list);
      } catch {}
    }

    function renderFlightTraces(list) {
      const box = byId('flightTraceTable');
      const countTag = byId('flightTraceCount');
      if (!box) return;
      box.textContent = '';
      if (countTag) countTag.textContent = fmtNum(list.length);
      if (list.length === 0) {
        box.appendChild(el('div', 'empty-line', 'No flight traces match this filter yet. Inspect a URL or submit Form AP-402 to record a trace.'));
        return;
      }
      const tableWrap = makeTable(
        ['Target', 'Source', 'Policy', { label: 'Time / Saved', cls: 't-right' }, { label: 'Replay', cls: 't-right' }],
        list.map((t) => {
          const targetTd = el('td', 'trace-target-cell');
          const fullTarget = String(t.domain || 'unknown') + ' / ' + String(t.intent || 'action');
          const topRow = el('div', 'trace-target-title');
          topRow.title = fullTarget;
          const iconKind = t.policyDecision === 'deny' || !t.ok ? 'err' : (t.policyDecision === 'require_watch' ? 'warn' : 'ok');
          topRow.appendChild(makeState(iconKind, fullTarget));
          targetTd.appendChild(topRow);

          const subEl = el('div', 'trace-target-sub');
          const idSpan = el('span', 'trace-target-id mono', String(t.traceId || ''));
          idSpan.title = String(t.traceId || '');
          subEl.appendChild(idSpan);
          const rel = fmtRelTime(t.timestamp || t.recordedAt);
          if (rel) {
            subEl.appendChild(el('span', 'trace-target-rel', '· ' + rel));
          }
          if (t.promotedSlug) {
            const pinPill = el('span', 'tag is-accent trace-pin-pill', 'pinned');
            pinPill.title = 'Pinned as ' + String(t.promotedSlug);
            subEl.appendChild(pinPill);
          }
          if (t.integrityVerified === false) {
            const badPill = el('span', 'tag is-crit', 'Integrity failed');
            badPill.title = 'Trace failed SHA-256 integrity verification';
            subEl.appendChild(badPill);
          }
          targetTd.appendChild(subEl);

          const srcTd = el('td', 'nowrap');
          srcTd.appendChild(el('span', 'tag', humanizeFrontDoor(t.frontDoor)));

          const polTd = el('td', 'nowrap');
          const polLabel = t.policyDecision === 'deny'
            ? 'Blocked'
            : t.policyDecision === 'require_watch'
              ? 'Review'
              : 'Allow';
          const polCls = t.policyDecision === 'deny'
            ? 'tag is-crit'
            : t.policyDecision === 'require_watch'
              ? 'tag is-warn'
              : 'tag is-ok';
          polTd.appendChild(el('span', polCls, polLabel));

          const metricTd = el('td', 'num nowrap t-right');
          metricTd.appendChild(el('div', 'is-strong', fmtMs(t.latencyMs || 0)));
          const savedUsd = Number(t.savedUsd || 0);
          metricTd.appendChild(el('div', 'cell-sub', savedUsd > 0 ? ('saved ' + fmtUsdFine(savedUsd)) : (t.actionKind === 'write' ? 'write audit' : '0 saved')));

          const actTd = el('td', 'nowrap t-right');
          const replayBtn = el('button', 'btn btn-sm', 'Replay');
          replayBtn.type = 'button';
          replayBtn.onclick = () => runTraceReplay(String(t.traceId));
          actTd.appendChild(replayBtn);

          return [targetTd, srcTd, polTd, metricTd, actTd];
        }),
      );
      const tbl = tableWrap.querySelector('table');
      if (tbl) {
        const cg = document.createElement('colgroup');
        ['', '104px', '68px', '96px', '78px'].forEach((w) => {
          const col = document.createElement('col');
          if (w) col.style.width = w;
          cg.appendChild(col);
        });
        tbl.insertBefore(cg, tbl.firstChild);
      }
      box.appendChild(tableWrap);
    }

    async function runTraceReplay(traceId) {
      if (!traceId) return;
      const replaySeq = ++activeReplaySeq;
      activeReplayShareSeq++;
      activeReplayData = null;
      const tray = byId('replayDetailTray');
      const verifyRow = byId('replayVerifyRow');
      const factsBox = byId('replayFacts');
      const outBox = byId('replayOutputBody');
      const promoteNote = byId('replayPromoteNote');
      const shareNote = byId('replayShareNote');
      const promoteBtn = byId('replayPromoteBtn');
      const shareBtn = byId('replayShareBtn');
      tray.hidden = false;
      const traceBadge = byId('replayTraceBadge');
      traceBadge.textContent = String(traceId);
      traceBadge.title = String(traceId);
      if (promoteBtn) {
        promoteBtn.disabled = true;
        promoteBtn.textContent = 'Pin to project';
        promoteBtn.title = '';
      }
      if (shareBtn) {
        shareBtn.disabled = true;
        shareBtn.textContent = 'Share replay';
        shareBtn.title = 'Select a verified public read trace to share';
      }
      verifyRow.textContent = 'Replaying locally...';
      factsBox.textContent = '';
      outBox.textContent = '';
      promoteNote.hidden = true;
      promoteNote.textContent = '';
      if (shareNote) {
        shareNote.hidden = true;
        shareNote.textContent = '';
      }

      try {
        const res = await fetch('/api/replay', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ traceId }),
        });
        const data = await readJsonSafe(res);
        if (replaySeq !== activeReplaySeq) return;
        if (!res.ok || !data.ok || !data.trace) {
          activeReplayData = null;
          if (promoteBtn) promoteBtn.disabled = true;
          verifyRow.textContent = '';
          verifyRow.appendChild(makeState('err', publicText(data.error || ('Replay failed (' + res.status + ')'))));
          return;
        }
        activeReplayData = data;
        renderReplayDetail(data);
        tray.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      } catch (err) {
        if (replaySeq !== activeReplaySeq) return;
        activeReplayData = null;
        if (promoteBtn) promoteBtn.disabled = true;
        verifyRow.textContent = '';
        verifyRow.appendChild(makeState('err', String(err && err.message ? err.message : 'Replay request failed')));
      }
    }

    function renderReplayDetail(replay) {
      const tr = replay.trace;
      const verifyRow = byId('replayVerifyRow');
      const factsBox = byId('replayFacts');
      const outBox = byId('replayOutputBody');
      const copyWrap = byId('replayCopyWrap');
      const promoteBtn = byId('replayPromoteBtn');
      const shareBtn = byId('replayShareBtn');
      const promoteNote = byId('replayPromoteNote');
      const shareNote = byId('replayShareNote');

      verifyRow.textContent = '';
      const integrityOk = replay.integrityVerified === true;
      const integrityLabel = integrityOk
        ? '0 network · 0 side effects · SHA-256 verified'
        : '0 network · 0 side effects · Integrity failed';
      verifyRow.appendChild(makeState(integrityOk ? 'ok' : 'err', integrityLabel + ' · ' + fmtMs(replay.replayLatencyMs || 0)));
      if (!integrityOk) {
        verifyRow.appendChild(el('span', 'tag is-crit', 'Integrity failed'));
      }

      const driftSpan = el('span', '');
      const curEval = replay.currentPolicyEvaluation || {};
      if (replay.policyDrift) {
        driftSpan.appendChild(el('span', 'tag is-warn', 'Policy drift: now ' + String(curEval.wouldDecision || curEval.decision || 'changed')));
      } else {
        driftSpan.appendChild(el('span', 'tag is-ok', 'Policy check: ' + String(curEval.decision || 'allow')));
      }
      verifyRow.appendChild(driftSpan);

      copyWrap.textContent = '';
      if (tr.traceId && replay.persisted !== false) {
        copyWrap.appendChild(makeCopyButton('webrail replay ' + tr.traceId, 'Copy replay command'));
      }

      const canPin = Boolean(tr.ok && integrityOk);
      promoteBtn.disabled = !canPin;
      promoteBtn.title = !integrityOk
        ? 'Trace failed SHA-256 integrity verification and cannot be pinned'
        : (canPin ? '' : 'Only successful traces can be pinned to project');
      promoteBtn.textContent = (tr.promote && tr.promote.alreadyPinned) ? 'Update pin' : 'Pin to project';
      promoteNote.textContent = '';
      if (!integrityOk) {
        promoteNote.hidden = false;
        promoteNote.appendChild(makeState('err', 'Integrity failed: trace was modified or lacks a valid SHA-256 hash. Sharing and promotion are disabled.'));
      } else {
        promoteNote.hidden = true;
      }

      const shareCheck = evaluateReplayShareEligibility(replay);
      if (shareBtn) {
        shareBtn.disabled = !shareCheck.eligible;
        shareBtn.title = shareCheck.eligible
          ? 'Preview visual replay card, copy PNG, or export standalone HTML'
          : shareCheck.reason;
      }
      if (shareNote) {
        shareNote.textContent = '';
        if (!shareCheck.eligible && integrityOk) {
          shareNote.hidden = false;
          shareNote.appendChild(el('span', '', shareCheck.reason));
        } else {
          shareNote.hidden = true;
        }
      }

      factsBox.textContent = '';
      const zeroPciStatus = (tr.guardrails && tr.guardrails.zeroPci) ? String(tr.guardrails.zeroPci) : 'unrecorded';
      const ssrfStatus = (tr.guardrails && tr.guardrails.ssrf) ? String(tr.guardrails.ssrf) : 'unrecorded';
      const factList = [
        ['Target', String(tr.domain || '') + ' / ' + String(tr.intent || '')],
        ['Method', String((tr.request && tr.request.method) || 'GET') + ' · ' + humanizeFrontDoor(tr.frontDoor)],
        ['Zero-PCI / SSRF', zeroPciStatus + ' / ' + ssrfStatus],
        ['Payload SHA', String(tr.payloadHash || '')],
      ];
      factList.forEach(([label, val]) => {
        const cell = el('div', 'replay-fact');
        cell.appendChild(el('div', 'replay-fact-label', label));
        const valEl = el('div', 'replay-fact-val' + (label === 'Payload SHA' ? ' mono' : ''), val);
        valEl.title = val;
        cell.appendChild(valEl);
        factsBox.appendChild(cell);
      });

      outBox.textContent = '';
      const structured = {
        request: tr.request,
        policy: tr.policy,
        guardrails: tr.guardrails,
        output: (tr.response && tr.response.output) || {},
      };
      outBox.appendChild(makeJsonBody(structured, 2));
    }

    function openTraceReplay(traceId) {
      if (!traceId) return;
      if (activeStudioMode !== 'project') {
        setStudioMode('project');
      }
      runTraceReplay(traceId);
    }

    byId('replayCloseBtn').addEventListener('click', () => {
      activeReplaySeq++;
      activeReplayShareSeq++;
      byId('replayDetailTray').hidden = true;
      activeReplayData = null;
    });

    byId('replayPromoteBtn').addEventListener('click', async () => {
      if (!activeReplayData || !activeReplayData.traceId || activeReplayData.integrityVerified !== true || !(activeReplayData.trace && activeReplayData.trace.ok)) return;
      const expectedSeq = activeReplaySeq;
      const targetTraceId = activeReplayData.traceId;
      const btn = byId('replayPromoteBtn');
      const note = byId('replayPromoteNote');
      btn.disabled = true;
      btn.textContent = 'Pinning...';
      try {
        const res = await fetch('/api/promote', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ traceId: targetTraceId, saveFixture: true }),
        });
        const out = await readJsonSafe(res);
        if (expectedSeq !== activeReplaySeq) return;
        note.hidden = false;
        note.textContent = '';
        if (!res.ok || !out.ok) {
          note.appendChild(makeState('err', publicText(out.error || 'Could not pin trace')));
          btn.textContent = 'Pin to project';
          return;
        }
        btn.textContent = 'Pinned';
        note.appendChild(makeState('ok', 'Pinned ' + String(out.slug || '') + ' to webrail.lock + .webrail/generated.d.ts'));
        const copySdk = el('button', 'btn btn-sm', 'Copy TS SDK');
        copySdk.type = 'button';
        copySdk.onclick = () => {
          copyText(String(out.sdkSnippet || ''), null);
          copySdk.textContent = 'Copied';
          setTimeout(() => { copySdk.textContent = 'Copy TS SDK'; }, 1400);
        };
        note.appendChild(copySdk);
        loadProjectWorkspace();
      } catch (err) {
        if (expectedSeq !== activeReplaySeq) return;
        note.hidden = false;
        note.textContent = '';
        note.appendChild(makeState('err', String(err && err.message ? err.message : 'Promote failed')));
        btn.textContent = 'Pin to project';
      } finally {
        if (expectedSeq === activeReplaySeq) {
          btn.disabled = !(activeReplayData && activeReplayData.integrityVerified === true && activeReplayData.trace && activeReplayData.trace.ok);
        }
      }
    });

    function renderProjectAssets(proj) {
      const rowsBox = byId('projectAssetRows');
      const toolsBox = byId('projectToolsList');
      const badge = byId('projectNameBadge');
      if (!rowsBox || !toolsBox) return;
      if (badge) badge.textContent = String(proj.projectName || 'project');

      const lock = proj.lockfile || {};
      const types = proj.typesFile || {};
      const ci = proj.ciWorkflow || {};
      const fixtures = proj.fixtures || {};
      const tools = Array.isArray(proj.tools) ? proj.tools : [];
      projectCiActive = Boolean(ci.exists);

      byId('projToolsCount').textContent = fmtNum(tools.length);
      byId('projLockCount').textContent = plural(Number(lock.actionCount || 0), 'locked contract');

      rowsBox.textContent = '';
      const assetDefs = [
        {
          label: 'Lockfile',
          path: 'webrail.lock',
          ok: Boolean(lock.exists),
          status: lock.exists ? plural(Number(lock.actionCount || 0), 'contract') : 'Not created',
        },
        {
          label: 'Typed SDK',
          path: '.webrail/generated.d.ts',
          ok: Boolean(types.exists),
          status: types.exists ? 'Ready' : 'Not generated',
        },
        {
          label: 'Offline fixtures',
          path: '.webrail/fixtures/',
          ok: Number(fixtures.count || 0) > 0,
          status: Number(fixtures.count || 0) > 0 ? plural(Number(fixtures.count || 0), 'fixture') : '0 fixtures',
        },
        {
          label: '0ms CI workflow',
          path: '.github/workflows/webrail-check.yml',
          ok: Boolean(ci.exists),
          status: ci.exists ? 'Active' : 'Not set',
        },
      ];
      assetDefs.forEach((a) => {
        const row = el('div', 'prow');
        const left = el('div', 'prow-main');
        left.appendChild(el('div', 'row-title', a.label));
        left.appendChild(el('div', 'row-sub mono', a.path));
        row.appendChild(left);
        row.appendChild(makeState(a.ok ? 'ok' : 'idle', a.status));
        rowsBox.appendChild(row);
      });

      toolsBox.textContent = '';
      if (tools.length === 0) {
        const empty = el('div', 'prow');
        empty.appendChild(el('span', 'row-sub', 'No promoted tools yet. Click Pin to project on any inspection or trace.'));
        toolsBox.appendChild(empty);
        return;
      }

      tools.forEach((tool) => {
        const row = el('div', 'prow tool-row');
        const top = el('div', 'tool-row-top');
        const info = el('div', 'prow-main');
        const titleLine = el('div', 'row-title mono', String(tool.slug || ''));
        titleLine.title = String(tool.slug || '');
        info.appendChild(titleLine);
        const subLine = el('div', 'row-sub', String(tool.domain || '') + ' / ' + String(tool.intent || ''));
        subLine.title = String(tool.domain || '') + ' / ' + String(tool.intent || '');
        info.appendChild(subLine);
        top.appendChild(info);

        const acts = el('div', 'tool-row-actions');
        if (tool.pinned) acts.appendChild(el('span', 'tag is-accent', 'MCP pinned'));
        const copyBtn = el('button', 'btn btn-sm', 'Copy TS SDK');
        copyBtn.type = 'button';
        copyBtn.onclick = () => {
          copyText(String(tool.sdkSnippet || ''), null);
          copyBtn.textContent = 'Copied';
          setTimeout(() => { copyBtn.textContent = 'Copy TS SDK'; }, 1400);
        };
        const sdkToggle = el('button', 'link-btn', 'View');
        sdkToggle.type = 'button';
        acts.appendChild(copyBtn);
        acts.appendChild(sdkToggle);
        top.appendChild(acts);
        row.appendChild(top);

        const sdkWrap = el('div', 'tool-sdk-wrap');
        sdkWrap.hidden = true;
        sdkWrap.appendChild(el('pre', 'promote-sdk', String(tool.sdkSnippet || '')));
        sdkToggle.onclick = () => {
          sdkWrap.hidden = !sdkWrap.hidden;
          sdkToggle.textContent = sdkWrap.hidden ? 'View' : 'Hide';
        };
        row.appendChild(sdkWrap);
        toolsBox.appendChild(row);
      });
    }

    function renderPolicyPanel(proj) {
      const statusBox = byId('policyStatusRows');
      const editorBox = byId('policyEditorBox');
      const sourceTag = byId('policySourceTag');
      if (!statusBox || !editorBox) return;

      const loaded = proj.policy || {};
      const pol = loaded.policy || {};
      const exists = Boolean(loaded.exists);
      const source = String(loaded.source || (exists ? 'file' : 'default'));
      const revision = String(loaded.revision || 'default');
      const hasError = Boolean(proj.policyError);
      const isEnvManaged = source === 'env';
      const writable = loaded.writable !== false && !isEnvManaged && !hasError;
      cachedPolicyData = pol;
      cachedPolicyMeta = {
        revision,
        source,
        writable,
        policyError: proj.policyError || null,
      };

      if (sourceTag) {
        sourceTag.textContent = hasError
          ? 'error'
          : isEnvManaged
            ? 'env'
            : exists
              ? String(pol.mode || 'enforce')
              : 'default';
        sourceTag.className = 'tag mono' + (hasError ? ' is-crit' : isEnvManaged ? ' is-warn' : exists ? (pol.mode === 'audit' ? ' is-warn' : ' is-ok') : '');
      }

      statusBox.textContent = '';

      if (hasError) {
        const errRow = el('div', 'prow');
        errRow.appendChild(makeState('err', publicText(proj.policyError.error || 'Policy file error')));
        statusBox.appendChild(errRow);
      }

      const fileRow = el('div', 'prow');
      const fileInfo = el('div', 'prow-main');
      const policyMode = String(pol.mode || 'enforce');
      fileInfo.appendChild(el('div', 'row-title mono', isEnvManaged ? 'WEBRAIL_POLICY_PATH' : 'webrail.policy.json'));
      fileInfo.appendChild(el('div', 'row-sub', isEnvManaged
        ? 'Loaded from environment variable (read-only in Studio).'
        : hasError
          ? 'Malformed policy file. Save is disabled to avoid overwriting your rules.'
          : exists
            ? (policyMode === 'audit' ? 'Audit mode (logging only)' : ('Enforcing project rules (' + policyMode + ')'))
            : 'Using default baseline. Create a project policy to cap spend or block domains.'));
      fileRow.appendChild(fileInfo);
      if (!exists && !isEnvManaged) {
        const initBtn = el('button', 'btn btn-sm btn-primary', 'Create webrail.policy.json');
        initBtn.id = 'policyInitBtn';
        initBtn.type = 'button';
        initBtn.onclick = initPolicyFromUi;
        fileRow.appendChild(initBtn);
      } else if (hasError) {
        fileRow.appendChild(makeState('err', 'Invalid'));
      } else if (isEnvManaged) {
        fileRow.appendChild(makeState('warn', 'Read-only'));
      } else if (policyMode === 'audit') {
        fileRow.appendChild(makeState('warn', 'Audit only'));
      } else {
        fileRow.appendChild(makeState('ok', 'Active'));
      }
      statusBox.appendChild(fileRow);

      const pciRow = el('div', 'prow');
      pciRow.appendChild(el('span', 'row-title', 'Zero-PCI card guard'));
      pciRow.appendChild(makeState('ok', 'Locked ON'));
      statusBox.appendChild(pciRow);

      const defs = pol.defaults || {};
      const denyList = Array.isArray(pol.denyDomains) ? pol.denyDomains : [];
      const allowList = Array.isArray(pol.allowDomains) ? pol.allowDomains : [];

      const summaryRow = el('div', 'prow');
      summaryRow.appendChild(el('span', 'row-sub', 'Domain rules'));
      summaryRow.appendChild(el('span', 'row-aside is-muted', plural(allowList.length, 'allow') + ' · ' + plural(denyList.length, 'deny')));
      statusBox.appendChild(summaryRow);

      editorBox.textContent = '';
      if (!exists) {
        editorBox.hidden = true;
        return;
      }
      editorBox.hidden = false;

      if (!writable) {
        const banner = el(
          'div',
          hasError ? 'policy-err' : 'policy-warn-banner',
          hasError
            ? 'Save disabled: fix syntax or validation errors in webrail.policy.json on disk before editing here.'
            : 'Read-only: active policy is controlled by WEBRAIL_POLICY_PATH. Edit that file directly to update rules.',
        );
        banner.id = 'policyReadonlyBanner';
        editorBox.appendChild(banner);
      }

      const row2 = el('div', 'policy-row-2');
      const modeField = el('div', 'policy-field');
      modeField.appendChild(el('label', '', 'Enforcement mode'));
      const modeSel = el('select', 'policy-select');
      modeSel.id = 'policyModeSelect';
      modeSel.disabled = !writable;
      ['enforce', 'audit'].forEach((m) => {
        const opt = document.createElement('option');
        opt.value = m;
        opt.textContent = m;
        if (pol.mode === m) opt.selected = true;
        modeSel.appendChild(opt);
      });
      modeField.appendChild(modeSel);

      const maxWriteField = el('div', 'policy-field');
      maxWriteField.appendChild(el('label', '', 'Default max write (USD)'));
      const maxWriteInp = el('input', 'num');
      maxWriteInp.id = 'policyMaxWriteInput';
      maxWriteInp.type = 'number';
      maxWriteInp.min = '0';
      maxWriteInp.step = '1';
      maxWriteInp.placeholder = '5000';
      maxWriteInp.disabled = !writable;
      if (defs.maxWriteUsd !== undefined && defs.maxWriteUsd !== null) maxWriteInp.value = String(defs.maxWriteUsd);
      maxWriteField.appendChild(maxWriteInp);

      row2.appendChild(modeField);
      row2.appendChild(maxWriteField);
      editorBox.appendChild(row2);

      const watchField = el('div', 'policy-field');
      watchField.appendChild(el('label', '', 'Require review above (USD)'));
      const watchInp = el('input', 'num');
      watchInp.id = 'policyWatchUsdInput';
      watchInp.type = 'number';
      watchInp.min = '0';
      watchInp.step = '1';
      watchInp.placeholder = '500';
      watchInp.disabled = !writable;
      if (defs.requireWatchInBrowserAboveUsd !== undefined && defs.requireWatchInBrowserAboveUsd !== null) {
        watchInp.value = String(defs.requireWatchInBrowserAboveUsd);
      }
      watchField.appendChild(watchInp);
      editorBox.appendChild(watchField);

      const denyField = el('div', 'policy-field');
      denyField.appendChild(el('label', '', 'Denied domains (comma-separated)'));
      const denyInp = el('input', 'mono');
      denyInp.id = 'policyDenyDomainsInput';
      denyInp.type = 'text';
      denyInp.placeholder = 'e.g. blocked.example.com, *.internal.corp';
      denyInp.disabled = !writable;
      denyInp.value = denyList.join(', ');
      denyField.appendChild(denyInp);
      editorBox.appendChild(denyField);

      const feedbackBox = el('div', '');
      feedbackBox.id = 'policySaveFeedback';
      feedbackBox.hidden = true;
      editorBox.appendChild(feedbackBox);

      const foot = el('div', 'tool-row-top');
      foot.appendChild(el('span', 'row-sub', writable ? 'Git-safe · zero secrets enforced' : 'Editing locked until file is writable'));
      const saveBtn = el('button', 'btn btn-sm btn-primary', 'Save policy');
      saveBtn.id = 'policySaveBtn';
      saveBtn.type = 'button';
      saveBtn.disabled = !writable;
      saveBtn.onclick = savePolicyFromUi;
      foot.appendChild(saveBtn);
      editorBox.appendChild(foot);
    }

    async function initPolicyFromUi() {
      const btn = byId('policyInitBtn');
      if (btn) {
        btn.disabled = true;
        btn.textContent = 'Creating...';
      }
      try {
        const res = await fetch('/api/policy', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ action: 'init' }),
        });
        await readJsonSafe(res);
        await loadProjectWorkspace();
      } catch {
        if (btn) {
          btn.disabled = false;
          btn.textContent = 'Create webrail.policy.json';
        }
      }
    }

    async function savePolicyFromUi() {
      const btn = byId('policySaveBtn');
      const fb = byId('policySaveFeedback');
      if (!cachedPolicyData || !cachedPolicyMeta.writable) return;
      const modeVal = byId('policyModeSelect').value === 'audit' ? 'audit' : 'enforce';
      const maxWriteRaw = byId('policyMaxWriteInput').value.trim();
      const watchRaw = byId('policyWatchUsdInput').value.trim();
      const denyRaw = byId('policyDenyDomainsInput').value.trim();
      const denyDomains = denyRaw
        ? denyRaw.split(',').map((s) => s.trim()).filter(Boolean)
        : [];
      const nextDefaults = Object.assign({}, cachedPolicyData.defaults || {
        allowRead: true,
        allowWrite: true,
        requireIdempotencyKeyForWrites: true,
      });
      if (maxWriteRaw !== '') nextDefaults.maxWriteUsd = Number(maxWriteRaw);
      else delete nextDefaults.maxWriteUsd;
      if (watchRaw !== '') nextDefaults.requireWatchInBrowserAboveUsd = Number(watchRaw);
      else delete nextDefaults.requireWatchInBrowserAboveUsd;

      const nextPolicy = Object.assign({}, cachedPolicyData, {
        version: 1,
        mode: modeVal,
        zeroPci: true,
        defaults: nextDefaults,
        denyDomains,
      });

      if (btn) {
        btn.disabled = true;
        btn.textContent = 'Saving...';
      }
      if (fb) {
        fb.hidden = true;
        fb.textContent = '';
        fb.className = '';
      }
      try {
        const res = await fetch('/api/policy', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            action: 'save',
            policy: nextPolicy,
            expectedRevision: cachedPolicyMeta.revision,
          }),
        });
        const out = await readJsonSafe(res);
        if (!res.ok || !out.ok) {
          if (fb) {
            fb.hidden = false;
            fb.className = 'policy-err';
            fb.textContent = publicText(out.error || ('Save failed (' + res.status + ')'));
          }
          return;
        }
        await loadProjectWorkspace();
        const fbAfter = byId('policySaveFeedback');
        if (fbAfter) {
          fbAfter.hidden = false;
          fbAfter.className = 'policy-ok-msg';
          fbAfter.textContent = 'Saved webrail.policy.json';
        }
      } catch (err) {
        if (fb) {
          fb.hidden = false;
          fb.className = 'policy-err';
          fb.textContent = String(err && err.message ? err.message : 'Save failed');
        }
      } finally {
        const btnAfter = byId('policySaveBtn');
        if (btnAfter) {
          btnAfter.disabled = !cachedPolicyMeta.writable;
          btnAfter.textContent = 'Save policy';
        }
      }
    }

    async function checkPolicyRuleFromUi() {
      const domain = (byId('polCheckDomain').value || '').trim();
      const actionKind = byId('polCheckKind').value === 'write' ? 'write' : 'read';
      const usdRaw = (byId('polCheckUsd').value || '').trim();
      const outBox = byId('polCheckResult');
      if (!domain) {
        outBox.hidden = false;
        outBox.textContent = '';
        outBox.appendChild(makeState('warn', 'Enter a domain to evaluate.'));
        return;
      }
      try {
        const res = await fetch('/api/policy', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            action: 'check',
            domain,
            actionKind,
            ...(usdRaw !== '' ? { amountUsd: Number(usdRaw) } : {}),
          }),
        });
        const data = await readJsonSafe(res);
        outBox.hidden = false;
        outBox.textContent = '';
        if (!res.ok || !data.ok || !data.evaluation) {
          outBox.appendChild(makeState('err', publicText(data.error || 'Policy check failed')));
          return;
        }
        const ev = data.evaluation;
        const kind = ev.decision === 'deny' ? 'err' : ev.decision === 'require_watch' ? 'warn' : 'ok';
        const label = ev.decision === 'deny'
          ? ('Deny: ' + publicText(ev.reason || ev.code || 'Blocked'))
          : ev.decision === 'require_watch'
            ? ('Require review: ' + publicText(ev.reason || 'Exceeds threshold'))
            : (ev.wouldDecision ? ('Allow (audit would ' + ev.wouldDecision + ')') : ('Allow ' + actionKind + ' on ' + domain));
        outBox.appendChild(makeState(kind, label));
      } catch (err) {
        outBox.hidden = false;
        outBox.textContent = '';
        outBox.appendChild(makeState('err', String(err && err.message ? err.message : 'Policy check failed')));
      }
    }

    async function loadProjectWorkspace() {
      try {
        const [projRes, percRes] = await Promise.all([
          fetch('/api/project'),
          fetch('/api/perception'),
        ]);
        if (projRes.ok) {
          const proj = await projRes.json();
          renderProjectAssets(proj);
          renderPolicyPanel(proj);
          const imp = proj.impact || {};
          const projRec = proj.receipt || null;
          byId('projSavedUsd').textContent = fmtUsd(Number(imp.estimatedUsdSaved || 0));
          byId('projSavedTokens').textContent = plural(Number(imp.estimatedTokensSaved || 0), 'token') + ' saved';
          byId('projTotalRuns').textContent = fmtNum(Number(imp.totalCalls || 0));
          byId('projDirectRuns').textContent = plural(Number(imp.directCalls || 0), 'direct HTTP call');
          cachedProjectImpact = Object.assign({}, cachedProjectImpact, {
            totalCalls: Number(imp.totalCalls || 0),
            directCalls: Number(imp.directCalls || 0),
            vcrReplayCalls: Number(imp.vcrReplayCalls || 0),
            browserCalls: Number(imp.browserCalls || 0),
            totalLatencyMs: Number(imp.totalLatencyMs || 0),
            estimatedTokensSaved: Number(imp.estimatedTokensSaved || 0),
            estimatedUsdSaved: Number(imp.estimatedUsdSaved || 0),
            estimatedMsSaved: Number(imp.estimatedMsSaved || 0),
            ...(projRec ? { receipt: projRec } : {}),
          });
        }
        if (percRes.ok) {
          const perc = await percRes.json();
          byId('projSavedTime').textContent = perc.estimatedTimeSavedLabel || '0ms';
          cachedProjectImpact = Object.assign({}, cachedProjectImpact, {
            estimatedTimeSavedLabel: String(perc.estimatedTimeSavedLabel || '0ms'),
            ...(!cachedProjectImpact.receipt && perc.receipt ? { receipt: perc.receipt } : {}),
          });
        }
      } catch {}
      await loadFlightTraces();
    }

    byId('projectRefreshBtn').addEventListener('click', () => loadProjectWorkspace());
    byId('polCheckBtn').addEventListener('click', () => checkPolicyRuleFromUi());
    byId('traceSearchInput').addEventListener('input', () => {
      clearTimeout(traceSearchTimer);
      traceSearchTimer = setTimeout(loadFlightTraces, 120);
    });
    document.querySelectorAll('[data-trace-filter]').forEach((chip) => {
      chip.addEventListener('click', () => {
        activeTraceFilter = chip.dataset.traceFilter || 'all';
        document.querySelectorAll('[data-trace-filter]').forEach((c) => {
          c.classList.toggle('active', c === chip);
        });
        loadFlightTraces();
      });
    });

    /* ---------- Local Shareable Surfaces (100% local Canvas PNGs & Privacy-Gated Replay Share) ---------- */
    function formatRamAvoidedMb(mb) {
      const val = Math.max(0, Number(mb || 0));
      if (val >= 1024) return (val / 1024).toFixed(1).replace(/\\.0$/, '') + ' GB';
      return fmtNum(Math.round(val)) + ' MB';
    }

    function formatCompactTokensUi(tokens) {
      const n = Math.max(0, Math.round(Number(tokens || 0)));
      if (n >= 1000000) return (n / 1000000).toFixed(2) + 'M';
      if (n >= 10000) return (n / 1000).toFixed(1) + 'k';
      return fmtNum(n);
    }

    function isPrivateIpv4Octets(ip) {
      const parts = String(ip || '').split('.').map(Number);
      if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
      const a = parts[0], b = parts[1], c = parts[2], d = parts[3];
      if (a === 0 || a === 10 || a === 127) return true;
      if (a === 168 && b === 63 && c === 129 && d === 16) return true;
      if (a === 169 && b === 254) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
      if (a === 192 && b === 88 && c === 99) return true;
      if (a === 192 && b === 168) return true;
      if (a === 198 && (b === 18 || b === 19)) return true;
      if (a === 198 && b === 51 && c === 100) return true;
      if (a === 203 && b === 0 && c === 113) return true;
      if (a === 100 && b >= 64 && b <= 127) return true;
      if (a >= 224) return true;
      return false;
    }

    function parseIpv6HextetsUi(raw) {
      const noZone = String(raw || '').trim().toLowerCase().replace(/^\\[|\\]$/g, '').split('%')[0];
      if (!noZone || noZone.indexOf(':') === -1) return null;
      let normalized = noZone;
      const lastColon = noZone.lastIndexOf(':');
      const tail = lastColon >= 0 ? noZone.slice(lastColon + 1) : '';
      if (tail.indexOf('.') !== -1) {
        if (!/^\\d{1,3}(?:\\.\\d{1,3}){3}$/.test(tail)) return null;
        const octs = tail.split('.').map(Number);
        if (octs.length !== 4 || octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        const hi = ((octs[0] << 8) | octs[1]).toString(16);
        const lo = ((octs[2] << 8) | octs[3]).toString(16);
        normalized = noZone.slice(0, lastColon + 1) + hi + ':' + lo;
      }
      const halves = normalized.split('::');
      if (halves.length > 2) return null;
      const left = halves[0] === '' ? [] : halves[0].split(':');
      const right = halves.length === 2 && halves[1] !== '' ? halves[1].split(':') : [];
      if (halves.length === 1 && left.length !== 8) return null;
      if (halves.length === 2 && left.length + right.length >= 8) return null;
      const missing = halves.length === 2 ? (8 - (left.length + right.length)) : 0;
      const full = left.concat(Array(missing).fill('0'), right);
      if (full.length !== 8) return null;
      const out = [];
      for (let i = 0; i < full.length; i++) {
        if (!/^[0-9a-f]{1,4}$/.test(full[i])) return null;
        out.push(parseInt(full[i], 16));
      }
      return out;
    }

    function isPrivateIpv6Literal(host) {
      const clean = String(host || '').trim().toLowerCase().replace(/^\\[|\\]$/g, '').split('%')[0];
      if (!clean || clean.indexOf(':') === -1) return false;
      const h = parseIpv6HextetsUi(clean);
      if (!h) return true;
      const h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4], h5 = h[5], h6 = h[6], h7 = h[7];
      // IPv4-mapped (::ffff:a.b.c.d) & deprecated IPv4-compatible (::a.b.c.d, ::, ::1)
      if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && (h5 === 0xffff || h5 === 0)) {
        if (h5 === 0) return true;
        const v4 = [((h6 >> 8) & 0xff), (h6 & 0xff), ((h7 >> 8) & 0xff), (h7 & 0xff)].join('.');
        return isPrivateIpv4Octets(v4);
      }
      // Fail-closed: allow ONLY Global Unicast 2000::/3 minus Teredo, Benchmarking, ORCHID, Documentation, 6to4
      if ((h0 & 0xe000) !== 0x2000) return true;
      if (h0 === 0x2001 && h1 === 0x0000) return true;
      if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0x0000) return true;
      if (h0 === 0x2001 && (h1 & 0xfff0) === 0x0010) return true;
      if (h0 === 0x2001 && h1 === 0x0db8) return true;
      if (h0 === 0x2002) return true;
      if (h0 === 0x3fff && (h1 & 0xf000) === 0x0000) return true;
      return false;
    }

    function isLocalOrPrivateReplayDomain(domain, rawUrl) {
      const RAW_USERINFO_RE = /^[a-z][a-z0-9+.-]*:\\/\\/[^/?#]*@/i;
      const SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;
      const HTTP_SCHEME_RE = /^https?:\\/\\//i;
      const HOST_PORT_RE = /^[a-z0-9.-]+:\\d+(?:[/?#]|$)/i;

      const checkHost = (h) => {
        let host = String(h || '').trim().toLowerCase();
        if (!host || host === 'unknown') return true;
        if (/[\\x00-\\x1f\\x7f\\s@]/.test(host)) return true;
        if (RAW_USERINFO_RE.test(host)) return true;
        // Reject any non-http(s):// scheme BEFORE stripping protocol
        if (host.indexOf('://') !== -1) {
          if (!HTTP_SCHEME_RE.test(host)) return true;
          host = host.replace(HTTP_SCHEME_RE, '');
        } else if (
          SCHEME_RE.test(host) &&
          !HOST_PORT_RE.test(host) &&
          host.indexOf('::') === -1 &&
          !/^[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){2,7}$/i.test(host)
        ) {
          return true;
        }
        host = host.split('/')[0].split('?')[0].split('#')[0];
        if (host.startsWith('[')) {
          const endBracket = host.indexOf(']');
          if (endBracket === -1) return true;
          host = host.slice(1, endBracket);
        } else {
          const fc = host.indexOf(':');
          const lc = host.lastIndexOf(':');
          if (fc > 0 && fc === lc) {
            host = host.replace(/:\\d+$/, '');
          }
        }
        const zoneIdx = host.indexOf('%');
        if (zoneIdx >= 0) host = host.slice(0, zoneIdx);
        host = host.replace(/\\.+$/, '');
        if (!host) return true;

        // Strict IPv6 literal check ONLY when host contains ':' (never false-positives fcc.gov / fcdn.com / fdic.gov!)
        if (host.indexOf(':') >= 0) {
          if (isPrivateIpv6Literal(host)) return true;
          try {
            const parsedV6 = new URL('http://[' + host + ']/');
            const normV6 = parsedV6.hostname.toLowerCase().replace(/^\\[|\\]$/g, '');
            return isPrivateIpv6Literal(normV6);
          } catch {
            return true;
          }
        }

        // Normalize numeric / octal / hex / shorthand IPv4 via WHATWG URL parser
        try {
          const parsedHost = new URL('http://' + host + '/');
          host = parsedHost.hostname.toLowerCase().replace(/^\\[|\\]$/g, '').replace(/\\.+$/, '');
        } catch {
          return true;
        }
        if (!host) return true;
        if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host)) {
          return isPrivateIpv4Octets(host);
        }
        if (host.indexOf('.') === -1) return true;
        if (host === 'metadata.google.internal' || host === 'metadata.goog') return true;
        if (/(^|\\.)(localhost|local|internal|intranet|corp|lan|home|arpa|private|test|invalid|onion|localdomain)$/.test(host)) {
          return true;
        }
        return false;
      };
      if (domain !== undefined && domain !== null && String(domain).trim() !== '' && checkHost(domain)) {
        return true;
      }
      if (rawUrl) {
        const rawStr = String(rawUrl).trim();
        if (!HTTP_SCHEME_RE.test(rawStr)) return true;
        if (RAW_USERINFO_RE.test(rawStr)) return true;
        try {
          const parsed = new URL(rawStr);
          if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return true;
          if (parsed.username || parsed.password) return true;
          if (checkHost(parsed.hostname)) return true;
        } catch {
          return true;
        }
      }
      if ((!domain || !String(domain).trim()) && !rawUrl) return true;
      return false;
    }

    function evaluateReplayShareEligibility(replay) {
      if (!replay || !replay.trace) {
        return { eligible: false, reason: 'Local or internal traces cannot be shared publicly' };
      }
      const tr = replay.trace;
      if (replay.integrityVerified !== true) {
        return { eligible: false, reason: 'Tampered traces cannot be shared' };
      }
      const method = String((tr.request && tr.request.method) || 'GET').trim().toUpperCase();
      const hasSpend = Boolean(tr.request && Number(tr.request.estimatedSpendUsd || 0) > 0);
      const hasIdem = Boolean(
        (tr.request && (tr.request.idempotencyKeyHash || tr.request.idempotencyKeyPreview)) ||
        (tr.guardrails && tr.guardrails.idempotency && tr.guardrails.idempotency !== 'na'),
      );
      if (
        tr.actionKind !== 'read' ||
        (method !== 'GET' && method !== 'HEAD') ||
        hasSpend ||
        hasIdem ||
        (tr.request && tr.request.dryRun === true) ||
        (tr.policy && tr.policy.decision !== 'allow') ||
        tr.mode === 'blocked' ||
        tr.mode === 'dry_run'
      ) {
        return { eligible: false, reason: 'Write traces cannot be shared publicly' };
      }
      if (tr.response && tr.response.accessBoundary === 'login_wall') {
        return { eligible: false, reason: 'Login-walled traces cannot be shared publicly' };
      }
      if (
        tr.isInternal === true ||
        tr.frontDoor === 'studio_ap402' ||
        (tr.guardrails && (tr.guardrails.csrfVerified === true || tr.guardrails.ssrf === 'blocked')) ||
        isLocalOrPrivateReplayDomain(tr.domain, tr.request && tr.request.url)
      ) {
        return { eligible: false, reason: 'Local or internal traces cannot be shared publicly' };
      }
      if (tr.guardrails && tr.guardrails.zeroPci === 'blocked') {
        return { eligible: false, reason: 'Sensitive traces cannot be shared publicly' };
      }
      return { eligible: true, reason: '' };
    }

    function gradeToneForLetter(letter) {
      if (letter === 'A+' || letter === 'A') return 'ok';
      if (letter === 'B') return 'accent';
      if (letter === 'C') return 'warn';
      return 'err';
    }

    function gradeLabelForLetter(letter, boundary) {
      if (boundary && boundary !== 'public_ok') return humanizeBoundary(boundary).label;
      if (letter === 'A+' || letter === 'A') return 'Agent-ready';
      if (letter === 'B') return 'Good direct read';
      if (letter === 'C') return 'High HTML tax';
      return 'Agent friction';
    }

    function computeInspectGrade(data) {
      const ps = (data && data.pageState) || {};
      const m = ps.metrics || {};
      const boundary = String(ps.accessBoundary || m.accessBoundary || 'public_ok');
      const canonical = data && data.agentGrade;
      if (canonical && typeof canonical.grade === 'string') {
        return {
          grade: canonical.grade,
          score: Number(canonical.score || 0),
          tone: gradeToneForLetter(canonical.grade),
          label: gradeLabelForLetter(canonical.grade, canonical.accessBoundary || boundary),
          headline: String(canonical.headline || ''),
          siteOwnerCta: String(canonical.siteOwnerCta || ''),
          hasWellKnownManifest: canonical.hasWellKnownManifest === true,
        };
      }
      // Exact 6-tier fallback matching canonical computeAgentReadinessGrade (A+ | A | B | C | D | F)
      if (boundary === 'robots_disallowed') {
        return { grade: 'F', score: 10, tone: 'err', label: 'Disallowed by robots.txt', hasWellKnownManifest: false };
      }
      if (boundary === 'bot_or_waf_block') {
        return { grade: 'F', score: 15, tone: 'err', label: 'Bot or WAF wall', hasWellKnownManifest: false };
      }
      if (boundary === 'http_error') {
        return { grade: 'F', score: 20, tone: 'err', label: 'HTTP error', hasWellKnownManifest: false };
      }
      if (boundary === 'login_wall') {
        return { grade: 'D', score: 35, tone: 'err', label: 'Login required', hasWellKnownManifest: false };
      }
      if (boundary === 'rate_limited') {
        return { grade: 'D', score: 40, tone: 'err', label: 'Rate limited', hasWellKnownManifest: false };
      }
      if (boundary === 'spa_shell' || ps.needsBrowser === true) {
        return { grade: 'D', score: 45, tone: 'err', label: 'Client-side app', hasWellKnownManifest: false };
      }
      const ab = (data && data.actionBot) || null;
      const hasWellKnownManifest = Boolean(data && data.agentGrade && data.agentGrade.hasWellKnownManifest);
      let pts = 55;
      const ms = Number((data && data.httpLatencyMs) || 0);
      if (ms <= 150) pts += 25;
      else if (ms <= 300) pts += 20;
      else if (ms <= 600) pts += 14;
      else if (ms <= 1200) pts += 8;
      else if (ms <= 2500) pts += 3;
      if (hasWellKnownManifest) pts += 15;
      const scanActions = ab ? ((Array.isArray(ab.jsEndpoints) ? ab.jsEndpoints.length : 0) + (Array.isArray(ab.candidates) ? ab.candidates.length : 0)) : 0;
      const discoveredActions = (Array.isArray(ps.actions) ? ps.actions.length : 0) + (Array.isArray(ps.forms) ? ps.forms.length : 0) + scanActions;
      if (discoveredActions >= 8) pts += 12;
      else if (discoveredActions >= 3) pts += 8;
      else if (discoveredActions >= 1) pts += 5;
      const rawTok = Number(m.rawHtmlEstimatedTokens || 0);
      const outTok = Number(m.pageStateEstimatedTokens || 0);
      const ratio = Number(m.compressionRatio || 0) || (rawTok > 0 && outTok > 0 ? (rawTok / Math.max(outTok, 1)) : 1);
      if (ratio >= 15) pts += 15;
      else if (ratio >= 6) pts += 10;
      else if (ratio >= 2) pts += 6;
      const scanStructured = ab ? ((Array.isArray(ab.feedsAndSpecs) ? ab.feedsAndSpecs.length : 0) + (Array.isArray(ab.jsonLdActions) ? ab.jsonLdActions.length : 0)) : 0;
      const structuredSignals = (ps.rawApiData ? 1 : 0) + ((Array.isArray(ps.tables) && ps.tables.length > 0) ? 1 : 0) + scanStructured;
      if ((Array.isArray(ps.items) && ps.items.length > 0) || structuredSignals > 0) pts += 5;
      const score = Math.max(0, Math.min(100, Math.round(pts)));
      const letter = score >= 92 ? 'A+' : score >= 80 ? 'A' : score >= 68 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
      return {
        grade: letter,
        score,
        tone: gradeToneForLetter(letter),
        label: gradeLabelForLetter(letter, boundary),
        hasWellKnownManifest,
      };
    }

    function buildWellKnownManifest(domain, sampleUrl, candidates) {
      const cleanDomain = String(domain || 'example.com').replace(/^www\\./i, '').replace(/\\.+$/, '');
      const cleanUrl = sanitizePublicShareUrl(sampleUrl, cleanDomain) || ('https://' + cleanDomain + '/');
      const readActions = [];
      const seenIntents = new Set();
      if (Array.isArray(candidates)) {
        candidates.forEach((cand) => {
          if (readActions.length >= 4) return;
          if (!cand || typeof cand !== 'object') return;
          const bp = (cand.executableBlueprint || cand.blueprint) || cand;
          if (!bp || typeof bp !== 'object') return;
          const actionKind = String(bp.actionKind || bp.kind || '').trim().toLowerCase();
          if (actionKind !== 'read') return;
          const rawMethod = String((bp.tier1_http && bp.tier1_http.method) || bp.method || 'GET').trim().toUpperCase();
          if (rawMethod !== 'GET' && rawMethod !== 'HEAD') return;
          const intentName = String(bp.intent || '').trim();
          if (!intentName || seenIntents.has(intentName)) return;
          const rawEpVal = (bp.tier1_http && bp.tier1_http.urlTemplate) || bp.endpoint || bp.url || bp.path || '';
          const rawEp = typeof rawEpVal === 'string' ? rawEpVal.trim() : '';
          if (!rawEp || rawEp.indexOf('{{') !== -1) return;
          let resolvedEp = '';
          if (/^https?:\\/\\//i.test(rawEp)) {
            resolvedEp = sanitizePublicShareUrl(rawEp, '');
          } else if (rawEp.startsWith('/') && !rawEp.startsWith('//')) {
            try {
              resolvedEp = sanitizePublicShareUrl(new URL(rawEp, cleanUrl).toString(), '');
            } catch {
              resolvedEp = '';
            }
          }
          if (!resolvedEp || isLocalOrPrivateReplayDomain('', resolvedEp)) return;
          seenIntents.add(intentName);
          readActions.push({
            intent: intentName,
            method: rawMethod,
            endpoint: resolvedEp,
            actionKind: 'read',
          });
        });
      }
      if (readActions.length === 0) {
        readActions.push({
          intent: 'read_page',
          method: 'GET',
          endpoint: cleanUrl,
          actionKind: 'read',
        });
      }
      return JSON.stringify({
        schema: 'https://webrail.dev/schema/well-known-v1.json',
        domain: cleanDomain,
        agentReady: true,
        read: {
          entrypoint: cleanUrl,
          robotsRespected: true,
        },
        actions: readActions,
      }, null, 2);
    }

    function gradeColors(tone) {
      if (tone === 'ok') return { bg: '#ecfdf3', border: '#a7f3d0', fg: '#15803d' };
      if (tone === 'warn') return { bg: '#fffaeb', border: '#fde68a', fg: '#b54708' };
      if (tone === 'err') return { bg: '#fef3f2', border: '#fecdca', fg: '#d92d20' };
      return { bg: '#f4f1ff', border: '#ddd6fe', fg: '#6c47ff' };
    }

    function canvasRoundRect(ctx, x, y, w, h, r) {
      const rad = Math.min(r, w / 2, h / 2);
      ctx.beginPath();
      ctx.moveTo(x + rad, y);
      ctx.arcTo(x + w, y, x + w, y + h, rad);
      ctx.arcTo(x + w, y + h, x, y + h, rad);
      ctx.arcTo(x, y + h, x, y, rad);
      ctx.arcTo(x, y, x + w, y, rad);
      ctx.closePath();
    }

    function fitCanvasText(ctx, text, maxW) {
      const str = String(text || '');
      if (ctx.measureText(str).width <= maxW) return str;
      let out = str;
      while (out.length > 3 && ctx.measureText(out + '...').width > maxW) {
        out = out.slice(0, -1);
      }
      return out + '...';
    }

    function drawCanvasBackdrop(ctx, w, h) {
      ctx.fillStyle = '#f7f7f9';
      ctx.fillRect(0, 0, w, h);
      const glow = ctx.createRadialGradient(w * 0.88, h * 0.1, 20, w * 0.88, h * 0.1, w * 0.58);
      glow.addColorStop(0, 'rgba(108, 71, 255, 0.075)');
      glow.addColorStop(1, 'rgba(108, 71, 255, 0)');
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = 'rgba(19, 19, 22, 0.05)';
      for (let gx = 20; gx < w; gx += 24) {
        for (let gy = 20; gy < h; gy += 24) {
          ctx.fillRect(gx, gy, 1.2, 1.2);
        }
      }
    }

    function drawWebrailMark(ctx, x, y, size) {
      ctx.save();
      canvasRoundRect(ctx, x, y, size, size, Math.round(size * 0.25));
      ctx.fillStyle = '#131316';
      ctx.fill();
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = Math.max(1.8, size * 0.09);
      ctx.lineCap = 'round';
      const padX = size * 0.28;
      const padY = size * 0.18;
      ctx.beginPath();
      ctx.moveTo(x + padX, y + padY);
      ctx.lineTo(x + padX, y + size - padY);
      ctx.moveTo(x + size - padX, y + padY);
      ctx.lineTo(x + size - padX, y + size - padY);
      ctx.moveTo(x + size * 0.17, y + size * 0.3);
      ctx.lineTo(x + size * 0.83, y + size * 0.3);
      ctx.moveTo(x + size * 0.17, y + size * 0.5);
      ctx.lineTo(x + size * 0.83, y + size * 0.5);
      ctx.moveTo(x + size * 0.17, y + size * 0.7);
      ctx.lineTo(x + size * 0.83, y + size * 0.7);
      ctx.stroke();
      ctx.restore();
    }

    function drawPill(ctx, text, x, y, h, opts) {
      const font = (opts && opts.font) || '600 12px "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
      const padX = (opts && opts.padX) || 12;
      ctx.save();
      ctx.font = font;
      const tw = ctx.measureText(text).width;
      const pw = tw + padX * 2;
      const rx = opts && opts.alignRight ? (x - pw) : x;
      canvasRoundRect(ctx, rx, y, pw, h, (opts && opts.radius) || 8);
      ctx.fillStyle = (opts && opts.bg) || '#f4f1ff';
      ctx.fill();
      if (opts && opts.border) {
        ctx.strokeStyle = opts.border;
        ctx.lineWidth = 1;
        ctx.stroke();
      }
      ctx.fillStyle = (opts && opts.fg) || '#6c47ff';
      ctx.textBaseline = 'middle';
      ctx.fillText(text, rx + padX, y + h / 2 + 0.5);
      ctx.restore();
      return { x: rx, width: pw };
    }

    const CANVAS_SANS = '"Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';
    const CANVAS_MONO = '"Geist Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, monospace';

    function renderReportCardCanvas(canvas, model) {
      const W = 1200;
      const H = 630;
      canvas.width = W * 2;
      canvas.height = H * 2;
      const ctx = canvas.getContext('2d');
      ctx.save();
      ctx.scale(2, 2);

      drawCanvasBackdrop(ctx, W, H);

      // Main white card
      ctx.save();
      ctx.shadowColor = 'rgba(19, 19, 22, 0.07)';
      ctx.shadowBlur = 28;
      ctx.shadowOffsetY = 8;
      canvasRoundRect(ctx, 36, 30, W - 72, H - 60, 20);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.restore();
      canvasRoundRect(ctx, 36, 30, W - 72, H - 60, 20);
      ctx.strokeStyle = '#e4e4ea';
      ctx.lineWidth = 1;
      ctx.stroke();

      // Header row
      drawWebrailMark(ctx, 68, 54, 30);
      ctx.font = '600 18px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.textBaseline = 'middle';
      ctx.fillText('webrail', 108, 69);
      ctx.fillStyle = '#dfdfe4';
      ctx.fillRect(184, 57, 1, 24);
      drawPill(ctx, 'AGENT COST REPORT CARD', 200, 56, 26, {
        bg: '#f4f1ff',
        fg: '#6c47ff',
        font: '600 11.5px ' + CANVAS_SANS,
        padX: 10,
        radius: 6,
      });

      const gc = gradeColors(model.grade.tone);
      const gradePillText = 'Agent-Readiness · Grade ' + model.grade.grade + (model.grade.score ? (' (' + model.grade.score + '/100)') : '');
      drawPill(ctx, gradePillText, W - 68, 50, 38, {
        alignRight: true,
        bg: gc.bg,
        border: gc.border,
        fg: gc.fg,
        font: '600 14.5px ' + CANVAS_SANS,
        padX: 16,
        radius: 10,
      });

      ctx.fillStyle = '#ececee';
      ctx.fillRect(37, 104, W - 74, 1);

      const isFallback = model.mode === 'accelerated_browser_fallback';
      const fallbackRamVal = model.webrailRamText || ('~' + DEFAULT_BROWSER_RAM_MB + ' MB');
      const cardSubtitle = isFallback && String(model.subtitle || '').toLowerCase().indexOf('local browser fallback') === -1
        ? ('Local browser fallback · ' + String(model.webrailTimeText || '') + ' · ' + fallbackRamVal + ' browser RAM')
        : model.subtitle;

      // Hero domain + callout
      ctx.font = '700 36px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.textBaseline = 'alphabetic';
      ctx.fillText(fitCanvasText(ctx, model.domain, 700), 68, 158);

      ctx.font = '500 14.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(fitCanvasText(ctx, cardSubtitle, 700), 68, 188);

      ctx.textAlign = 'right';
      ctx.font = '700 38px ' + CANVAS_SANS;
      ctx.fillStyle = '#6c47ff';
      ctx.fillText(model.heroStat, W - 68, 158);
      ctx.font = '500 13.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(model.heroSub, W - 68, 186);
      ctx.textAlign = 'left';

      // Side-by-side comparison cards
      const cardY = 214;
      const cardH = 224;
      const cardW = 522;
      const leftX = 68;
      const rightX = 610;
      const maxTok = Math.max(model.rawTokens, model.outTokens, 1);
      const oldBarW = Math.max(18, Math.round((model.rawTokens / maxTok) * 474));
      const newBarW = Math.max(12, Math.round((model.outTokens / maxTok) * 474));

      // Left: Standard browser
      canvasRoundRect(ctx, leftX, cardY, cardW, cardH, 14);
      ctx.fillStyle = '#fafafb';
      ctx.fill();
      ctx.strokeStyle = '#e5e5eb';
      ctx.lineWidth = 1;
      ctx.stroke();

      ctx.font = '600 15px ' + CANVAS_SANS;
      ctx.fillStyle = '#2f3037';
      ctx.textBaseline = 'middle';
      ctx.fillText('Standard browser', leftX + 24, cardY + 30);
      drawPill(ctx, model.browserMeasured ? 'Chromium measured' : 'raw HTML + LLM', leftX + cardW - 24, cardY + 18, 24, {
        alignRight: true,
        bg: '#efeff3',
        fg: '#4b4c58',
        font: '500 12px ' + CANVAS_SANS,
        padX: 10,
        radius: 6,
      });

      ctx.textBaseline = 'alphabetic';
      ctx.font = '700 34px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      const rawMainStr = model.rawTokens > 0 ? fmtNum(model.rawTokens) : 'n/a';
      ctx.fillText(rawMainStr, leftX + 24, cardY + 86);
      const rawMainW = ctx.measureText(rawMainStr).width;
      ctx.font = '500 15px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(' tokens', leftX + 24 + rawMainW + 2, cardY + 86);

      canvasRoundRect(ctx, leftX + 24, cardY + 104, 474, 8, 4);
      ctx.fillStyle = '#ececf0';
      ctx.fill();
      canvasRoundRect(ctx, leftX + 24, cardY + 104, oldBarW, 8, 4);
      ctx.fillStyle = '#b9bac6';
      ctx.fill();

      ctx.fillStyle = '#ececee';
      ctx.fillRect(leftX + 1, cardY + 136, cardW - 2, 1);
      const oldSpecs = [
        ['TIME', model.browserTimeText, model.browserMeasured ? 'measured' : 'browser + LLM, est.'],
        ['BROWSER RAM', model.browserRamText, model.browserMeasured ? 'measured' : 'typical Chromium'],
        ['LLM COST', model.browserCostText, 'per run, est.'],
      ];
      oldSpecs.forEach((sp, idx) => {
        const sx = leftX + idx * (cardW / 3);
        if (idx > 0) {
          ctx.fillStyle = '#ececee';
          ctx.fillRect(sx, cardY + 137, 1, cardH - 138);
        }
        ctx.font = '600 11.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(sp[0], sx + 20, cardY + 160);
        ctx.font = '600 18px ' + CANVAS_SANS;
        ctx.fillStyle = '#131316';
        ctx.fillText(fitCanvasText(ctx, sp[1], cardW / 3 - 28), sx + 20, cardY + 186);
        ctx.font = '500 12px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(fitCanvasText(ctx, sp[2], cardW / 3 - 28), sx + 20, cardY + 208);
      });

      // Right: webrail direct HTTP
      canvasRoundRect(ctx, rightX, cardY, cardW, cardH, 14);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.strokeStyle = 'rgba(108, 71, 255, 0.36)';
      ctx.lineWidth = 1.5;
      ctx.stroke();

      ctx.font = '600 15px ' + CANVAS_SANS;
      ctx.fillStyle = '#6c47ff';
      ctx.textBaseline = 'middle';
      ctx.fillText('webrail', rightX + 24, cardY + 30);
      drawPill(ctx, isFallback ? 'browser fallback' : 'direct HTTP', rightX + cardW - 24, cardY + 18, 24, {
        alignRight: true,
        bg: isFallback ? '#fffaeb' : '#f4f1ff',
        fg: isFallback ? '#b54708' : '#6c47ff',
        font: '600 12px ' + CANVAS_SANS,
        padX: 10,
        radius: 6,
      });

      ctx.textBaseline = 'alphabetic';
      ctx.font = '700 34px ' + CANVAS_SANS;
      ctx.fillStyle = '#6c47ff';
      const outMainStr = fmtNum(model.outTokens);
      ctx.fillText(outMainStr, rightX + 24, cardY + 86);
      const outMainW = ctx.measureText(outMainStr).width;
      ctx.font = '500 15px ' + CANVAS_SANS;
      ctx.fillStyle = 'rgba(108, 71, 255, 0.78)';
      ctx.fillText(' tokens', rightX + 24 + outMainW + 2, cardY + 86);

      canvasRoundRect(ctx, rightX + 24, cardY + 104, 474, 8, 4);
      ctx.fillStyle = '#f2effe';
      ctx.fill();
      canvasRoundRect(ctx, rightX + 24, cardY + 104, newBarW, 8, 4);
      ctx.fillStyle = '#6c47ff';
      ctx.fill();

      ctx.fillStyle = '#ececee';
      ctx.fillRect(rightX + 1, cardY + 136, cardW - 2, 1);
      const newSpecs = isFallback
        ? [
            ['TIME', model.webrailTimeText, 'local browser, measured', '#6c47ff'],
            ['BROWSER RAM', fallbackRamVal, 'local browser fallback', '#b54708'],
            ['LLM COST', '$0.00', '0 runtime LLM calls', '#15803d'],
          ]
        : [
            ['TIME', model.webrailTimeText, 'direct HTTP, measured', '#6c47ff'],
            ['BROWSER RAM', '0 MB', 'no browser launched', '#15803d'],
            ['LLM COST', '$0.00', '0 runtime LLM calls', '#15803d'],
          ];
      newSpecs.forEach((sp, idx) => {
        const sx = rightX + idx * (cardW / 3);
        if (idx > 0) {
          ctx.fillStyle = '#ececee';
          ctx.fillRect(sx, cardY + 137, 1, cardH - 138);
        }
        ctx.font = '600 11.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(sp[0], sx + 20, cardY + 160);
        ctx.font = '600 18px ' + CANVAS_SANS;
        ctx.fillStyle = sp[3];
        ctx.fillText(fitCanvasText(ctx, sp[1], cardW / 3 - 28), sx + 20, cardY + 186);
        ctx.font = '500 12px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(fitCanvasText(ctx, sp[2], cardW / 3 - 28), sx + 20, cardY + 208);
      });

      // Bottom verdict + crisp dark CLI command strip
      const stripY = 460;
      canvasRoundRect(ctx, 68, stripY, 1064, 62, 12);
      ctx.fillStyle = '#fafafc';
      ctx.fill();
      ctx.strokeStyle = '#ececee';
      ctx.lineWidth = 1;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(92, stripY + 31, 9, 0, Math.PI * 2);
      ctx.fillStyle = '#ecfdf3';
      ctx.fill();
      ctx.strokeStyle = '#15803d';
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      ctx.moveTo(88, stripY + 31);
      ctx.lineTo(91, stripY + 34);
      ctx.lineTo(96.5, stripY + 27.5);
      ctx.stroke();

      ctx.textBaseline = 'middle';
      ctx.font = '500 14px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.fillText(fitCanvasText(ctx, model.verdictLine, 470), 112, stripY + 31);

      const cmdText = '$ ' + model.cliCommand;
      drawPill(ctx, fitCanvasText(ctx, cmdText, 490), 1116, stripY + 13, 36, {
        alignRight: true,
        bg: '#111827',
        fg: '#ffffff',
        font: '500 12.5px ' + CANVAS_MONO,
        padX: 14,
        radius: 8,
      });

      // Quiet footer
      ctx.font = '500 13px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(fitCanvasText(ctx, 'webrail.dev/?check=' + model.domain, 560), 68, 562);
      ctx.textAlign = 'right';
      ctx.font = '500 12.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#6b6c7a';
      ctx.fillText('Measured locally · 0 bytes uploaded', W - 68, 562);
      ctx.restore();
    }

    function renderReceiptCardCanvas(canvas, model) {
      const W = 960;
      const H = 540;
      canvas.width = W * 2;
      canvas.height = H * 2;
      const ctx = canvas.getContext('2d');
      ctx.save();
      ctx.scale(2, 2);

      drawCanvasBackdrop(ctx, W, H);

      ctx.save();
      ctx.shadowColor = 'rgba(19, 19, 22, 0.07)';
      ctx.shadowBlur = 24;
      ctx.shadowOffsetY = 8;
      canvasRoundRect(ctx, 32, 26, W - 64, H - 52, 20);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.restore();
      canvasRoundRect(ctx, 32, 26, W - 64, H - 52, 20);
      ctx.strokeStyle = '#e4e4ea';
      ctx.lineWidth = 1;
      ctx.stroke();

      // Header
      drawWebrailMark(ctx, 64, 50, 28);
      ctx.font = '600 17px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.textBaseline = 'middle';
      ctx.fillText('webrail', 102, 64);
      ctx.fillStyle = '#dfdfe4';
      ctx.fillRect(174, 53, 1, 22);
      drawPill(ctx, 'SAVINGS RECEIPT', 188, 52, 24, {
        bg: '#f4f1ff',
        fg: '#6c47ff',
        font: '600 11.5px ' + CANVAS_SANS,
        padX: 10,
        radius: 6,
      });
      drawPill(ctx, 'Verified locally · 0 bytes uploaded', W - 64, 50, 28, {
        alignRight: true,
        bg: '#ecfdf3',
        border: '#bbf7d0',
        fg: '#15803d',
        font: '500 12px ' + CANVAS_SANS,
        padX: 12,
        radius: 8,
      });

      ctx.fillStyle = '#ececee';
      ctx.fillRect(33, 96, W - 66, 1);

      const runsAccelerated = Math.max(0, Math.round(Number(model.totalCalls || 0)));

      // Zero runs: crisp getting-started state (never spotlight $0.00)
      if (runsAccelerated === 0) {
        canvasRoundRect(ctx, 64, 124, W - 128, 294, 16);
        ctx.fillStyle = '#fafafb';
        ctx.fill();
        ctx.strokeStyle = '#e5e5eb';
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.textAlign = 'center';
        ctx.textBaseline = 'alphabetic';
        ctx.font = '600 12px ' + CANVAS_MONO;
        ctx.fillStyle = '#6c47ff';
        ctx.fillText('GETTING STARTED', W / 2, 184);

        ctx.font = '700 29px ' + CANVAS_SANS;
        ctx.fillStyle = '#131316';
        ctx.fillText('Run your first URL to start your local receipt', W / 2, 228);

        ctx.font = '500 14.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#5e5f6e';
        ctx.fillText('Each direct HTTP read skips ~' + DEFAULT_BROWSER_RAM_MB + ' MB of headless Chrome RAM and cuts raw HTML token tax.', W / 2, 260);

        const startCmd = '$ npx -y webrail read https://en.wikipedia.org/wiki/HTTP';
        ctx.font = '500 14px ' + CANVAS_MONO;
        const cmdPillW = Math.min(720, Math.max(540, ctx.measureText(startCmd).width + 44));
        canvasRoundRect(ctx, (W - cmdPillW) / 2, 290, cmdPillW, 48, 10);
        ctx.fillStyle = '#111827';
        ctx.fill();
        ctx.textBaseline = 'middle';
        ctx.fillStyle = '#ffffff';
        ctx.fillText(startCmd, W / 2, 314.5);

        ctx.textBaseline = 'alphabetic';
        ctx.font = '500 12.5px ' + CANVAS_MONO;
        ctx.fillStyle = '#5e5f6e';
        ctx.fillText('0 MB browser RAM · Direct HTTP extraction · 100% local machine stats', W / 2, 382);
        ctx.textAlign = 'left';

        drawPill(ctx, '$ npx -y webrail stats --card', 64, 444, 36, {
          bg: '#111827',
          fg: '#ffffff',
          font: '500 12.5px ' + CANVAS_MONO,
          padX: 14,
          radius: 8,
        });
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';
        ctx.font = '500 13px ' + CANVAS_SANS;
        ctx.fillStyle = '#5e5f6e';
        ctx.fillText('webrail.dev · github.com/webrail-dev/webrail', W - 64, 462);
        ctx.restore();
        return;
      }

      const costAvoidedUsd = Math.max(0, Number(model.costAvoidedUsd || 0));
      const browserCalls = Math.max(0, Math.round(Number(model.browserCalls || 0)));
      const directCalls = Math.max(0, Math.round(Number(model.directCalls || 0)));
      const chromeTabsAvoided = Math.max(0, Math.round(Number(model.chromeTabsAvoided !== undefined ? model.chromeTabsAvoided : directCalls)));
      const ramAvoidedMb = Math.max(0, Math.round(Number(model.ramAvoidedMb || 0)));
      const avgLatencyMs = Math.max(0, Math.round(Number(model.avgLatencyMs || 0)));
      const headerSub = browserCalls === 0
        ? 'Direct HTTP · 0 browser tabs'
        : ('Direct HTTP · ' + plural(browserCalls, 'browser fallback'));
      const isLowSpend = costAvoidedUsd < 1.0;

      // Hero figure: RAM-first for low runs (< $1.00), Cost-first for high runs (>= $1.00)
      ctx.textBaseline = 'alphabetic';
      ctx.font = '600 12px ' + CANVAS_SANS;
      ctx.fillStyle = '#6b6c7a';
      ctx.fillText(
        isLowSpend ? 'CHROME RAM AVOIDED ON THIS MACHINE' : 'ESTIMATED COST AVOIDED ON THIS MACHINE',
        64,
        128,
      );

      if (isLowSpend) {
        const heroNum = ramAvoidedMb > 0 ? model.ramAvoidedText : formatCompactTokensUi(model.tokensSaved);
        const heroUnit = ramAvoidedMb > 0 ? ' Chrome RAM avoided' : ' tokens saved';
        ctx.font = '700 50px ' + CANVAS_SANS;
        ctx.fillStyle = '#131316';
        ctx.fillText(heroNum, 64, 184);
        const numW = ctx.measureText(heroNum).width;
        ctx.font = '600 22px ' + CANVAS_SANS;
        ctx.fillStyle = '#2f3037';
        ctx.fillText(fitCanvasText(ctx, heroUnit, 370), 64 + numW + 2, 182);

        drawPill(ctx, formatCompactTokensUi(model.tokensSaved) + ' tokens saved', W - 64, 112, 28, {
          alignRight: true,
          bg: '#f4f1ff',
          border: '#e4dcff',
          fg: '#6c47ff',
          font: '600 12.5px ' + CANVAS_SANS,
          padX: 12,
          radius: 8,
        });
        ctx.textAlign = 'right';
        ctx.font = '500 13px ' + CANVAS_SANS;
        ctx.fillStyle = '#2f3037';
        ctx.fillText(model.dateLabel, W - 64, 166);
        ctx.font = '500 12.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(headerSub, W - 64, 186);
        ctx.textAlign = 'left';
      } else {
        ctx.font = '700 50px ' + CANVAS_SANS;
        ctx.fillStyle = '#131316';
        ctx.fillText(model.costAvoidedText, 64, 184);
        const heroW = ctx.measureText(model.costAvoidedText).width;
        drawPill(ctx, plural(directCalls, 'direct HTTP call'), 64 + heroW + 18, 152, 30, {
          bg: '#f4f1ff',
          border: '#e4dcff',
          fg: '#6c47ff',
          font: '600 12.5px ' + CANVAS_SANS,
          padX: 12,
          radius: 8,
        });
        ctx.textAlign = 'right';
        ctx.font = '500 13.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#2f3037';
        ctx.fillText(model.dateLabel, W - 64, 158);
        ctx.font = '500 12.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(headerSub, W - 64, 180);
        ctx.textAlign = 'left';
      }

      // 3x2 hairline stat grid with ZERO hero+tile duplication and exact singular/plural copy
      const gridX = 64;
      const gridY = 212;
      const gridW = W - 128;
      const gridH = 214;
      canvasRoundRect(ctx, gridX, gridY, gridW, gridH, 14);
      ctx.fillStyle = '#fafafb';
      ctx.fill();
      ctx.strokeStyle = '#e5e5eb';
      ctx.lineWidth = 1;
      ctx.stroke();

      const cellW = gridW / 3;
      const cellH = gridH / 2;
      ctx.fillStyle = '#ececee';
      ctx.fillRect(gridX + 1, gridY + cellH, gridW - 2, 1);
      ctx.fillRect(gridX + cellW, gridY + 1, 1, gridH - 2);
      ctx.fillRect(gridX + cellW * 2, gridY + 1, 1, gridH - 2);

      const avgLatencySub = browserCalls > 0 ? 'across accelerated runs' : 'measured direct HTTP';
      const avgLatencyVal = avgLatencyMs > 0 ? (fmtNum(avgLatencyMs) + ' ms') : (browserCalls > 0 ? 'Accelerated' : 'Direct');
      const cells = isLowSpend
        ? [
            { label: 'RUNS ACCELERATED', val: fmtNum(runsAccelerated), sub: plural(runsAccelerated, 'local run'), color: '#131316' },
            { label: 'CHROME TABS AVOIDED', val: fmtNum(chromeTabsAvoided), sub: plural(chromeTabsAvoided, 'Chrome tab') + ' avoided', color: '#6c47ff' },
            { label: 'DIRECT HTTP CALLS', val: fmtNum(directCalls), sub: plural(directCalls, 'direct HTTP call'), color: '#131316' },
            { label: 'AVG RUN LATENCY', val: avgLatencyVal, sub: avgLatencySub, color: '#131316' },
            { label: 'EST. COST AVOIDED', val: model.costAvoidedText, sub: 'vs browser + LLM', color: '#15803d' },
            { label: 'TIME SAVED', val: model.timeSavedLabel, sub: 'estimated wall-clock', color: '#131316' },
          ]
        : [
            { label: 'RUNS ACCELERATED', val: fmtNum(runsAccelerated), sub: plural(runsAccelerated, 'local run'), color: '#131316' },
            { label: 'CHROME TABS AVOIDED', val: fmtNum(chromeTabsAvoided), sub: plural(chromeTabsAvoided, 'Chrome tab') + ' avoided', color: '#131316' },
            { label: 'RAM AVOIDED', val: model.ramAvoidedText, sub: DEFAULT_BROWSER_RAM_MB + ' MB per avoided tab', color: '#6c47ff' },
            { label: 'TOKENS SAVED', val: formatCompactTokensUi(model.tokensSaved), sub: 'kept out of LLM context', color: '#131316' },
            { label: 'AVG RUN LATENCY', val: avgLatencyVal, sub: avgLatencySub, color: '#15803d' },
            { label: 'TIME SAVED', val: model.timeSavedLabel, sub: 'estimated wall-clock', color: '#131316' },
          ];

      cells.forEach((c, i) => {
        const col = i % 3;
        const row = Math.floor(i / 3);
        const cx = gridX + col * cellW + 22;
        const cy = gridY + row * cellH;
        ctx.font = '600 11.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#6b6c7a';
        ctx.fillText(c.label, cx, cy + 30);
        ctx.font = '700 26px ' + CANVAS_SANS;
        ctx.fillStyle = c.color;
        ctx.fillText(fitCanvasText(ctx, c.val, cellW - 36), cx, cy + 66);
        ctx.font = '500 12px ' + CANVAS_SANS;
        ctx.fillStyle = '#5e5f6e';
        ctx.fillText(fitCanvasText(ctx, c.sub, cellW - 36), cx, cy + 90);
      });

      // Footer dark CLI pill
      drawPill(ctx, '$ npx -y webrail stats --card', 64, 446, 36, {
        bg: '#111827',
        fg: '#ffffff',
        font: '500 12.5px ' + CANVAS_MONO,
        padX: 14,
        radius: 8,
      });
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      ctx.font = '500 13px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText('webrail.dev · github.com/webrail-dev/webrail', W - 64, 464);
      ctx.restore();
    }

    function renderReplayCardCanvas(canvas, exported) {
      const W = 1200;
      const H = 630;
      canvas.width = W * 2;
      canvas.height = H * 2;
      const ctx = canvas.getContext('2d');
      ctx.save();
      ctx.scale(2, 2);

      drawCanvasBackdrop(ctx, W, H);

      ctx.save();
      ctx.shadowColor = 'rgba(19, 19, 22, 0.07)';
      ctx.shadowBlur = 28;
      ctx.shadowOffsetY = 8;
      canvasRoundRect(ctx, 36, 30, W - 72, H - 60, 20);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.restore();
      canvasRoundRect(ctx, 36, 30, W - 72, H - 60, 20);
      ctx.strokeStyle = '#e4e4ea';
      ctx.lineWidth = 1;
      ctx.stroke();

      const tr = exported.scrubbedTrace || {};
      const resp = tr.response || {};
      const sum = exported.summary || {};
      const sv = sum.savings || tr.savings || {};
      const grade = exported.grade || { grade: 'A', tone: 'ok' };
      const domain = String(sum.domain || tr.domain || 'example.com');
      const intent = String(sum.intent || tr.intent || 'read_page');
      const wrMs = Number(sum.directLatencyMs !== undefined ? sum.directLatencyMs : (resp.latencyMs || 0));
      const browserMs = Number(sum.browserLatencyMs || 10000);
      const rawTok = Number(sum.rawHtmlTokens || resp.rawHtmlTokens || 28000);
      const outTok = Number(sum.outputTokens !== undefined ? sum.outputTokens : (resp.outputTokens || 0));
      const browserRamMb = Number(sum.browserRamMb || DEFAULT_BROWSER_RAM_MB);
      const browserUsd = Number(sv.browserEstUsd !== undefined ? sv.browserEstUsd : (sv.browserUsd || (exported.report && exported.report.browserEstUsd) || 0.09));
      const ratio = Number(sum.compressionRatio || resp.compressionRatio || 0) || (rawTok > 0 && outTok > 0 ? (rawTok / Math.max(outTok, 1)) : 0);
      const speedup = browserMs > 0 && wrMs > 0 ? fmtTimes(browserMs, wrMs) : 'Direct';

      // Top bar
      drawWebrailMark(ctx, 68, 52, 28);
      ctx.font = '600 17px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.textBaseline = 'middle';
      ctx.fillText('webrail', 106, 66);
      ctx.fillStyle = '#dfdfe4';
      ctx.fillRect(178, 55, 1, 22);
      drawPill(ctx, 'PUBLIC REPLAY CARD', 194, 54, 24, {
        bg: '#f4f1ff',
        fg: '#6c47ff',
        font: '600 11.5px ' + CANVAS_SANS,
        padX: 10,
        radius: 6,
      });

      const gc = gradeColors(grade.tone || gradeToneForLetter(grade.grade));
      const replayGradePill = 'Agent-Readiness · Grade ' + grade.grade + (grade.score ? (' (' + grade.score + '/100)') : '');
      drawPill(ctx, replayGradePill, W - 68, 48, 36, {
        alignRight: true,
        bg: gc.bg,
        border: gc.border,
        fg: gc.fg,
        font: '600 14.5px ' + CANVAS_SANS,
        padX: 14,
        radius: 10,
      });

      ctx.fillStyle = '#ececee';
      ctx.fillRect(37, 98, W - 74, 1);

      // Domain + hero metric
      ctx.textBaseline = 'alphabetic';
      ctx.font = '700 32px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.fillText(fitCanvasText(ctx, domain, 740), 68, 148);
      ctx.font = '500 14px ' + CANVAS_MONO;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(fitCanvasText(ctx, intent + ' · ' + String(tr.traceId || exported.traceId || ''), 740), 68, 174);

      ctx.textAlign = 'right';
      ctx.font = '700 34px ' + CANVAS_SANS;
      ctx.fillStyle = '#6c47ff';
      ctx.fillText(ratio >= 1.05 ? fmtRatio(ratio) : (speedup + ' faster'), W - 68, 148);
      ctx.font = '500 13.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(ratio >= 1.05 ? 'fewer tokens · 0 MB RAM' : 'direct HTTP · 0 MB RAM', W - 68, 174);
      ctx.textAlign = 'left';

      // Side-by-side comparison visual bar block
      const barY = 196;
      const barH = 148;
      canvasRoundRect(ctx, 68, barY, 1064, barH, 14);
      ctx.fillStyle = '#fafafb';
      ctx.fill();
      ctx.strokeStyle = '#e5e5eb';
      ctx.lineWidth = 1;
      ctx.stroke();

      const maxMs = Math.max(browserMs, wrMs, 1);
      const bPct = Math.max(0.08, browserMs / maxMs);
      const wPct = Math.max(0.025, wrMs / maxMs);

      // Browser bar row
      ctx.font = '600 14.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#2f3037';
      ctx.fillText('Standard browser', 92, barY + 38);
      ctx.font = '500 12.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText(fmtNum(rawTok) + ' tokens · ~' + browserRamMb + ' MB RAM · ~' + fmtUsdFine(browserUsd), 92, barY + 58);

      canvasRoundRect(ctx, 418, barY + 34, 542, 12, 6);
      ctx.fillStyle = '#ececf0';
      ctx.fill();
      canvasRoundRect(ctx, 418, barY + 34, Math.round(542 * bPct), 12, 6);
      ctx.fillStyle = '#b9bac6';
      ctx.fill();

      ctx.textAlign = 'right';
      ctx.font = '600 18px ' + CANVAS_SANS;
      ctx.fillStyle = '#131316';
      ctx.fillText('~' + fmtSecs(browserMs), 1108, barY + 46);
      ctx.textAlign = 'left';

      ctx.fillStyle = '#ececee';
      ctx.fillRect(69, barY + 74, 1062, 1);

      // Webrail bar row
      ctx.font = '600 14.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#6c47ff';
      ctx.fillText('webrail direct HTTP', 92, barY + 108);
      ctx.font = '500 12.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#5e5f6e';
      ctx.fillText((outTok > 0 ? (fmtNum(outTok) + ' tokens') : 'Structured JSON') + ' · 0 MB RAM · $0.00 LLM cost', 92, barY + 128);

      canvasRoundRect(ctx, 418, barY + 104, 542, 12, 6);
      ctx.fillStyle = '#f2effe';
      ctx.fill();
      canvasRoundRect(ctx, 418, barY + 104, Math.max(16, Math.round(542 * wPct)), 12, 6);
      ctx.fillStyle = '#6c47ff';
      ctx.fill();

      ctx.textAlign = 'right';
      ctx.font = '700 18px ' + CANVAS_SANS;
      ctx.fillStyle = '#6c47ff';
      ctx.fillText(fmtMs(wrMs), 1108, barY + 116);
      ctx.textAlign = 'left';

      // Human-readable extracted highlights (NOT raw JSON!)
      const hlY = 362;
      const hlH = 128;
      canvasRoundRect(ctx, 68, hlY, 1064, hlH, 14);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.strokeStyle = '#e5e5eb';
      ctx.lineWidth = 1;
      ctx.stroke();

      ctx.font = '600 11.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#6b6c7a';
      ctx.fillText('EXTRACTED HIGHLIGHTS', 90, hlY + 26);

      const highlights = Array.isArray(exported.highlights) && exported.highlights.length > 0
        ? exported.highlights.slice(0, 3)
        : [{ title: resp.title || ('Verified read from ' + domain), detail: 'Structured direct HTTP output', aside: '' }];
      highlights.forEach((h, idx) => {
        const ry = hlY + 52 + idx * 28;
        ctx.fillStyle = '#6c47ff';
        ctx.beginPath();
        ctx.arc(96, ry - 4, 3, 0, Math.PI * 2);
        ctx.fill();
        ctx.font = '500 13.5px ' + CANVAS_SANS;
        ctx.fillStyle = '#131316';
        const line = h.detail ? (h.title + ' · ' + h.detail) : h.title;
        ctx.fillText(fitCanvasText(ctx, line, h.aside ? 850 : 990), 110, ry);
        if (h.aside) {
          ctx.textAlign = 'right';
          ctx.font = '600 13px ' + CANVAS_SANS;
          ctx.fillStyle = '#15803d';
          ctx.fillText(fitCanvasText(ctx, h.aside, 130), 1108, ry);
          ctx.textAlign = 'left';
        }
      });

      // Bottom privacy verification + crisp dark 1-line CLI pill
      const pY = 508;
      canvasRoundRect(ctx, 68, pY, 1064, 54, 12);
      ctx.fillStyle = '#ecfdf3';
      ctx.fill();
      ctx.strokeStyle = '#bbf7d0';
      ctx.lineWidth = 1;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(90, pY + 27, 9, 0, Math.PI * 2);
      ctx.fillStyle = '#dcfce7';
      ctx.fill();
      ctx.strokeStyle = '#15803d';
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      ctx.moveTo(86, pY + 27);
      ctx.lineTo(89, pY + 30);
      ctx.lineTo(94.5, pY + 23.5);
      ctx.stroke();

      ctx.textBaseline = 'middle';
      ctx.font = '600 12.5px ' + CANVAS_SANS;
      ctx.fillStyle = '#15803d';
      ctx.fillText('Public read-only · 0 cookies · 0 auth tokens · 0 secrets · SHA-256 verified', 108, pY + 27);

      const fallbackCmd = 'npx -y webrail read ' + shellQuoteSafe(sanitizePublicShareUrl(exported.publicUrl || ('https://' + domain + '/'), domain));
      const cmd = '$ ' + String(exported.cliCommand || fallbackCmd);
      drawPill(ctx, fitCanvasText(ctx, cmd, 440), 1118, pY + 9, 36, {
        alignRight: true,
        bg: '#111827',
        fg: '#ffffff',
        font: '500 12px ' + CANVAS_MONO,
        padX: 14,
        radius: 8,
      });

      ctx.restore();
    }

    function flashBtnLabel(btn, nextLabel, origLabel) {
      if (!btn) return;
      const base = origLabel || btn.dataset.origLabel || btn.textContent;
      btn.dataset.origLabel = base;
      btn.textContent = nextLabel;
      clearTimeout(btn._shareViewTimer);
      btn._shareViewTimer = setTimeout(() => { btn.textContent = base; }, 1600);
    }

    function downloadBlob(blob, filename) {
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function downloadCanvasPng(canvas, filename, btn) {
      if (!canvas) return;
      canvas.toBlob((blob) => {
        if (blob) {
          downloadBlob(blob, filename);
        } else {
          const a = document.createElement('a');
          a.href = canvas.toDataURL('image/png');
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          a.remove();
        }
        if (btn) flashBtnLabel(btn, 'Downloaded PNG');
      }, 'image/png');
    }

    async function copyCanvasPng(canvas, filename, btn) {
      if (!canvas) return;
      const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
      if (blob && navigator.clipboard && typeof ClipboardItem !== 'undefined') {
        try {
          await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
          flashBtnLabel(btn, 'Copied PNG');
          return;
        } catch {}
      }
      if (blob) {
        downloadBlob(blob, filename);
      } else {
        const a = document.createElement('a');
        a.href = canvas.toDataURL('image/png');
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
      }
      flashBtnLabel(btn, 'Saved PNG');
    }

    function openShareViewModal(title, badgeText, badgeCls) {
      const modal = byId('shareViewModal');
      const titleEl = byId('shareViewModalTitle');
      const badgeEl = byId('shareViewModalBadge');
      const bodyEl = byId('shareViewModalBody');
      titleEl.textContent = title;
      if (badgeText) {
        badgeEl.hidden = false;
        badgeEl.className = 'tag ' + (badgeCls || '');
        badgeEl.textContent = badgeText;
      } else {
        badgeEl.hidden = true;
        badgeEl.textContent = '';
      }
      bodyEl.textContent = '';
      modal.hidden = false;
      return bodyEl;
    }

    function closeShareViewModal() {
      const modal = byId('shareViewModal');
      if (modal) modal.hidden = true;
    }

    const shareViewCloseBtn = byId('shareViewModalCloseBtn');
    if (shareViewCloseBtn) {
      shareViewCloseBtn.appendChild(makeSvgIcon('cross', 14));
      shareViewCloseBtn.addEventListener('click', closeShareViewModal);
    }
    byId('shareViewModal').addEventListener('click', (e) => {
      if (e.target === byId('shareViewModal')) closeShareViewModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !byId('shareViewModal').hidden) closeShareViewModal();
    });

    function openInspectShareModal() {
      if (!lastInspectData || !lastInspectData.pageState) return;
      const ps = lastInspectData.pageState;
      const m = ps.metrics || {};
      const sv = lastInspectData.savings || null;
      const ab = lastInspectData.actionBot || null;
      const raced = lastInspectRace && lastInspectRace.browser ? lastInspectRace.browser : null;
      const rawTargetUrl = ps.finalUrl || ps.url || lastInspectData.finalUrl || lastInspectData.url || '';
      let rawHost = '';
      let domain = 'example.com';
      try {
        const parsedTarget = new URL(rawTargetUrl);
        rawHost = parsedTarget.hostname;
        domain = parsedTarget.hostname.replace(/^www\\./i, '').replace(/\\.+$/, '') || domain;
      } catch {}

      // Fail closed on local/private/internal targets or login-walled pages
      if (
        ps.accessBoundary === 'login_wall' ||
        lastInspectData.shareEligible === false ||
        isLocalOrPrivateReplayDomain(rawHost || domain, rawTargetUrl)
      ) {
        return;
      }

      const serverShareUrl = typeof lastInspectData.shareUrl === 'string' ? lastInspectData.shareUrl.trim() : '';
      const cleanTargetUrl =
        (serverShareUrl ? sanitizePublicShareUrl(serverShareUrl, domain) : '') ||
        sanitizePublicShareUrl(rawTargetUrl, domain) ||
        ('https://' + domain + '/');
      const inspectMode = String(lastInspectData.mode || 'direct');
      const isBrowserFallback = inspectMode === 'accelerated_browser_fallback';
      const rawTok = Number(m.rawHtmlEstimatedTokens || (sv && sv.browserTokens) || 0);
      const outTok = Number(m.pageStateEstimatedTokens || 0);
      const ratio = Number(m.compressionRatio || 0) || (rawTok > 0 && outTok > 0 ? (rawTok / Math.max(outTok, 1)) : 0);
      const wrMs = Number(lastInspectData.httpLatencyMs || 0);
      const grade = computeInspectGrade(lastInspectData);
      const browserMeasured = Boolean(raced && raced.ok);
      const browserTimeText = browserMeasured ? fmtMs(raced.latencyMs) : (sv ? ('~' + fmtSecs(sv.browserMs)) : '~10 s');
      const browserRamText = browserMeasured && raced.ramMb
        ? (fmtNum(raced.ramMb) + ' MB')
        : (browserRamEstimate && browserRamEstimate.ramMb ? ('~' + fmtNum(browserRamEstimate.ramMb) + ' MB') : ('~' + DEFAULT_BROWSER_RAM_MB + ' MB'));
      const webrailRamText = isBrowserFallback
        ? (browserMeasured && raced.ramMb ? (fmtNum(raced.ramMb) + ' MB') : ('~' + DEFAULT_BROWSER_RAM_MB + ' MB'))
        : '0 MB';
      const browserCostText = sv ? ('~' + fmtUsdFine(sv.browserUsd)) : '~$0.09';
      const savedText = isBrowserFallback
        ? 'Local browser fallback used'
        : (sv && sv.savedUsd > 0 ? ('Saved ' + fmtUsdFine(sv.savedUsd) + ' per run') : '0 browser tabs launched');
      const serverShareCli = typeof lastInspectData.shareCliCommand === 'string' ? lastInspectData.shareCliCommand.trim() : '';
      const cliCmd = serverShareCli || ('npx -y webrail report ' + shellQuoteSafe(cleanTargetUrl));
      const shareUrl = 'https://webrail.dev/?check=' + encodeURIComponent(domain) + '#agent-tax';
      const badgeToneCls = grade.tone === 'ok' ? 'is-ok' : grade.tone === 'warn' ? 'is-warn' : grade.tone === 'err' ? 'is-crit' : 'is-accent';

      const body = openShareViewModal('Agent Cost Report Card', 'Grade ' + grade.grade, badgeToneCls);

      const canvasWrap = el('div', 'share-view-canvas-wrap');
      const canvas = document.createElement('canvas');
      canvas.id = 'shareViewCardCanvas';
      canvas.className = 'share-view-canvas';
      canvasWrap.appendChild(canvas);
      body.appendChild(canvasWrap);

      const heroStat = ratio >= 1.05 ? fmtRatio(ratio) : fmtMs(wrMs);
      const heroSub = ratio >= 1.05 ? 'fewer context tokens' : (isBrowserFallback ? 'local browser fallback' : 'measured direct HTTP');
      const cardSubtitle = isBrowserFallback
        ? ('Local browser fallback · ' + fmtMs(wrMs) + ' · ' + webrailRamText + ' browser RAM')
        : (grade.label + ' · ' + fmtMs(wrMs) + ' direct HTTP · 0 MB browser RAM');
      renderReportCardCanvas(canvas, {
        mode: inspectMode,
        domain,
        grade,
        subtitle: cardSubtitle,
        heroStat,
        heroSub,
        rawTokens: rawTok,
        outTokens: outTok,
        browserMeasured,
        browserTimeText,
        browserRamText,
        browserCostText,
        webrailTimeText: fmtMs(wrMs),
        webrailRamText,
        verdictLine: savedText + ' · ' + (ratio >= 1.05 ? (fmtRatio(ratio) + ' token reduction') : 'structured JSON'),
        cliCommand: cliCmd,
      });

      const safeFileDomain = domain.replace(/[^a-z0-9.-]+/gi, '_');
      const filename = 'webrail-report-' + safeFileDomain + '.png';
      const xPost = isBrowserFallback
        ? (
            'Tested ' + domain + ' with webrail (Grade ' + grade.grade + ', local browser fallback): ' +
            (ratio >= 1.05 ? (fmtRatio(ratio) + ' fewer tokens (' + fmtNum(rawTok) + ' -> ' + fmtNum(outTok) + ') ') : (fmtNum(outTok) + ' structured tokens ')) +
            'in ' + fmtMs(wrMs) + ' (' + webrailRamText + ' local browser RAM, $0.00 LLM cost).\\n' +
            'Run it locally: ' + cliCmd
          )
        : (
            'Tested ' + domain + ' with webrail (Grade ' + grade.grade + '): ' +
            (ratio >= 1.05 ? (fmtRatio(ratio) + ' fewer tokens (' + fmtNum(rawTok) + ' -> ' + fmtNum(outTok) + ') ') : (fmtNum(outTok) + ' structured tokens ')) +
            'in ' + fmtMs(wrMs) + ' with 0 MB browser RAM and $0.00 LLM cost.\\n' +
            'Run it locally: ' + cliCmd
          );

      const actions = el('div', 'share-view-actions');
      const copyPngBtn = el('button', 'btn btn-primary btn-sm', 'Copy PNG');
      copyPngBtn.id = 'shareViewCopyPngBtn';
      copyPngBtn.type = 'button';
      copyPngBtn.onclick = () => copyCanvasPng(canvas, filename, copyPngBtn);

      const dlPngBtn = el('button', 'btn btn-sm', 'Download PNG');
      dlPngBtn.id = 'shareViewDownloadPngBtn';
      dlPngBtn.type = 'button';
      dlPngBtn.onclick = () => downloadCanvasPng(canvas, filename, dlPngBtn);

      const copyLinkBtn = el('button', 'btn btn-sm', 'Copy share link');
      copyLinkBtn.id = 'shareViewCopyLinkBtn';
      copyLinkBtn.type = 'button';
      copyLinkBtn.onclick = () => {
        copyText(shareUrl, null);
        flashBtnLabel(copyLinkBtn, 'Copied link');
      };

      const copyPostBtn = el('button', 'btn btn-sm', 'Copy X post');
      copyPostBtn.id = 'shareViewCopyPostBtn';
      copyPostBtn.type = 'button';
      copyPostBtn.onclick = () => {
        copyText(xPost, null);
        flashBtnLabel(copyPostBtn, 'Copied post');
      };

      actions.appendChild(copyPngBtn);
      actions.appendChild(dlPngBtn);
      actions.appendChild(copyLinkBtn);
      actions.appendChild(copyPostBtn);
      actions.appendChild(el('span', 'share-view-actions-note', '100% local · 0 bytes uploaded'));
      body.appendChild(actions);

      const manifestCandidates = ab && Array.isArray(ab.candidates) ? ab.candidates : [];
      const manifestJson = buildWellKnownManifest(domain, cleanTargetUrl, manifestCandidates);
      const hasManifest = Boolean(grade.hasWellKnownManifest);
      const ownerBar = el('div', 'share-view-owner-bar');
      const ownerText = el('span', '');
      if (hasManifest) {
        ownerText.appendChild(el('code', '', '/.well-known/webrail.json'));
        ownerText.appendChild(document.createTextNode(' detected (official Grade A+ agent manifest)'));
      } else if (grade.grade === 'A+') {
        ownerText.appendChild(document.createTextNode('Own this site? Publish '));
        ownerText.appendChild(el('code', '', '/.well-known/webrail.json'));
        ownerText.appendChild(document.createTextNode(' to declare official agent endpoints.'));
      } else {
        ownerText.appendChild(document.createTextNode('Own this site? Add '));
        ownerText.appendChild(el('code', '', '/.well-known/webrail.json'));
        ownerText.appendChild(document.createTextNode(' to boost agent-readiness (+15 pts).'));
      }
      const copyManifestBtn = el('button', 'btn btn-sm', 'Copy manifest');
      copyManifestBtn.id = 'shareViewCopyManifestBtn';
      copyManifestBtn.type = 'button';
      copyManifestBtn.onclick = () => {
        copyText(manifestJson, null);
        flashBtnLabel(copyManifestBtn, 'Copied manifest');
      };
      ownerBar.appendChild(ownerText);
      ownerBar.appendChild(copyManifestBtn);
      body.appendChild(ownerBar);
    }

    function openReceiptShareModal() {
      const imp = cachedProjectImpact;
      const rec = imp.receipt || null;
      const totalCalls = rec ? Number(rec.runsAccelerated || 0) : Number(imp.totalCalls || 0);
      const directCalls = rec ? Number(rec.directCalls || 0) : Number(imp.directCalls || 0);
      const vcrReplayCalls = rec ? Number(rec.vcrReplayCalls || 0) : Number(imp.vcrReplayCalls || 0);
      const browserCalls = rec ? Number(rec.browserFallbackCalls || 0) : Number(imp.browserCalls || 0);
      const chromeTabsAvoided = rec ? Number(rec.chromeTabsAvoided || 0) : Math.max(0, directCalls + vcrReplayCalls);
      const ramAvoidedMb = rec ? Number(rec.ramAvoidedMb || 0) : (chromeTabsAvoided * DEFAULT_BROWSER_RAM_MB);
      const ramAvoidedText = rec && rec.ramAvoidedLabel ? String(rec.ramAvoidedLabel) : formatRamAvoidedMb(ramAvoidedMb);
      const tokensSaved = rec ? Number(rec.tokensSaved || 0) : Number(imp.estimatedTokensSaved || 0);
      const costAvoidedUsd = rec ? Number(rec.costAvoidedUsd || 0) : Number(imp.estimatedUsdSaved || 0);
      const costAvoidedText = rec && rec.costAvoidedLabel ? String(rec.costAvoidedLabel) : fmtUsd(costAvoidedUsd);
      const timeSavedLabel = rec && rec.timeSavedLabel ? String(rec.timeSavedLabel) : String(imp.estimatedTimeSavedLabel || '0ms');
      const avgLatencyMs = rec
        ? Number(rec.avgLatencyMs || 0)
        : (totalCalls > 0 ? Math.round(Number(imp.totalLatencyMs || 0) / totalCalls) : 0);
      const dateLabel = new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

      const body = openShareViewModal('Local Savings Receipt', '0 bytes uploaded', 'is-ok');

      const canvasWrap = el('div', 'share-view-canvas-wrap');
      const canvas = document.createElement('canvas');
      canvas.id = 'shareViewCardCanvas';
      canvas.className = 'share-view-canvas';
      canvasWrap.appendChild(canvas);
      body.appendChild(canvasWrap);

      renderReceiptCardCanvas(canvas, {
        totalCalls,
        directCalls,
        browserCalls,
        chromeTabsAvoided,
        ramAvoidedMb,
        ramAvoidedText,
        tokensSaved,
        costAvoidedUsd,
        costAvoidedText,
        timeSavedLabel,
        avgLatencyMs,
        dateLabel,
      });

      const xPost = totalCalls > 0
        ? (
            'My local webrail savings receipt: ' + plural(totalCalls, 'local run') + ', ' +
            plural(chromeTabsAvoided, 'Chrome tab') + ' avoided (' + ramAvoidedText + ' RAM), ' +
            plural(tokensSaved, 'token') + ' saved (' + costAvoidedText + ' avoided).\\n' +
            'Run locally in 1 line: npx -y webrail stats --card'
          )
        : (
            'Just installed Webrail to cut AI browser token tax and skip headless Chrome RAM.\\n' +
            'Try it in 1 line: npx -y webrail read https://en.wikipedia.org/wiki/HTTP'
          );

      const actions = el('div', 'share-view-actions');
      const copyPngBtn = el('button', 'btn btn-primary btn-sm', 'Copy PNG');
      copyPngBtn.id = 'shareViewCopyPngBtn';
      copyPngBtn.type = 'button';
      copyPngBtn.onclick = () => copyCanvasPng(canvas, 'webrail-savings-receipt.png', copyPngBtn);

      const dlPngBtn = el('button', 'btn btn-sm', 'Download PNG');
      dlPngBtn.id = 'shareViewDownloadPngBtn';
      dlPngBtn.type = 'button';
      dlPngBtn.onclick = () => downloadCanvasPng(canvas, 'webrail-savings-receipt.png', dlPngBtn);

      const copyPostBtn = el('button', 'btn btn-sm', 'Copy X post');
      copyPostBtn.id = 'shareViewCopyPostBtn';
      copyPostBtn.type = 'button';
      copyPostBtn.onclick = () => {
        copyText(xPost, null);
        flashBtnLabel(copyPostBtn, 'Copied post');
      };

      actions.appendChild(copyPngBtn);
      actions.appendChild(dlPngBtn);
      actions.appendChild(copyPostBtn);
      actions.appendChild(el('span', 'share-view-actions-note', 'Generated locally in browser'));
      body.appendChild(actions);
    }

    async function openReplayShareModal() {
      if (!activeReplayData || !activeReplayData.trace) return;
      const check = evaluateReplayShareEligibility(activeReplayData);
      if (!check.eligible) return;
      const shareSeq = ++activeReplayShareSeq;
      const replaySeqAtStart = activeReplaySeq;
      const shareBtn = byId('replayShareBtn');
      const targetTraceId = activeReplayData.traceId || activeReplayData.trace.traceId;
      if (shareBtn) {
        shareBtn.disabled = true;
        shareBtn.textContent = 'Preparing...';
      }
      try {
        const res = await fetch('/api/export-replay', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ traceId: targetTraceId }),
        });
        const exported = await readJsonSafe(res);
        if (shareSeq !== activeReplayShareSeq || replaySeqAtStart !== activeReplaySeq) return;
        if (!res.ok || !exported.ok) {
          const note = byId('replayShareNote');
          if (note) {
            note.hidden = false;
            note.textContent = publicText(exported.error || 'This trace cannot be shared publicly');
          }
          return;
        }
        const grade = exported.grade || { grade: 'A', tone: 'ok' };
        const gradeTone = grade.tone || gradeToneForLetter(grade.grade);
        const badgeToneCls = gradeTone === 'ok' ? 'is-ok' : gradeTone === 'warn' ? 'is-warn' : gradeTone === 'err' ? 'is-crit' : 'is-accent';
        const body = openShareViewModal('Share Public Replay', 'Grade ' + grade.grade, badgeToneCls);

        // Concise outer verification strip (does not repeat the Canvas green bar verbatim)
        const proofStrip = el('div', 'share-view-proof-strip');
        proofStrip.appendChild(makeState('ok', 'Privacy checks verified locally · 0 bytes uploaded'));
        body.appendChild(proofStrip);

        // Primary visual centerpiece: Visual Replay Card Canvas
        const canvasWrap = el('div', 'share-view-canvas-wrap');
        const canvas = document.createElement('canvas');
        canvas.id = 'shareViewCardCanvas';
        canvas.className = 'share-view-canvas';
        canvasWrap.appendChild(canvas);
        body.appendChild(canvasWrap);
        renderReplayCardCanvas(canvas, exported);

        // Primary CTA buttons: full 5-action parity
        const sum = exported.summary || {};
        const tr = exported.scrubbedTrace || {};
        const domain = String(sum.domain || tr.domain || 'site');
        const pngName = 'webrail-replay-' + String(exported.traceId || 'trace') + '.png';
        const htmlName = String(exported.filename || ('webrail-replay-' + String(exported.traceId || 'trace') + '.html'));
        const shareUrl = String(exported.shareUrl || ('https://webrail.dev/?check=' + encodeURIComponent(domain) + '#agent-tax'));
        const cliCmd = String(
          exported.cliCommand ||
          ('npx -y webrail read ' + shellQuoteSafe(sanitizePublicShareUrl(exported.publicUrl || ('https://' + domain + '/'), domain))),
        );
        const wrMs = Number(sum.directLatencyMs !== undefined ? sum.directLatencyMs : ((tr.response && tr.response.latencyMs) || 0));
        const rawTok = Number(sum.rawHtmlTokens || (tr.response && tr.response.rawHtmlTokens) || 0);
        const outTok = Number(sum.outputTokens !== undefined ? sum.outputTokens : ((tr.response && tr.response.outputTokens) || 0));
        const ratio = Number(sum.compressionRatio || (tr.response && tr.response.compressionRatio) || 0);
        const xPost =
          'Verified Webrail public replay for ' + domain + ' (Grade ' + grade.grade + '): ' +
          (ratio >= 1.1 ? (fmtRatio(ratio) + ' fewer tokens (' + fmtNum(rawTok) + ' -> ' + fmtNum(outTok) + ') ') : (fmtNum(outTok) + ' structured tokens ')) +
          'in ' + fmtMs(wrMs) + ' with 0 MB browser RAM and $0.00 LLM cost.\\n' +
          'Reproduce locally: ' + cliCmd;

        const actions = el('div', 'share-view-actions');
        const copyPngBtn = el('button', 'btn btn-primary btn-sm', 'Copy PNG card');
        copyPngBtn.id = 'shareViewCopyPngBtn';
        copyPngBtn.type = 'button';
        copyPngBtn.onclick = () => copyCanvasPng(canvas, pngName, copyPngBtn);

        const dlPngBtn = el('button', 'btn btn-sm', 'Download PNG');
        dlPngBtn.id = 'shareViewDownloadPngBtn';
        dlPngBtn.type = 'button';
        dlPngBtn.onclick = () => downloadCanvasPng(canvas, pngName, dlPngBtn);

        const copyLinkBtn = el('button', 'btn btn-sm', 'Copy share link');
        copyLinkBtn.id = 'shareViewCopyLinkBtn';
        copyLinkBtn.type = 'button';
        copyLinkBtn.onclick = () => {
          copyText(shareUrl, null);
          flashBtnLabel(copyLinkBtn, 'Copied link');
        };

        const copyPostBtn = el('button', 'btn btn-sm', 'Copy X post');
        copyPostBtn.id = 'shareViewCopyPostBtn';
        copyPostBtn.type = 'button';
        copyPostBtn.onclick = () => {
          copyText(xPost, null);
          flashBtnLabel(copyPostBtn, 'Copied post');
        };

        const dlHtmlBtn = el('button', 'btn btn-sm', 'Download interactive report');
        dlHtmlBtn.id = 'shareViewDownloadReplayHtmlBtn';
        dlHtmlBtn.type = 'button';
        dlHtmlBtn.onclick = () => {
          downloadBlob(new Blob([String(exported.html || '')], { type: 'text/html;charset=utf-8' }), htmlName);
          flashBtnLabel(dlHtmlBtn, 'Downloaded report');
        };

        actions.appendChild(copyPngBtn);
        actions.appendChild(dlPngBtn);
        actions.appendChild(copyLinkBtn);
        actions.appendChild(copyPostBtn);
        actions.appendChild(dlHtmlBtn);
        body.appendChild(actions);

        // Collapsed <details> toggle for power users inspecting scrubbed replay JSON
        const details = document.createElement('details');
        details.id = 'shareViewReplayBytesDetails';
        details.className = 'share-view-details';
        const summary = document.createElement('summary');
        const sumLeft = el('span', 'state');
        sumLeft.appendChild(makeSvgIcon('caret', 12));
        sumLeft.appendChild(el('span', '', 'Inspect scrubbed replay JSON'));
        summary.appendChild(sumLeft);
        summary.appendChild(el('span', 'tag', 'Privacy checks verified'));
        details.appendChild(summary);

        const detBody = el('div', 'share-view-details-body');
        const checklist = el('div', 'share-view-checklist');
        [
          'Public read-only trace (no writes, no private portals)',
          '0 cookies · 0 auth tokens · 0 secrets · 0 payment data',
          'SHA-256 verified · 100% local export (0 bytes uploaded)',
        ].forEach((line) => checklist.appendChild(makeState('ok', line)));
        detBody.appendChild(checklist);

        const pre = el('pre', 'code-body is-wrap', JSON.stringify(exported.scrubbedTrace || {}, null, 2));
        pre.id = 'shareViewReplayJsonPreview';
        detBody.appendChild(pre);
        details.appendChild(detBody);
        body.appendChild(details);
      } catch (err) {
        if (shareSeq !== activeReplayShareSeq || replaySeqAtStart !== activeReplaySeq) return;
        const note = byId('replayShareNote');
        if (note) {
          note.hidden = false;
          note.textContent = String(err && err.message ? err.message : 'Replay export failed');
        }
      } finally {
        if (shareBtn && shareSeq === activeReplayShareSeq && replaySeqAtStart === activeReplaySeq) {
          shareBtn.textContent = 'Share replay';
          shareBtn.disabled = !evaluateReplayShareEligibility(activeReplayData).eligible;
        }
      }
    }

    /* ---------- Home ---------- */
    let homeData = null;
    let homeChecking = false;
    const HOME_STATES = {
      ok: ['ok', 'Works'],
      fixed: ['ok', 'Repaired'],
      sign_in: ['warn', 'Sign in'],
      changed: ['warn', 'Page changed'],
      unreachable: ['idle', 'No answer'],
      not_checked: ['idle', 'Checked in use'],
    };

    function fmtSpan(ms) {
      const minutes = Number(ms || 0) / 60000;
      if (minutes < 1) return fmtSecs(ms);
      if (minutes < 90) return (Math.round(minutes * 10) / 10) + ' min';
      return (Math.round(minutes / 6) / 10) + ' hours';
    }

    function makeHomeSide(isNew, title, tag, big, small, unit, share) {
      const side = makeTray(title, '');
      side.tray.classList.add('vs-side', isNew ? 'vs-new' : 'vs-old');
      side.head.firstChild.appendChild(document.createTextNode(' '));
      side.head.firstChild.appendChild(el('span', 'tag', tag));
      const hero = el('div', 'vs-hero');
      const value = el('div', 'vs-big', big);
      value.appendChild(el('small', '', small));
      hero.appendChild(value);
      hero.appendChild(el('div', 'vs-unit', unit));
      const meter = el('div', 'vs-meter');
      const track = el('div', 'bar-track');
      const fill = el('div', 'bar-fill' + (isNew ? ' is-fast' : ''));
      fill.style.width = Math.max(1, Math.min(100, share)) + '%';
      track.appendChild(fill);
      meter.appendChild(track);
      side.panel.appendChild(hero);
      side.panel.appendChild(meter);
      return side.tray;
    }

    function makeHomeStat(label, value, sub, accent) {
      const stat = el('div', 'stat');
      stat.appendChild(el('div', 'stat-label', label));
      stat.appendChild(el('div', 'stat-value' + (accent ? ' is-accent' : ''), value));
      stat.appendChild(el('div', 'stat-sub', sub));
      return stat;
    }

    function fillHomeRow(row, site, fresh) {
      row.textContent = '';
      row.className = fresh ? 'is-new' : '';
      const first = el('td');
      const wrap = el('div', 'home-site');
      wrap.appendChild(el('span', 'tile', tileLetter(site.domain)));
      const text = el('div');
      text.appendChild(el('div', 'row-title', site.domain));
      text.appendChild(el('div', 'row-sub', site.intent.replace(/_/g, ' ') + (site.private ? ' (private)' : '')));
      wrap.appendChild(text);
      first.appendChild(wrap);
      row.appendChild(first);
      const stateCell = el('td');
      const known = site.record ? HOME_STATES[site.record.state] : null;
      stateCell.appendChild(known ? makeState(known[0], known[1]) : makeState('idle', 'Saved'));
      if (site.record && site.record.fixedAt) {
        stateCell.appendChild(el('div', 'cell-sub home-fix', 'Repaired ' + fmtRelTime(site.record.fixedAt)));
      }
      row.appendChild(stateCell);
      row.appendChild(el('td', 'is-muted', site.runs === 0 ? 'Not yet' : plural(site.runs, 'time')));
      row.appendChild(el('td', 'is-muted', site.record ? fmtRelTime(site.record.checkedAt) : 'Not yet'));
      const go = el('td', 't-right');
      const open = el('button', 'btn btn-sm', 'Run');
      open.type = 'button';
      open.onclick = () => {
        const action = actions.find((a) => a.id === site.id);
        if (action) selectAction(action, true);
      };
      go.appendChild(open);
      row.appendChild(go);
    }

    function makeHomeList(title, rows, empty) {
      const box = makeTray(title, '');
      if (rows.length === 0) box.panel.appendChild(el('div', 'empty-line', empty));
      rows.forEach(([name, note, kind]) => {
        const row = el('div', 'prow');
        const main = el('div', 'prow-main');
        main.appendChild(el('div', 'row-title', name));
        if (note) main.appendChild(el('div', 'row-sub', note));
        row.appendChild(main);
        if (kind) row.appendChild(kind);
        box.panel.appendChild(row);
      });
      return box.tray;
    }

    function renderHome(data) {
      homeData = data;
      const body = byId('homeBody');
      body.textContent = '';
      const sites = data.sites || [];
      byId('homeCheckBtn').hidden = sites.length === 0;
      if (sites.length === 0) {
        const tile = makeEmptyTile('Nothing saved yet. Every page your agent uses through webrail is kept here, checked and repaired.');
        const start = el('button', 'btn', 'Try a page');
        start.type = 'button';
        start.onclick = () => setStudioMode('inspector');
        tile.appendChild(start);
        body.appendChild(tile);
        return;
      }

      if (data.tasks > 0) {
        const usual = data.savedMs + data.spentMs;
        const versus = el('div', 'versus');
        versus.appendChild(makeHomeSide(false, 'An agent in a browser', 'estimate', fmtUsd(data.savedUsd), 'and ' + fmtSpan(usual), 'what your ' + plural(data.tasks, 'task') + ' would have taken', 100));
        versus.appendChild(makeHomeSide(true, 'webrail', 'measured', '$0.00', 'and ' + fmtSpan(data.spentMs), 'the same ' + plural(data.tasks, 'task') + ', no AI needed to repeat them', (data.spentMs / usual) * 100));
        body.appendChild(versus);
      }

      const repairs = sites.reduce((n, s) => n + ((s.record && s.record.repairs) || 0), 0);
      const lastFix = sites.filter((s) => s.record && s.record.fixedAt).sort((a, b) => (a.record.fixedAt < b.record.fixedAt ? 1 : -1))[0];
      const strip = el('section', 'tray is-bare stats is-3');
      const stripPanel = el('div', 'panel');
      stripPanel.appendChild(makeHomeStat('Sites saved', fmtNum(sites.length), data.signIns.length ? plural(data.signIns.length, 'sign-in') + ' kept' : 'on this machine'));
      stripPanel.appendChild(makeHomeStat('Repaired for you', fmtNum(repairs), lastFix ? lastFix.domain + ', ' + fmtRelTime(lastFix.record.fixedAt) : 'no page has changed yet', repairs > 0));
      const week = data.week || { tasks: 0, savedUsd: 0 };
      stripPanel.appendChild(makeHomeStat('This week', plural(week.tasks, 'task'), fmtUsdFine(week.savedUsd) + ' saved, estimate'));
      strip.appendChild(stripPanel);
      body.appendChild(strip);

      if (data.needsYou.length > 0) {
        const need = makeTray('Needs you', '');
        need.tray.classList.add('home-need');
        data.needsYou.forEach((n) => {
          const row = el('div', 'prow');
          const main = el('div', 'prow-main');
          main.appendChild(el('span', 'row-title', n.what));
          main.appendChild(el('span', 'row-sub', ' ' + n.why));
          const aside = el('div', 'row-aside');
          aside.appendChild(el('code', '', n.command));
          aside.appendChild(makeCopyButton(n.command, 'Copy command'));
          row.appendChild(main);
          row.appendChild(aside);
          need.panel.appendChild(row);
        });
        body.appendChild(need.tray);
      }

      const grid = el('div', 'project-grid');
      const table = makeTray('Sites', '');
      table.tray.classList.add('home-sites');
      const wrap = el('div', 'table-wrap');
      const tbl = el('table', 'tbl');
      const head = el('tr');
      ['Site', 'Status', 'Used', 'Checked', ''].forEach((t) => head.appendChild(el('th', '', t)));
      const thead = el('thead');
      thead.appendChild(head);
      tbl.appendChild(thead);
      const tbody = el('tbody');
      sites.forEach((site) => {
        const row = el('tr');
        row.dataset.site = site.id;
        fillHomeRow(row, site, false);
        tbody.appendChild(row);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      table.panel.appendChild(wrap);
      grid.appendChild(table.tray);

      const rail = el('div', 'stack');
      rail.appendChild(makeHomeList('Signed in', data.signIns.map((s) => {
        const live = s.status === 'active' || s.status === 'expiring';
        return [s.domain, s.profile === 'default' ? '' : s.profile, makeState(live ? 'ok' : 'warn', live ? 'Signed in' : 'Signed out')];
      }), ${JSON.stringify(`No sign-ins saved. Run ${WEBRAIL} login with a site address.`)}));
      rail.appendChild(makeHomeList('Knows your sites', data.agents.map((name) => [name, 'just ask', makeState('ok', 'Connected')]), ${JSON.stringify(`No agent connected yet. Run ${WEBRAIL} init.`)}));
      if (data.project) {
        rail.appendChild(makeHomeList('In this project', [[data.project.name, data.project.saved ? 'everyone who pulls it has them' : 'pin a run to share it through the repository', el('span', 'row-aside is-muted', plural(data.project.saved, 'site') + ' saved')]], ''));
      }
      grid.appendChild(rail);
      body.appendChild(grid);
    }

    async function loadHome(openFirst) {
      try {
        const res = await fetch('/api/home');
        const data = await res.json();
        if (!data.ok) return;
        renderHome(data);
        if (openFirst && data.sites.some((s) => s.runs > 0) && activeStudioMode === 'inspector') setStudioMode('home');
      } catch {
        /* the other tabs still work */
      }
    }

    async function checkHome() {
      if (homeChecking || !homeData) return;
      homeChecking = true;
      const btn = byId('homeCheckBtn');
      btn.disabled = true;
      let failure = '';
      const sites = homeData.sites.slice();
      for (let i = 0; i < sites.length; i += 1) {
        btn.textContent = 'Checking ' + (i + 1) + ' of ' + sites.length;
        const row = document.querySelector('#homeBody tr[data-site="' + CSS.escape(sites[i].id) + '"]');
        if (row) {
          row.cells[1].textContent = '';
          const busy = el('span', 'state');
          busy.appendChild(el('span', 'spinner'));
          busy.appendChild(el('span', '', 'Checking'));
          row.cells[1].appendChild(busy);
        }
        try {
          const res = await fetch('/api/home/check', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ domain: sites[i].domain, intent: sites[i].intent }),
          });
          const data = await res.json();
          if (!data.ok) failure = data.error || 'The check did not run.';
          if (row) fillHomeRow(row, Object.assign({}, sites[i], data.site || {}), Boolean(data.site));
        } catch {
          failure = 'Studio stopped answering.';
        }
        if (failure) break;
      }
      homeChecking = false;
      btn.disabled = false;
      btn.textContent = 'Check all now';
      if (failure) byId('homeSub').textContent = failure;
      else await loadHome(false);
    }

    byId('homeCheckBtn').addEventListener('click', checkHome);

    byId('inspectShareCardBtn').addEventListener('click', openInspectShareModal);
    byId('projectShareReceiptBtn').addEventListener('click', openReceiptShareModal);
    byId('replayShareBtn').addEventListener('click', openReplayShareModal);

    byId('originChip').textContent = window.location.host || 'localhost';
    setGuardrailPills({});
    renderAp402Policy(null);
    renderAp402Ledger([]);
    resetVersus();
    resetRaceLanes();
    loadCatalog();
    loadPerception();
    refreshTraces();
    loadHome(true);
  </script>
</body>
</html>`;
