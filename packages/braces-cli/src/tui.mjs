import readline from "node:readline";

import { BANNER_LINES } from "./catalog.mjs";
import {
  applyMultiSelectKey,
  createMultiSelectState,
  filterItemIndices,
  orderedSelectedIds,
} from "./prompt_state.mjs";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  underline: "\x1b[4m",
  inverse: "\x1b[7m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  gray: "\x1b[90m",
  bgCyanBlack: "\x1b[46m\x1b[30m",
  hideCursor: "\x1b[?25l",
  showCursor: "\x1b[?25h",
};

const BANNER_GRADIENT = [255, 252, 248, 244, 240, 237];

function useColor(stream = process.stdout) {
  return Boolean(stream.isTTY) && !process.env.NO_COLOR;
}

function paint(code, text, enabled) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function writeOut(text) {
  process.stdout.write(text);
}

export function printBanner() {
  const color = useColor();
  writeOut("\n");
  for (let i = 0; i < BANNER_LINES.length; i += 1) {
    const shade = BANNER_GRADIENT[i] ?? 240;
    const line = color ? `\x1b[38;5;${shade}m${BANNER_LINES[i]}${ANSI.reset}` : BANNER_LINES[i];
    writeOut(`${line}\n`);
  }
  writeOut("\n");
}

export function printIntro(badge = "braces") {
  const color = useColor();
  const rail = paint(ANSI.gray, "┌", color);
  const pill = paint(ANSI.bgCyanBlack, ` ${badge} `, color);
  writeOut(`${rail}  ${pill}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}\n`);
}

export function printStep(message) {
  const color = useColor();
  writeOut(`${paint(ANSI.green, "◇", color)}  ${message}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}\n`);
}

export function printWarning(message) {
  const color = useColor();
  writeOut(`${paint(ANSI.yellow, "▲", color)}  ${message}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}\n`);
}

export function printOutro(message) {
  const color = useColor();
  writeOut(`${paint(ANSI.gray, "└", color)}  ${message}\n\n`);
}

export function printErrorOutro(message) {
  const color = useColor();
  writeOut(`${paint(ANSI.red, "■", color)}  ${paint(ANSI.red, message, color)}\n\n`);
}

export function searchableMultiSelect(options) {
  const { title, items, initialSelected, itemNoun } = options;
  const state = createMultiSelectState(items, initialSelected);
  const color = useColor();
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, escapeCodeTimeout: 50 });
    readline.emitKeypressEvents(process.stdin, rl);
    const prevRaw = process.stdin.isRaw;
    if (typeof process.stdin.setRawMode === "function") {
      process.stdin.setRawMode(true);
    }
    let renderedLines = 0;
    const draw = () => {
      if (renderedLines > 0) {
        writeOut(`\x1b[${renderedLines}A\x1b[0J`);
      }
      const lines = formatMultiSelectFrame(state, title, itemNoun, color);
      renderedLines = lines.length;
      writeOut(`${lines.join("\n")}\n`);
    };
    const cleanup = () => {
      process.stdin.off("keypress", onKeypress);
      if (typeof process.stdin.setRawMode === "function") {
        process.stdin.setRawMode(Boolean(prevRaw));
      }
      rl.close();
      writeOut(ANSI.showCursor);
    };
    const onKeypress = (str, key = {}) => {
      applyMultiSelectKey(state, { ...key, sequence: key.sequence ?? str });
      if (state.submitted || state.cancelled) {
        if (renderedLines > 0) {
          writeOut(`\x1b[${renderedLines}A\x1b[0J`);
        }
        cleanup();
        renderCompletedStep(title, state, color);
        resolve(state.cancelled ? null : orderedSelectedIds(state));
        return;
      }
      draw();
    };
    writeOut(ANSI.hideCursor);
    draw();
    process.stdin.on("keypress", onKeypress);
  });
}

function formatMultiSelectFrame(state, title, itemNoun, color) {
  const filtered = filterItemIndices(state.items, state.query);
  const bar = paint(ANSI.cyan, "│", color);
  const lines = [
    `${paint(ANSI.cyan, "◆", color)}  ${paint(ANSI.bold, title, color)}`,
    `${bar}  ${formatSearchLine(state.query, color)}`,
    `${bar}`,
    `${bar}  ${formatSelectAllRow(state, color)}`,
    `${bar}  ${paint(ANSI.gray, "──────────────────────────────────────────", color)}`,
  ];
  for (let i = 0; i < filtered.length; i += 1) {
    const item = state.items[filtered[i]];
    const active = state.cursor === i + 1;
    const checked = state.selected.has(item.id);
    lines.push(`${bar}  ${formatOptionRow(item, active, checked, color)}`);
  }
  if (filtered.length === 0) {
    lines.push(`${bar}    ${paint(ANSI.dim, "No matches for current filter.", color)}`);
  }
  lines.push(`${bar}`);
  lines.push(`${bar}  ${paint(ANSI.dim, `Select or clear all ${state.items.length} ${itemNoun}.`, color)}`);
  lines.push(`${bar}`);
  const footer = "↑↓ move · space toggle · ctrl+a all · enter confirm";
  lines.push(`${paint(ANSI.cyan, "└", color)}  ${paint(ANSI.dim, footer, color)}`);
  return lines;
}

function formatSearchLine(query, color) {
  const label = paint(ANSI.dim, "Search: ", color);
  if (query.length === 0) {
    const placeholder = color ? `${ANSI.inverse}T${ANSI.reset}${ANSI.dim}ype to filter...${ANSI.reset}` : "Type to filter...";
    return `${label}${placeholder}`;
  }
  const cursorBlock = color ? `${ANSI.inverse} ${ANSI.reset}` : "_";
  return `${label}${query}${cursorBlock}`;
}

function formatSelectAllRow(state, color) {
  const total = state.items.length;
  const count = state.selected.size;
  const allOn = count === total && total > 0;
  const active = state.cursor === 0;
  const pointer = active ? paint(ANSI.cyan, ">", color) : " ";
  const bullet = allOn ? paint(ANSI.green, "●", color) : paint(ANSI.gray, "○", color);
  const title = active ? paint(`${ANSI.bold}${ANSI.underline}`, "Select All", color) : "Select All";
  const counter = paint(ANSI.dim, `(${count}/${total})`, color);
  return `${pointer} ${bullet} ${title} ${counter}`;
}

function formatOptionRow(item, active, checked, color) {
  const pointer = active ? paint(ANSI.cyan, ">", color) : " ";
  const bullet = checked ? paint(ANSI.green, "●", color) : paint(ANSI.gray, "○", color);
  const label = active ? paint(ANSI.bold, item.label, color) : item.label;
  const hint = paint(ANSI.dim, item.hint, color);
  return `${pointer} ${bullet} ${label.padEnd(18)} ${hint}`;
}

function renderCompletedStep(title, state, color) {
  if (state.cancelled) {
    writeOut(`${paint(ANSI.red, "■", color)}  ${title} ${paint(ANSI.dim, "(cancelled)", color)}\n`);
    return;
  }
  const chosen = orderedSelectedIds(state);
  const summary = chosen.length > 0 ? chosen.join(", ") : "none";
  writeOut(`${paint(ANSI.green, "◇", color)}  ${title}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}  ${paint(ANSI.dim, summary, color)}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}\n`);
}

const CONFIRM_TOGGLE_KEYS = new Set(["left", "right", "tab", "space"]);

function evaluateConfirmKey(currentValue, str, key) {
  if (key.ctrl && key.name === "c") {
    return { action: "cancel", value: currentValue };
  }
  if (key.name === "return" || key.name === "enter") {
    return { action: "submit", value: currentValue };
  }
  if (CONFIRM_TOGGLE_KEYS.has(key.name)) {
    return { action: "redraw", value: !currentValue };
  }
  const lower = typeof str === "string" ? str.toLowerCase() : "";
  if (lower === "y" || lower === "n") {
    return { action: "redraw", value: lower === "y" };
  }
  return { action: "noop", value: currentValue };
}

function renderConfirmFrame(title, value, color, overwrite) {
  if (overwrite) {
    writeOut("\x1b[3A\x1b[0J");
  }
  const yesTxt = value ? paint(ANSI.green, "● Yes", color) : paint(ANSI.dim, "○ Yes", color);
  const noTxt = !value ? paint(ANSI.green, "● No", color) : paint(ANSI.dim, "○ No", color);
  writeOut(`${paint(ANSI.cyan, "◆", color)}  ${paint(ANSI.bold, title, color)}\n`);
  writeOut(`${paint(ANSI.cyan, "│", color)}  ${yesTxt}  /  ${noTxt}\n`);
  writeOut(`${paint(ANSI.cyan, "└", color)}  ${paint(ANSI.dim, "←→ toggle · enter confirm", color)}\n`);
}

function renderConfirmOutcome(title, outcome, color) {
  writeOut("\x1b[3A\x1b[0J");
  writeOut(ANSI.showCursor);
  if (outcome === null) {
    writeOut(`${paint(ANSI.red, "■", color)}  ${title} ${paint(ANSI.dim, "(cancelled)", color)}\n`);
    return;
  }
  writeOut(`${paint(ANSI.green, "◇", color)}  ${title}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}  ${paint(ANSI.dim, outcome ? "Yes" : "No", color)}\n`);
  writeOut(`${paint(ANSI.gray, "│", color)}\n`);
}

export function confirmPrompt(options) {
  const { title, defaultValue } = options;
  const color = useColor();
  let value = Boolean(defaultValue);
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, escapeCodeTimeout: 50 });
    readline.emitKeypressEvents(process.stdin, rl);
    const prevRaw = process.stdin.isRaw;
    if (typeof process.stdin.setRawMode === "function") {
      process.stdin.setRawMode(true);
    }
    const closePrompt = (outcome) => {
      process.stdin.off("keypress", onKey);
      if (typeof process.stdin.setRawMode === "function") {
        process.stdin.setRawMode(Boolean(prevRaw));
      }
      rl.close();
      renderConfirmOutcome(title, outcome, color);
      resolve(outcome);
    };
    const onKey = (str, key = {}) => {
      const next = evaluateConfirmKey(value, str, key);
      value = next.value;
      if (next.action === "cancel") {
        closePrompt(null);
      } else if (next.action === "submit") {
        closePrompt(value);
      } else if (next.action === "redraw") {
        renderConfirmFrame(title, value, color, true);
      }
    };
    writeOut(ANSI.hideCursor);
    renderConfirmFrame(title, value, color, false);
    process.stdin.on("keypress", onKey);
  });
}
