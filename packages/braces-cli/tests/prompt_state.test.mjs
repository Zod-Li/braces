import assert from "node:assert/strict";
import test from "node:test";

import {
  applyMultiSelectKey,
  createMultiSelectState,
  filterItemIndices,
  orderedSelectedIds,
} from "../src/prompt_state.mjs";

const SAMPLE_ITEMS = [
  { id: "rust", label: "Rust Pack", hint: "Systems safety rules" },
  { id: "python", label: "Python Pack", hint: "Dynamic script guards" },
  { id: "typescript", label: "TypeScript Pack", hint: "Strict TS static checks" },
  { id: "sql", label: "SQL Pack", hint: "Database query safety" },
];

test("createMultiSelectState filters invalid initial IDs and initializes defaults", () => {
  const state = createMultiSelectState(SAMPLE_ITEMS, [
    "typescript",
    "does-not-exist",
    "rust",
    "",
  ]);

  assert.equal(state.query, "");
  assert.equal(state.cursor, 0);
  assert.equal(state.submitted, false);
  assert.equal(state.cancelled, false);
  assert.deepEqual(orderedSelectedIds(state), ["rust", "typescript"]);
});

test("filterItemIndices matches id, label, and hint case-insensitively", () => {
  assert.deepEqual(filterItemIndices(SAMPLE_ITEMS, ""), [0, 1, 2, 3]);
  assert.deepEqual(filterItemIndices(SAMPLE_ITEMS, "   "), [0, 1, 2, 3]);
  assert.deepEqual(filterItemIndices(SAMPLE_ITEMS, "SQL"), [3]);
  assert.deepEqual(filterItemIndices(SAMPLE_ITEMS, "python pack"), [1]);
  assert.deepEqual(filterItemIndices(SAMPLE_ITEMS, "SAFETY"), [0, 3]);
  assert.deepEqual(filterItemIndices(SAMPLE_ITEMS, "nonexistent"), []);
});

test("applyMultiSelectKey supports circular up/down navigation and single item space toggle", () => {
  const state = createMultiSelectState(SAMPLE_ITEMS, []);

  // Row count is 5 (row 0 = Select All, rows 1..4 = 4 items).
  applyMultiSelectKey(state, { name: "up" });
  assert.equal(state.cursor, 4);

  applyMultiSelectKey(state, { name: "down" });
  assert.equal(state.cursor, 0);

  applyMultiSelectKey(state, { name: "down" });
  assert.equal(state.cursor, 1);

  applyMultiSelectKey(state, { name: "space" });
  assert.deepEqual(orderedSelectedIds(state), ["rust"]);

  applyMultiSelectKey(state, { name: "space" });
  assert.deepEqual(orderedSelectedIds(state), []);
});

test("applyMultiSelectKey row 0 space and ctrl+a toggle filtered selection", () => {
  const state = createMultiSelectState(SAMPLE_ITEMS, ["python"]);

  // Select All at cursor 0 selects every item.
  applyMultiSelectKey(state, { name: "space" });
  assert.deepEqual(orderedSelectedIds(state), ["rust", "python", "typescript", "sql"]);

  // Select All again clears all items.
  applyMultiSelectKey(state, { name: "space" });
  assert.deepEqual(orderedSelectedIds(state), []);

  // Filter down to "safety" (matches rust and sql) and toggle via ctrl+a.
  for (const ch of "safety") {
    applyMultiSelectKey(state, { name: ch, sequence: ch });
  }
  assert.equal(state.query, "safety");

  applyMultiSelectKey(state, { name: "a", ctrl: true });
  assert.deepEqual(orderedSelectedIds(state), ["rust", "sql"]);

  // Keep python selected outside filter; ctrl+a again should only clear filtered items.
  state.selected.add("python");
  applyMultiSelectKey(state, { name: "a", ctrl: true });
  assert.deepEqual(orderedSelectedIds(state), ["python"]);
});

test("applyMultiSelectKey handles search input, backspace, escape, enter, return, and ctrl+c", () => {
  const state = createMultiSelectState(SAMPLE_ITEMS, ["sql", "rust"]);

  applyMultiSelectKey(state, { name: "down" });
  applyMultiSelectKey(state, { name: "down" });
  applyMultiSelectKey(state, { name: "down" });
  assert.equal(state.cursor, 3);

  // Typing narrows results to 1 item ("sql"), clamping cursor to max row 1.
  for (const ch of "sql") {
    applyMultiSelectKey(state, { name: ch, sequence: ch });
  }
  assert.equal(state.query, "sql");
  assert.equal(state.cursor, 1);

  applyMultiSelectKey(state, { name: "backspace" });
  assert.equal(state.query, "sq");

  applyMultiSelectKey(state, { name: "escape" });
  assert.equal(state.query, "");
  assert.equal(state.cursor, 0);

  applyMultiSelectKey(state, { name: "enter" });
  assert.equal(state.submitted, true);
  assert.equal(state.cancelled, false);

  const returnState = createMultiSelectState(SAMPLE_ITEMS, ["sql", "rust"]);
  applyMultiSelectKey(returnState, { name: "return" });
  assert.equal(returnState.submitted, true);
  assert.deepEqual(orderedSelectedIds(returnState), ["rust", "sql"]);

  const cancelState = createMultiSelectState(SAMPLE_ITEMS, ["rust"]);
  applyMultiSelectKey(cancelState, { name: "c", ctrl: true });
  assert.equal(cancelState.cancelled, true);
  assert.equal(cancelState.submitted, false);
});
