/**
 * Pure state machine for the searchable multi-select TUI prompt.
 * Cursor index 0 is always the "Select All" toggle row; indices 1..=filtered.length
 * map to matching items in `filteredIndices`.
 */

export function createMultiSelectState(items, initialSelectedIds) {
  const validIds = new Set(items.map((item) => item.id));
  const selected = new Set();
  for (const id of initialSelectedIds) {
    if (validIds.has(id)) {
      selected.add(id);
    }
  }
  return {
    items,
    selected,
    query: "",
    cursor: 0,
    submitted: false,
    cancelled: false,
  };
}

export function filterItemIndices(items, query) {
  const needle = query.trim().toLowerCase();
  const matched = [];
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    if (
      needle.length === 0 ||
      item.id.toLowerCase().includes(needle) ||
      item.label.toLowerCase().includes(needle) ||
      item.hint.toLowerCase().includes(needle)
    ) {
      matched.push(i);
    }
  }
  return matched;
}

export function applyMultiSelectKey(state, key) {
  const filtered = filterItemIndices(state.items, state.query);
  const rowCount = filtered.length + 1;
  if (key.ctrl && key.name === "c") {
    state.cancelled = true;
    return state;
  }
  if (key.name === "return" || key.name === "enter") {
    state.submitted = true;
    return state;
  }
  if (key.ctrl && key.name === "a") {
    toggleFilteredSelection(state, filtered);
    return state;
  }
  if (key.name === "up") {
    state.cursor = (state.cursor - 1 + rowCount) % rowCount;
    return state;
  }
  if (key.name === "down") {
    state.cursor = (state.cursor + 1) % rowCount;
    return state;
  }
  if (key.name === "space") {
    toggleAtCursor(state, filtered);
    return state;
  }
  applySearchKey(state, key);
  return state;
}

function toggleAtCursor(state, filtered) {
  if (state.cursor === 0) {
    toggleFilteredSelection(state, filtered);
    return;
  }
  const itemIdx = filtered[state.cursor - 1];
  if (itemIdx === undefined) {
    return;
  }
  const id = state.items[itemIdx].id;
  if (state.selected.has(id)) {
    state.selected.delete(id);
  } else {
    state.selected.add(id);
  }
}

function toggleFilteredSelection(state, filtered) {
  const targetIndices = filtered.length > 0 ? filtered : state.items.map((_, idx) => idx);
  const allSelected = targetIndices.every((idx) => state.selected.has(state.items[idx].id));
  for (const idx of targetIndices) {
    const id = state.items[idx].id;
    if (allSelected) {
      state.selected.delete(id);
    } else {
      state.selected.add(id);
    }
  }
}

function applySearchKey(state, key) {
  if (key.name === "escape") {
    state.query = "";
    state.cursor = 0;
    return;
  }
  if (key.name === "backspace") {
    if (state.query.length > 0) {
      state.query = state.query.slice(0, -1);
      clampCursor(state);
    }
    return;
  }
  if (!key.ctrl && !key.meta && typeof key.sequence === "string" && isPrintable(key.sequence)) {
    state.query += key.sequence;
    clampCursor(state);
  }
}

function clampCursor(state) {
  const maxCursor = filterItemIndices(state.items, state.query).length;
  if (state.cursor > maxCursor) {
    state.cursor = maxCursor;
  }
}

function isPrintable(seq) {
  if (seq.length !== 1) {
    return false;
  }
  const code = seq.charCodeAt(0);
  return code >= 33 && code <= 126;
}

export function orderedSelectedIds(state) {
  return state.items.map((item) => item.id).filter((id) => state.selected.has(id));
}
