---
name: tla-model-check
description: Verify native TLA+ specifications, positive/negative model tests, action coverage anti-vacuity, and JSONL execution trace refinement via TLC.
---
<!-- Managed by braces -->

# Native TLA+ / TLC Formal Verification & Trace Refinement

1. **Organize native TLA+ specs under `specs/`** (`[formal].spec_dirs = ["specs"]`):
   - `specs/<Spec>.tla` — native TLA+ module (full sets, mappings, quantifiers, `EXTENDS`, `INSTANCE`)
   - `specs/<Spec>.cfg` — bounded smoke model (`CHECK_DEADLOCK`, `INIT`, `NEXT`, `INVARIANTS`)
   - `specs/<Spec>.deep.cfg` — optional deeper CI state-space bounds
   - `specs/tests/*.cfg` — positive/negative model tests with pragmas:
     - `\* @braces.spec: <Spec>`
     - `\* @braces.test: expect="violation" target="<InvariantName>"`
     - `\* @braces.allow_unreachable_actions: <Act1>, <Act2>`
   - `specs/traces/*.jsonl` — real system execution traces verified against `<Spec>.tla`

2. **Inspect discovered specs and transitive module closure**:
   ```bash
   braces formal inspect
   ```

3. **Run exhaustive model checking, anti-vacuity (`-coverage 1`), negative tests, and trace refinement**:
   ```bash
   BRACES_TLC_JAR=/path/to/tla2tools.jar braces formal check --profile smoke
   BRACES_TLC_JAR=/path/to/tla2tools.jar braces formal test
   BRACES_TLC_JAR=/path/to/tla2tools.jar braces formal verify-traces --spec OrderReservation --traces specs/traces/valid_order_trace.jsonl
   ```
