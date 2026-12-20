---
name: tla-model-check
description: Project unified invariants/*.toml specs into TLA+ models, PBT properties, and runtime monitors, and verify JSONL execution traces against TLC refinement.
---
<!-- Managed by braces -->

# TLA+ Single-Source Invariants & Trace Refinement

1. **Project unified `invariants/*.toml` specs into TLA+ `.tla/.cfg`, PBT, and Rust/Python/Java monitors**:
   ```bash
   braces formal project --spec invariants/order_reservation.toml --out-dir formal/generated
   ```

2. **Verify system execution traces against TLA+ / TLC refinement**:
   ```bash
   braces formal verify-traces \
     --spec invariants/order_reservation.toml \
     --traces traces/valid_order_trace.jsonl \
     --tlc-jar /path/to/tla2tools.jar
   ```
