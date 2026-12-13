---
name: tla-model-check
description: 从单一 invariants/*.toml 同步投影 TLA+ 规格、PBT 与运行时 Monitor，并用 TLC 对真实运行 JSONL 轨迹执行精化校验。
---

# TLA+ Single-Source Invariants & Trace Refinement

1. **从统一声明 `invariants/*.toml` 投影三端产物（TLA+ `.tla/.cfg`、PBT 与 Rust/Python/Java Monitor）**：
   ```bash
   braces formal project --spec invariants/order_reservation.toml --out-dir formal/generated
   ```

2. **运行真实系统执行轨迹与 TLA+ / TLC 精化比对**：
   ```bash
   braces formal verify-traces \
     --spec invariants/order_reservation.toml \
     --traces traces/valid_order_trace.jsonl \
     --tlc-jar /path/to/tla2tools.jar
   ```
