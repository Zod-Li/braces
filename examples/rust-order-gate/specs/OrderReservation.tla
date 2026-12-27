---- MODULE OrderReservation ----
(*
  模块头部：`---- MODULE OrderReservation ----` 声明 TLA+ 模块名，
  必须与文件名 `OrderReservation.tla` 完全一致；文件末尾的 `====` 表示模块结束。

  本规约用于建模「订单预留 → 成交 → 券商确认关闭」状态机，
  由 `OrderReservation.cfg`（正向穷举）、`tests/OrderReservationBuggyClose.cfg`（负向回归）
  和 `traces/valid_order_trace.jsonl`（真实运行轨迹精化）共同验证。

  阅读速查（TLA+ 核心符号）：
  - `/\`         ：逻辑“与”（AND），常用来逐条列出前置条件或状态更新
  - `\/`         ：逻辑“或”（OR），常用来组合多个可选的状态转移动作
  - `x'`         ：变量 `x` 在“下一步状态”（next state）中的新值
  - `UNCHANGED`  ：显式声明哪些变量在本次转移中保持不变（写 `<<a, b>>` 表示多个变量）
  - `=>`         ：逻辑蕴含（“如果……那么……”）
  - `==`         ：定义操作符/谓词（不是赋值）
  - `<<a, b>>`   ：元组（sequence / tuple）
  - `\*` 和 `(* ... *)`：单行注释与可嵌套块注释
*)

\* 引入官方标准模块：
\* - Naturals：自然数及 `+`、`-`、`<=`、`>=` 等算术比较运算符
\* - TLC：TLC 模型检测器辅助操作符（如轨迹精化/调试）
EXTENDS Naturals, TLC

\* 常量参数：不在 `.tla` 内写死，而是由对应的 `.cfg` 文件赋值（例如 `CONSTANT MaxQtyCap = 10`）。
\* 这样同一个规约可以用小边界做本地 `smoke` 快检，用大边界做 CI `deep` 穷举。
CONSTANT MaxQtyCap

\* 状态变量：描述订单系统在任意时刻的完整快照。
VARIABLES
  status,                   \* 订单生命周期状态："OPEN" | "RESERVED" | "CLOSED"
  reserved_qty,             \* 当前已预留但尚未成交的数量
  filled_qty,               \* 当前已成交数量
  approved_qty_cap,         \* 允许的预留 + 成交总量上限（初始化为 MaxQtyCap）
  broker_terminal_ack_seen  \* 是否已收到券商终端确认关闭回执（TRUE / FALSE）

\* 将所有状态变量打包为元组，便于在规范写法（如 `[][Next]_vars`）中统一引用。
vars == <<status, reserved_qty, filled_qty, approved_qty_cap, broker_terminal_ack_seen>>

\* 初始状态谓词：定义系统启动（第 0 步）时必须满足的所有条件。
\* `=` 在这里是数学相等（约束条件），不是命令式赋值。
Init ==
  /\ status = "OPEN"
  /\ reserved_qty = 0
  /\ filled_qty = 0
  /\ approved_qty_cap = MaxQtyCap
  /\ broker_terminal_ack_seen = FALSE

\* 动作 1：预留额度（Reserve）
\* 写法上通常先写“守卫/前置条件”（不含 `'`），再写“状态更新”（含 `'`），最后用 UNCHANGED 锁住其余变量。
Reserve ==
  \* 前置条件：仅当订单处于 OPEN 且预留 5 份后不超过上限时才允许触发
  /\ status = "OPEN"
  /\ reserved_qty + 5 + filled_qty <= approved_qty_cap
  \* 状态更新：切换为 RESERVED，预留数量增加 5
  /\ status' = "RESERVED"
  /\ reserved_qty' = reserved_qty + 5
  \* 其余变量保持不变；TLA+ 要求明确说明所有未改变的变量，否则它们可以任意跳变
  /\ UNCHANGED <<filled_qty, approved_qty_cap, broker_terminal_ack_seen>>

\* 动作 2：成交（Fill）
\* 前置条件：处于 RESERVED 且至少还有 5 份预留量可成交。
Fill ==
  /\ status = "RESERVED"
  /\ reserved_qty >= 5
  \* 状态更新：预留减 5，成交加 5（守恒转移）
  /\ reserved_qty' = reserved_qty - 5
  /\ filled_qty' = filled_qty + 5
  /\ UNCHANGED <<status, approved_qty_cap, broker_terminal_ack_seen>>

\* 动作 3：收到券商终态确认后关闭（BrokerAckClose）
BrokerAckClose ==
  /\ status = "RESERVED"
  /\ status' = "CLOSED"
  /\ broker_terminal_ack_seen' = TRUE
  /\ UNCHANGED <<reserved_qty, filled_qty, approved_qty_cap>>

(*
  刻意构造的“缺陷动作”：模拟开发时漏写 `broker_terminal_ack_seen' = TRUE` 的 Bug。
  注意它不在正常 `Next` 中，只在下方 `NextWithBuggyClose` 里被启用，
  供 `specs/tests/OrderReservationBuggyClose.cfg`（标注 `expect="violation"`）做负向回归测试，
  用于证明 `NeverCloseWithoutBrokerAck` 真的能抓出这类缺陷（而不是空洞的永远为真）。
*)
UnackedBuggyClose ==
  /\ status = "RESERVED"
  /\ status' = "CLOSED"
  /\ UNCHANGED <<reserved_qty, filled_qty, approved_qty_cap, broker_terminal_ack_seen>>

\* 正常系统的总转移关系：每一步可以非确定性地执行 Reserve、Fill、BrokerAckClose 中任意满足前置条件的动作。
\* 由 `OrderReservation.cfg` 中的 `NEXT Next` 指定；`braces` 会通过 `-coverage 1` 核验这三个动作都被实际执行过。
Next == Reserve \/ Fill \/ BrokerAckClose

\* 含缺陷的总转移关系：仅由负向测试用例 `specs/tests/OrderReservationBuggyClose.cfg` 引用。
NextWithBuggyClose == Next \/ UnackedBuggyClose

\* 安全性不变量 1：禁止超额预留/成交。
\* TLC 会在从 Init 出发的“每一个可达状态”上校验此谓词必须为 TRUE。
NoOverReservation ==
  /\ reserved_qty >= 0
  /\ filled_qty >= 0
  /\ reserved_qty + filled_qty <= approved_qty_cap

\* 安全性不变量 2：如果订单状态为 CLOSED，那么必须已经收到券商终态确认回执。
\* `P => Q` 等价于 “若 P 为真，则 Q 必为真”；当 `status # "CLOSED"` 时该条件自动成立。
NeverCloseWithoutBrokerAck ==
  (status = "CLOSED") => broker_terminal_ack_seen

\* 模块结束标记（至少 4 个 `=`）；其后的任何文本都不会被 TLA+ / TLC 视为规约内容。
====
