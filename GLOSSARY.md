# braces

`braces` 是面向编码 Agent 的确定性工程微内核，负责规则编排、质量棘轮、角色隔离与统一判决。

## 角色与隔离

**Principal**:
参与协作会话并持有独立读写边界的运行时主体，限定为 `Orchestrator`、`Implementer` 与 `BlindTester` 三类。
_Avoid_: Role（泛指）、Agent Persona、Worker Type、六角色（`Architect` / `Contract` / `Verifier` / `EquivalenceJudge`）

**Orchestrator**:
持有全仓只读视野与文档/规格/未锁定契约写权限的根会话 `Principal`，负责拆解任务并派发子 Agent，不得直接修改生产源码或盲测文件。
_Avoid_: Coordinator、Root Agent、Planner

**Implementer**:
负责编写和修改生产代码与白盒内联测试的 `Principal`，对独立盲测文件及控制面路径完全不可见且不可写。
_Avoid_: Coder、Author、Dev Agent

**BlindTester**:
仅基于公开 API 面与需求规格独立编写盲测的 `Principal`，对生产实现代码不可见且仅能写入独立盲测文件。
_Avoid_: QA Agent、Test Writer、Verifier

**Projected View**:
为单次子 Agent 调用在仓库外物化的无历史工作区快照，按 `Principal` 策略仅包含其允许可见的文件。
_Avoid_: Sandbox Copy、Shadow Worktree、AST Projection、Filtered Clone

**IsolationLevel**:
对单次子 Agent 运行时隔离强度的如实分级，写入收据并作为门禁下限，分为 `I0`（仅 `Projected View`）、`I1`（工具层禁读视图外路径）、`I2`（Agent 原生 OS 沙箱禁读真实仓库与历史目录）、`I3`（独立 OS 用户或容器/VM 组合式隔离）。
_Avoid_: Sandbox Tier、Security Level、Trust Level

## 验证与形式化保障

**AssuranceLevel**:
对代码或规格验证深度的确定性分级，按强弱依次为 `CodeProved`（生产代码无未批准假设得证）、`CodeBoundedChecked`（生产代码在声明边界内检查通过）、`SpecProvedUnbounded`（规格归纳不变式在无界参数上得证）、`SpecModelChecked`（有界模型检查与实现迹精化通过），并以 `Unverified` 作为工具缺失或未验证时的底线等级。
_Avoid_: Verification Tier、Proof Level、Confidence Score

**TestBroker**:
在受控全量副本中代为执行盲测变更并仅向 `BlindTester` 返回结构化 `{test_id, outcome}` 结果的隔离代理，不回传实现侧自由文本输出。
_Avoid_: Test Runner、Test Harness、Sandbox Proxy

**Oracle Tautology**:
盲测断言从报错输出中观测到的实际值反推并改写预期常量，导致测试退化为迎合缺陷实现的失效模式。
_Avoid_: Assertion Gaming、Test Cheating、Circular Test

## 质量棘轮与豁免

**Suppression Baseline**:
按包分片记录存量告警计数（按 `(rule, file)` 维度）的确定性基线，仅允许存量持平或收紧，禁止新增未豁免违规。
_Avoid_: Fingerprint Ledger、CRDT Baseline、Debt Snapshot

**Waiver**:
在纯文本配置文件中声明的显式规则豁免记录，必须绑定责任人（`owner`）与过期时间（`expires`），供代码内抑制注解引用。
_Avoid_: Bypass、Exception、Signed Override
