---
Status: accepted
---

# 按包分片计数的 `Suppression Baseline` 与纯 TOML `Waiver`

质量棘轮基线采用 ESLint bulk suppressions 模型：按包分片、按 `(rule, file)` 计数并输出排序 JSON；支持 `--suppress-all` 建立基线与 `--prune-suppressions` 收紧基线，分支合并冲突时直接重新生成。代码内抑制注解必须引用 `config/braces_waivers.toml` 中的 `waiver_id`（纯文本 TOML，包含 `owner` 与 `expires`），不再引入硬件签名或 DSSE/PKI 仪式。

## Considered Options

- **分片 CRDT 交半格账本 + 自定义 merge-driver + 硬件签名 `Waiver`**：与放弃本地私钥签名的决策自相矛盾，且按函数指纹计数在拆函数时需复杂的 `1 -> N` 债务迁移。
- **按包分片 `(rule, file)` 计数 + 纯 TOML `Waiver`（采纳）**：按文件粒度计数天然免除拆函数迁移负担，分片排序 JSON 最大化降低双分支合并冲突，过期 `Waiver` 在门禁中自动失效。

## Consequences

- 棘轮实现大幅简化，双分支合并基线零手工冲突，本地无需任何密钥管理。
- `Waiver` 的真实性由代码审查与 CI 重跑共同保障，不再依赖本地密码学签名。
