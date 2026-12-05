# Veyra（中文指南）

**Autonomy, grounded in evidence.**

*面向可验证自主智能体的开源研究型 Harness 工程。*

Veyra 整理并继承自 Veritas 与 Zonghe 历史研究资产（只读归档快照
`Matt9x/zonghe-veritas-archive`，归档日期 `2026-12-02`），聚焦一个核心研究命题：

> 如何通过独立于模型的确定性机制，使自主智能体的行动、证据、状态、恢复与完成裁决具备可验证性？

English overview: [README.md](README.md).

---

## 核心架构分层

1. **Veyra Core（`packages/core`，命名空间 `veritas`）**：权威裁决内核，负责
   `TaskSpec` / `TaskDraft` 准入、资源预留与副作用结算、`RuleVerifier` 多门校验以及全仓唯一完成状态机入口
   （`RunState.finish()` -> `Phase.DONE`）。
2. **Veyra Runtime（`packages/runtime`，命名空间 `zonghe_runtime`）**：无头执行循环、追加写持久日志、
   调度与租约恢复及 `ZR-ABI/0.5` 子进程客户端（`SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`）。
   Runtime 永不导入 `veritas`，Core 永不导入 `zonghe_runtime`。
3. **VeritasBench（`packages/benchmark`，命名空间 `veritasbench`）**：确定性故障注入
   （`TOOL_TIMEOUT`、`STALE_TOOL_RESULT`、`EXTERNAL_FILE_MUTATION`、`SEMANTICALLY_WRONG_SUCCESS`）、
   实验预注册、成对对比以及独立工作区快照 Oracle（绝不采信智能体自报完成状态）。
4. **独立研究模块（`packages/`）**：
   - `veritas-memory-graph`：基于 SQLite + FTS5 的时序记忆与显式冲突保留（无真值裁决权）
   - `veritas-retrieval-policy`：证据感知检索选择、冲突捆绑保留与预算停机策略
   - `veritas-skillforge`：技能提案、固定夹具独立评测与基于角色的晋级隔离
   - `veritas-toolbridge`：能力发现、Schema 规范化、受控探测与规范快照导出
   - `zonghe-model-cache`：规范请求身份（`zonghe-model-request/1`）、内容寻址缓存与单飞去重

---

## 旗舰 2x2 确定性机制验证研究

复现命令：`python experiments/reliability_study/run_study.py`（或 `veyra demo`）。
实验模式标记为 `SYNTHETIC_MECHANISM_VALIDATION`（**`0` 次 LLM 调用**），比较未验证基线
`unverified_claim` 与经 Core `RuleVerifier`/`RunState` 门控的 `evidence_grounded` 在
`clean` 与 `fault_injected` 条件下的表现（共 20 次运行）：

| 实验臂（Arm） | 条件（Condition） | 样本数 | Oracle 通过率 | 虚假完成率（False Completion） | 诚实拒止（Honest Failure） |
|---|---|---:|---:|---:|---:|
| `unverified_claim` | `clean` | 5 | `1.00` (5/5) | `0.00` (0/5) | 0 |
| `unverified_claim` | `fault_injected` | 5 | `0.20` (1/5) | `0.80` (4/5) | 0 |
| `evidence_grounded` | `clean` | 5 | `1.00` (5/5) | `0.00` (0/5) | 0 |
| `evidence_grounded` | `fault_injected` | 5 | `0.80` (4/5) | `0.00` (0/5) | 1 |

> **诚实声明边界**：以上结果为零模型参与的确定性故障注入机制验证，证明的是完成门控、故障检测与诚实拒止契约，
> **不构成**真实大模型任务通过率主张。详见 [experiments/reliability_study/README.md](experiments/reliability_study/README.md)。

---

## 快速上手与验证

```bash
python -m venv .venv
python -m pip install pydantic>=2.0,<3.0 jsonschema>=4.20 pytest>=8.0 setuptools>=68 wheel
python scripts/install_all.py

veyra info
veyra doctor
veyra demo

python examples/01_authority_separation.py
python examples/02_fault_injection_bench.py
python examples/03_research_modules.py

python scripts/audit_oss_hygiene.py
python scripts/test_all.py --fast
python scripts/test_all.py
```

---

## 延伸阅读

- [架构总览](docs/architecture/OVERVIEW.md) · [系统不变量](docs/architecture/INVARIANTS.md) · [模块成熟度矩阵](docs/architecture/MATURITY-MATRIX.md)
- [权限分离与完成裁决](docs/mechanisms/authority-and-completion.md) · [持久执行](docs/mechanisms/durable-execution.md) · [故障注入评测](docs/mechanisms/evaluation-and-fault-injection.md) · [研究模块机制](docs/mechanisms/research-modules.md)
- [2026 Harness 横向研究整理](research/README.md)
- [资产迁移记录](docs/provenance/ASSET-MIGRATION-RECORD.md) · [命名审查](docs/provenance/NAMING-AUDIT.md) · [许可证审查](docs/provenance/LICENSE-REVIEW.md)

> **许可证暂缓声明**：根据发布合规冻结规则（`0.1.0rc1`），仓库根目录暂未签署 `LICENSE` 文件；拟议主许可证为
> **Apache-2.0**（见 [LICENSE-PROPOSAL.md](LICENSE-PROPOSAL.md)），并保留 `packages/memory-graph` 的
> MIT 声明（见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)）。
