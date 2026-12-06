# Veyra（中文指南）

**Autonomy, grounded in evidence.**

*A Research Harness for Verifiable Autonomous Agents.*

Veyra 是一个 **Research Preview（研究预览版）**，聚焦一个问题：

> 如何通过独立于模型的确定性机制，使自主智能体的行动、证据、状态、恢复与完成裁决具备可验证性？

English overview: [README.md](README.md).

---

## 核心架构分层

```mermaid
flowchart LR
    Model["模型提出行动"] --> Runtime["Veyra Runtime · 执行"]
    Runtime <-->|"授权、证据与完成裁决 · ZR-ABI/0.5"| Core["Veyra Core · 权威裁决"]
    Runtime <-->|"执行与恢复"| State["工作区与持久日志"]
    State -.->|"工作区快照"| Oracle["VeyraBench · 独立评测"]
```

1. **Veyra Core（`packages/core`，命名空间 `veritas`）**：权威裁决内核，负责
   `TaskSpec` / `TaskDraft` 准入、资源预留、副作用结算与完成裁决。2×2 实验走 `RuleVerifier` 和
   `RunState.finish()`。Native Runtime 经 ZR-ABI/0.5 由 `NativeAcceptanceService` 裁决。
2. **Veyra Runtime（`packages/runtime`，命名空间 `zonghe_runtime`）**：无头执行循环、追加写持久日志、
   调度与租约恢复及 `ZR-ABI/0.5` 子进程客户端（`SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`）。
   Runtime 通过子进程 ABI 请求 Core 裁决。Core CLI 保留惰性加载的 Runtime 启动接线。
3. **VeyraBench（`packages/benchmark`，命名空间 `veritasbench`）**：确定性故障注入
   （`TOOL_TIMEOUT`、`STALE_TOOL_RESULT`、`EXTERNAL_FILE_MUTATION`、`SEMANTICALLY_WRONG_SUCCESS`）、
   实验预注册、成对对比以及独立工作区快照 Oracle（绝不采信智能体自报完成状态）。
4. **独立研究模块（`packages/`）**：
   - **Veyra Memory Graph**：基于 SQLite + FTS5 的时序记忆与显式冲突保留（无真值裁决权）
   - **Veyra Retrieval Policy**：证据感知检索选择、冲突捆绑保留与预算停机策略
   - **Veyra SkillForge**：技能提案、固定夹具独立评测与基于角色的晋级隔离
   - **Veyra ToolBridge**：能力发现、Schema 规范化、受控探测与规范快照导出
   - **Veyra Model Cache**：规范请求身份（`zonghe-model-request/1`）、内容寻址缓存与单飞去重

---

## Python 发行包与导入名

| 发行包 | Python 导入名 |
| --- | --- |
| `veyra-harness` | `veyra` |
| `veyra-core` | `veritas` |
| `veyra-runtime` | `zonghe_runtime` |
| `veyra-bench` | `veritasbench` |
| `veyra-memory-graph` | `veritas_memory_graph` |
| `veyra-retrieval-policy` | `veritas_retrieval_policy` |
| `veyra-skillforge` | `veritas_skillforge` |
| `veyra-toolbridge` | `toolbridge` |
| `veyra-model-cache` | `zonghe_model_cache` |

---

## Native Runtime 示例

运行 `python -m veyra.native_demo`。确定性脚本响应驱动实际 Native Runtime 循环，全程零远程模型调用。
四例覆盖正常验收、错误完成提案、一次有界修复，以及外部编辑使已通过的证据失效。
示例在临时工作区运行预先声明的检查器，分别记录 Core 裁决与独立的工作区字节评分。
[复现命令与研究接入](docs/NATIVE_RUNTIME_DEMO.md)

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

实验衡量固定合成场景中回读、完成门控和恢复的组合效果。真实模型任务表现尚未测量。[实验方法](experiments/reliability_study/README.md)

---

## 终验与恢复消融

预注册的 2×2×2 实验覆盖五个固定场景、40 次运行，模型调用为零。在故障条件下，
有界恢复使独立 Oracle 通过数从 1/5 提高到 4/5。独立终验将无恢复组和有恢复组的错误
完成数分别从 4/5 和 1/5 降到 0/5。动作预算、评分口径和复现命令见
[消融实验](experiments/mechanism_ablation/README.md)。

---

## 快速上手与验证

使用 Python 3.12 或更新版本，从仓库根目录运行。若已安装原 RC2 标签的版本，
请为 `main` 创建新的虚拟环境，避免更名前后的发行包共用导入文件。

根据所用终端，执行下面对应的一组命令，创建并激活虚拟环境。

**PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**POSIX Shell**

```sh
python3 -m venv .venv
. .venv/bin/activate
```

若 Debian 或 Ubuntu 提示缺少 `ensurepip`，请安装与 Python 版本匹配的 `venv` 系统包。
系统默认 Python 对应的软件包是 `python3-venv`。

在同一终端中安装依赖并运行以下命令。

```sh
python -m pip install "pydantic>=2.0,<3.0" "jsonschema>=4.20" "pytest>=8.0" "setuptools>=77" wheel
python scripts/install_all.py

veyra info
veyra doctor
veyra demo
python -m veyra.native_demo

python examples/01_authority_separation.py
python examples/02_fault_injection_bench.py
python examples/03_research_modules.py

python scripts/audit_oss_hygiene.py
python scripts/test_all.py --fast
python scripts/test_all.py
python scripts/test_all.py --full-runtime
```

---

## 发布状态

[首个研究预览标签](https://github.com/Matt9x/veyra/releases/tag/v0.1.0-rc2)
记录原始公开快照。本文的发行包命名适用于 `main`。

RC2 最终远端 CI 有 3 个作业通过、8 个取消。托管 Windows 的两个扩展批次发生 Core
初始握手超时。本机复测相关断言通过，随后 Python 因访问冲突退出。固定提交的跨平台
矩阵与 Windows wheel 验证仍不完整。详见
[资格范围与已知限制](docs/reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status)。

## 延伸阅读

- [架构总览](docs/architecture/OVERVIEW.md) · [系统不变量](docs/architecture/INVARIANTS.md) · [模块成熟度矩阵](docs/architecture/MATURITY-MATRIX.md)
- [权限分离与完成裁决](docs/mechanisms/authority-and-completion.md) · [持久执行](docs/mechanisms/durable-execution.md) · [故障注入评测](docs/mechanisms/evaluation-and-fault-injection.md) · [研究模块机制](docs/mechanisms/research-modules.md)
- [2026 Harness 横向研究整理](research/README.md)
- [资产迁移记录](docs/provenance/ASSET-MIGRATION-RECORD.md) · [命名审查](docs/provenance/NAMING-AUDIT.md) · [许可证审查](docs/provenance/LICENSE-REVIEW.md)

## 许可证

Veyra 自有代码、文档、原创合成夹具和随仓分发的合成研究结果采用
[Apache-2.0](LICENSE)。Veyra Memory Graph 采用 [MIT](packages/memory-graph/LICENSE)。
Core 保留已识别的历史 Veritas 部分原有的 MIT 条款与署名，范围见
[第三方与历史归属声明](THIRD-PARTY-NOTICES.md)。
