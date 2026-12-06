# Veyra

**Autonomy, grounded in evidence.**

Veyra 是一个开源研究框架，用于研究如何验证自主智能体的行动、故障恢复与完成声明。
它将模型提出的行动与执行、授权和评测分开。

[研究预览版](https://github.com/Matt9x/veyra/releases/tag/v0.1.0-rc2) · [English README](README.md)

## 架构

```mermaid
flowchart LR
    Model["模型提出行动"] --> Runtime["Veyra Runtime"]
    Runtime <-->|"授权与证据"| Core["Veyra Core"]
    Runtime -->|"执行获准行动"| Workspace["工作区"]
    Runtime <--> Journal["持久日志"]
    Workspace -.->|"最终快照"| Bench["VeyraBench"]
```

- **权限分离（Authority Separation）**。模型提出行动，Veyra Core 决定哪些行动可以执行，
  Veyra Runtime 执行获准行动。
- **基于证据的完成裁决（Evidence-Grounded Completion）**。Veyra Core 根据已接受的检查结果
  和当前工作区证据判断任务是否完成。
- **持久执行（Durable Execution）**。Veyra Runtime 将执行状态写入日志，以便在中断后核对状态并恢复工作。
- **独立评测（Independent Evaluation）**。VeyraBench 注入可复现的故障，并按照预先定义的任务标准对最终工作区评分。

[架构总览](docs/architecture/OVERVIEW.md) · [系统不变量](docs/architecture/INVARIANTS.md)

## 研究证据

两项实验和演示均使用确定性模型适配器，LLM 调用为零。结果描述所选场景中的行为，真实模型的任务表现尚未测量。

### 机制实验 · 20 次运行

在五个合成场景中，对比无核验的完成声明与结合回读、终验和有界恢复的策略。
独立评分器根据最终工作区判断任务是否成功，智能体的完成声明另行记录。

| 条件 | 策略 | 独立评测成功 | 虚假完成 |
| --- | --- | ---: | ---: |
| 无故障 | 无核验的完成声明 | 5/5 | 0/5 |
| 无故障 | 终验与恢复 | 5/5 | 0/5 |
| 注入故障 | 无核验的完成声明 | 1/5 | 4/5 |
| 注入故障 | 终验与恢复 | 4/5 | 0/5 |

采用终验与恢复的故障组中，剩余一次运行明确报告失败。[实验方法与结果](experiments/reliability_study/README.md)

### 预注册消融实验 · 40 次运行

在五个固定场景中，2×2×2 实验分别改变终验、有界恢复和故障注入三个因素。注入故障时，
有界恢复将独立评测成功数从 1/5 提高到 4/5。终验将虚假完成数从无恢复组的 4/5 降到 0/5，
从有恢复组的 1/5 降到 0/5。[预注册、结果与复现](experiments/mechanism_ablation/README.md)

### Native Runtime 示例 · 四例

示例用脚本化模型驱动 Veyra Runtime，独立按字节核查工作区。Veyra Core 接受正常编辑和一次成功修复，
要求为错误的完成提案补充证据，并在外部修改使已通过的证据失效后拒绝完成。[演示与案例详情](docs/NATIVE_RUNTIME_DEMO.md)

## 快速上手与验证

使用 Python 3.12 或更新版本。从仓库根目录运行对应终端的命令，创建并激活新的虚拟环境。
若 `.venv` 已存在，请在两条命令中使用另一个目录。

**PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**POSIX 终端**

```sh
python3 -m venv .venv
. .venv/bin/activate
```

若 Debian 或 Ubuntu 提示缺少 `ensurepip`，请安装与 Python 版本匹配的 `venv` 系统包。
系统默认 Python 对应的软件包是 `python3-venv`。

在同一终端中安装项目包并运行演示。

```sh
python -m pip install "pydantic>=2.0,<3.0" "jsonschema>=4.20" "pytest>=8.0" "setuptools>=77" wheel
python scripts/install_all.py

veyra info
veyra doctor
veyra demo
python -m veyra.native_demo
```

从仓库根目录运行示例。

```sh
python examples/01_authority_separation.py
python examples/02_fault_injection_bench.py
python examples/03_research_modules.py
```

## 研究预览版的验证范围

固定 RC2 候选的远端 CI 有 3 个作业通过、8 个取消。该提交的完整跨平台矩阵与 Windows wheel
验证仍未完成。[资格报告](docs/reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status)记录了托管 Windows 握手超时、
本机 Python 退出异常和 AppContainer 的验证范围。

## 项目资料

- [发行包与导入名](docs/architecture/MATURITY-MATRIX.md#package-inventory) · [协议与兼容标识](docs/provenance/NAMING-AUDIT.md) · [研究模块](docs/mechanisms/research-modules.md)
- [对比研究](research/README.md) · [贡献指南与测试命令](CONTRIBUTING.md) · [安全报告](SECURITY.md) · [引用](CITATION.cff)

## 许可证

Veyra 自有代码、文档、原创合成夹具及随仓发布的合成结果采用 [Apache-2.0](LICENSE)。Veyra Memory Graph
采用 [MIT](packages/memory-graph/LICENSE)，Veyra Core 的部分代码保留原有的 MIT 条款和版权声明。
[第三方与历史归属声明](THIRD-PARTY-NOTICES.md) · [资产来源记录](docs/provenance/ASSET-MIGRATION-RECORD.md)
