# Model Cache — 项目目标

## 当前状态对账（2026-10-10）

当前源码和提交已超出注册阶段：精确请求身份、持久响应 CAS、进程内 single-flight、遥测与 OPT1 实现已存在。
目标、缓存边界与验收语义以 `docs/MC0-MODEL-CACHE-CONTRACT.md` 和各阶段契约为准；
`docs/MC4-TELEMETRY-ACCOUNTING.md` 明确未接 Runtime，MC5 与产品接线未由该阶段授权。
本段只同步既有事实，不新增目标、技术方案、接线或实验授权。历史资格结果须绑定其原输入与代码。

## 2026-09-28 注册意图（历史记录）

用户要求在指定的 Projects 目录注册 Model Cache 项目。项目编号依据 Projects 内已有项目目录确定为 project-0019-model-cache。

在该次注册时，除名称与位置外，产品目标、目标用户、使用场景、缓存对象、数据边界和成功指标均待明确。
下列范围和验收项仅描述那次注册，不作为当前「无产品代码／未初始化 Git」的声明。

## 注册阶段范围

- 建立 project-0019-model-cache 项目目录及基础说明文件。
- 创建 work 和 outputs 目录。
- 将项目登记到 CODEX_WORKBENCH.md 与 WORKSPACE_ARCHITECTURE.md。
- 暂归 Sandbox；项目定位明确后可调整。

## 待明确事项

- 项目要解决的问题与预期使用者。
- 缓存数据的类型、来源、生命周期与读写边界。
- 运行环境、隐私和安全要求。
- 可衡量的验收标准与验证方式。

以上事项均未在本次注册中预设或批准。

## 注册阶段非目标

不实现功能、不选择技术栈或缓存后端、不安装依赖、不接入模型或外部服务、不初始化或写入 Git、不发布项目。

## 本次注册验收标准

- 唯一项目目录及 README.md、AGENTS.md、PROJECT_GOALS.md、.gitignore、.gitattributes 存在。
- work 与 outputs 目录存在。
- CODEX_WORKBENCH.md 与 WORKSPACE_ARCHITECTURE.md 项目路径、编号和状态一致。
- 未创建产品代码、未初始化 Git。
