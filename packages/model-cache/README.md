# Model Cache

- 项目标识：project-0019-model-cache
- 项目路径：Projects\project-0019-model-cache
- 注册日期：2026-09-28
- Workspace：暂归 Sandbox，项目目标明确后可调整。

## 项目定位与状态

2026-10-10 事实对账：当前仓库已有精确请求身份、持久响应 CAS、进程内 single-flight、遥测与 OPT1 实现、测试及里程碑记录。
语义与边界以 [MC0 契约](docs/MC0-MODEL-CACHE-CONTRACT.md)及各阶段文档为准。
[MC4 记录](docs/MC4-TELEMETRY-ACCOUNTING.md)明确尚未接入 Runtime；MC5、Runtime/Desktop 接线和真实 provider 调用不由这些记录授权。
`runtime_bridge.py` 是请求转换接缝，不能据此宣称 Runtime 已使用缓存。历史资格结果不代表本轮重新验证。

2026-09-28 的「仅注册、目标待明确」是注册阶段记录，已不描述当前源码状态；原始注册范围保留在 PROJECT_GOALS.md。

## 技术栈与启动方式

当前为 Python 库 `zonghe-model-cache`（Python >=3.11，运行依赖 `jsonschema>=4.20`），源码位于 `src/zonghe_model_cache/`。
不存在产品 GUI/CLI 启动入口；使用与边界见各阶段契约。不安装依赖或接入外部服务来完成状态对账。

## 验证方式

已有确定性单元测试与阶段资格记录。单元测试入口为 `python -m pytest -q`；正式资格与实验遵循各阶段文档，
不得将注册检查、静态接线搜索或旧 PASS 描述为当前产品验证。

## 目录结构

- work：草稿和临时工作文件。
- outputs：项目交付物。

## Git 状态

Git 已初始化，主分支为 `main`。`project-0019-mc5-worktree` 是同仓注册的 detached worktree，
不是独立项目；当前尖端已是 `main` 的祖先，名称不证明 MC5 已实现。Git 写操作仍需明确确认。
