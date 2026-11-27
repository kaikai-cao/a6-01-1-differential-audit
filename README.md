# A6-01.1：差异性与基线有效性审计

本目录是 A6-01 的增量审计，保留原 A6-01 结果不变。它不修改 `zk-mem-auth`，不跑真实模型，不写 Halo2。

## 三个任务

1. 构造 strict lineage 与 criterion-aware 的区分案例，并检查合法偏好学习是否被误判。
2. 固定 TMA-NM artifact commit，核对 `tma.py`、`ScopedGate`、`ActionGate` 的适用范围，区分直接执行与抽象转译。
3. 比较 Agent 自报 rationale、TEE 记录、外部监控器三种归因方案的可行性。

## 文件

- `A6_01_1_AUDIT.md`：最终审计与判定。
- `ATTRIBUTION_OPTIONS.md`：归因方案比较。
- `cases/cases.json`：A6-01 原案例副本。
- `cases/cases_v1_1.json`：三个区分案例。
- `experiments/run_differential.py`：strict vs candidate 区分实验。
- `experiments/differential_results.json`：区分实验结果。
- `experiments/run_artifact_baseline.py`：直接执行 pinned TMA-NM 三个模块。
- `experiments/artifact_results.json`：模块判定结果、commit 与源文件哈希。
- `vendor/mem-inv-bench/`：固定 commit 的源文件副本与 LICENSE。

## 运行

```bash
python experiments/run_differential.py
python experiments/run_artifact_baseline.py
```

两个脚本都无网络调用；`run_artifact_baseline.py` 只执行本地 pinned 源码。

## 判定

**CONDITIONAL-GO（条件收紧版）**：找到 oracle 层面的分离 witness，但 candidate 尚未在真实可观测条件下优于 strict lineage，完整 TMA-NM artifact 的 exact-action 背书也不是 criterion detector。详见审计正文。
