# Release notes

## 2026-12-27 — 初版

- 新仓库：`tools/probe_0211_fast.c`（单样本 50 µs 级寄存器/IP 探针，含 hold 模式）、
  `tools/build.sh`。
- 设备数据：`device/pyb110-g5489049/`（config + 链接期 ksyms）。
- 证据：`evidence/`（原始 perf_regs 探针日志与归类、快速探针基准、
  与 CVE-2026-99163 组合读 `task_struct.comm` 的日志）。
- 文档：`docs/analysis.md`（机制、寄存器现场、扩展用途）。
