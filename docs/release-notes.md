# Release notes

## 2026-12-27 — 初版

- 新仓库：`tools/probe_0211_fast.c`（单样本 50 µs 级寄存器/IP 探针，含 hold 模式）、
  `tools/build.sh`。
- 设备数据：`device/pyb110-g5489049/`（config + 链接期 ksyms）。
- 证据：`evidence/`（原始 perf_regs 探针日志与归类、快速探针基准、
  与 CVE-2026-99163 组合读 `task_struct.comm` 的日志）。
- 文档：`docs/analysis.md`（机制、寄存器现场、扩展用途）。

## 2026-12-28 — 扩展投递点导入

- 并入 `UNNUM-0211c538cc7b-ext`：13 个 EL0 sync 异常路径投递点与 3 个内核态开中断点。
- 新增 `tools/probe_skid_exc_fast.c`、`tools/probe_skid_kern_fast.c`，`tools/build.sh` 一并构建。
- 补充 `docs/extensions/skid-delivery-sites*.md` 与 `skid-delivery-sites-analysis.md`。
- 新增 `evidence/skid_*.log`、`evidence/slide_verify_20261228.log`。
- 文档修正：基础仓库的固定 `el0_svc` 限制仅描述基础原语；扩展站点见新文档。
