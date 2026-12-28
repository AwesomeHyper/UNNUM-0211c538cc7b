# UNNUM-0211c538cc7b — perf 硬件 skid 内核寄存器/IP 泄露（Android arm64）

[English](README.md) | 简体中文

shell 域（uid 2000）利用 `exclude_kernel=1` 硬件事件的 PMI 硬件 skid 落入内核态，
读取内核寄存器与内核 PC。只读原语：无写、无提权、无需 root。

该修复没有 CVE 编号：是未编号的 stable 提交
`0211c538cc7b74c96307619cae3c4f5464f04d85`（上游
`166f10836a653dfa280d4335603b52f685b8b1ef`）。2026-12-27 检查 NVD、
linux-cve-announce、Ubuntu tracker 与本地 11k 条 CVE-2026 库均无对应条目。

## 漏洞

| 项目 | 值 |
|---|---|
| 编号 | UNNUM-0211c538cc7b（无 CVE） |
| 类型 | 信息泄露（PERF_SAMPLE_IP / PERF_SAMPLE_REGS_INTR） |
| 目标 | Android arm64，内核 `6.18.21-android17-5-g5489049a8442-ab16881216-4k`（OnePlus PYB110） |
| 起点 | uid 2000 shell；App 域 `EACCES` |
| 结果 | slide、`current` task_struct、`&pt_regs`、内核栈、per-CPU 基址 |
| 修复 | 上游 `166f10836a653dfa280d4335603b52f685b8b1ef`；stable 6.18.61 `0211c538cc7b74c96307619cae3c4f5464f04d85` |
| 设备状态 | 未修（基线 `5489049a8442`；ACK head `18603c54c766` 2026-12-15 未包含） |
| 限制 | 基础原语只落在 `el0_svc` 入口（`local_daif_restore+0xc`）；扩展投递点见 [`docs/extensions/skid-delivery-sites.zh-CN.md`](docs/extensions/skid-delivery-sites.zh-CN.md) |

## 根因

`perf_instruction_pointer()`（`kernel/events/core.c:7429-7437`）直接返回
`regs->pc`，没有检查 `exclude_kernel && !user_mode(regs)`；
`perf_sample_regs_intr()`（`core.c:7468-7473`）无条件保存 `regs` 与 abi。
`exclude_kernel=1` 时 PMU 只统计用户态周期，但溢出经硬件 skid 在 `svc` 进入内核后
于 `el0_svc` 的 `local_daif_restore()`（link `0xffffffc0800c10bc`，`ret`）处交付，
采样到的 `regs` 是 EL1 中断上下文寄存器，内核 PC 与 GPR 被复制进 ring。

修复在 `exclude_kernel && !user_mode(regs)` 时丢弃 `PERF_SAMPLE_IP`（返回 0）与
`PERF_SAMPLE_REGS_INTR`（abi=NONE）。

## 泄露现场（6.18.21 `g5489049a8442`）

| 寄存器 | 链接期值 | 含义 |
|---|---|---|
| PC / x32 | `local_daif_restore+0xc` = `0xffffffc0800c10bc` | PMI 落点；内核文本 → KASLR slide |
| x30 | `el0_svc+0x34` = `0xffffffc0813699ac` | `bl local_daif_restore` 返回地址 |
| x10 | `el0t_64_sync_handler+0x7c` = `0xffffffc0813698c4` | 跳转表目标 |
| x18 | `init_shadow_call_stack` = `0xffffffc0826fe240` | `thread_info.scs_sp`（动态 SCS 未启用） |
| x19 | `&pt_regs` | vmap 内核栈地址，每任务固定 |
| x20 / x28 | `current` task_struct | slab/linear map 指针 |
| x29 / x31 | `pt_regs - 0x30` | 内核栈帧（`el0_svc` SP） |
| x8 | `fpsimd_last_state+per_cpu_offset`（`__per_cpu_start`+0x1b8） | per-CPU 指针；`x8 - 0x1b8` 为 per-CPU 基址；7 个值，步长 0x34000 |
| 其它 | 0 或非内核 | 入口清零 x0..x29，调用前 `mov x0, xzr` |

## 探针与速度

`tools/probe_0211_fast.c`：`exclude_kernel=1`，
`PERF_SAMPLE_IP|PERF_SAMPLE_CALLCHAIN|PERF_SAMPLE_REGS_INTR`，mask =
x8,x10,x18,x19,x20,x28,x29,x30,SP,PC，`sample_period=1000`，4 页 ring；解析一个
内核样本并输出 slide/current/pt_regs/kstack/per-CPU。

PYB110 `g5489049a8442` 实测（boot_id `85bbeb45-…`）：

| sample_period | 延迟（µs） | 说明 |
|---:|---|---|
| 1000 | 49–74，15/15 | 推荐 |
| 2000 | 61 | |
| 5000 | 65 | |
| 20000 | 119 | |
| 200000 | 1122 | 原 perf_regs_probe 2 秒 400 样本 |

`probe_0211_fast <period> <tries> <hold_s>` 额外打印
`HOLD pid=… current=0x… comm_addr=0x…` 并睡眠，供其它进程用 CVE-2026-99163 读它的
`task_struct.comm`。

## 扩展用途

- **扩展投递点**：13 个 EL0 sync 异常 handler 与 3 个内核态开中断点，附快速探针与
  设备证据——见 [`docs/extensions/skid-delivery-sites.zh-CN.md`](docs/extensions/skid-delivery-sites.zh-CN.md)。
- **KASLR slide**：由 PC/x10/x30/x18 得出（与 CVE-2026-98937 同一 slide）。
- **`&pt_regs` + slide**：CVE-2026-143466 `pt_regs` fake-sk_buff 写路线所需的两个
  地址（见该仓库 `docs/PTREGS-FAKE-SKB.zh.md`）。
- **`current`**：目标 task_struct；配合 CVE-2026-99163 读 `current+0x918`
  （`task_struct.comm`，BTF 偏移 18624 bits）——实测返回 `probe_0211_fast`
  （`evidence/kread_99163_comm_combo.log`）。
- **内核栈**：`pt_regs` 与栈顶（`pt_regs+0x140` 为 16 KiB 栈顶），供依赖栈地址的
  原语使用。
- **per-CPU 基址**：`per_cpu_offset = x8 - 0x1b8 - 0xffffffc082696000`，可得
  per-CPU 变量地址（`this_cpu_vector`、`pcpu_hot` 等）。
- 与 CVE-2026-146299（`.function` oracle）互为独立 slide 校验。

## 构建与运行

```sh
sh tools/build.sh
adb push bin/probe_0211_fast /data/local/tmp/
adb shell /data/local/tmp/probe_0211_fast 1000 4000
# FAST0211 period=1000 tries=0 samples=1 slide=0x1db4000000 current=0x… pt_regs=0x… kstack=0x… percpu_x8=0x… pc=0xffffffde340c10bc latency_us=47
```

## 仓库结构

```
tools/probe_0211_fast.c    快速寄存器/IP 泄露探针
tools/probe_skid_exc_fast.c 13 个 EL0 异常路径站点快速探针
tools/probe_skid_kern_fast.c 3 个内核态开中断点探针
tools/build.sh             构建脚本
device/pyb110-g5489049/    验证构建的 config 与链接期 ksyms
docs/analysis.md           机制、反汇编、泄露表、扩展用途
docs/extensions/           扩展投递点说明与分析
docs/release-notes.md      快照说明
evidence/                  原始 perf_regs 日志、归类、快速基准、99163 组合日志
```

## 范围与安全

仅用于授权测试。探针只读，不修改内核状态；需要 Shell 域进程。仅在你拥有或获得
明确授权的设备上使用。

## 许可证

MPL-2.0，见 `LICENSE` 与 `THIRD-PARTY-NOTICES.md`。
