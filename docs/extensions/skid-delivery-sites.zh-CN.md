# UNNUM-0211c538cc7b-ext — perf 硬件 skid 扩展投递点（异常路径 + 内核态）

[English](skid-delivery-sites.md) | 简体中文

UNNUM-0211c538cc7b（perf 硬件 skid 内核寄存器/IP 泄露）的扩展说明，已并入基础仓库。基础原语在私有
[`UNNUM-0211c538cc7b`](https://github.com/AwesomeHyper/UNNUM-0211c538cc7b) 仓库；本文档
记录并验证同一根因（`perf_instruction_pointer()` / `perf_sample_regs_intr()` 未在
`exclude_kernel && !user_mode(regs)` 时过滤）的**新投递点**，并给出对应的快速探针、
扩展用途与设备实测。

只读原语：无写、无提权、无需 root；起点为 uid 2000 shell。

## 状态

| 项目 | 值 |
|---|---|
| 基础原语 | UNNUM-0211c538cc7b（无 CVE；stable `0211c538cc7b`，上游 `166f10836a65`） |
| 目标 | Android arm64，内核 `6.18.21-android17-5-g5489049a8442-ab16881216-4k`（OnePlus PYB110） |
| 起点 | uid 2000 shell；App 域 `EACCES` |
| 新投递点 | **13 个 EL0 sync 异常 handler** + **3 个内核态开中断点** |
| 新泄露值 | `TPIDR_EL1`（per-CPU 偏移 → per-CPU 块基址）、IRQ 栈固定地址（`0xffffffc080004000 + cpu*0x8000`）、`init_task`、handler 特定寄存器（ESR/FAR、`write_wb_reg`、`el0_softstp` 跳转表） |
| 设备状态 | 未修（基线 `5489049a8442`；ACK head `18603c54c766` 2026-12-15 未包含修复） |
| 限制 | 同一根因的投递点扩展；**没有新的堆对象指针类别**，仍不能作 CVE-2026-52973 guard oracle |

## 新投递点

基础仓库只覆盖 `el0_svc` 入口。实测表明，同一 skid 机制在下列位置同样成立：

### A. EL0 sync 异常路径（13 个 handler）

`cycles` 事件 `exclude_kernel=1` 在 EL0 计数；溢出落在即将陷入内核的用户指令前时，
PMI 在 handler 的 `local_daif_restore(DAIF_PROCCTX)` 处交付：样本
`IP = local_daif_restore+0xc`（link `0xffffffc0800c10bc`）。`x30` 是各 handler
执行 `bl local_daif_restore` 后的返回地址：多数 thunk 路径为 `handler+0x34`，
但 `el0_da`/`el0_ia`/`el0_pc`/`el0_watchpt`/`el0_breakpt` 分别为
`+0x38`/`+0x5c`/`+0x6c`/`+0x50`/`+0x74`。

| 模式 | 触发 | handler（x30 link） | 额外泄露寄存器（除通用集合外） |
|---|---|---|---|
| `svc` | `getpid` 循环 | `el0_svc`（`…99ac`） | x8=`fpsimd_last_state+per_cpu_offset`（per_cpu_start+0x1b8）；x10=thunk `+0x7c` |
| `da` | 用户态缺页 | `el0_da`（`…9a48`） | x20=ESR（如 `0x92000046`）、x21=FAR（用户地址）、x22=`current` |
| `ia` | 取指到 PROT_NONE 页 | `el0_ia`（`…9af8`） | x21=ESR（如 `0x82000007`）、x22=FAR（用户地址）、x20=`current` |
| `undef` | `.inst 0` | `el0_undef`（`…9fd8`） | x9=跳转表 `0xffffffc081a5b544`、x10=thunk `+0x70`、x21=`current` |
| `brk` | `brk #0` | `el0_brk64`（`…a454`） | x9、x10=thunk `+0x88`、x21=`current` |
| `sys` | `mrs midr_el1`（EC_SYS64） | `el0_sys`（`…9dd0`） | x9、x10=thunk `+0x4c`、x21=`current` |
| `fpe` | FPCR.DZE + `fdiv 1/0` | `el0_fpsimd_exc`（`…9d4c`） | x9、x10=thunk `+0xc4`、x21=`current` |
| `sp` | 未对齐 SP 的 `ldr` | `el0_sp`（`…9e54`） | x9、x10=thunk `+0xac`、x21=`current` |
| `pc` | `br` 到 addr+2 | `el0_pc`（`…9f14`） | x10=thunk `+0xa0`、x20=`current`（x9 被中间调用改写） |
| `wp` | 用户写 watchpoint | `el0_watchpt`（`…a3dc`） | x3=`&pt_regs`、x8=`current`、x10=`write_wb_reg+0x280`（text）、x22=`current` |
| `bp` | 用户执行断点 | `el0_breakpt`（`…a218`） | x3=`&pt_regs`、x8=`current`、x10=`write_wb_reg+0x10c`（text）、x20=`current` |
| `sve` | 同 CPU futex 乒乓清 TIF_SVE 后 `ptrue` | `el0_sve_acc`（`…9c44`） | x9=跳转表、x10=thunk `+0x58`、x21=`current` |
| `sme` | fork 子进程（清 TIF_SME）后 `smstart` | `el0_sme_acc`（`…9cc8`） | x9=跳转表、x10=thunk `+0x124`、x21=`current` |

**通用集合**（所有 EL0 sync 站点共有）：x18=`init_shadow_call_stack+slide`
（`0xffffffd956cfe240`，本机 `CONFIG_DYNAMIC_SCS=y` 但动态 SCS 未启用）、x19=`&pt_regs`
（vmalloc 内核栈）、`current`（x20/x21/x22/x28 之一或两个，线性映射 slab 指针）、
x29/sp=内核栈指针、x30=各 handler 的返回地址（多数为 `handler+0x34`，见表格）。
多数站点保留 x9（EL0 sync 跳转表基址
`0xffffffc081a5b544`，.rodata）与 x10（thunk，text）。

`wp`/`bp` 还会出现 `el0_softstp+0x6c`（x30=`0xffffffc08136a300`）样本，r9 为 rodata
跳转表 `0xffffffc081a5bd68`（slide 锚点）。

### B. 内核态 skid（3 个开中断点）

PMI 在内核 `msr DAIFClr` 之后交付（此前 DAIF.I=1）：

| 站点 | link（IP） | 调用链 | 泄露 |
|---|---|---|---|
| `__do_softirq+0xb0` | `0xffffffc0800104fc` | `__do_softirq ← ____do_softirq ← call_on_irq_stack ← do_softirq_own_stack ← irq_exit_rcu ← el0_interrupt` | x1/x19/x28=`current`；**x8=`TPIDR_EL1`**；x9=`current+0x1280`；x12=`active_softirqs`；x13=`softirq_vec`；x21=`irq_stat`；x29/sp=IRQ 栈（固定 `0xffffffc080004000+cpu*0x8000`） |
| `exit_to_user_mode_loop+0x5c` | `0xffffffc0800c1610` | `exit_to_user_mode_loop ← el0_interrupt+0x70` | x0/x19=`&pt_regs`；x9/x28=`current`；x18=`init_shadow_call_stack+slide`；x29/sp=内核栈；x10/x14 为可变 direct-map 残留 |
| `preempt_schedule_irq+0x40` | `0xffffffc08136ffd0` | `preempt_schedule_irq ← raw_irqentry_exit_cond_resched ← irqentry_exit ← exit_to_kernel_mode ← el1_interrupt ← el1h_64_irq` | x0/x20=`&pt_regs`；x19/x28=`current`；x18；x22=`local_daif_restore+0xc`；x29/sp=内核栈；x10 有时=`init_task+slide`（`0xffffffd956cff240`），x14 有时=`0xffffff80a6e373e0` |

## 探针与速度

`tools/probe_skid_exc_fast.c`（13 个 EL0 模式）与 `tools/probe_skid_kern_fast.c`（3 个
内核站点），均为 `exclude_kernel=1`、`PERF_SAMPLE_IP|CALLCHAIN|REGS_INTR`、4 页 ring。
PYB110 `g5489049a8442`（boot `96d0bab9-…`，slide `0x18d4600000`）实测，每项 5 次：

| 模式 | 延迟（µs）最小/中位/最大 | 备注 |
|---|---|---|
| `svc` | 10 / 14 / 24 | period=1000 |
| `da` | 19 / 24 / 47 | 一次用户态缺页即可命中 |
| `ia` | 54 / 64 / 268 | |
| `undef` | 55 / 59 / 81 | |
| `brk` | 54 / 57 / 128 | |
| `sys` | 20 / 23 / 26 | |
| `fpe` | 29 / 83 / 98 | |
| `sp` | 40 / 60 / 122 | |
| `pc` | 53 / 61 / 87 | |
| `wp` | 13 / 19 / 31 | 附带 breakpoint 事件 |
| `bp` | 26 / 29 / 37 | 附带 breakpoint 事件 |
| `sve` | 382 / 481 / 790 | 同 CPU futex 乒乓清 TIF_SVE（5.2 µs/次，989/1000 命中 trap） |
| `sme` | 33 / 53 / 100 | fork 子进程（`arch_dup_task_struct` 清 TIF_SME，无需 exec）+ `smstart`，period=100 |

| 内核站点 | 延迟（µs）最小/中位/最大 | 触发 |
|---|---|---|
| `exitu` | 27 / 488 / 5257 | `setitimer` 2 µs + `getpid` 循环，period=1000 |
| `softirq` | 6110 / 297418 / 6743362 | `nanosleep(2 µs)` + `ptrue` 循环，period=500 |
| `preempt` | 60884 / 991225 / 1762738 | 同上 |

## 扩展用途（已验证）

1. **全 EL0 sync 异常覆盖** — 不依赖 `svc`：用户态缺页（`da`）、未定义指令、断点、
   对齐异常、SVE/SME access trap 等都能触发 skid，泄露与 0211 相同的核心集合
   （slide、`current`、`&pt_regs`、内核栈、per-CPU）。
2. **处理器特定寄存器** — `da`/`ia` 的 ESR/FAR；`wp`/`bp` 的 `write_wb_reg+0x280/+0x10c`
   文本指针与 `&pt_regs`；`el0_softstp` 的 rodata 跳转表 `0xffffffc081a5bd68`。
3. **`TPIDR_EL1` → per-CPU 块基址** — `base = (0xffffffc082696000 + slide) + TPIDR_EL1`；
   与 0211 的 `x8 - 0x1b8` 结果逐位一致（同 CPU 交叉验证：cpu0 `0xffffffb2969ca000`、
   cpu3 `0xffffffb296a66000`，`evidence/skid_percpu_crosscheck.log`）。
4. **8 CPU 映射** — 本 boot：`per_cpu_base(cpu) = 0xffffff8bed660000 + cpu*0x34000`；
   IRQ 栈顶 `= 0xffffffc080004000 + cpu*0x8000`（固定 vmalloc，**不随 slide 变化**；
   32 KiB/CPU）。由样本里的 IRQ 栈指针可直接反推 CPU 编号
   （`evidence/skid_percpu_cpu_map.log`）。
5. **per-CPU 符号地址** — `runqueues = base+0x28dc0`、`cpu_irqtime = base+0x4028`、
   `ksoftirqd = base+0x3a08`、`irq_stack_ptr = base+0x178`（符号 link 减去
   `__per_cpu_start` link `0xffffffc082696000`）。
6. **`init_task` 静态地址** — 部分 `preempt` 样本的 x10 = `0xffffffc0826ff240 + slide`
   （`0xffffffd956cff240`）；仅 slide 锚点。
7. **与 CVE-2026-99163 组合** — `current`/`&pt_regs`/内核栈与 0211 相同，可直接交给
   99163 `kread.sh` 读 `current+0x918`（`task_struct.comm`，见 `CVE-2026-99163-ext`）。

## 限制

- 与基础仓库同一根因、同一修复；本仓库只扩展投递点，**不提供新的堆对象指针**，
  也不能观测冻结在深内核位置的任务（guard oracle 缺口仍在）。
- `exit_to_user_mode_loop`/`preempt_schedule_irq` 的 x10/x14 是 IRQ 路径残留，随路径
  变化（有时为 `init_task`/`0xffffff80a6e373e0`，有时为其它 direct-map 指针），不稳定。
- 这些内核态站点的触发依赖「另一 IRQ 与 PMI 重叠」的时序，延迟分布较宽（见上表）。
- 需要 Shell 域（App 域 `perf_event_open` EACCES）；`exclude_kernel=0` 为 EACCES。
- 不涉及 SPE；本仓库探针只用 `cycles` 事件，不申请 AUX。

## 构建与运行

```sh
sh tools/build.sh
adb push bin/probe_skid_exc_fast bin/probe_skid_kern_fast /data/local/tmp/
adb shell /data/local/tmp/probe_skid_exc_fast svc 1000 4000
# SKID_EXC mode=svc period=1000 iters=1 samples=5 latency_us=18 slide=0x18d4600000 x30_link=0xffffffc0813699ac
#   regs: x3=0x0 x8=0xffffff8bed7641b8 x9=0x1 x10=0xffffffd9559698c4 x18=0xffffffd956cfe240 …
#   derived: per_cpu_base=0xffffff8bed764000 per_cpu_offset=0xffffffb296ace000
adb shell /data/local/tmp/probe_skid_kern_fast softirq
# SKID_KERN site=softirq latency_us=866412 slide=0x18d4600000 tpidr_el1=0xffffffb2969fe000 per_cpu_base=0xffffff8bed694000 …
```

## 仓库结构

```
tools/probe_skid_exc_fast.c   13 个 EL0 sync 异常路径 skid 快速探针
tools/probe_skid_kern_fast.c  3 个内核态开中断点 skid 探针（softirq/exitu/preempt）
tools/build.sh                构建脚本
device/pyb110-g5489049/       验证构建的 config 与链接期 ksyms
docs/extensions/skid-delivery-sites.md              本文档
docs/extensions/skid-delivery-sites-analysis.md     机制、反汇编、寄存器表
docs/release-notes.md         快照说明（已追加扩展条目）
evidence/                     基准、样本、per-CPU/CPU 映射、交叉验证、slide 复核日志
```

## 范围与安全

仅用于授权测试。探针只读，不修改内核状态；需要 Shell 域进程。仅在你拥有或获得
明确授权的设备上使用。

## 许可证

MPL-2.0，见 `LICENSE` 与 `THIRD-PARTY-NOTICES.md`。
