# UNNUM-0211c538cc7b-ext 技术分析

## 1. 根因与修复（与基础仓库相同）

- 修复：上游 `166f10836a653dfa280d4335603b52f685b8b1ef`（"perf/core: Fix kernel
  register info leak via hardware skid"），stable 6.18.61 回移
  `0211c538cc7b74c96307619cae3c4f5464f04d85`；无 CVE。
- 设备基线 `kernel/events/core.c:7429-7437` 的 `perf_instruction_pointer()` 直接
  返回 `perf_arch_instruction_pointer(regs)`（arm64 = `regs->pc`）；
  `core.c:7468-7473` 的 `perf_sample_regs_intr()` 无条件保存 regs/abi。
- `exclude_kernel=1` 只影响 PMU 计数（`PMEVTYPER`/`PMCCFILTR` 的 EL1 排除位），
  不影响**样本内容**：只要 PMI 在 EL1 上下文里被交付，`get_irq_regs()` 就是内核
  上下文 `pt_regs`，内核 PC 与 GPR 被复制进 ring。
- 修复在 `exclude_kernel && !user_mode(regs)` 时把 IP 置 0、REGS_INTR 设为
  abi=NONE；因此本仓库的所有新投递点与基础仓库同属一个缺陷。

## 2. 为什么 skid 能落在任意 EL0 sync handler

`cycles` 事件只在 EL0 计数。若溢出发生在一条即将陷入 EL1 的用户指令前
`L` 个周期内（`L` 是 PMI 从计数器溢出到 CPU 取中断的延迟，本机约数十周期），
CPU 已经进入 EL0 sync 异常：`el0t_64_sync` 向量保存 `pt_regs` 并置 `DAIF.I=1`，
PMI 保持 pending，直到 handler 调用的 `local_daif_restore(DAIF_PROCCTX)` 执行
`msr DAIF, x0` 开中断；pending PMI 随即在 `local_daif_restore+0xc`（`ret`）被取。
样本记录的是该处内核上下文的寄存器：

```
ffffffc0800c10b0 <local_daif_restore>:
  …10b8: msr DAIF, x0
  …10bc: ret                 ; sample IP = local_daif_restore+0xc
```

`el0t_64_sync_handler`（`0xffffffc081369848`）用跳转表（`x9 =
0xffffffc081a5b544`）分发到各 thunk（`bti j`，`x10` 指向 thunk，即
`el0t_64_sync_handler+…`），thunk `bl handler`。`x30` 是各 handler 内
`bl local_daif_restore` 的返回地址，并非固定 `handler+0x34`：
`svc`/`undef`/`brk`/`sys`/`fpe`/`sp`/`sve`/`sme` 为 `+0x34`，
`da`/`ia`/`pc`/`wp`/`bp` 分别为 `+0x38`/`+0x5c`/`+0x6c`/`+0x50`/`+0x74`。

```
ffffffc081369848 <el0t_64_sync_handler>:
  …987c: adrp x9, …81a5b000
  …9880: add  x9, x9, #0x544          ; 跳转表
  …9884: adr  x10, …9884
  …9888: ldrsw x11, [x9, x8, lsl #2]
  …988c: add  x10, x10, x11
  …9890: br   x10
  …98a0: bti  j                        ; el0_sve_acc thunk (+0x58)
  …98a4: bl   el0_sve_acc
  …98a8: b                            ; 返回地址 +0x60
  …98c4: bti  j                        ; el0_svc thunk (+0x7c)
  …98c8: bl   el0_svc
  …98cc: b
  …996c: bti  j                        ; el0_sme_acc thunk (+0x124)
  …9970: bl   el0_sme_acc
  …9974: b
```

`el0_svc`/`el0_da`/`el0_ia`/`el0_undef`/`el0_brk64`/`el0_sys`/`el0_fpsimd_exc`/
`el0_sp`/`el0_pc`/`el0_watchpt`/`el0_breakpt`/`el0_sve_acc`/`el0_sme_acc` 的
`local_daif_restore` 调用点都由 `arm64_enter_from_user_mode(regs);
local_daif_restore(DAIF_PROCCTX); do_*; arm64_exit_to_user_mode(regs)` 模板生成，
所以 13 个 handler 都是有效投递点（`da` 走 `el0t_64_sync_handler+0x1c` 的直接
`bl el0_da`，其余经 thunk）。

### 2.1 SVE / SME 站点

- `el0_sve_acc`：`CPACR_EL1.ZEN_EL0EN=0` 时 EL0 的 SVE 指令 trap。`TIF_SVE` 在
  context switch 时由 `task_fpsimd_load()`（`FP_STATE_FPSIMD` 分支
  `clear_thread_flag(TIF_SVE)`）清除，因此用同 CPU futex 乒乓制造一次阻塞/唤醒
  （每次 2 次上下文切换）即可让下一条 `ptrue` 再次 trap：
  `evidence/skid_sve_clear_bench.log` 实测 5.2 µs/次、989/1000 次 trap
  （对比 `nanosleep(1 µs)`：默认 timer slack 50 µs 时 68.7 µs/次、116/500 trap；
  slack 设为 1 ns 时 7.2 µs/次但只有 4/500 次真正切换，因此不 trap）。
- `el0_sme_acc`：`TIF_SME` 只在 `fpsimd_flush_thread()`（exec）清除，
  context switch 不清；但 `arch_dup_task_struct()`（fork/clone）在子进程中
  `clear_tsk_thread_flag(dst, TIF_SME)`（除非父进程 ZA 使能触发
  `copy_thread_za()` 重新置位）。因此**只需 fork（无需 exec）**，子进程的
  第一条 `smstart` 即 trap；子进程自己开 perf 事件并执行 `smstart`，命中延迟
  33–100 µs。

### 2.2 注意：period=1 单发会被采样限速器 throttle

`__perf_event_account_interrupt()` 在每个 tick 内累计 `hwc->interrupts`，
超过 `max_samples_per_tick = DIV_ROUND_UP(sysctl_perf_event_sample_rate, HZ)`
时 `perf_event_throttle_group()` 停止事件，直到下一次
`perf_event_task_tick()`（每 4 ms）`perf_event_unthrottle_group()` 才恢复。
period=1 时每次 EL0 溢出都会产生 PMI，事件几乎立刻被 throttle，单发探针多数
子进程 `kernel_samples=0`（dmesg 可见 `perf: interrupt took too long (4947 >
4945), lowering kernel.perf_event_max_sample_rate to 40250`）。本仓库探针用
period=500/1000，并把触发限制在短循环内，避免 throttle。

## 3. 内核态 skid 站点

PMI 在 EL1 上下文被交付的另一种情况：内核代码在 `msr DAIFClr` 处开中断，而
PMI 已经 pending（来自此前 EL0 的溢出，或与另一个 IRQ 重叠）。实测 3 个站点：

### 3.1 `__do_softirq+0xb0`（link `0xffffffc0800104fc`）

```
ffffffc0800104f4: nop
ffffffc0800104f8: msr DAIFClr, #0x3    ; local_irq_enable()
ffffffc0800104fc: cbz w24, …           ; +0xb0，PMI 落点
```

调用链：`__do_softirq+0xb0 ← ____do_softirq+0x10 ← call_on_irq_stack+0x48 ←
do_softirq_own_stack+0x1c ← irq_exit_rcu+0x74 ← el0_interrupt+0x50 ←
__el0_irq_handler_common+0x18 ← el0t_64_irq_handler+0x10 ← el0t_64_irq+0x1c4
← PERF_CONTEXT_USER`。

寄存器现场（`evidence/skid_kern_samples.log`）：

| 寄存器 | 含义 |
|---|---|
| x1 / x19 / x28 | `current`（`mrs x19, SP_EL0`） |
| x8 | **`TPIDR_EL1`** = per-CPU 偏移（`__my_cpu_offset`） |
| x9 | `current + 0x1280`（= `current + sizeof(struct task_struct)`） |
| x12 | `active_softirqs`（link `0xffffffc082699a38`，per-cpu） |
| x13 | `softirq_vec`（link `0xffffffc0826e70c0`） |
| x21 | `irq_stat`（link `0xffffffc0826be0c0`，per-cpu） |
| x29 | IRQ 栈帧（`top - 0x70`，实测 `…3f90`） |
| sp | 栈指针（`top - 0x80`，实测 `…3f80`） |
| x30 | `__do_softirq+0x84` |

### 3.2 `exit_to_user_mode_loop+0x5c`（link `0xffffffc0800c1610`）

```
ffffffc0800c1608: nop
ffffffc0800c160c: msr DAIFClr, #0x3
ffffffc0800c1610: tst x20, #0x6       ; +0x5c
```

调用链：`exit_to_user_mode_loop+0x5c ← el0_interrupt+0x70 ←
__el0_irq_handler_common+0x18 ← el0t_64_irq_handler+0x10 ← el0t_64_irq+0x1c4`
（IRQ-from-EL0 退出路径；`x30` 低 32 位是 `el0_interrupt+0x70`，高 32 位在样本
中呈随机值，调用链仍正确）。

| 寄存器 | 含义 |
|---|---|
| x0 / x19 | `&pt_regs`（EL0 异常入口保存的用户 pt_regs，内核栈上） |
| x9 / x28 | `current` |
| x18 | `init_shadow_call_stack + slide` |
| x29 / sp | 内核栈 |
| x10 / x14 | IRQ 路径残留（可变 direct-map 指针；有时无） |

### 3.3 `preempt_schedule_irq+0x40`（link `0xffffffc08136ffd0`）

```
ffffffc08136ffc8: nop
ffffffc08136ffcc: msr DAIFClr, #0x3
ffffffc08136ffd0: mov w0, #0x1        ; +0x40
```

调用链：`preempt_schedule_irq+0x40 ← raw_irqentry_exit_cond_resched+0x38 ←
irqentry_exit+0x38 ← exit_to_kernel_mode+0x28 ← el1_interrupt+0x58 ←
el1h_64_irq_handler+0x18 ← el1h_64_irq+0x84`（IRQ-from-EL1 退出时的抢占点；
栈下方常见 `local_daif_restore+0xc ← el0t_64_sync_handler+0x84 ←
el0t_64_sync+0x1c4`，即外层是 EL0 sync 处理中被 timer IRQ 打断）。

| 寄存器 | 含义 |
|---|---|
| x0 / x20 | `&pt_regs`（EL1 IRQ 的内核上下文 pt_regs） |
| x19 / x28 | `current` |
| x18 | `init_shadow_call_stack + slide` |
| x22 | `local_daif_restore+0xc`（text） |
| x10 | 有时 `init_task + slide`（`0xffffffd956cff240`），否则为 direct-map 残留 |
| x14 | 有时 `0xffffff80a6e373e0`（固定 direct-map 指针） |
| x29 / sp | 内核栈 |

### 3.4 触发方式

- `exitu`：`setitimer(ITIMER_REAL, 2 µs 周期)` + `getpid` 循环，period=1000。
  高频 hrtimer IRQ 从 EL0 进入 `el0_interrupt`，其退出路径开中断处交付 pending
  PMI；首命中 27 µs–5.3 ms（中位 488 µs）。
- `softirq` / `preempt`：`nanosleep(2 µs)` + `ptrue` 循环，period=500。SVE trap
  提供 EL1 窗口，timer IRQ 与 PMI 重叠；`softirq` 首命中 6 ms–6.7 s（中位
  297 ms），`preempt` 61 µs–1.76 s（中位 0.99 s）。均 5/5 命中
  （`evidence/skid_kern_bench_1.log`）。

## 4. EL0 站点基准（5 次）

`evidence/skid_exc_bench_1.log`：

| 模式 | min / med / max（µs） | 模式 | min / med / max（µs） |
|---|---|---|---|
| `svc` | 10 / 14 / 24 | `sp` | 40 / 60 / 122 |
| `da` | 19 / 24 / 47 | `pc` | 53 / 61 / 87 |
| `ia` | 54 / 64 / 268 | `wp` | 13 / 19 / 31 |
| `undef` | 55 / 59 / 81 | `bp` | 26 / 29 / 37 |
| `brk` | 54 / 57 / 128 | `sve` | 382 / 481 / 790 |
| `sys` | 20 / 23 / 26 | `sme` | 33 / 53 / 100 |
| `fpe` | 29 / 83 / 98 | | |

## 5. 扩展用途

### 5.1 per-CPU 基址与 CPU 编号

- 从 `svc` 站点：`per_cpu_base = x8 - 0x1b8`（`x8` 指向 per-CPU
  `fpsimd_last_state`，link `0xffffffc0826961b8`，即 `__per_cpu_start`
  `0xffffffc082696000` + 0x1b8）。
- 从 `softirq` 站点：`per_cpu_base = (0xffffffc082696000 + slide) + TPIDR_EL1`。
- 两者逐位一致（同 CPU 交叉验证，`evidence/skid_percpu_crosscheck.log`）：
  cpu0 `x8=0xffffff8bed6601b8` ↔ `TPIDR_EL1=0xffffffb2969ca000`，基址均
  `0xffffff8bed660000`；cpu3 `x8=0xffffff8bed6fc1b8` ↔
  `TPIDR_EL1=0xffffffb296a66000`，基址均 `0xffffff8bed6fc000`。
- 8 CPU 全表（`evidence/skid_percpu_cpu_map.log`，用 `taskset` 固定 CPU 后触发
  `softirq` 站点）：

| CPU | TPIDR_EL1 | per_cpu_base | IRQ 栈顶 |
|---:|---|---|---|
| 0 | `0xffffffb2969ca000` | `0xffffff8bed660000` | `0xffffffc080004000` |
| 1 | `0xffffffb2969fe000` | `0xffffff8bed694000` | `0xffffffc08000c000` |
| 2 | `0xffffffb296a32000` | `0xffffff8bed6c8000` | `0xffffffc080014000` |
| 3 | `0xffffffb296a66000` | `0xffffff8bed6fc000` | `0xffffffc08001c000` |
| 4 | `0xffffffb296a9a000` | `0xffffff8bed730000` | `0xffffffc080024000` |
| 5 | `0xffffffb296ace000` | `0xffffff8bed764000` | `0xffffffc08002c000` |
| 6 | `0xffffffb296b02000` | `0xffffff8bed798000` | `0xffffffc080034000` |
| 7 | `0xffffffb296b36000` | `0xffffff8bed7cc000` | `0xffffffc08003c000` |

  本 boot 的规律：`per_cpu_base(cpu) = 0xffffff8bed660000 + cpu*0x34000`；
  `IRQ 栈顶(cpu) = 0xffffffc080004000 + cpu*0x8000`（IRQ 栈 32 KiB，vmalloc
  早期分配，位于 `VMALLOC_START = MODULES_END = 0xffffffc080000000` 之上，**不随
  KASLR slide 变化**）。由样本里的 IRQ 栈指针可直接反推 CPU 编号。

### 5.2 per-CPU 符号地址

per-CPU 符号地址 = `per_cpu_base + (sym_link - 0xffffffc082696000)`，例如：

- `runqueues`（`0xffffffc0826bedc0`）→ `base + 0x28dc0`
- `cpu_irqtime`（`0xffffffc08269a028`）→ `base + 0x4028`
- `ksoftirqd`（`0xffffffc082699a08`）→ `base + 0x3a08`
- `irq_stack_ptr`（`0xffffffc082696178`）→ `base + 0x178`

`probe_skid_kern_fast` 的 `softirq` 输出会打印这些派生地址
（`derived_percpu:` 行）。

### 5.3 其它

- **handler 特定寄存器**：`da`/`ia` 的 ESR/FAR；`wp`/`bp` 的
  `write_wb_reg+0x280/+0x10c`（text，slide 锚点）与 `&pt_regs`；
  `el0_softstp+0x6c` 的 rodata 跳转表 `0xffffffc081a5bd68`。
- **`init_task`**：`0xffffffc0826ff240 + slide`，部分 `preempt`/`exitu` 样本
  的 x10 出现。
- **`current` + CVE-2026-99163**：与基础仓库相同，`current+0x918` 为
  `task_struct.comm`（BTF `bits_offset=18624`），可用 99163 `kread.sh` 读取。
- **`&pt_regs` + slide**：与基础仓库相同，可供 CVE-2026-143466 的 `pt_regs`
  fake-sk_buff 路线使用。

## 6. 限制

- 同一根因、同一修复；无新的堆对象指针类别；不能观测冻结在深内核位置的任务
  （CVE-2026-52973 guard oracle 缺口仍在）。
- `exit_to_user_mode_loop`/`preempt_schedule_irq` 的 x10/x14 为 IRQ 路径残留，
  随路径变化，不稳定；`x30` 高 32 位在这些站点可能为随机值（调用链仍给出返回
  地址）。
- 内核态站点依赖另一 IRQ 与 PMI 重叠，延迟分布宽；`softirq` 可能需要数秒。
- Shell 域限定；`exclude_kernel=0` EACCES；不涉及 SPE/AUX。
