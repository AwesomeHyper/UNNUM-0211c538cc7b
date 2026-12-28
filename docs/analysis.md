# UNNUM-0211c538cc7b 技术分析

## 1. 漏洞与修复

- 上游修复 `166f10836a653dfa280d4335603b52f685b8b1ef`（"perf/core: Fix kernel
  register info leak via hardware skid"），stable 6.18.61 回移
  `0211c538cc7b74c96307619cae3c4f5464f04d85`（`ChangeLog-6.18.61:29983`）。
- 无 CVE：2026-12-27 检查 NVD keywordSearch（`hardware skid`、`skid`、
  `PERF_SAMPLE_REGS_INTR` 等）、linux-cve-announce（marc.info）搜索
  `hardware skid`/`166f10836a65`/`0211c538cc7b` 均无命中，Ubuntu tracker 与本地
  CVE-2026 库也无条目。
- 设备基线 `kernel/events/core.c:7429-7437` 的 `perf_instruction_pointer()` 直接
  `return perf_arch_instruction_pointer(regs)`（arm64 = `regs->pc`）；
  `core.c:7468-7473` 的 `perf_sample_regs_intr()` 无条件保存 regs/abi。
  vmlinux `perf_instruction_pointer` @ `0xffffffc0806a16b4` 在 `0x6a1730` 直接
  `ldr x0, [x1, #0x100]`（`regs->pc`），无 `user_mode(regs)` 过滤。
- 修复在 `exclude_kernel && !user_mode(regs)` 时把 IP 置 0、REGS_INTR 设为
  abi=NONE；不调用 `perf_allow_kernel()`。

## 2. skid 落点与寄存器现场

`el0_svc`（`0xffffffc081369978`）：

```
0x…9984 mov  x29, sp
0x…9988 mov  x19, x0        ; x0 = &pt_regs
0x…998c mrs  x20, SP_EL0    ; current
0x…9990 mov  x0, x20
0x…9994 bl   mte_disable_tco_entry
0x…9998 bl   sme_enter_from_user_mode
0x…999c bl   cortex_a76_erratum_1463225_svc_handler
0x…99a0 bl   fpsimd_syscall_enter   ; 慢路径 x8 = fpsimd_last_state+per_cpu_offset
0x…99a4 mov  x0, xzr
0x…99a8 bl   local_daif_restore     ; 开中断，PMI 在 +0xc 的 ret 上落地
0x…99ac mov  x0, x19               ; x30 = el0_svc+0x34
0x…99b0 bl   do_el0_svc
```

`el0t_64_sync`（`0xffffffc0800114dc`）：

- `0x1650: mrs x18, SP_EL0; 0x1654: ldr x18, [x18, #0x20]` → x18 =
  `current->thread_info.scs_sp`。本机 `CONFIG_DYNAMIC_SCS=y` 但动态 SCS 未启用
  （`scs_prepare()` 在 `!scs_is_enabled()` 时直接返回），故为
  `init_shadow_call_stack`（`0xffffffc0826fe240`）。
- `0x1598-0x15a8` 从 `this_cpu_vector+0x230+TPIDR_EL1` 取 current 并写入 SP_EL0。
- `0x1698: mov x0, sp`（pt_regs 基址）；`0x169c: bl el0t_64_sync_handler`。
- `el0t_64_sync_handler`（`0xffffffc081369848`）：跳转表 `br x10` 到
  `0x…98c4`（`bti j`，即 handler+0x7c）→ `bl el0_svc`（返回 `0x…98cc` = +0x84）。

因此 PMI 现场（EL1 中断上下文 `pt_regs`）寄存器固定：

| 寄存器 | 观测值示例（新 boot，slide 0x1db4000000） | 归类 |
|---|---|---|
| PC | `0xffffffde340c10bc` | local_daif_restore+0xc |
| x30 | `0xffffffde353699ac` | el0_svc+0x34 |
| x10 | `0xffffffde353698c4` | el0t_64_sync_handler+0x7c |
| x18 | `0xffffffde3e2fe240` | init_shadow_call_stack |
| x19 | `0xffffffc0e7e03ec0`（每次进程不同） | &pt_regs |
| x20 / x28 | `0xffffff896a9a1480`（每次进程不同） | current |
| x29 / SP | `0xffffffc0e7e03e90` = x19 - 0x30 | 内核栈 |
| x8 | `0xffffff8bed6fc1b8` 等 7 个值 | per-CPU 基址 |

x8 的 7 个值相差 0x34000 的整数倍（per-CPU unit 步长）；`x8` 指向 per-CPU
`fpsimd_last_state`（`__per_cpu_start` link `0xffffffc082696000` + 0x1b8），故
`per_cpu_offset = x8 - 0x1b8 - 0xffffffc082696000`。

## 3. 探针与基准

`tools/probe_0211_fast.c` 只取 10 个寄存器（mask bit 8,10,18,19,20,28,29,30,
31,32），解析一个内核样本即可；`period=1000` 时 15/15 成功，延迟 49–74 µs；
`period=200000` 为 1122 µs。原始 `perf_regs_probe.c`（33 个寄存器、2 s、400
样本）同样全部落在 `local_daif_restore+0xc`（`evidence/perf_regs_probe_run1.log`）。

## 4. 扩展用途与组合

1. **slide**：PC/x10/x30/x18 任一均可推出 2 MiB slide。
2. **`&pt_regs` + slide**：CVE-2026-143466 的 `pt_regs` fake-sk_buff 路线把
   `pt_regs` 当作 fake `sk_buff`，需要 `&pt_regs`（x19）与 slide；本原语一次样本
   同时提供。
3. **`current` + CVE-2026-99163**：`task_struct.comm` 偏移 0x918（BTF
   `bits_offset=18624`）。`probe_0211_fast … hold` 保持进程存活，另一 shell 进程
   用 99163 `kread.sh` 读 `current+0x918`，得到 `probe_0211_fast`
   （`evidence/kread_99163_comm_combo.log`）。
4. **内核栈**：`pt_regs` 位于 16 KiB vmap 栈顶 - 0x140；栈地址可用于栈相关目标。
5. **per-CPU**：`per_cpu_offset` 可定位 per-CPU 变量（`this_cpu_vector`、
   `pcpu_hot.current_task` 等）。
6. **与 CVE-2026-98937 / CVE-2026-146299 互补**：98937 只给文本地址；0211 给
   堆/栈/per-CPU；146299 不依赖 skid，作为独立 slide 校验。

## 5. 限制

- 基础投递点只在 `el0_svc` 入口开中断点（扩展投递点见
  `docs/extensions/skid-delivery-sites-analysis.md`）；任务进入 syscall 体后不再计数，因此不能观测
  冻结在 `futex_hash` 等深内核位置的任务（不能作 CVE-2026-52973 的 guard oracle）。
- 需要 Shell 域（app `perf_event_open` EACCES）。
- 修复（6.18.61）之后 `exclude_kernel=1` 的 IP/REGS_INTR 被丢弃；98937 是独立
  缺陷，需各自修复。
