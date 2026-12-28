# UNNUM-0211c538cc7b-ext — perf hardware-skid extended delivery sites (exception paths + kernel mode)

English | [简体中文](skid-delivery-sites.zh-CN.md)

Extension notes for UNNUM-0211c538cc7b (perf hardware-skid kernel
register/IP leak), merged into the base repository. The base primitive lives in the private
[`UNNUM-0211c538cc7b`](https://github.com/AwesomeHyper/UNNUM-0211c538cc7b)
repository. This extension documents and verifies **additional delivery sites**
of the same root cause (`perf_instruction_pointer()` / `perf_sample_regs_intr()`
not filtered when `exclude_kernel && !user_mode(regs)`), with fast probes,
extended uses and on-device measurements.

Read-only primitive: no write, no escalation, no root; starting point is uid
2000 shell.

## Status

| Item | Value |
|---|---|
| Base primitive | UNNUM-0211c538cc7b (no CVE; stable `0211c538cc7b`, upstream `166f10836a65`) |
| Target | Android arm64, kernel `6.18.21-android17-5-g5489049a8442-ab16881216-4k` (OnePlus PYB110) |
| Starting point | uid 2000 shell; App domain gets `EACCES` |
| New delivery sites | **13 EL0 sync exception handlers** + **3 kernel interrupt-unmask points** |
| New leaked values | `TPIDR_EL1` (per-CPU offset → per-CPU chunk base), fixed IRQ stack address (`0xffffffc080004000 + cpu*0x8000`), `init_task`, handler-specific registers (ESR/FAR, `write_wb_reg`, `el0_softstp` jump table) |
| Device status | unpatched (baseline `5489049a8442`; ACK head `18603c54c766` 2026-12-15 does not contain the fix) |
| Limits | delivery-site extension of the same root cause; **no new heap object pointer class**; still not a CVE-2026-52973 guard oracle |

## New delivery sites

The base repository covers only the `el0_svc` entry. Measurements show the same
skid mechanism also lands at:

### A. EL0 sync exception paths (13 handlers)

A `cycles` event with `exclude_kernel=1` counts EL0 cycles only; when the
overflow lands just before an EL0 sync exception, the PMI is delivered at the
handler's `local_daif_restore(DAIF_PROCCTX)`: sample
`IP = local_daif_restore+0xc` (link `0xffffffc0800c10bc`). `x30` is each
handler's return address after `bl local_daif_restore`: `handler+0x34` for
most thunk-routed sites, but `el0_da+0x38`, `el0_ia+0x5c`, `el0_pc+0x6c`,
`el0_watchpt+0x50` and `el0_breakpt+0x74`.

| Mode | Trigger | Handler (x30 link) | Extra leaked registers |
|---|---|---|---|
| `svc` | `getpid` loop | `el0_svc` (`…99ac`) | x8=`fpsimd_last_state+per_cpu_offset` (per_cpu_start+0x1b8); x10=thunk `+0x7c` |
| `da` | user page fault | `el0_da` (`…9a48`) | x20=ESR (`0x92000046`), x21=FAR (user VA), x22=`current` |
| `ia` | jump to PROT_NONE page | `el0_ia` (`…9af8`) | x21=ESR (`0x82000007`), x22=FAR (user VA), x20=`current` |
| `undef` | `.inst 0` | `el0_undef` (`…9fd8`) | x9=jump table `0xffffffc081a5b544`, x10=thunk `+0x70`, x21=`current` |
| `brk` | `brk #0` | `el0_brk64` (`…a454`) | x9, x10=thunk `+0x88`, x21=`current` |
| `sys` | `mrs midr_el1` (EC_SYS64) | `el0_sys` (`…9dd0`) | x9, x10=thunk `+0x4c`, x21=`current` |
| `fpe` | FPCR.DZE + `fdiv 1/0` | `el0_fpsimd_exc` (`…9d4c`) | x9, x10=thunk `+0xc4`, x21=`current` |
| `sp` | misaligned-SP `ldr` | `el0_sp` (`…9e54`) | x9, x10=thunk `+0xac`, x21=`current` |
| `pc` | `br` to addr+2 | `el0_pc` (`…9f14`) | x10=thunk `+0xa0`, x20=`current` (x9 clobbered) |
| `wp` | user write watchpoint | `el0_watchpt` (`…a3dc`) | x3=`&pt_regs`, x8=`current`, x10=`write_wb_reg+0x280` (text), x22=`current` |
| `bp` | user execute breakpoint | `el0_breakpt` (`…a218`) | x3=`&pt_regs`, x8=`current`, x10=`write_wb_reg+0x10c` (text), x20=`current` |
| `sve` | `ptrue` after futex ping-pong clears TIF_SVE | `el0_sve_acc` (`…9c44`) | x9=jump table, x10=thunk `+0x58`, x21=`current` |
| `sme` | `smstart` in a forked child (TIF_SME cleared) | `el0_sme_acc` (`…9cc8`) | x9=jump table, x10=thunk `+0x124`, x21=`current` |

**Common set** (all EL0 sync sites): x18=`init_shadow_call_stack+slide`
(`0xffffffd956cfe240`; `CONFIG_DYNAMIC_SCS=y` but dynamic SCS is off on this
device), x19=`&pt_regs` (vmalloc kernel stack), `current` (one or two of
x20/x21/x22/x28, linear-map slab pointer), x29/sp=kernel stack pointer,
x30 is the handler-specific return address (mostly `handler+0x34`; see table).
Most sites keep x9 (EL0 sync jump table base
`0xffffffc081a5b544`, .rodata) and x10 (thunk, text).

`wp`/`bp` also produce `el0_softstp+0x6c` samples (x30=`0xffffffc08136a300`) with
r9 = rodata jump table `0xffffffc081a5bd68` (slide anchor).

### B. Kernel-mode skid (3 unmask points)

The PMI is delivered after an in-kernel `msr DAIFClr` (DAIF.I was 1):

| Site | link (IP) | Call chain | Leaks |
|---|---|---|---|
| `__do_softirq+0xb0` | `0xffffffc0800104fc` | `__do_softirq ← ____do_softirq ← call_on_irq_stack ← do_softirq_own_stack ← irq_exit_rcu ← el0_interrupt` | x1/x19/x28=`current`; **x8=`TPIDR_EL1`**; x9=`current+0x1280`; x12=`active_softirqs`; x13=`softirq_vec`; x21=`irq_stat`; x29/sp=IRQ stack (fixed `0xffffffc080004000+cpu*0x8000`) |
| `exit_to_user_mode_loop+0x5c` | `0xffffffc0800c1610` | `exit_to_user_mode_loop ← el0_interrupt+0x70` | x0/x19=`&pt_regs`; x9/x28=`current`; x18=`init_shadow_call_stack+slide`; x29/sp=kstack; x10/x14 variable direct-map leftovers |
| `preempt_schedule_irq+0x40` | `0xffffffc08136ffd0` | `preempt_schedule_irq ← raw_irqentry_exit_cond_resched ← irqentry_exit ← exit_to_kernel_mode ← el1_interrupt ← el1h_64_irq` | x0/x20=`&pt_regs`; x19/x28=`current`; x18; x22=`local_daif_restore+0xc`; x29/sp=kstack; x10 sometimes=`init_task+slide` (`0xffffffd956cff240`), x14 sometimes=`0xffffff80a6e373e0` |

## Probes and speed

`tools/probe_skid_exc_fast.c` (13 EL0 modes) and `tools/probe_skid_kern_fast.c`
(3 kernel sites), both `exclude_kernel=1`,
`PERF_SAMPLE_IP|CALLCHAIN|REGS_INTR`, 4-page ring. PYB110 `g5489049a8442`
(boot `96d0bab9-…`, slide `0x18d4600000`), 5 runs each:

| Mode | Latency (µs) min/median/max | Notes |
|---|---|---|
| `svc` | 10 / 14 / 24 | period=1000 |
| `da` | 19 / 24 / 47 | one user page fault suffices |
| `ia` | 54 / 64 / 268 | |
| `undef` | 55 / 59 / 81 | |
| `brk` | 54 / 57 / 128 | |
| `sys` | 20 / 23 / 26 | |
| `fpe` | 29 / 83 / 98 | |
| `sp` | 40 / 60 / 122 | |
| `pc` | 53 / 61 / 87 | |
| `wp` | 13 / 19 / 31 | plus a breakpoint event |
| `bp` | 26 / 29 / 37 | plus a breakpoint event |
| `sve` | 382 / 481 / 790 | same-CPU futex ping-pong clears TIF_SVE (5.2 µs/iter, 989/1000 traps) |
| `sme` | 33 / 53 / 100 | forked child (`arch_dup_task_struct` clears TIF_SME; no exec) + `smstart`, period=100 |

| Kernel site | Latency (µs) min/median/max | Trigger |
|---|---|---|
| `exitu` | 27 / 488 / 5257 | `setitimer` 2 µs + `getpid` loop, period=1000 |
| `softirq` | 6110 / 297418 / 6743362 | `nanosleep(2 µs)` + `ptrue` loop, period=500 |
| `preempt` | 60884 / 991225 / 1762738 | same |

## Extended uses (verified)

1. **All EL0 sync exceptions** — no `svc` needed: user page fault (`da`), undef,
   brk, alignment faults, SVE/SME access traps, etc. all deliver the skid and
   leak the same core set as 0211 (slide, `current`, `&pt_regs`, kstack, per-CPU).
2. **Handler-specific registers** — ESR/FAR in `da`/`ia`; `write_wb_reg+0x280/+0x10c`
   text pointer and `&pt_regs` in `wp`/`bp`; `el0_softstp` rodata jump table
   `0xffffffc081a5bd68`.
3. **`TPIDR_EL1` → per-CPU chunk base** — `base = (0xffffffc082696000 + slide) + TPIDR_EL1`;
   bit-identical to 0211's `x8 - 0x1b8` (same-CPU cross-check: cpu0
   `0xffffffb2969ca000`, cpu3 `0xffffffb296a66000`, `evidence/skid_percpu_crosscheck.log`).
4. **8-CPU map** — this boot: `per_cpu_base(cpu) = 0xffffff8bed660000 + cpu*0x34000`;
   IRQ stack top `= 0xffffffc080004000 + cpu*0x8000` (fixed vmalloc, **not slid**;
   32 KiB per CPU). The IRQ stack pointer in the sample directly identifies the
   CPU (`evidence/skid_percpu_cpu_map.log`).
5. **per-CPU symbol addresses** — `runqueues = base+0x28dc0`, `cpu_irqtime =
   base+0x4028`, `ksoftirqd = base+0x3a08`, `irq_stack_ptr = base+0x178`
   (symbol link minus `__per_cpu_start` link `0xffffffc082696000`).
6. **`init_task` static address** — x10 in some `preempt` samples equals
   `0xffffffc0826ff240 + slide` (`0xffffffd956cff240`); slide anchor only.
7. **Combination with CVE-2026-99163** — `current`/`&pt_regs`/kstack are the same
   as 0211 and feed the 99163 `kread.sh` `current+0x918` (`task_struct.comm`)
   combination (see `CVE-2026-99163-ext`).

## Limits

- Same root cause and same fix as the base repository; this repository only
  extends the delivery sites. **No new heap object pointer**, and it cannot
  observe tasks frozen deep in the kernel (guard-oracle gap remains).
- x10/x14 in `exit_to_user_mode_loop`/`preempt_schedule_irq` are IRQ-path
  leftovers that vary with the path (sometimes `init_task`/`0xffffff80a6e373e0`,
  sometimes other direct-map pointers); not stable.
- The kernel-mode sites depend on another IRQ overlapping the PMI; latency
  spread is wide (see table).
- Shell domain only (App `perf_event_open` EACCES); `exclude_kernel=0` EACCES.
- No SPE involved; these probes only use a `cycles` event and request no AUX.

## Build and run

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

## Repository layout

```
tools/probe_skid_exc_fast.c   fast probe for 13 EL0 sync exception-path skid sites
tools/probe_skid_kern_fast.c  probe for 3 kernel unmask skid sites (softirq/exitu/preempt)
tools/build.sh                build script
device/pyb110-g5489049/       build config and link-time ksyms used for verification
docs/extensions/skid-delivery-sites.md              this note
docs/extensions/skid-delivery-sites-analysis.md     mechanism, disassembly, register tables
docs/release-notes.md         snapshot notes (extension entry appended)
evidence/                     benchmarks, samples, per-CPU/CPU maps, cross-check, slide check
```

## Scope and safety

For authorized testing only. The probes are read-only and do not modify kernel
state; they require a Shell-domain process. Use only on devices you own or are
explicitly authorized to test.

## License

MPL-2.0, see `LICENSE` and `THIRD-PARTY-NOTICES.md`.
