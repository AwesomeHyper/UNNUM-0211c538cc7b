# UNNUM-0211c538cc7b — perf hardware-skid kernel register/IP leak (Android arm64)

English | [简体中文](README.zh-CN.md)

Shell-side (uid 2000) read of kernel registers and the kernel PC through a
hardware-skid PMI that lands in kernel mode while `exclude_kernel=1`. This is
a read-only primitive: no write, no escalation, no root.

The fix has no CVE number: it is the unnumbered stable commit
`0211c538cc7b74c96307619cae3c4f5464f04d85` (upstream
`166f10836a653dfa280d4335603b52f685b8b1ef`). Public CVE feeds (NVD,
linux-cve-announce, Ubuntu tracker, local 11k-entry CVE-2026 DB) had no entry
for it on 2026-12-27.

## Vulnerability

| Item | Value |
|---|---|
| ID | UNNUM-0211c538cc7b (no CVE assigned) |
| Type | Information leak (PERF_SAMPLE_IP / PERF_SAMPLE_REGS_INTR) |
| Target | Android arm64, kernel `6.18.21-android17-5-g5489049a8442-ab16881216-4k` (OnePlus PYB110) |
| Starting point | uid 2000 shell; App domain gets `EACCES` |
| Result | slide, `current` task_struct, `&pt_regs`, kernel stack, per-CPU base |
| Fix | upstream `166f10836a653dfa280d4335603b52f685b8b1ef`; stable 6.18.61 `0211c538cc7b74c96307619cae3c4f5464f04d85` |
| Device status | unpatched (baseline `5489049a8442`; ACK head `18603c54c766` 2026-12-15 does not contain the fix) |
| Limits | base primitive lands only at `el0_svc` entry (`local_daif_restore+0xc`); extended delivery sites are documented in [`docs/extensions/skid-delivery-sites.md`](docs/extensions/skid-delivery-sites.md) |

## Root cause

`perf_instruction_pointer()` (`kernel/events/core.c:7429-7437`) returns
`regs->pc` without checking `exclude_kernel && !user_mode(regs)`;
`perf_sample_regs_intr()` (`core.c:7468-7473`) stores `regs`/`regs_intr.abi`
unconditionally. With `exclude_kernel=1` the PMU counts user-mode cycles only,
but the overflow is delivered by hardware skid after the `svc` exception
entry, at `el0_svc`'s `local_daif_restore()` (link `0xffffffc0800c10bc`,
`ret`). The sampled `regs` are the EL1 interrupt-context registers, so the
kernel PC and GPRs are copied into the ring.

The fix drops `PERF_SAMPLE_IP` (returns 0) and `PERF_SAMPLE_REGS_INTR`
(abi=NONE) when `exclude_kernel && !user_mode(regs)`.

## Leaked state (6.18.21 `g5489049a8442`)

| Register | Link-time value | Meaning |
|---|---|---|
| PC / x32 | `local_daif_restore+0xc` = `0xffffffc0800c10bc` | PMI site; kernel text → KASLR slide |
| x30 | `el0_svc+0x34` = `0xffffffc0813699ac` | return address after `bl local_daif_restore` |
| x10 | `el0t_64_sync_handler+0x7c` = `0xffffffc0813698c4` | handler jump-table target |
| x18 | `init_shadow_call_stack` = `0xffffffc0826fe240` | `thread_info.scs_sp` (dynamic SCS off) |
| x19 | `&pt_regs` | vmap stack address, per task |
| x20 / x28 | `current` task_struct | slab/direct-map pointer |
| x29 / x31 | `pt_regs - 0x30` | kernel stack frame (`el0_svc` SP) |
| x8 | `fpsimd_last_state+per_cpu_offset` (`__per_cpu_start`+0x1b8) | per-CPU pointer; `x8 - 0x1b8` is the per-CPU base; 7 distinct values with 0x34000 stride |
| other | 0 or non-kernel | entry zeroes x0..x29; `mov x0, xzr` before the call |

## Probe and speed

`tools/probe_0211_fast.c`: `exclude_kernel=1`,
`PERF_SAMPLE_IP|PERF_SAMPLE_CALLCHAIN|PERF_SAMPLE_REGS_INTR`, mask =
x8,x10,x18,x19,x20,x28,x29,x30,SP,PC, `sample_period=1000`, 4-page ring; it
parses one kernel sample and reports slide/current/pt_regs/kstack/per-CPU.

Measured on PYB110 `g5489049a8442` (boot_id `85bbeb45-…`):

| sample_period | latency (µs) | notes |
|---:|---|---|
| 1000 | 49–74, 15/15 | recommended |
| 2000 | 61 | |
| 5000 | 65 | |
| 20000 | 119 | |
| 200000 | 1122 | original perf_regs_probe takes 2 s for 400 samples |

`probe_0211_fast <period> <tries> <hold_s>` additionally prints
`HOLD pid=… current=0x… comm_addr=0x…` and sleeps, so another process can
read its `task_struct.comm` through CVE-2026-99163.

## Extended uses

- **Extended delivery sites**: 13 EL0 sync exception handlers and 3 kernel
  unmask points, with fast probes and evidence — see
  [`docs/extensions/skid-delivery-sites.md`](docs/extensions/skid-delivery-sites.md).
- **KASLR slide**: from PC/x10/x30/x18 (same 2 MiB slide as CVE-2026-98937).
- **`&pt_regs` + slide**: the two addresses required by the CVE-2026-143466
  `pt_regs` fake-sk_buff write route (`docs/PTREGS-FAKE-SKB.zh.md` there).
- **`current`**: target `task_struct`; with CVE-2026-99163 read
  `current+0x918` (`task_struct.comm`, BTF offset 18624 bits) — verified
  returning `probe_0211_fast` (`evidence/kread_99163_comm_combo.log`).
- **Kernel stack**: `pt_regs` and stack top (`pt_regs+0x140` = 16 KiB stack
  top) for stack-address-dependent primitives.
- **Per-CPU base**: `per_cpu_offset = x8 - 0x1b8 - 0xffffffc082696000`;
  gives per-CPU variable addresses (e.g. `this_cpu_vector`, `pcpu_hot`).
- Combine with CVE-2026-146299 (`.function` oracle) as an independent slide
  check.

## Build and run

```sh
sh tools/build.sh
adb push bin/probe_0211_fast /data/local/tmp/
adb shell /data/local/tmp/probe_0211_fast 1000 4000
# FAST0211 period=1000 tries=0 samples=1 slide=0x1db4000000 current=0x… pt_regs=0x… kstack=0x… percpu_x8=0x… pc=0xffffffde340c10bc latency_us=47
```

## Repository

```
tools/probe_0211_fast.c    fast register/IP leak probe
tools/probe_skid_exc_fast.c  fast probe for the 13 EL0 exception-path sites
tools/probe_skid_kern_fast.c probe for the 3 kernel unmask sites
tools/build.sh             native helper build
device/pyb110-g5489049/    config + link-time ksyms of the verified build
docs/analysis.md           mechanism, disassembly, leak table, extensions
docs/extensions/           extension notes, analysis, and delivery-site table
docs/release-notes.md      snapshot notes
evidence/                  raw perf_regs logs, analysis, fast bench, 99163 combo
```

## Scope and safety

Authorized testing only. The probe is read-only and does not modify kernel
state; it needs a Shell-domain process (`perf_event_open` with
`exclude_kernel=1`). Use only on devices you own or are explicitly authorized
to test.

## License

MPL-2.0. See `LICENSE` and `THIRD-PARTY-NOTICES.md`.
