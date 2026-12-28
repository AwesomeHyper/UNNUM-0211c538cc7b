// SPDX-License-Identifier: GPL-2.0-only
// UNNUM-0211c538cc7b-ext: fast kernel-mode perf skid probe (Shell domain).
//
// A cycles event (exclude_kernel=1) overflows in EL0; a timer/other IRQ taken
// around that moment makes the PMI pending, and it is delivered at an in-kernel
// msr DAIFClr:
//   softirq : __do_softirq+0xb0          (local_irq_enable, irq_exit_rcu)
//   exitu   : exit_to_user_mode_loop+0x5c (el0_interrupt exit)
//   preempt : preempt_schedule_irq+0x40   (el1_interrupt exit)
//
// Usage: probe_skid_kern_fast <site> [period] [max_iters] [sleep_ns]
//   site: softirq | exitu | preempt | all
// Defaults: period=500 for softirq/preempt, 1000 for exitu.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RING_PAGES 4
#define KERN_LO 0xffffff8000000000ULL
#define KERN_HI 0xffffffff00000000ULL

#define LINK_DAIF    0xffffffc0800c10bcULL /* local_daif_restore+0xc */
#define LINK_SOFTIRQ 0xffffffc0800104fcULL /* __do_softirq+0xb0 */
#define LINK_EXITU   0xffffffc0800c1610ULL /* exit_to_user_mode_loop+0x5c */
#define LINK_PREEMPT 0xffffffc08136ffd0ULL /* preempt_schedule_irq+0x40 */
#define LINK_SVC     0xffffffc0813699acULL /* el0_svc+0x34 */
#define LINK_SVE     0xffffffc081369c44ULL /* el0_sve_acc+0x34 */
#define LINK_PERCPU_START 0xffffffc082696000ULL /* this_cpu_vector / __per_cpu_start */
#define LINK_INIT_TASK    0xffffffc0826ff240ULL

/* x0,x1,x3,x8,x9,x10,x12,x13,x14,x18,x19,x20,x21,x22,x28,x29,x30,SP,PC */
#define REGMASK ((1ULL << 0) | (1ULL << 1) | (1ULL << 3) | (1ULL << 8) | \
                 (1ULL << 9) | (1ULL << 10) | (1ULL << 12) | (1ULL << 13) | \
                 (1ULL << 14) | (1ULL << 18) | (1ULL << 19) | (1ULL << 20) | \
                 (1ULL << 21) | (1ULL << 22) | (1ULL << 28) | (1ULL << 29) | \
                 (1ULL << 30) | (1ULL << 31) | (1ULL << 32))
static const int reg_bits[] = { 0, 1, 3, 8, 9, 10, 12, 13, 14, 18, 19, 20,
                                21, 22, 28, 29, 30, 31, 32 };
#define NREGS (sizeof(reg_bits) / sizeof(reg_bits[0]))

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static long pe_open(struct perf_event_attr *a, pid_t pid, int cpu, int grp,
                    unsigned long fl)
{
    return syscall(SYS_perf_event_open, a, pid, cpu, grp, fl);
}

static void ring_copy(void *dst, const char *ring, size_t ring_sz,
                      uint64_t off, size_t len)
{
    size_t o = (size_t)(off % ring_sz);

    if (o + len <= ring_sz) {
        memcpy(dst, ring + o, len);
    } else {
        size_t n = ring_sz - o;

        memcpy(dst, ring + o, n);
        memcpy((char *)dst + n, ring, len - n);
    }
}

static uint64_t match_slide(uint64_t ip, uint64_t link)
{
    uint64_t s;

    if (ip < link)
        return 0;
    s = ip - link;
    if ((s & 0x1fffffULL) == 0 && s <= 0x4000000000ULL)
        return s;
    return 0;
}

static uint64_t rget(const uint64_t *r, int bit)
{
    int i;

    for (i = 0; i < (int)NREGS; i++)
        if (reg_bits[i] == bit)
            return r[i];
    return 0;
}

static void report_softirq(uint64_t slide, const uint64_t *r, uint64_t lat_us)
{
    uint64_t tpidr = rget(r, 8);
    uint64_t pcstart = LINK_PERCPU_START + slide;
    uint64_t base = pcstart + tpidr;

    printf("SKID_KERN site=softirq latency_us=%llu slide=0x%llx "
           "tpidr_el1=0x%llx per_cpu_base=0x%llx current=0x%llx "
           "irq_stack=0x%llx irq_stack_frame=0x%llx "
           "active_softirqs=0x%llx softirq_vec=0x%llx irq_stat=0x%llx "
           "current_plus_0x1280=0x%llx\n",
           (unsigned long long)lat_us, (unsigned long long)slide,
           (unsigned long long)tpidr, (unsigned long long)base,
           (unsigned long long)rget(r, 19),
           (unsigned long long)rget(r, 31),
           (unsigned long long)rget(r, 29),
           (unsigned long long)rget(r, 12),
           (unsigned long long)rget(r, 13),
           (unsigned long long)rget(r, 21),
           (unsigned long long)rget(r, 9));
    printf("  derived_percpu: runqueues=0x%llx cpu_irqtime=0x%llx "
           "ksoftirqd=0x%llx irq_stack_ptr=0x%llx (per_cpu_base + symbol offset)\n",
           (unsigned long long)(base + (0xffffffc0826bedc0ULL - LINK_PERCPU_START)),
           (unsigned long long)(base + (0xffffffc08269a028ULL - LINK_PERCPU_START)),
           (unsigned long long)(base + (0xffffffc082699a08ULL - LINK_PERCPU_START)),
           (unsigned long long)(base + (0xffffffc082696178ULL - LINK_PERCPU_START)));
}

static void report_exitu(uint64_t slide, const uint64_t *r, uint64_t lat_us)
{
    printf("SKID_KERN site=exitu latency_us=%llu slide=0x%llx "
           "current=0x%llx pt_regs=0x%llx kstack=0x%llx "
           "init_shadow_call_stack=0x%llx",
           (unsigned long long)lat_us, (unsigned long long)slide,
           (unsigned long long)rget(r, 9),
           (unsigned long long)rget(r, 19),
           (unsigned long long)rget(r, 31),
           (unsigned long long)rget(r, 18));
    if (rget(r, 10) >= KERN_LO && rget(r, 10) < KERN_HI)
        printf(" x10=0x%llx", (unsigned long long)rget(r, 10));
    if (rget(r, 14) >= KERN_LO && rget(r, 14) < KERN_HI)
        printf(" x14=0x%llx", (unsigned long long)rget(r, 14));
    printf("\n");
}

static void report_preempt(uint64_t slide, const uint64_t *r, uint64_t lat_us)
{
    uint64_t x10 = rget(r, 10);

    printf("SKID_KERN site=preempt latency_us=%llu slide=0x%llx "
           "current=0x%llx pt_regs=0x%llx kstack=0x%llx "
           "x10=0x%llx%s x22=0x%llx\n",
           (unsigned long long)lat_us, (unsigned long long)slide,
           (unsigned long long)rget(r, 19),
           (unsigned long long)rget(r, 20),
           (unsigned long long)rget(r, 31),
           (unsigned long long)x10,
           x10 == LINK_INIT_TASK + slide ? "(init_task)" : "",
           (unsigned long long)rget(r, 22));
    if (rget(r, 14) >= KERN_LO && rget(r, 14) < KERN_HI)
        printf("  x14=0x%llx x18=0x%llx x28=0x%llx\n",
               (unsigned long long)rget(r, 14),
               (unsigned long long)rget(r, 18),
               (unsigned long long)rget(r, 28));
}

struct want {
    int softirq, exitu, preempt;
};

static int drain(char *ring, size_t data_sz, struct perf_event_mmap_page *meta,
                 const struct want *w, uint64_t t0)
{
    uint64_t head, tail;
    int hits = 0;

    __sync_synchronize();
    head = meta->data_head;
    tail = meta->data_tail;
    while (tail < head) {
        struct perf_event_header hdr;
        unsigned char rec[4096];

        ring_copy(&hdr, ring, data_sz, tail, sizeof(hdr));
        if (hdr.size < sizeof(hdr) || hdr.size > sizeof(rec))
            break;
        ring_copy(rec, ring, data_sz, tail, hdr.size);
        if (hdr.type == PERF_RECORD_SAMPLE) {
            unsigned char *p = rec + sizeof(hdr);
            unsigned char *end = rec + hdr.size;
            uint64_t ip, nr, abi, slide, r[NREGS];
            int i;

            if (p + 16 > end)
                goto next;
            memcpy(&ip, p, 8);
            p += 8;
            memcpy(&nr, p, 8);
            p += 8;
            if (p + nr * 8 + 8 > end)
                goto next;
            p += nr * 8;
            memcpy(&abi, p, 8);
            p += 8;
            if (abi != 2 || p + NREGS * 8 > end)
                goto next;
            for (i = 0; i < (int)NREGS; i++) {
                memcpy(&r[i], p, 8);
                p += 8;
            }
            if (ip < KERN_LO || ip >= KERN_HI)
                goto next;
            if (w->softirq && (slide = match_slide(ip, LINK_SOFTIRQ))) {
                report_softirq(slide, r, (now_ns() - t0) / 1000);
                hits++;
            } else if (w->exitu && (slide = match_slide(ip, LINK_EXITU))) {
                report_exitu(slide, r, (now_ns() - t0) / 1000);
                hits++;
            } else if (w->preempt && (slide = match_slide(ip, LINK_PREEMPT))) {
                report_preempt(slide, r, (now_ns() - t0) / 1000);
                hits++;
            }
        }
next:
        tail += hdr.size;
    }
    meta->data_tail = tail;
    return hits;
}

static void sig_alrm(int sig)
{
    (void)sig;
}

int main(int argc, char **argv)
{
    const char *site = argc > 1 ? argv[1] : "all";
    struct want w;
    struct perf_event_attr a;
    struct perf_event_mmap_page *meta;
    char *ring;
    size_t pg, data_sz;
    void *map;
    int fd, iter;
    uint64_t period, t0, sleep_ns;
    int max_iters, use_timer = 0;
    struct timespec ts;
    struct itimerval it;

    memset(&w, 0, sizeof(w));
    if (!strcmp(site, "softirq")) {
        w.softirq = 1;
        period = 500;
    } else if (!strcmp(site, "exitu")) {
        w.exitu = 1;
        period = 1000;
    } else if (!strcmp(site, "preempt")) {
        w.preempt = 1;
        period = 500;
    } else {
        w.softirq = w.exitu = w.preempt = 1;
        period = 500;
    }
    if (argc > 2)
        period = strtoull(argv[2], NULL, 0);
    max_iters = argc > 3 ? atoi(argv[3]) : 400000;
    sleep_ns = argc > 4 ? strtoull(argv[4], NULL, 0) : 2000;
    if (!strcmp(site, "exitu") && argc <= 4)
        sleep_ns = 2000;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&a, 0, sizeof(a));
    a.size = sizeof(a);
    a.type = PERF_TYPE_HARDWARE;
    a.config = PERF_COUNT_HW_CPU_CYCLES;
    a.exclude_kernel = 1;
    a.sample_period = period;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_CALLCHAIN |
                    PERF_SAMPLE_REGS_INTR;
    a.sample_regs_intr = REGMASK;
    a.wakeup_events = 1;

    prctl(PR_SET_TIMERSLACK, 1UL, 0, 0, 0);
    signal(SIGALRM, sig_alrm);
    if (w.exitu && !w.softirq && !w.preempt) {
        use_timer = 1;
        it.it_interval.tv_sec = 0;
        it.it_interval.tv_usec = (long)(sleep_ns / 1000) > 0 ?
                                 (long)(sleep_ns / 1000) : 1;
        it.it_value = it.it_interval;
        setitimer(ITIMER_REAL, &it, NULL);
    }
    fd = (int)pe_open(&a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        printf("SKID_KERN open_fail errno=%d\n", errno);
        return 1;
    }
    pg = (size_t)sysconf(_SC_PAGESIZE);
    data_sz = RING_PAGES * pg;
    map = mmap(NULL, pg + data_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        printf("SKID_KERN mmap_fail errno=%d\n", errno);
        return 1;
    }
    meta = map;
    ring = (char *)map + pg;
    ts.tv_sec = 0;
    ts.tv_nsec = (long)sleep_ns;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    t0 = now_ns();
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    for (iter = 0; iter < max_iters; iter++) {
        if (use_timer) {
            (void)syscall(SYS_getpid);
        } else {
            nanosleep(&ts, NULL);
            __asm__ volatile(".arch_extension sve\n"
                             "ptrue p0.b, all\n" ::: "memory");
        }
        if ((iter & 0x3f) == 0) {
            if (drain(ring, data_sz, meta, &w, t0))
                break;
        }
    }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    drain(ring, data_sz, meta, &w, t0);
    printf("SKID_KERN_DONE site=%s period=%llu iters=%d sleep_ns=%llu\n",
           site, (unsigned long long)period, iter,
           (unsigned long long)sleep_ns);
    close(fd);
    return 0;
}
