// SPDX-License-Identifier: GPL-2.0-only
// UNNUM-0211c538cc7b-ext: fast EL0 exception-path perf skid probe (Shell domain).
//
// A cycles event (exclude_kernel=1) overflows in EL0 just before an EL0 sync
// exception; the PMI is delivered at local_daif_restore(DAIF_PROCCTX) inside
// the handler (IP = local_daif_restore+0xc, x30 = handler+0x34), so the sample
// carries kernel registers (slide, current, &pt_regs, kstack, per-CPU).
//
// Modes: svc da ia undef brk sys fpe sp pc wp bp sve sme
// Usage: probe_skid_exc_fast <mode> [period] [max_iters] [nops]
#define _GNU_SOURCE
#include <errno.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RING_PAGES 4
#define KERN_LO 0xffffff8000000000ULL
#define KERN_HI 0xffffffff00000000ULL

#define LINK_DAIF 0xffffffc0800c10bcULL /* local_daif_restore+0xc */
#define LINK_SVC  0xffffffc0813699acULL
#define LINK_DA   0xffffffc081369a48ULL
#define LINK_IA   0xffffffc081369af8ULL
#define LINK_UNDEF 0xffffffc081369fd8ULL
#define LINK_BRK  0xffffffc08136a454ULL
#define LINK_SYS  0xffffffc081369dd0ULL
#define LINK_FPE  0xffffffc081369d4cULL
#define LINK_SP   0xffffffc081369e54ULL
#define LINK_PC   0xffffffc081369f14ULL
#define LINK_WP   0xffffffc08136a3dcULL
#define LINK_BP   0xffffffc08136a218ULL
#define LINK_SOFTSTP 0xffffffc08136a300ULL /* el0_softstp+0x6c */
#define LINK_SVE  0xffffffc081369c44ULL
#define LINK_SME  0xffffffc081369cc8ULL

/* x3,x8,x9,x10,x18,x19,x20,x21,x22,x28,x29,x30,SP,PC */
#define REGMASK ((1ULL << 3) | (1ULL << 8) | (1ULL << 9) | (1ULL << 10) | \
                 (1ULL << 18) | (1ULL << 19) | (1ULL << 20) | (1ULL << 21) | \
                 (1ULL << 22) | (1ULL << 28) | (1ULL << 29) | (1ULL << 30) | \
                 (1ULL << 31) | (1ULL << 32))
static const int reg_bits[] = { 3, 8, 9, 10, 18, 19, 20, 21, 22, 28, 29, 30,
                                31, 32 };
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

static uint64_t slide_of(uint64_t ip)
{
    uint64_t s;

    if (ip < LINK_DAIF)
        return 0;
    s = ip - LINK_DAIF;
    if ((s & 0x1fffffULL) == 0 && s <= 0x4000000000ULL)
        return s;
    return 0;
}

struct result {
    int got;
    uint64_t slide, ip, x30_link, regs[NREGS], ts;
    uint64_t samples;
};

static void parse_ring(char *ring, size_t data_sz,
                       struct perf_event_mmap_page *meta, struct result *res,
                       uint64_t tgt1, uint64_t tgt2)
{
    uint64_t head, tail;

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
            uint64_t ip, nr, abi, slide, x30, r[NREGS];
            int i;

            res->samples++;
            if (res->got)
                goto next;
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
            slide = slide_of(ip);
            if (!slide)
                goto next;
            x30 = 0;
            for (i = 0; i < (int)NREGS; i++)
                if (reg_bits[i] == 30)
                    x30 = r[i];
            if (x30 < slide)
                goto next;
            if (x30 - slide == tgt1 || (tgt2 && x30 - slide == tgt2)) {
                res->got = 1;
                res->slide = slide;
                res->ip = ip;
                res->x30_link = x30 - slide;
                res->ts = now_ns();
                for (i = 0; i < (int)NREGS; i++)
                    res->regs[i] = r[i];
            }
        }
next:
        tail += hdr.size;
    }
    meta->data_tail = tail;
}

static uint64_t rget(const struct result *r, int bit)
{
    int i;

    for (i = 0; i < (int)NREGS; i++)
        if (reg_bits[i] == bit)
            return r->regs[i];
    return 0;
}

static void print_result(const char *mode, const struct result *r,
                         uint64_t period, uint64_t iters, uint64_t t0)
{
    int i;
    uint64_t x8 = rget(r, 8);

    printf("SKID_EXC mode=%s period=%llu iters=%llu samples=%llu "
           "latency_us=%llu slide=0x%llx x30_link=0x%llx\n",
           mode, (unsigned long long)period, (unsigned long long)iters,
           (unsigned long long)r->samples,
           (unsigned long long)((r->ts - t0) / 1000),
           (unsigned long long)r->slide, (unsigned long long)r->x30_link);
    printf("  regs:");
    for (i = 0; i < (int)NREGS; i++) {
        char nm[8];

        if (reg_bits[i] == 31)
            snprintf(nm, sizeof(nm), "sp");
        else if (reg_bits[i] == 32)
            snprintf(nm, sizeof(nm), "pc");
        else
            snprintf(nm, sizeof(nm), "x%d", reg_bits[i]);
        printf(" %s=0x%llx", nm, (unsigned long long)r->regs[i]);
    }
    printf("\n");
    if (!strcmp(mode, "svc") && x8) {
        /* this_cpu_vector is at per_cpu_start (link 0xffffffc082696000) */
        uint64_t base = x8 - 0x1b8ULL;
        uint64_t pcstart = 0xffffffc082696000ULL + r->slide;

        printf("  derived: per_cpu_base=0x%llx per_cpu_offset=0x%llx\n",
               (unsigned long long)base,
               (unsigned long long)(base - pcstart));
    }
    if (!strcmp(mode, "da") || !strcmp(mode, "ia")) {
        printf("  derived: esr=0x%llx far=0x%llx\n",
               (unsigned long long)(!strcmp(mode, "da") ? rget(r, 20) : rget(r, 21)),
               (unsigned long long)(!strcmp(mode, "da") ? rget(r, 21) : rget(r, 22)));
    }
}

/* ---------------- triggers ---------------- */

static volatile uint64_t g_watched;
static void __attribute__((noinline)) bp_target(void)
{
    __asm__ volatile("" ::: "memory");
}

static void __attribute__((naked)) sp_probe(void)
{
    __asm__ volatile(
        "mov x1, sp\n"
        "sub sp, sp, #8\n"
        "ldr x0, [sp]\n"
        "mov sp, x1\n"
        "ret\n");
}

static void __attribute__((naked)) pc_probe(void)
{
    __asm__ volatile(
        "adr x1, 1f\n"
        "add x1, x1, #2\n"
        "br x1\n"
        "1: ret\n");
}

static volatile uint64_t g_sig_count;
static int g_fix_kind;
static void *g_bad_page;
static void *g_resume;

static void sig_handler(int sig, siginfo_t *si, void *ctx)
{
    ucontext_t *uc = ctx;

    (void)si;
    if (g_bad_page && uc->uc_mcontext.pc == (uint64_t)g_bad_page) {
        uc->uc_mcontext.pc = (uint64_t)g_resume;
        g_sig_count++;
        return;
    }
    if (g_fix_kind == 1) { /* sp_probe: sp = x1, skip insn */
        uc->uc_mcontext.sp = uc->uc_mcontext.regs[1];
        uc->uc_mcontext.pc += 4;
        g_sig_count++;
        return;
    }
    if (g_fix_kind == 2) { /* pc_probe: align pc */
        uc->uc_mcontext.pc &= ~3ULL;
        g_sig_count++;
        return;
    }
    if (sig == SIGILL || sig == SIGTRAP || sig == SIGFPE ||
        sig == SIGBUS || sig == SIGSEGV) {
        uc->uc_mcontext.pc += 4;
        g_sig_count++;
    }
}

static void install_handlers(void)
{
    struct sigaction sa;
    int sigs[] = { SIGSEGV, SIGILL, SIGTRAP, SIGFPE, SIGBUS };
    size_t i;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
        sigaction(sigs[i], &sa, NULL);
}

static int futex_wait(int *uaddr, int val)
{
    return (int)syscall(SYS_futex, uaddr, 0 /* FUTEX_WAIT */, val, NULL, NULL, 0);
}

static int futex_wake(int *uaddr)
{
    return (int)syscall(SYS_futex, uaddr, 1 /* FUTEX_WAKE */, 1, NULL, NULL, 0);
}

static int perf_setup(struct perf_event_attr *a, uint64_t period,
                      struct perf_event_mmap_page **meta, char **ring,
                      size_t *data_sz)
{
    size_t pg;
    void *map;
    int fd;

    memset(a, 0, sizeof(*a));
    a->size = sizeof(*a);
    a->type = PERF_TYPE_HARDWARE;
    a->config = PERF_COUNT_HW_CPU_CYCLES;
    a->exclude_kernel = 1;
    a->sample_period = period;
    a->sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_CALLCHAIN |
                     PERF_SAMPLE_REGS_INTR;
    a->sample_regs_intr = REGMASK;
    a->wakeup_events = 1;
    fd = (int)pe_open(a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0)
        return -1;
    pg = (size_t)sysconf(_SC_PAGESIZE);
    *data_sz = RING_PAGES * pg;
    map = mmap(NULL, pg + *data_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        close(fd);
        return -1;
    }
    *meta = map;
    *ring = (char *)map + pg;
    return fd;
}

static int run_sme_child(uint64_t period, int nops)
{
    struct perf_event_attr a;
    struct perf_event_mmap_page *meta;
    char *ring;
    size_t data_sz;
    struct result res;
    int fd, i;
    uint64_t t0;

    install_handlers();
    fd = perf_setup(&a, period, &meta, &ring, &data_sz);
    if (fd < 0)
        return 2;
    memset(&res, 0, sizeof(res));
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    t0 = now_ns();
    /* small EL0 delay so the counter overflows near the smstart trap */
    for (i = 0; i < nops; i++)
        __asm__ volatile("nop" ::: "memory");
    __asm__ volatile(".arch_extension sme\n"
                     "smstart\n"
                     "smstop\n"
                     ::: "memory");
    parse_ring(ring, data_sz, meta, &res, LINK_SME, 0);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    parse_ring(ring, data_sz, meta, &res, LINK_SME, 0);
    if (res.got)
        print_result("sme", &res, period, (uint64_t)nops, t0);
    close(fd);
    return res.got ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "svc";
    uint64_t period = argc > 2 ? strtoull(argv[2], NULL, 0) : 1000;
    int max_iters = argc > 3 ? atoi(argv[3]) : 4000;
    int nops = argc > 4 ? atoi(argv[4]) : 0;
    struct perf_event_attr a;
    struct perf_event_mmap_page *meta;
    char *ring;
    size_t data_sz;
    struct result res;
    int fd, iter;
    uint64_t tgt1 = 0, tgt2 = 0, t0;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&res, 0, sizeof(res));
    install_handlers();

    if (!strcmp(mode, "sme")) {
        /* parent tries once; then fork children (fork clears TIF_SME) */
        for (iter = 0; iter < max_iters; iter++) {
            pid_t pid;
            int st = 0;

            pid = fork();
            if (pid == 0)
                _exit(run_sme_child(period, nops + iter));
            if (pid < 0)
                return 1;
            waitpid(pid, &st, 0);
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
                return 0;
        }
        printf("SKID_EXC mode=sme period=%llu attempts=%d hit=0\n",
               (unsigned long long)period, max_iters);
        return 2;
    }

    if (!strcmp(mode, "sp"))
        g_fix_kind = 1;
    if (!strcmp(mode, "pc"))
        g_fix_kind = 2;
    if (!strcmp(mode, "svc")) { tgt1 = LINK_SVC; }
    else if (!strcmp(mode, "da")) { tgt1 = LINK_DA; }
    else if (!strcmp(mode, "ia")) { tgt1 = LINK_IA; }
    else if (!strcmp(mode, "undef")) { tgt1 = LINK_UNDEF; }
    else if (!strcmp(mode, "brk")) { tgt1 = LINK_BRK; }
    else if (!strcmp(mode, "sys")) { tgt1 = LINK_SYS; }
    else if (!strcmp(mode, "fpe")) { tgt1 = LINK_FPE; }
    else if (!strcmp(mode, "sp")) { tgt1 = LINK_SP; }
    else if (!strcmp(mode, "pc")) { tgt1 = LINK_PC; }
    else if (!strcmp(mode, "wp")) { tgt1 = LINK_WP; tgt2 = LINK_SOFTSTP; }
    else if (!strcmp(mode, "bp")) { tgt1 = LINK_BP; tgt2 = LINK_SOFTSTP; }
    else if (!strcmp(mode, "sve")) { tgt1 = LINK_SVE; }
    else {
        printf("usage: %s svc|da|ia|undef|brk|sys|fpe|sp|pc|wp|bp|sve|sme "
               "[period] [max_iters] [nops]\n", argv[0]);
        return 1;
    }

    /* extra breakpoint event for wp/bp */
    {
        int bpfd = -1;

        if (!strcmp(mode, "wp") || !strcmp(mode, "bp")) {
            struct perf_event_attr bp;

            memset(&bp, 0, sizeof(bp));
            bp.size = sizeof(bp);
            bp.type = PERF_TYPE_BREAKPOINT;
            bp.exclude_kernel = 1;
            bp.sample_period = 0;
            if (!strcmp(mode, "wp")) {
                bp.bp_type = HW_BREAKPOINT_W;
                bp.bp_addr = (uint64_t)&g_watched;
                bp.bp_len = HW_BREAKPOINT_LEN_8;
            } else {
                bp.bp_type = HW_BREAKPOINT_X;
                bp.bp_addr = (uint64_t)&bp_target;
                bp.bp_len = HW_BREAKPOINT_LEN_4;
            }
            bpfd = (int)pe_open(&bp, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
            if (bpfd < 0) {
                printf("SKID_EXC mode=%s bp_open_fail errno=%d\n", mode, errno);
                return 1;
            }
            ioctl(bpfd, PERF_EVENT_IOC_RESET, 0);
            ioctl(bpfd, PERF_EVENT_IOC_ENABLE, 0);
        }

        fd = perf_setup(&a, period, &meta, &ring, &data_sz);
        if (fd < 0) {
            printf("SKID_EXC mode=%s open_fail errno=%d\n", mode, errno);
            return 1;
        }
        ioctl(fd, PERF_EVENT_IOC_RESET, 0);
        t0 = now_ns();
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);

        if (!strcmp(mode, "sve")) {
            int cpu = sched_getcpu();
            cpu_set_t set;
            int *sh;
            pid_t pid;
            uint64_t w;

            CPU_ZERO(&set);
            CPU_SET(cpu, &set);
            sched_setaffinity(0, sizeof(set), &set);
            sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            sh[0] = 0;
            sh[1] = 0;
            pid = fork();
            if (pid == 0) {
                sched_setaffinity(0, sizeof(set), &set);
                for (;;) {
                    while (sh[0] == 0)
                        futex_wait(&sh[0], 0);
                    sh[0] = 0;
                    sh[1] = 1;
                    futex_wake(&sh[1]);
                }
            }
            w = now_ns(); w = now_ns(); (void)w;
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                sh[0] = 1;
                futex_wake(&sh[0]);
                while (sh[1] == 0)
                    futex_wait(&sh[1], 0);
                sh[1] = 0;
                __asm__ volatile(".arch_extension sve\n"
                                 "ptrue p0.b, all\n" ::: "memory");
                parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
        } else if (!strcmp(mode, "svc")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                (void)syscall(SYS_getpid);
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "da")) {
            size_t sz = 32UL << 20;
            char *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            size_t off = 0;

            if (p == MAP_FAILED) {
                printf("SKID_EXC da mmap_fail errno=%d\n", errno);
                return 1;
            }
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                p[off] = (char)iter;
                off += 4096;
                if (off >= sz) {
                    madvise(p, sz, MADV_DONTNEED);
                    off = 0;
                }
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
            munmap(p, sz);
        } else if (!strcmp(mode, "ia")) {
            g_bad_page = mmap(NULL, 4096, PROT_NONE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (g_bad_page == MAP_FAILED) {
                printf("SKID_EXC ia mmap_fail errno=%d\n", errno);
                return 1;
            }
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                void (*fn)(void) = (void (*)(void))g_bad_page;

                g_resume = &&resume;
                fn();
resume:
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "undef")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                __asm__ volatile(".inst 0x00000000");
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "brk")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                __asm__ volatile("brk #0");
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "sys")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                uint64_t v;

                __asm__ volatile("mrs %0, midr_el1" : "=r"(v));
                (void)v;
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "fpe")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                uint64_t fpcr = 1ULL << 9;
                uint64_t one = 0x3ff0000000000000ULL, zero = 0;

                __asm__ volatile("msr fpcr, %0\n"
                                 "fmov d1, %1\n"
                                 "fmov d2, %2\n"
                                 "fdiv d0, d1, d2\n"
                                 :: "r"(fpcr), "r"(one), "r"(zero)
                                 : "d0", "d1", "d2");
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "sp")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                sp_probe();
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "pc")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                pc_probe();
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, 0);
            }
        } else if (!strcmp(mode, "wp")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                g_watched = (uint64_t)iter;
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, tgt2);
            }
        } else if (!strcmp(mode, "bp")) {
            for (iter = 0; iter < max_iters && !res.got; iter++) {
                bp_target();
                if ((iter & 7) == 0)
                    parse_ring(ring, data_sz, meta, &res, tgt1, tgt2);
            }
        }
        ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        parse_ring(ring, data_sz, meta, &res, tgt1, tgt2);
        if (bpfd >= 0) {
            ioctl(bpfd, PERF_EVENT_IOC_DISABLE, 0);
            close(bpfd);
        }
        close(fd);
        if (res.got) {
            print_result(mode, &res, period, (uint64_t)iter, t0);
            return 0;
        }
        printf("SKID_EXC mode=%s period=%llu iters=%d samples=%llu hit=0\n",
               mode, (unsigned long long)period, iter,
               (unsigned long long)res.samples);
        return 2;
    }
}
