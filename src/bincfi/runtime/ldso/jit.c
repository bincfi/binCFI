// SPDX-License-Identifier: 0BSD
/* JIT engines in the loader's runtime (docs/design.md, "JIT engines"; jit/ in the tool).

   rt.c includes this file at its end and calls only the functions declared in its "JIT
   engines" block: when an engine module is mapped (jit_open), when a module asks for
   executable memory (jit_exec_request), when a lookup lands in a zone (jit_dispatch), when a
   gate misses its cache (jit_gate_miss, op 9), when a zone is partly unmapped (zone_cut),
   when a signal handler resumes into one (jit_sigreturn) and when a lookup lands in an engine
   module's static zone (jit_static_dispatch). A zone is a GTT entry of kind K_JIT, made only
   by an engine's verified allocation site in a process whose program enables the engine. A
   static zone is a range of an engine module's own original code that its record names
   (V8's blob): in a process whose program enables the engine it runs natively, as a zone. Everything an engine module's copy says about its engine is in its JIT
   record (jit/emit.py), which the header's jit, jit_size name. */

/* The JIT record of an engine module's copy (jit/emit.py), module-relative offsets. */
struct jitrec {
    u32 flags;         /* JIT_RWX: the engine's memory may be writable and executable */
    u32 req, req_size; /* u32[]: return addresses of the engine's verified allocation calls */
    u32 ent, ent_size; /* {u32 target, gate stub}[]: the entries at its allowed targets */
    u32 zone, zone_size; /* {u32 lo, hi}[]: static zones; absent from a record of 20 bytes */
};
_Static_assert(sizeof(struct jitrec) == 28, "JIT record size");
#define JIT_RWX 1

/* The per-thread header's words for the gate's cache (runtime/jit.s). */
enum { SS_ZLO = SS_JIT, SS_ZHI = SS_JIT + 8, SS_ZENG = SS_JIT + 16 };

static const struct jitrec *jit_record(u64 base, const struct hdr *h) {
    return h->jit_engine && h->jit ? (const struct jitrec *)(base + h->jit) : 0;
}

/* The static zones of a module's record ({lo, hi} pairs, module-relative), and how many. */
static const u32 *jit_zones(u64 base, const struct hdr *h, u32 *n) {
    const struct jitrec *rec = jit_record(base, h);
    *n = rec && h->jit_size >= sizeof *rec ? rec->zone_size / 8 : 0;
    return *n ? (const u32 *)(base + rec->zone) : 0;
}

/* Whether a, in an engine module m, lies in one of its static zones: [*lo, *hi) then. */
static int jit_static(const struct mod *m, u64 a, u64 *lo, u64 *hi) {
    if (m->kind != K_REWRITTEN || !m->hdr || !m->engine) return 0;
    u32 n;
    const u32 *z = jit_zones(m->base, (const struct hdr *)(m->base + m->hdr), &n);
    for (u32 i = 0; i < n; i++)
        if (m->base + z[2 * i] <= a && a < m->base + z[2 * i + 1]) {
            *lo = m->base + z[2 * i];
            *hi = m->base + z[2 * i + 1];
            return 1;
        }
    return 0;
}

/* A JIT engine's module (header h, loaded at base) in a process whose program enables the
   engine: the pages holding its entries (the record's ent: the jumps to the gate stubs over
   its allowed targets, and their islands, jit/core.py) become executable, never writable. In every
   other process they stay as the copy maps them, not executable, and the entries are inert.
   Called once the whole image is mapped: the record is in the binCFI segment, mapped last,
   and a mapping of the original code made after this would close the pages again
   (docs/cases.md JIT-2). */
static void jit_open(const struct state *s, u64 base, const struct hdr *h) {
    if (!h->jit_engine || !((s->jit_engines >> (h->jit_engine - 1)) & 1)) return;
    const struct jitrec *rec = jit_record(base, h);
    if (!rec) return;
    /* The table is sorted: one mprotect per run of consecutive pages (an interpreter's
       thousands of entries lie on a few hundred pages). */
    const u32 *ent = (const u32 *)(base + rec->ent);
    u64 run_lo = 0, run_hi = 0; /* [run_lo, run_hi): pages waiting to be opened */
    for (u32 i = 0; i <= rec->ent_size / 8; i++) {
        u64 lo = 0, hi = 0;
        if (i < rec->ent_size / 8) {
            u64 t = base + ent[2 * i];
            lo = t & ~(u64)(PAGE - 1);
            hi = ((t + 4) & ~(u64)(PAGE - 1)) + PAGE;
            if (run_hi && lo <= run_hi) {
                if (hi > run_hi) run_hi = hi;
                continue;
            }
        }
        if (run_hi) sc3(SYS_mprotect, run_lo, run_hi - run_lo, PROT_READ | PROT_EXEC);
        run_lo = lo;
        run_hi = hi;
    }
    /* the static zones' pages, as their original code */
    u32 n;
    const u32 *z = jit_zones(base, h, &n);
    for (u32 i = 0; i < n; i++) {
        u64 lo = (base + z[2 * i]) & ~(u64)(PAGE - 1), hi = (base + z[2 * i + 1] + PAGE - 1) & ~(u64)(PAGE - 1);
        sc3(SYS_mprotect, lo, hi - lo, PROT_READ | PROT_EXEC);
    }
}

/* rt_dispatch's answer for a target in a zone (m): entered only by an engine module's indirect
   call or tail call (CLS_JCALL) or indirect jump (CLS_JIJMP) whose module belongs to the
   zone's engine. The result is the zone address with bit 63 set, which tells the routine to
   go there natively (runtime/jit.s); 0 is a violation. */
static u64 jit_dispatch(const struct mod *m, u64 target, i64 cls, u64 caller) {
    struct mod c;
    if (cls != CLS_JCALL && cls != CLS_JIJMP) return 0;
    if (!find_mod(ST(), caller, &c) || c.kind != K_REWRITTEN || c.engine != m->engine) return 0;
    return target | JIT_MARK;
}

/* rt_dispatch's answer for a target in a static zone of an engine module m: as for a zone, in
   a process whose program enables the engine. Elsewhere the zone's pages are not executable:
   a violation, said once with what to do (C7). */
static u64 jit_static_dispatch(const struct mod *m, u64 target, i64 cls, u64 caller) {
    struct state *s = ST();
    if (!((s->jit_engines >> (m->engine - 1)) & 1)) {
        if (!s->jit_noted) {
            say("note: a JIT engine's own code runs only in a program opted in to it: ",
                "`bincfi jit enable PROGRAM` (docs/usage.md)", "");
            struct upd u;
            begin_update(&u);
            s->jit_noted = 1;
            end_update(&u);
        }
        return 0;
    }
    return jit_dispatch(m, target, cls, caller);
}

/* The engine whose verified allocation site asks for executable memory now, or 0. `site`:
   the return address of the hooked `syscall`'s call, in the module that makes the system call
   (libc's mmap or mprotect). The first shadow stack entry outside that module must be the
   return address of one of the calls the rewriter verified (the record's req) in an engine
   module, and PROT_WRITE comes with PROT_EXEC only for an engine whose memory may be both
   (JIT_RWX). Only the engine's own allocator creates zones: not any mmap in its module, and
   nothing reached through a module in between. Whether the program enables the engine is the
   caller's check. */
static u32 jit_requester(struct state *s, u64 site, i64 prot) {
    struct mod sm, m;
    if (!find_mod(s, site, &sm) || sm.kind != K_REWRITTEN) return 0;
    u64 ssp = gs_get(SS_SSP), hi = gs_get(SS_HI);
    for (i32 k = 0; k < 16 && ssp + 8 * (u64)k < hi - 8; k++) {
        u64 r = *(const u64 *)(ssp + 8 * (u64)k);
        if (!find_mod(s, r, &m)) return 0; /* a token, or no module */
        if (m.kind == K_REWRITTEN && m.base == sm.base) continue;
        if (m.kind != K_REWRITTEN || !m.hdr || !m.engine) return 0;
        const struct jitrec *rec = jit_record(m.base, (const struct hdr *)(m.base + m.hdr));
        if (!rec || ((prot & PROT_WRITE) && !(rec->flags & JIT_RWX))) return 0;
        const u32 *req = (const u32 *)(m.base + rec->req);
        for (u32 i = 0; i < rec->req_size / 4; i++)
            if (m.base + req[i] == r) return m.engine;
        return 0;
    }
    return 0;
}

/* A zone of `engine` over [lo, hi): merged with the zones of the same engine it overlaps or
   touches; whatever else was registered there is gone (the mapping replaced it). */
static void add_zone(struct state *s, u64 lo, u64 hi, u32 engine) {
    for (i32 i = 0; i < s->nmods; i++) {
        const struct mod *z = &s->mods[i];
        if (z->kind == K_JIT && z->engine == engine && z->lo <= hi && lo <= z->hi) {
            if (z->lo < lo) lo = z->lo;
            if (z->hi > hi) hi = z->hi;
        }
    }
    struct mod m = {lo, hi, lo, K_JIT, 0, 0, 0, 0, 0, 0, engine};
    add_mod(s, &m);
    s->nanon = count_anon(s);
}

/* Executable memory requested by a program (exec_memory): 1 with the system call's result in
   *r if an engine's verified allocator asks for it in a process that enables the engine; 0
   for everything else, which rt.c's rule handles. The memory is made and registered as a
   zone under the update lock, as ffi_memory does, so a call into it never finds it half
   registered. With the GTT full, refused before it is made. */
static int jit_exec_request(struct state *s, i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, u64 site, i64 *r) {
    u32 engine = jit_requester(s, site, a3);
    if (!engine) return 0;
    if (!((s->jit_engines >> (engine - 1)) & 1)) {
        /* An engine's own allocator, in a program not opted in: refused or reported as any
           other request (rt.c), and said once, with what to do (C7). */
        if (!s->jit_noted) {
            say("note: a JIT engine asks for executable memory in a program not opted in to it: ",
                "`bincfi jit enable PROGRAM` (docs/usage.md)", "");
            struct upd u;
            begin_update(&u);
            s->jit_noted = 1;
            end_update(&u);
        }
        return 0;
    }
    struct upd u;
    begin_update(&u);
    if (s->nmods >= MAXMODS - 1) {
        end_update(&u);
        say("denied: JIT memory (too many modules and zones)", "", "");
        *r = -ENOMEM;
        return 1;
    }
    *r = sc6(nr, a1, a2, a3, a4, a5, a6);
    if ((u64)*r <= (u64)-4096) {
        u64 at = nr == SYS_mmap ? (u64)*r : (u64)a1;
        add_zone(s, at & ~(u64)(PAGE - 1), (at + (u64)a2 + PAGE - 1) & ~(u64)(PAGE - 1), engine);
    }
    end_update(&u);
    return 1;
}

/* munmap of [lo, hi) over a zone m (rt.c unmap): a zone loses only the unmapped pages. What is
   left on the right goes to *right; returns 1 if m keeps a part on the left (m->hi updated). */
static int zone_cut(struct mod *m, u64 lo, u64 hi, struct mod *right) {
    if (hi < m->hi) {
        *right = *m;
        right->lo = right->base = hi;
    }
    if (m->lo < lo) {
        m->hi = lo;
        return 1;
    }
    return 0;
}

/* A gate's slow check (runtime/jit.s __bincfi_jit_gate, op 9): the range holding r, the
   caller's return address, goes into the thread's cache if it is a zone of `engine` or the
   translated code of one of the engine's modules (JIT code tail-jumping to an allowed target
   from a frame whose return slot holds R', written when another module of the engine called
   the JIT code); the gate checks again. A cache can outlive its zone's munmap: only JIT code
   calls an allowed target's original address (translated code calls its translation), so a
   stale cache accepts a wrong r only if another engine's zone now lies there, with two
   engines enabled in one process. */
static void jit_gate_miss(u64 r, u64 engine) {
    struct mod m;
    if (!find_mod(ST(), r, &m) || m.engine != engine) return;
    u64 lo = m.lo, hi = m.hi;
    if (jit_static(&m, r, &lo, &hi)) {
        /* a static zone: its range */
    } else if (m.kind == K_REWRITTEN && m.hdr) {
        lo = m.base + ((const struct hdr *)(m.base + m.hdr))->segment;
        if (r < lo) return; /* the module's original code */
    } else if (m.kind != K_JIT) {
        return;
    }
    gs_set(SS_ZLO, lo);
    gs_set(SS_ZHI, hi);
    gs_set(SS_ZENG, engine);
}

/* The one function of an engine module whose return address the engine changes returns to r,
   and the top entry of the shadow stack says otherwise (runtime/jit.s __bincfi_jit_ret, op 11):
   the engine moved the JIT code that called the function while it ran, and changed the return
   address to follow the code (V8's NativeRegExpMacroAssembler::CheckStackGuardState). The entry
   follows it if a gate pushed it for JIT code (its twin is the address itself, and that is in no
   rewritten module) and r is in JIT memory of the same engine. Otherwise the entry stays and
   the return is a violation. Whoever can change this return address gains nothing JIT code's
   own returns, which nothing checks, do not give: it goes from code of the engine to code of
   the engine (as jit_sigreturn). */
static void jit_moved(u64 r, u64 engine) {
    struct mod m;
    u64 *top = (u64 *)gs_get(SS_SSP), *twin = (u64 *)(gs_get(SS_SSP) + gs_get(SS_TWIN)), old = *top;
    if (*twin != old) return;
    if (find_mod(ST(), old, &m) && (m.kind != K_JIT || m.engine != engine)) return;
    if (!find_mod(ST(), r, &m) || m.kind != K_JIT || m.engine != engine) return;
    *twin = r;
    *top = r;
}

/* A signal handler changed the resume RIP to `rip`, in a zone or a static zone of module m
   (rt.c rt_sigreturn_fix): it resumes there only if the signal stopped the code of a zone of
   the same engine, dynamic or static, at `shown` (C5: V8's handler sends a WebAssembly
   out-of-bounds trap to its landing pad, in the trapping JIT code up to V8 11 and a builtin of
   the blob since V8 12; docs/cases.md JIT-17). The handler gains nothing JIT code could not do:
   it moves from code of the engine to code of the engine. Anything else is a violation. */
static void jit_sigreturn(const struct mod *m, u64 rip, u64 shown) {
    struct mod f;
    u64 lo, hi;
    if (find_mod(ST(), shown, &f) && f.engine == m->engine && (f.kind == K_JIT || jit_static(&f, shown, &lo, &hi))) return;
    violation("rt_sigreturn", " into JIT code", rip);
}
