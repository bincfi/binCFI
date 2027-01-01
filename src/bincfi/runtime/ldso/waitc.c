/* SPDX-License-Identifier: 0BSD */
/* Wait mode's client of bincfid (docs/design.md, "`wait` mode: the `bincfid` service", M6),
   included by rt.c. BINCFI_UNINSTRUMENTED=wait: a module the store lacks is asked of the user's
   bincfid, and the process waits while it is rewritten. Without a copy in the end, the process
   is denied as in deny mode (D1, user decision 2026-12-28): rt_mmap stops it before the module
   is mapped, with the reason; a file that cannot be opened or that ld.so rejects stays
   transparent, since nothing here runs before the real openat has succeeded, and the
   descriptor is left as it was (only pread and SCM_RIGHTS touch it).

   The protocol is src/bincfi/daemon/protocol.py's: the numbers and sizes come as WAIT_* -D
   flags (rewrite/ldso.py). One request per connection on a SOCK_SEQPACKET socket.

   The service may stop at any time (user, 2026-12-28: minimum impact): a store hit never
   connects; when the connection breaks, goes silent (wait_silence) or the service is not
   there, the client looks in the store, then waits while the module's lock is held (a job
   outlives its service and publishes its copy), then reconnects once (a restarted service).
   Only then is the process denied. BINCFI_WAIT_TIMEOUT bounds every step of this: each one
   gets at most what is left before the deadline (within), connecting and sending included
   (PR #37's review: a full backlog took the 30 s silence limit, whatever the timeout).

   Runs in vfork and posix_spawn children (exec_follow): writes no state, and its stack stays
   small (the request is the largest object). */

#if !defined(WAIT_MAGIC) || !defined(WAIT_PROTO) || !defined(WAIT_REQUEST_SIZE)
#error "the WAIT_* constants come from daemon/protocol.py (rewrite/ldso.py)"
#endif

enum { SYS_nanosleep = 35, SYS_recvmsg = 47, SYS_getsockopt = 55, SYS_flock = 73, SYS_clock_gettime = 228,
       SYS_ppoll = 271 };
enum { SOCK_SEQPACKET = 5, SOL_SOCKET = 1, SO_PEERCRED = 17, SCM_RIGHTS = 1, MSG_CMSG_CLOEXEC = 0x40000000,
       POLLIN = 1, POLLOUT = 4, LOCK_SH = 1, LOCK_NB = 4, EINTR = 4, EAGAIN = 11, EINPROGRESS = 115 };

struct wreq {
    u32 magic;
    u16 proto, type;
    u8 kind, flags, bidlen, fmt;
    u32 pid;
    u8 amin[8], acur[8];
    u8 bid[WAIT_BID_LEN];
    char store[WAIT_STORE_LEN];
    char path[WAIT_PATH_LEN];
};
_Static_assert(sizeof(struct wreq) == WAIT_REQUEST_SIZE, "the request's layout (daemon/protocol.py)");

struct wrep {
    u32 magic;
    u16 proto, type;
    union {
        struct { u32 job, position, large, pad; } acc;
        struct { u32 per_mille, seconds, position, pad; char stage[WAIT_STAGE_LEN]; char name[WAIT_NAME_LEN]; } prog;
        struct { u32 code, pad; char reason[WAIT_REASON_LEN]; } fail;
    } u;
};
_Static_assert(8 + sizeof(((struct wrep *)0)->u.prog) == WAIT_PROGRESS_SIZE, "PROGRESS's layout");
_Static_assert(8 + sizeof(((struct wrep *)0)->u.fail) == WAIT_FAIL_SIZE, "FAIL's layout");
_Static_assert(8 + sizeof(((struct wrep *)0)->u.acc) == WAIT_ACCEPTED_SIZE, "ACCEPTED's layout");

/* What is shown while the process waits: on fd 2 when it is a terminal, after a second. */
struct wshow {
    u64 start;
    i32 tty, drawn, large;
    u32 last; /* the line drawn last (hash): redrawn only when it changes */
    char name[48];
};

static u64 now_ms(void) {
    u64 ts[2] = {0, 0};
    sc2(SYS_clock_gettime, 1 /* CLOCK_MONOTONIC */, ts);
    return ts[0] * 1000 + ts[1] / 1000000;
}

static void sleep_ms(u64 ms) {
    u64 ts[2] = {ms / 1000, (ms % 1000) * 1000000};
    sc2(SYS_nanosleep, ts, 0);
}

/* `ms`, or less: what is left before `deadline` (0: none set). */
static u64 within(u64 deadline, u64 ms) {
    if (!deadline) return ms;
    u64 now = now_ms();
    if (now >= deadline) return 0;
    return deadline - now < ms ? deadline - now : ms;
}

static void show(struct wshow *w, const char *doing, const char *stage, i32 per_mille) {
    u64 t = now_ms() - w->start;
    if (!w->tty || t < 1000) return;
    char line[200];
    u64 n = cat(line, 0, sizeof line, "\rbinCFI: ");
    n = cat(line, n, sizeof line, doing);
    n = cat(line, n, sizeof line, w->name);
    if (stage && *stage) {
        n = cat(line, n, sizeof line, ": ");
        n = cat(line, n, sizeof line, stage);
    }
    if (per_mille >= 0) {
        n = cat(line, n, sizeof line, " ");
        n = cat_dec(line, n, sizeof line, (u64)per_mille / 10);
        n = cat(line, n, sizeof line, "%");
    }
    n = cat(line, n, sizeof line, ", ");
    n = cat_dec(line, n, sizeof line, t / 1000);
    n = cat(line, n, sizeof line, " s");
    if (w->large) n = cat(line, n, sizeof line, " (a large module: minutes, once)");
    n = cat(line, n, sizeof line, "\033[K");
    u32 h = hash(line);
    if (w->drawn && h == w->last) return;
    sc3(SYS_write, 2, line, n);
    w->drawn = 1;
    w->last = h;
}

static void unshow(struct wshow *w) {
    if (w->drawn) sc3(SYS_write, 2, "\r\033[K", 4);
    w->drawn = 0;
}

/* The module's lock file (store.py lock_path): held while a writer makes its copy. In the
   system store, the one of this uid's tree: bincfid writes no other for this process. */
static int lock_held(const struct state *s, const u8 *bid, i32 bidlen) {
    static const char hex[] = "0123456789abcdef";
    char p[640];
    u64 n = tree_dir(s, s->sys ? sys_uid() : -1, p);
    n = cat(p, n, sizeof p, "/tmp/lock/");
    for (i32 i = 0; i < bidlen && n + 3 < sizeof p; i++) {
        p[n++] = hex[bid[i] >> 4];
        p[n++] = hex[bid[i] & 15];
    }
    p[n] = 0;
    i64 fd = sc4(SYS_openat, AT_FDCWD, p, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    i64 r = sc2(SYS_flock, fd, LOCK_SH | LOCK_NB);
    sc1(SYS_close, fd); /* releases it if taken */
    return r == -EAGAIN;
}

/* A connected socket to bincfid whose peer is this user (the system store: root), or -1. */
static i64 wait_connect(const struct state *s, u64 patience_ms) {
    i64 c = sc3(SYS_socket, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (c < 0) return -1;
    struct { u16 family; char path[108]; } a;
    a.family = AF_UNIX;
    u64 n = cat(a.path, 0, sizeof a.path, s->sock);
    u64 end = now_ms() + patience_ms;
    for (;;) {
        i64 r = sc3(SYS_connect, c, &a, 2 + n + 1);
        if (r == 0) break;
        if (r != -EAGAIN || now_ms() >= end) { /* EAGAIN: a full backlog (a service stopped) */
            sc1(SYS_close, c);
            return -1;
        }
        sleep_ms(100);
    }
    struct { i32 pid; u32 uid, gid; } cred;
    u32 len = sizeof cred;
    if (sc6(SYS_getsockopt, c, SOL_SOCKET, SO_PEERCRED, (i64)&cred, (i64)&len, 0) < 0 || 
        cred.uid != (s->sys ? 0 : (u32)sc0(SYS_getuid))) {
        say("WARNING: bincfid's socket is served by another user; not used: ", s->sock, "");
        sc1(SYS_close, c);
        return -1;
    }
    return c;
}

static int wait_send(i64 c, const struct state *s, i64 fd, const u8 *bid, i32 bidlen, int kind, const char *path,
                     u64 patience_ms) {
    struct wreq q;
    memset(&q, 0, sizeof q);
    q.magic = WAIT_MAGIC;
    q.proto = WAIT_PROTO;
    q.type = WAIT_REQUEST;
    q.kind = (u8)kind;
    q.bidlen = (u8)bidlen;
    q.fmt = FORMAT;
    q.pid = (u32)sc0(SYS_getpid);
    memcpy(q.amin, abi_min, 8);
    memcpy(q.acur, abi_cur, 8);
    memcpy(q.bid, bid, (u64)bidlen);
    cat(q.store, 0, sizeof q.store, s->store);
    cat(q.path, 0, sizeof q.path, path);
    struct iov v = {&q, sizeof q};
    struct { u64 len; i32 level, type; i32 fd, pad; } cm = {20, SOL_SOCKET, SCM_RIGHTS, (i32)fd, 0};
    struct msghdr_ mh = {0, 0, 0, &v, 1, &cm, sizeof cm, 0, 0};
    u64 end = now_ms() + patience_ms;
    for (;;) {
        i64 r = sc3(SYS_sendmsg, c, &mh, MSG_NOSIGNAL);
        if (r == (i64)sizeof q) return 1;
        if (r != -EAGAIN && r != -EINTR) return 0;
        if (now_ms() >= end) return 0;
        sleep_ms(20);
    }
}

enum { W_COPY, W_FAIL, W_BROKEN };

/* One request on a connection: W_COPY (*out: the copy's descriptor, checked), W_FAIL (why: the
   service's answer), or W_BROKEN (the connection broke, went silent, or the service stopped). */
static int wait_answer(const struct state *s, i64 c, const u8 *bid, i32 bidlen, struct fdent *se, struct wshow *w,
                       u64 deadline, i64 *out, char *why, u64 cap) {
    u64 last = now_ms();
    char stage[WAIT_STAGE_LEN] = "queued";
    i32 per_mille = -1;
    for (;;) {
        u64 now = now_ms();
        if (deadline && now >= deadline) {
            cat(why, 0, cap, "no copy within BINCFI_WAIT_TIMEOUT");
            return W_FAIL;
        }
        if (now - last >= (u64)s->wait_silence * 1000) return W_BROKEN;
        u64 ts[2] = {0, within(deadline, 250) * 1000000}; /* a quarter second: the display, the silence limit */
        struct { i32 fd; u16 events, revents; } pfd = {(i32)c, POLLIN, 0};
        i64 r = sc4(SYS_ppoll, &pfd, 1, ts, 0);
        if (r == -EINTR || r == 0) {
            show(w, "instrumenting ", stage, per_mille);
            continue;
        }
        if (r < 0) return W_BROKEN;
        struct wrep m;
        struct iov v = {&m, sizeof m};
        struct { u64 len; i32 level, type; i32 fd, pad; } cm = {0, 0, 0, -1, 0};
        struct msghdr_ mh = {0, 0, 0, &v, 1, &cm, sizeof cm, 0, 0};
        r = sc3(SYS_recvmsg, c, &mh, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
        if (r == -EAGAIN || r == -EINTR) continue;
        if (r < 8) return W_BROKEN; /* the end of the connection, or an error */
        i64 got = (mh.controllen >= 20 && cm.level == SOL_SOCKET && cm.type == SCM_RIGHTS) ? cm.fd : -1;
        last = now_ms();
        if (m.magic != WAIT_MAGIC) {
            if (got >= 0) sc1(SYS_close, got);
            return W_BROKEN;
        }
        if (m.type == WAIT_OK && got >= 0) {
            char note[] = "the copy bincfid sent";
            i64 sfd = check_copy(got, bid, bidlen, note, se);
            if (sfd > 0) {
                *out = sfd;
                return W_COPY;
            }
            cat(why, 0, cap, "bincfid's copy was refused");
            return W_FAIL;
        }
        if (got >= 0) sc1(SYS_close, got);
        if (m.type == WAIT_ACCEPTED && r >= WAIT_ACCEPTED_SIZE) {
            w->large = (i32)m.u.acc.large;
        } else if (m.type == WAIT_PROGRESS && r >= WAIT_PROGRESS_SIZE) {
            m.u.prog.stage[WAIT_STAGE_LEN - 1] = 0;
            cat(stage, 0, sizeof stage, m.u.prog.position ? "queued" : m.u.prog.stage);
            per_mille = m.u.prog.position ? -1 : (i32)m.u.prog.per_mille;
            show(w, "instrumenting ", stage, per_mille);
        } else if (m.type == WAIT_FAIL && r >= WAIT_FAIL_SIZE) {
            if (m.u.fail.code == WAIT_FAIL_STOPPED) return W_BROKEN; /* its job may still run */
            m.u.fail.reason[WAIT_REASON_LEN - 1] = 0;
            u64 n = cat(why, 0, cap, m.u.fail.code == WAIT_FAIL_REWRITE ? "rewrite failed: " : "bincfid: ");
            cat(why, n, cap, m.u.fail.reason);
            return W_FAIL;
        } else if (m.type == WAIT_OK) {
            return W_BROKEN; /* OK without a descriptor */
        }
    }
}

/* The store copy of the original open as `fd` (build-id bid), made by bincfid while this
   process waits: its descriptor, checked as a store file is (check_copy; se: its ELF
   description), or -1 with `why` (cap bytes) for the deny message. `kind`: WAIT_LIB, WAIT_MAIN,
   WAIT_EXEC. */
static i64 wait_copy(const struct state *s, i64 fd, const u8 *bid, i32 bidlen, int kind, const char *path,
                     struct fdent *se, char *why, u64 cap) {
    char spath[640];
    if (bidlen < 2) {
        cat(why, 0, cap, "no build-id: the store finds copies by build-id");
        return -1;
    }
    if (s->sys && sys_uid() < 0) { /* no tree is safe for it but the shared one (sys_uid) */
        cat(why, 0, cap, "not prewarmed, and the process's real, effective and saved uids differ");
        return -1;
    }
    struct wshow w;
    w.start = now_ms();
    w.tty = stderr_is_terminal();
    w.drawn = w.large = 0;
    w.last = 0;
    const char *base = path;
    for (const char *p = path; *p; p++)
        if (*p == '/') base = p + 1;
    cat(w.name, 0, sizeof w.name, base);
    u64 deadline = s->wait_timeout ? w.start + (u64)s->wait_timeout * 1000 : 0;
    i64 out = -1;
    int reconnected = 0, connected_once = 0;
    i64 c = wait_connect(s, within(deadline, (u64)s->wait_silence * 1000));
    for (;;) {
        if (c >= 0) {
            connected_once = 1;
            int r = wait_send(c, s, fd, bid, bidlen, kind, path, within(deadline, 1000))
                        ? wait_answer(s, c, bid, bidlen, se, &w, deadline, &out, why, cap)
                        : W_BROKEN;
            sc1(SYS_close, c);
            c = -1;
            if (r == W_COPY) break;
            if (r == W_FAIL) {
                out = -1;
                break;
            }
        }
        /* No service, or it stopped: the store, a job still holding the module's lock, then
           one new connection (a restarted service). */
        i64 sfd = store_open((struct state *)s, bid, bidlen, spath, se);
        if (sfd > 0) {
            out = sfd;
            break;
        }
        if (lock_held(s, bid, bidlen)) {
            while (lock_held(s, bid, bidlen) && (!deadline || now_ms() < deadline)) {
                show(&w, "waiting for the rewrite of ", "bincfid stopped", -1);
                sleep_ms(within(deadline, 1000));
            }
            sfd = store_open((struct state *)s, bid, bidlen, spath, se);
            if (sfd > 0) {
                out = sfd;
                break;
            }
        }
        if (deadline && now_ms() >= deadline) {
            cat(why, 0, cap, "no copy within BINCFI_WAIT_TIMEOUT");
            break;
        }
        if (connected_once && !reconnected) {
            reconnected = 1;
            c = wait_connect(s, within(deadline, (u64)s->wait_silence * 1000));
            if (c >= 0) continue;
        }
        cat(why, 0, cap, connected_once ? "bincfid stopped before the copy was made"
                         : s->sys       ? "bincfid unavailable: start it with `sudo bincfi daemon start --system`"
                                        : "bincfid unavailable: start it with `bincfi daemon start`");
        break;
    }
    unshow(&w);
    return out;
}
