/* SPDX-License-Identifier: Apache-2.0 */
/* Host tests for the diag-dev bridge and the usbfs bridge.
 * Build+run: make -C apps/diagbarf test   (or: make -C apps/diagbarf test-bridge)
 * One test: /tmp/diagbarf_bridge_test <substring of its name>
 *
 * The bridge is two threads. A reader blocks in read() on the diag node and
 * writes HDLC frames to the caller socketpair. The bridge thread polls only
 * the socketpair and forwards commands to the diag node. The bridge ends on
 * EOF from the caller side (main's close(src)), not on g_stop, so the
 * stop-time disarm still has a transport.
 *
 * Pinned here, with socketpairs in place of /dev/diag (no hardware):
 *  - a command is forwarded while the diag side is quiet
 *  - g_stop alone does not end the bridge, and disarm_on_exit() completes
 *    through it
 *  - close(src) ends the bridge with the reader blocked in read() or in
 *    write(): teardown never wedges
 *  - a dead diag side reads as EOF on src (main respawns the source)
 *  - a failed command reports what send_recv() discarded
 * The usbfs bridge is one thread. Its transfers are bounded by their own
 * timeouts, so it needs no wake signal. It follows the same rule: EOF from the
 * caller ends it, g_stop does not. ioctl() is replaced below, so its bulk
 * transfers run over a socketpair.
 * A SIGALRM watchdog turns a wedged join into a failure instead of a hung run.
 */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <unistd.h>
#include <pthread.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <signal.h>

/* The kernel diag node can report POLLIN and then block in read(). Model it:
 * a poll() that includes g_pollin_always_fd returns at once with POLLIN set on
 * that fd. Off (-1) unless a test turns it on. */
static int g_pollin_always_fd = -1;
static int bridge_test_poll(struct pollfd *p, nfds_t n, int timeout_ms) {
    int fake = 0;
    for (nfds_t i = 0; i < n; i++)
        if (g_pollin_always_fd >= 0 && p[i].fd == g_pollin_always_fd) fake = 1;
    int r = poll(p, n, fake ? 0 : timeout_ms);
    if (r < 0 || !fake) return r;
    for (nfds_t i = 0; i < n; i++) {
        if (p[i].fd != g_pollin_always_fd || (p[i].revents & POLLIN)) continue;
        if (!p[i].revents) r++;
        p[i].revents |= POLLIN;
    }
    return r;
}
#define poll(p, n, t) bridge_test_poll((p), (n), (t))

/* Bulk transfers on g_usb_fake_fd go to a socketpair; every other ioctl is the
 * real one. Defined after the include, where the usbfs types are known. */
static int g_usb_fake_fd = -1;
static int bridge_test_ioctl(int fd, unsigned long req, void *arg);
#define ioctl(fd, req, arg) bridge_test_ioctl((fd), (req), (arg))

/* Keep diagdev_bridge compiled but drop the daemon main(). */
#define DIAGBARF_BRIDGE_TEST 1
#include "../diagbarf.c"

#undef ioctl
static int bridge_test_ioctl(int fd, unsigned long req, void *arg) {
    if (g_usb_fake_fd < 0 || fd != g_usb_fake_fd)
        return ioctl(fd, req, arg);
    if ((unsigned)req == (unsigned)USBFS_RELEASEINTERFACE)
        return 0;
    if ((unsigned)req != (unsigned)USBFS_BULK) { errno = ENOTTY; return -1; }
    struct usbfs_bulktransfer *b = arg;
    if (b->ep == USBFS_EP_OUT)
        return (int)write(fd, b->data, b->len);
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int pr = poll(&p, 1, (int)b->timeout);
    if (pr < 0) return -1;
    if (pr == 0) { errno = ETIMEDOUT; return -1; }
    ssize_t n = read(fd, b->data, b->len);
    if (n == 0) { errno = ENODEV; return -1; }    /* the peer closed: unplugged */
    return (int)n;
}

static void fail(const char *what) {
    fprintf(stderr, "FAIL: %s\n", what);
    exit(1);
}

/* If a join wedges, the bridge has regressed — fail loudly rather than hang
 * the whole test run forever. alarm()/SIGALRM is portable (macOS + Linux). */
static void on_alarm(int s) {
    (void)s;
    static const char m[] =
        "TIMEOUT: diagdev_bridge wedged — teardown regression\n";
    (void)!write(2, m, sizeof m - 1);
    _exit(1);
}

static void join_or_die(pthread_t t) {
    signal(SIGALRM, on_alarm);
    alarm(3);
    pthread_join(t, NULL);
    alarm(0);
}

/* Spawn the bridge over two socketpairs standing in for /dev/diag and the
 * caller `src` side. The bridge owns + closes its own ends (dp[1]/sp[1]); the
 * test owns dp[0] (diag peer) and sp[0] (caller src).
 *   diag_type      SOCK_STREAM, or SOCK_DGRAM to keep the diag node's
 *                  one-buffer-per-read() boundaries
 *   sp_sndbuf      >0: shrink the bridge's send buffer toward the caller, so
 *                  a few KB of unread frames block the reader in write()
 *   pollin_always  model the diag node's poll (see bridge_test_poll) */
static pthread_t spawn_bridge_with(int *caller_src, int *diag_peer,
                                   int diag_type, int sp_sndbuf,
                                   int pollin_always) {
    int sp[2], dp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);   /* sp[0]=caller, sp[1]=bridge */
    assert(socketpair(AF_UNIX, diag_type, 0, dp) == 0);     /* dp[1]=bridge diag_fd */
    if (sp_sndbuf > 0)
        assert(setsockopt(sp[1], SOL_SOCKET, SO_SNDBUF, &sp_sndbuf,
                          sizeof sp_sndbuf) == 0);
    g_pollin_always_fd = pollin_always ? dp[1] : -1;
    struct diagdev_ctx *c = malloc(sizeof *c);
    assert(c != NULL);
    c->diag_fd = dp[1];   /* bridge owns + closes this */
    c->sp_fd   = sp[1];   /* bridge owns + closes this */
    pthread_t t;
    assert(pthread_create(&t, NULL, diagdev_bridge, c) == 0);
    *caller_src = sp[0];
    *diag_peer  = dp[0];
    return t;
}

static pthread_t spawn_bridge(int *caller_src, int *diag_peer) {
    return spawn_bridge_with(caller_src, diag_peer, SOCK_STREAM, 0, 0);
}

/* Read up to `want` bytes from fd within ms. Returns the count read. */
static size_t read_within(int fd, uint8_t *buf, size_t want, int ms) {
    size_t got = 0;
    long end = now_ms() + ms;
    while (got < want) {
        long rem = end - now_ms();
        if (rem <= 0) break;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, (int)rem) <= 0) continue;
        ssize_t n = read(fd, buf + got, want - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    return got;
}

/* 1 if fd reaches EOF within ms (any data before it is drained). */
static int eof_within(int fd, int ms) {
    uint8_t sink[4096];
    long end = now_ms() + ms;
    for (;;) {
        long rem = end - now_ms();
        if (rem <= 0) return 0;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, (int)rem) <= 0) continue;
        ssize_t n = read(fd, sink, sizeof sink);
        if (n == 0) return 1;
        if (n < 0) return 0;
    }
}

/* One diag-node read buffer holding `nframes` copies of an HDLC frame:
 * [type:u32][num:u32] then [len:u32][frame] per frame. Returns its size. */
static size_t diag_buffer(const uint8_t *frame, size_t len, uint32_t nframes,
                          uint8_t *out) {
    uint32_t t = USER_SPACE_DATA_TYPE, l = (uint32_t)len;
    size_t o = 8;
    memcpy(out, &t, 4);
    memcpy(out + 4, &nframes, 4);
    for (uint32_t i = 0; i < nframes; i++) {
        memcpy(out + o, &l, 4);
        memcpy(out + o + 4, frame, len);
        o += 4 + len;
    }
    return o;
}

/* The bridge splits on 0x7E and does not check the CRC, so any bytes do. */
static const uint8_t CMD[] = { 0x73, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x7E };

/* Write CMD on the caller side; 1 if it reaches the diag side, wrapped with
 * the USER_SPACE_DATA_TYPE word, within ms. */
static int cmd_forwarded(int caller_src, int diag_peer, int ms) {
    uint8_t want[4 + sizeof CMD], got[4 + sizeof CMD];
    uint32_t t = USER_SPACE_DATA_TYPE;
    memcpy(want, &t, 4);
    memcpy(want + 4, CMD, sizeof CMD);
    if (write(caller_src, CMD, sizeof CMD) != (ssize_t)sizeof CMD)
        return 0;
    return read_within(diag_peer, got, sizeof got, ms) == sizeof got
        && memcmp(got, want, sizeof want) == 0;
}

/* Write one frame on the diag side; 1 if it reaches the caller within ms. */
static int frame_delivered(int diag_peer, int caller_src, int ms) {
    static const uint8_t f[] = { 0x73, 0xAA, 0xBB, 0x7E };
    uint8_t buf[64], got[sizeof f];
    size_t n = diag_buffer(f, sizeof f, 1, buf);
    if (write(diag_peer, buf, n) != (ssize_t)n)
        return 0;
    return read_within(caller_src, got, sizeof got, ms) == sizeof got
        && memcmp(got, f, sizeof f) == 0;
}

/* The stop flag alone must not end the bridge. Both sides idle, wait
 * past the old 1 s stop tick, then both directions must still work. Only
 * close(src) ends it. */
static void test_bridge_outlives_gstop(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge(&caller_src, &diag_peer);
    usleep(150 * 1000);
    g_stop = 1;           /* what on_signal() does on SIGTERM/SIGINT */
    usleep(1200 * 1000);
    if (!cmd_forwarded(caller_src, diag_peer, 1000))
        fail("after g_stop a command did not reach the diag side");
    if (!frame_delivered(diag_peer, caller_src, 1000))
        fail("after g_stop a diag frame did not reach the caller");
    close(caller_src);    /* main: close(src) after the disarm */
    join_or_die(t);
    close(diag_peer);
    g_stop = 0;
    printf("ok bridge_outlives_gstop\n");
}

/* main's teardown close(src) ends the bridge. The diag side is idle,
 * so the reader is blocked in read() and has to be woken. */
static void test_bridge_exits_on_src_close(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge(&caller_src, &diag_peer);
    usleep(150 * 1000);
    close(caller_src);    /* main: close(src) — bridge sp_fd read() returns 0 */
    join_or_die(t);
    close(diag_peer);
    printf("ok bridge_exits_on_src_close\n");
}

/* A command written while the diag side is quiet is forwarded without
 * waiting for inbound data, even when the diag node's poll says readable
 *. */
static void test_cmd_forwarded_while_diag_quiet(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge_with(&caller_src, &diag_peer, SOCK_STREAM, 0, 1);
    usleep(150 * 1000);
    if (!cmd_forwarded(caller_src, diag_peer, 1000))
        fail("command not forwarded within 1000 ms while the diag side was quiet");
    close(caller_src);
    join_or_die(t);
    g_pollin_always_fd = -1;
    close(diag_peer);
    printf("ok cmd_forwarded_while_diag_quiet\n");
}

/* A modem on the diag side: streams a LOG frame every 5 ms until it sees a
 * 0x73 command, and answers every command with a same-opcode frame. */
struct modem { int fd; atomic_int stop; atomic_int cmds; atomic_int streaming; };
static void *modem_thread(void *arg) {
    struct modem *m = arg;
    uint8_t in[4096], pkt[8], enc[64], buf[128];
    while (!atomic_load(&m->stop)) {
        struct pollfd p = { .fd = m->fd, .events = POLLIN };
        int pr = poll(&p, 1, 5);
        if (pr < 0) break;
        memset(pkt, 0, sizeof pkt);
        if (pr > 0) {
            ssize_t n = read(m->fd, in, sizeof in);
            if (n < 5) break;
            pkt[0] = in[4];             /* [type:u32][HDLC command] */
            if (pkt[0] == DIAG_LOG_CONFIG_F)
                atomic_store(&m->streaming, 0);
            atomic_fetch_add(&m->cmds, 1);
        } else if (atomic_load(&m->streaming)) {
            pkt[0] = 0x10;
        } else {
            continue;
        }
        size_t e = hdlc_encap(pkt, sizeof pkt, enc, sizeof enc);
        size_t k = diag_buffer(enc, e, 1, buf);
        (void)!write(m->fd, buf, k);    /* fails once the bridge is gone */
    }
    return NULL;
}

/* After the stop flag, with a stream flowing, the stop-time disarm still
 * reaches the diag side, is answered, and reads the port as quiet. */
static void test_disarm_completes_through_bridge_after_stop(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge_with(&caller_src, &diag_peer, SOCK_DGRAM, 0, 0);
    struct modem m = { .fd = diag_peer };
    atomic_store(&m.streaming, 1);
    pthread_t mt;
    assert(pthread_create(&mt, NULL, modem_thread, &m) == 0);
    usleep(100 * 1000);
    g_stop = 1;
    usleep(50 * 1000);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    assert(rx != NULL);
    long left = disarm_on_exit(caller_src, rx, 1, 1, 1, 1000, 100, 100);
    int cmds = atomic_load(&m.cmds);
    if (left != 0) {
        fprintf(stderr, "disarm_on_exit returned %ld, %d commands reached the "
                "diag side\n", left, cmds);
        fail("the stop-time disarm did not complete through the bridge");
    }
    if (cmds != 4)
        fail("expected exactly 4 disarm commands on the diag side");
    free(rx);
    close(caller_src);
    join_or_die(t);
    atomic_store(&m.stop, 1);
    pthread_join(mt, NULL);
    close(diag_peer);
    g_stop = 0;
    printf("ok disarm_completes_through_bridge_after_stop\n");
}

/* Fill the caller socketpair: write 64 x 1 KB frames on the diag side with
 * the caller not reading and the bridge's send buffer shrunk. Leaves the
 * reader blocked in write(). Returns the bytes queued for the caller. */
#define FLOOD_FRAMES 64
#define FLOOD_FRAME_LEN 1024
static int flood_until_reader_blocks(int diag_peer, int caller_src) {
    static uint8_t frame[FLOOD_FRAME_LEN];
    static uint8_t buf[8 + FLOOD_FRAMES * (4 + FLOOD_FRAME_LEN)];
    memset(frame, 0x10, sizeof frame);
    frame[sizeof frame - 1] = 0x7E;
    size_t n = diag_buffer(frame, sizeof frame, FLOOD_FRAMES, buf);
    assert(write(diag_peer, buf, n) == (ssize_t)n);
    struct pollfd p = { .fd = caller_src, .events = POLLIN };
    if (poll(&p, 1, 1000) <= 0)
        fail("no diag frame reached the caller");
    usleep(150 * 1000);
    int queued = 0;
    assert(ioctl(caller_src, FIONREAD, &queued) == 0);
    if (queued <= 0 || queued >= FLOOD_FRAMES * FLOOD_FRAME_LEN)
        fail("the flood did not block the reader (socketpair not full)");
    return queued;
}

/* close(src) ends the bridge while the reader is blocked in write() on a
 * full caller socketpair. */
static void test_bridge_exits_on_src_close_with_reader_blocked_in_write(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge_with(&caller_src, &diag_peer, SOCK_STREAM, 4096, 0);
    int queued = flood_until_reader_blocks(diag_peer, caller_src);
    close(caller_src);
    join_or_die(t);
    close(diag_peer);
    printf("ok bridge_exits_on_src_close_with_reader_blocked_in_write (%d B queued)\n",
           queued);
}

/* A failed write to the diag node ends the bridge on its own: the reader,
 * blocked in write() toward a caller that is not reading, must not hold the
 * teardown. The caller then sees EOF (a source death). */
static void test_bridge_exits_on_diag_write_error_with_reader_blocked(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge_with(&caller_src, &diag_peer, SOCK_STREAM, 4096, 0);
    flood_until_reader_blocks(diag_peer, caller_src);
    assert(shutdown(diag_peer, SHUT_RD) == 0);   /* the bridge's next write fails */
    assert(write(caller_src, CMD, sizeof CMD) == (ssize_t)sizeof CMD);
    join_or_die(t);                              /* src is still open */
    if (!eof_within(caller_src, 2000))
        fail("no EOF on src after the bridge ended on a diag write error");
    close(caller_src);
    close(diag_peer);
    printf("ok bridge_exits_on_diag_write_error_with_reader_blocked\n");
}

/* The diag side dies: the caller sees EOF on src and the bridge ends without
 * waiting for close(src). */
static void test_diag_eof_reads_as_source_death(void) {
    g_stop = 0;
    int caller_src, diag_peer;
    pthread_t t = spawn_bridge(&caller_src, &diag_peer);
    usleep(150 * 1000);
    close(diag_peer);
    if (!eof_within(caller_src, 1000))
        fail("no EOF on src within 1000 ms of the diag side closing");
    join_or_die(t);
    close(caller_src);
    printf("ok diag_eof_reads_as_source_death\n");
}

/* A raw-HDLC modem for arm_mask(): answers RETRIEVE_RANGES with one 16-bit
 * log type (type 1). SET_MASK is acked, or, with `nak`, answered by three
 * 10-byte LOG frames and then DIAG_BAD_CMD_F. */
struct hdlc_modem { int fd; int nak; };
static void hdlc_reply(int fd, const uint8_t *pkt, size_t len) {
    uint8_t enc[512];
    size_t e = hdlc_encap(pkt, len, enc, sizeof enc);
    assert(e > 0 && write(fd, enc, e) == (ssize_t)e);
}
static void *hdlc_modem_thread(void *arg) {
    struct hdlc_modem *m = arg;
    uint8_t raw[1024], pkt[512];
    size_t len = 0;
    for (;;) {
        ssize_t n = read(m->fd, raw + len, sizeof raw - len);
        if (n <= 0) break;
        len += (size_t)n;
        uint8_t *d;
        while ((d = memchr(raw, 0x7E, len)) != NULL) {
            size_t flen = (size_t)(d - raw);
            int plen = hdlc_decap(raw, flen, pkt, sizeof pkt);
            memmove(raw, d + 1, len - flen - 1);
            len -= flen + 1;
            if (plen < 8 || pkt[0] != DIAG_LOG_CONFIG_F) continue;
            uint32_t op = get_le32(pkt + 4);
            uint8_t out[1 + 11 + NUM_LOG_TYPES * 4];
            memset(out, 0, sizeof out);
            out[0] = DIAG_LOG_CONFIG_F;
            put_le32(out + 4, op);
            if (op == LOG_CFG_RETRIEVE_RANGES) {
                put_le32(out + 12 + 1 * 4, 16);
                hdlc_reply(m->fd, out, sizeof out);
            } else if (m->nak) {
                uint8_t log[10] = { 0x10 }, bad[2] = { DIAG_BAD_CMD_F, DIAG_LOG_CONFIG_F };
                for (int i = 0; i < 3; i++) hdlc_reply(m->fd, log, sizeof log);
                hdlc_reply(m->fd, bad, sizeof bad);
            } else {
                hdlc_reply(m->fd, out, 12);
            }
        }
    }
    return NULL;
}

/* Run arm_mask() against hdlc_modem_thread and return what it logged. */
static void arm_mask_log(int nak, char *out, size_t cap) {
    int sv[2], pp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(pipe(pp) == 0);
    struct hdlc_modem m = { sv[1], nak };
    pthread_t mt;
    assert(pthread_create(&mt, NULL, hdlc_modem_thread, &m) == 0);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    assert(rx != NULL);
    fflush(stderr);
    int saved = dup(2);
    assert(saved >= 0 && dup2(pp[1], 2) == 2);
    int rc = arm_mask(sv[0], rx, 0, 0, NULL, 0, 0, NULL, NULL, 0, NULL, 0);
    fflush(stderr);
    assert(dup2(saved, 2) == 2);
    close(saved);
    close(pp[1]);
    size_t n = read_within(pp[0], (uint8_t *)out, cap - 1, 1000);
    out[n] = '\0';
    close(pp[0]);
    assert(rc == 0);
    close(sv[0]);                     /* EOF ends the modem thread */
    pthread_join(mt, NULL);
    close(sv[1]);
    free(rx);
}

/* The SET_MASK failure line says how much send_recv() discarded while it
 * waited. The verdict line a device-side hook parses is unchanged. */
static void test_set_mask_failure_line_reports_discards(void) {
    char log[2048];
    arm_mask_log(1, log, sizeof log);
    if (!strstr(log, "diagbarf: mask: SET_MASK log_type=1 failed/timeout "
                     "(non-fatal); discarded 3 frames, 30 B while waiting\n")) {
        fprintf(stderr, "arm_mask logged:\n%s", log);
        fail("SET_MASK failure line does not report 3 frames, 30 B discarded");
    }
    if (!strstr(log, "diagbarf: mask: subscribed to 0 log codes across 0/1 groups\n")) {
        fprintf(stderr, "arm_mask logged:\n%s", log);
        fail("0/1 verdict line changed");
    }
    arm_mask_log(0, log, sizeof log);
    if (!strstr(log, "diagbarf: mask: subscribed to 16 log codes across 1/1 groups\n")
        || strstr(log, "SET_MASK")) {
        fprintf(stderr, "arm_mask logged:\n%s", log);
        fail("1/1 verdict line changed, or a clean arm logged a SET_MASK failure");
    }
    printf("ok set_mask_failure_line_reports_discards\n");
}

/* The counts are per call: two stray frames before a timeout, none when the
 * reply is the first frame. */
static void test_send_recv_counts_discards(void) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    assert(rx != NULL);
    const uint8_t log[10] = { 0x10 }, f3[4] = { 0x79 }, ack[3] = { DIAG_LOG_CONFIG_F, 1, 2 };
    const uint8_t payload[1] = { 0 };
    uint8_t resp[64];
    hdlc_reply(sv[1], log, sizeof log);
    hdlc_reply(sv[1], f3, sizeof f3);
    assert(send_recv(sv[0], rx, DIAG_LOG_CONFIG_F, payload, sizeof payload, 150,
                     resp, sizeof resp) == -1);
    if (rx->discard_frames != 2 || rx->discard_bytes != 14)
        fail("a timed-out send_recv did not count 2 frames, 14 B discarded");
    hdlc_reply(sv[1], ack, sizeof ack);
    assert(send_recv(sv[0], rx, DIAG_LOG_CONFIG_F, payload, sizeof payload, 150,
                     resp, sizeof resp) == 2);
    if (rx->discard_frames != 0 || rx->discard_bytes != 0)
        fail("send_recv did not reset its discard counts");
    free(rx);
    close(sv[0]); close(sv[1]);
    printf("ok send_recv_counts_discards\n");
}

/* --- usbfs bridge ------------------------------------------------ */

/* Spawn usbfs_bridge() on a fake USB device. The test owns *usb_peer (the
 * modem) and *caller_src; the bridge owns and closes the other two ends. */
static pthread_t spawn_usbfs(int *caller_src, int *usb_peer, int sp_sndbuf) {
    int sp[2], up[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, up) == 0);
    if (sp_sndbuf > 0)
        assert(setsockopt(sp[1], SOL_SOCKET, SO_SNDBUF, &sp_sndbuf,
                          sizeof sp_sndbuf) == 0);
    struct usbfs_ctx *c = malloc(sizeof *c);
    assert(c != NULL);
    c->usb_fd = up[1];
    c->sp_fd = sp[1];
    g_usb_fake_fd = up[1];
    pthread_t t;
    assert(pthread_create(&t, NULL, usbfs_bridge, c) == 0);
    *caller_src = sp[0];
    *usb_peer = up[0];
    return t;
}

/* A log-disable command as the daemon encodes it: the wire gate decodes and
 * CRC-checks every outbound frame, so a bare byte string would be dropped. */
static int usbfs_cmd_arrives(int caller_src, int usb_peer, int ms) {
    const uint8_t pkt[8] = { DIAG_LOG_CONFIG_F };
    uint8_t enc[64], got[64];
    size_t e = hdlc_encap(pkt, sizeof pkt, enc, sizeof enc);
    if (write(caller_src, enc, e) != (ssize_t)e) return 0;
    return read_within(usb_peer, got, e, ms) == e && memcmp(got, enc, e) == 0;
}

/* The stop flag alone must not end the bridge: both directions still work. */
static void test_usbfs_outlives_gstop(void) {
    g_stop = 0;
    int caller_src, usb_peer;
    pthread_t t = spawn_usbfs(&caller_src, &usb_peer, 0);
    usleep(100 * 1000);
    g_stop = 1;
    usleep(1200 * 1000);          /* past two bulk IN timeouts */
    if (!usbfs_cmd_arrives(caller_src, usb_peer, 2000))
        fail("usbfs: after g_stop a command did not reach the modem");
    uint8_t got[4];
    if (write(usb_peer, "\x10\x11\x12\x7e", 4) != 4 ||
        read_within(caller_src, got, 4, 2000) != 4 ||
        memcmp(got, "\x10\x11\x12\x7e", 4) != 0)
        fail("usbfs: after g_stop modem data did not reach the caller");
    close(caller_src);
    join_or_die(t);
    close(usb_peer);
    g_stop = 0;
    printf("ok usbfs_outlives_gstop\n");
}

/* A raw-HDLC modem: streams a LOG frame every 5 ms until log-disable arrives,
 * and answers each command with a same-opcode frame. */
static void *usbfs_modem_thread(void *arg) {
    struct modem *m = arg;
    uint8_t in[4096], enc[64];
    size_t have = 0;
    while (!atomic_load(&m->stop)) {
        struct pollfd p = { .fd = m->fd, .events = POLLIN };
        int pr = poll(&p, 1, 5);
        if (pr < 0) break;
        if (pr == 0) {
            if (atomic_load(&m->streaming)) {
                const uint8_t log[8] = { 0x10 };
                size_t e = hdlc_encap(log, sizeof log, enc, sizeof enc);
                (void)!write(m->fd, enc, e);
            }
            continue;
        }
        ssize_t n = read(m->fd, in + have, sizeof in - have);
        if (n <= 0) break;
        have += (size_t)n;
        size_t off = 0, flen;
        while (diagdev_next_frame(in, have, &off, &flen)) {
            uint8_t pkt[8] = { in[off - flen] };
            if (pkt[0] == DIAG_LOG_CONFIG_F)
                atomic_store(&m->streaming, 0);
            atomic_fetch_add(&m->cmds, 1);
            size_t e = hdlc_encap(pkt, sizeof pkt, enc, sizeof enc);
            (void)!write(m->fd, enc, e);
        }
        memmove(in, in + off, have - off);
        have -= off;
    }
    return NULL;
}

/* The real stop-time disarm, after the stop flag and with a stream flowing:
 * both commands the wire gate allows arrive and the port reads quiet. */
static void test_usbfs_disarm_completes_after_stop(void) {
    g_stop = 0;
    int caller_src, usb_peer;
    pthread_t t = spawn_usbfs(&caller_src, &usb_peer, 0);
    struct modem m = { .fd = usb_peer };
    atomic_store(&m.streaming, 1);
    pthread_t mt;
    assert(pthread_create(&mt, NULL, usbfs_modem_thread, &m) == 0);
    usleep(100 * 1000);
    g_stop = 1;
    usleep(50 * 1000);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    assert(rx != NULL);
    long left = disarm_on_exit(caller_src, rx, 1, 0, 0, 2000, 100, 100);
    int cmds = atomic_load(&m.cmds);
    if (left != 0 || cmds != 2) {
        fprintf(stderr, "disarm_on_exit returned %ld, %d of 2 commands reached "
                "the modem\n", left, cmds);
        fail("usbfs: the stop-time disarm did not complete");
    }
    free(rx);
    close(caller_src);
    join_or_die(t);
    atomic_store(&m.stop, 1);
    pthread_join(mt, NULL);
    close(usb_peer);
    g_stop = 0;
    printf("ok usbfs_disarm_completes_after_stop\n");
}

/* close(src) ends the bridge while it waits in a bulk IN on an idle modem. */
static void test_usbfs_exits_on_src_close(void) {
    g_stop = 0;
    int caller_src, usb_peer;
    pthread_t t = spawn_usbfs(&caller_src, &usb_peer, 0);
    usleep(100 * 1000);
    close(caller_src);
    join_or_die(t);
    close(usb_peer);
    printf("ok usbfs_exits_on_src_close\n");
}

/* close(src) ends the bridge while it is blocked in write() on a full caller
 * socketpair. */
static void test_usbfs_exits_on_src_close_blocked_in_write(void) {
    static const uint8_t flood[65536];
    g_stop = 0;
    int caller_src, usb_peer, queued = 0;
    pthread_t t = spawn_usbfs(&caller_src, &usb_peer, 4096);
    assert(write(usb_peer, flood, sizeof flood) == (ssize_t)sizeof flood);
    usleep(200 * 1000);
    assert(ioctl(caller_src, FIONREAD, &queued) == 0);
    if (queued <= 0 || queued >= (int)sizeof flood)
        fail("usbfs: the flood did not block the bridge (socketpair not full)");
    close(caller_src);
    join_or_die(t);
    close(usb_peer);
    printf("ok usbfs_exits_on_src_close_blocked_in_write\n");
}

/* An unplugged modem reads as EOF on src, so main respawns the source. */
static void test_usbfs_unplug_reads_as_source_death(void) {
    g_stop = 0;
    int caller_src, usb_peer;
    pthread_t t = spawn_usbfs(&caller_src, &usb_peer, 0);
    usleep(100 * 1000);
    close(usb_peer);
    if (!eof_within(caller_src, 2000))
        fail("usbfs: no EOF on src after the modem went away");
    join_or_die(t);
    close(caller_src);
    printf("ok usbfs_unplug_reads_as_source_death\n");
}

/* A stop signal must run on the main thread, whose poll() it interrupts. Aimed
 * at the bridge thread it stays blocked, so on_signal() does not run there. */
static void test_usbfs_bridge_blocks_stop_signals(void) {
    static const int sigs[] = { SIGTERM, SIGINT, SIGHUP };
    g_stop = 0;
    int caller_src, usb_peer;
    pthread_t t = spawn_usbfs(&caller_src, &usb_peer, 0);
    usleep(100 * 1000);
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
        void (*old)(int) = signal(sigs[i], on_signal);
        assert(pthread_kill(t, sigs[i]) == 0);
        usleep(100 * 1000);
        if (g_stop)
            fail("usbfs: the bridge thread took a stop signal");
        /* Still pending on that thread: ignoring it discards it. */
        signal(sigs[i], SIG_IGN);
        signal(sigs[i], old);
    }
    close(caller_src);
    join_or_die(t);
    close(usb_peer);
    printf("ok usbfs_bridge_blocks_stop_signals\n");
}

static const struct { const char *name; void (*fn)(void); } TESTS[] = {
    { "bridge_outlives_gstop", test_bridge_outlives_gstop },
    { "bridge_exits_on_src_close", test_bridge_exits_on_src_close },
    { "cmd_forwarded_while_diag_quiet", test_cmd_forwarded_while_diag_quiet },
    { "disarm_completes_through_bridge_after_stop",
      test_disarm_completes_through_bridge_after_stop },
    { "bridge_exits_on_src_close_with_reader_blocked_in_write",
      test_bridge_exits_on_src_close_with_reader_blocked_in_write },
    { "bridge_exits_on_diag_write_error_with_reader_blocked",
      test_bridge_exits_on_diag_write_error_with_reader_blocked },
    { "diag_eof_reads_as_source_death", test_diag_eof_reads_as_source_death },
    { "set_mask_failure_line_reports_discards",
      test_set_mask_failure_line_reports_discards },
    { "send_recv_counts_discards", test_send_recv_counts_discards },
    { "usbfs_outlives_gstop", test_usbfs_outlives_gstop },
    { "usbfs_disarm_completes_after_stop", test_usbfs_disarm_completes_after_stop },
    { "usbfs_exits_on_src_close", test_usbfs_exits_on_src_close },
    { "usbfs_exits_on_src_close_blocked_in_write",
      test_usbfs_exits_on_src_close_blocked_in_write },
    { "usbfs_unplug_reads_as_source_death", test_usbfs_unplug_reads_as_source_death },
    { "usbfs_bridge_blocks_stop_signals", test_usbfs_bridge_blocks_stop_signals },
};

int main(int argc, char **argv) {
    /* What the daemon's main() installs: writes to a closed peer return EPIPE,
     * and SIGUSR1 (no SA_RESTART) interrupts the reader's blocked read(). */
    signal(SIGPIPE, SIG_IGN);
    struct sigaction wa;
    memset(&wa, 0, sizeof wa);
    wa.sa_handler = on_wake;
    sigemptyset(&wa.sa_mask);
    sigaction(SIGUSR1, &wa, NULL);

    int ran = 0;
    for (size_t i = 0; i < sizeof TESTS / sizeof TESTS[0]; i++) {
        if (argc > 1 && !strstr(TESTS[i].name, argv[1])) continue;
        TESTS[i].fn();
        ran++;
    }
    if (!ran) {
        fprintf(stderr, "no test matches '%s'\n", argc > 1 ? argv[1] : "");
        return 2;
    }
    printf("ALL PASS\n");
    return 0;
}
