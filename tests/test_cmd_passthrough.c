/* SPDX-License-Identifier: Apache-2.0 */
/* Host unit tests for the OPT-IN DIAG command passthrough (`--cmd-listen`).
 * Build+run: make -C apps/diagbarf test   (or: make -C apps/diagbarf test-cmd)
 *
 * diagbarf's TCP sinks are passive by design: a collector must not arm masks,
 * because diagbarf is the sole mask arbiter. `--cmd-listen` is the one opt-in
 * exception: a SEPARATE listener (loopback by default) whose single client may
 * send whole HDLC request frames that diagbarf forwards to the modem, and which
 * receives ONLY the matching responses (not the firehose). It exists because the
 * RIS-9260's MDM9150 has no other DIAG command path while diagbarf holds its
 * USB DIAG interface, and a C-V2X bench study needs one EFS2 item-file write.
 *
 * What these pin (all hardware-free: pure functions + socketpairs):
 *   - the request policy: EFS2 (0x4B/0x13, 0x4B/0x3E), NV read/write, and
 *     read-only identity/status are allowed, and so are the read-only mask
 *     queries, by exact sub-operation; every mask write, CONTROL, FTM and
 *     every other subsystem are refused;
 *   - client-frame reassembly across split reads, CRC reject, oversize reject,
 *     and canonical re-encode (the modem gets exactly the bytes we checked);
 *   - response routing: only reply-class frames reach the command client,
 *     and never the reply to a mask SET;
 *   - no interleaving: a half-received client frame never reaches the wire
 *     while diagbarf's own send_recv() exchange is in flight;
 *   - the usbfs wire gate is UNCHANGED with the flag off and widened only to
 *     the passthrough allow-list with it on (0x29 / FTM still refused);
 *   - `--cmd-listen PORT` defaults to 127.0.0.1, and stdin (no back-channel)
 *     cannot take commands. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>

#define DIAGBARF_FRAMING_TEST 1
#include "../diagbarf.c"

/* ---- helpers ------------------------------------------------------------ */

static void reset_cmd_rules(void);     /* defined with the rule tests below */

/* HDLC-encode a request exactly as a client (qrtr_diag_efs2_walk.py) does:
 * payload || CRC-16 LE, escaped, 0x7E-terminated. hdlc_encap IS that. */
static size_t enc(const uint8_t *pkt, size_t n, uint8_t *out, size_t cap)
{
    size_t m = hdlc_encap(pkt, n, out, cap);
    assert(m > 0);
    return m;
}

/* Read everything currently queued on fd (non-blocking after a short wait). */
static size_t drain(int fd, uint8_t *buf, size_t cap)
{
    size_t got = 0;
    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 50) <= 0)
            break;
        ssize_t r = read(fd, buf + got, cap - got);
        if (r <= 0)
            break;
        got += (size_t)r;
        if (got == cap)
            break;
    }
    return got;
}

static void pair(int sv[2])
{
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
}

static const uint8_t EFS_HELLO[] = { 0x4B, 0x13, 0x00, 0x00, 1, 2, 3, 4 };

/* ---- request policy ----------------------------------------------------- */

static void test_policy_allows_efs2_std_and_alt(void)
{
    const uint8_t std[] = { 0x4B, 0x13, 0x00, 0x00 };
    const uint8_t alt[] = { 0x4B, 0x3E, 0x02, 0x00 };
    assert(cmd_request_allowed(std, sizeof std) == 1);
    assert(cmd_request_allowed(alt, sizeof alt) == 1);
    printf("ok policy_allows_efs2_std_and_alt\n");
}

static void test_policy_allows_nv_and_readonly_identity(void)
{
    const uint8_t ops[] = { 0x26, 0x27, 0x00, 0x0C, 0x7C };
    for (size_t i = 0; i < sizeof ops; i++) {
        uint8_t p[4] = { ops[i], 0, 0, 0 };
        assert(cmd_request_allowed(p, sizeof p) == 1);
    }
    printf("ok policy_allows_nv_and_readonly_identity\n");
}

static void test_policy_refuses_mask_changing_opcodes(void)
{
    /* diagbarf must stay the sole mask arbiter, or the firehose silently changes.
     * An all-zero body is 0x73 op 0 (disable logging) and 0x7D sub 0. */
    const uint8_t ops[] = { 0x73, 0x7D, 0x60, 0x82 };
    for (size_t i = 0; i < sizeof ops; i++) {
        uint8_t p[8] = { ops[i], 0, 0, 0, 0, 0, 0, 0 };
        assert(cmd_request_allowed(p, sizeof p) == 0);
    }
    printf("ok policy_refuses_mask_changing_opcodes\n");
}

/* The read-only mask and capability queries are allowed by default:
 * a capability survey must be able to run while diagbarf holds the masks.
 * These are the exact requests a capability enumerator sends. */
static void test_policy_allows_readonly_mask_queries(void)
{
    const uint8_t log_ranges[] = { 0x73, 0, 0, 0, 1, 0, 0, 0 };
    const uint8_t ssid_ranges[] = { 0x7D, 0x01 };
    const uint8_t build_mask[]  = { 0x7D, 0x02, 0x00, 0x00, 0x78, 0x00 };
    const uint8_t rt_mask[]     = { 0x7D, 0x03, 0x00, 0x00, 0x78, 0x00 };
    const uint8_t event_get[]   = { 0x81, 0x00, 0x00, 0x00 };
    const uint8_t feature[]     = { 0x51 };
    assert(cmd_request_allowed(log_ranges, sizeof log_ranges) == 1);
    assert(cmd_request_allowed(ssid_ranges, sizeof ssid_ranges) == 1);
    assert(cmd_request_allowed(build_mask, sizeof build_mask) == 1);
    assert(cmd_request_allowed(rt_mask, sizeof rt_mask) == 1);
    assert(cmd_request_allowed(event_get, sizeof event_get) == 1);
    assert(cmd_request_allowed(feature, sizeof feature) == 1);
    printf("ok policy_allows_readonly_mask_queries\n");
}

/* ...and ONLY those sub-operations. Every other 0x73 operation and 0x7D
 * sub-command is refused, written or not: 0x73 op 2 / 4 are untested reads and
 * stay closed rather than guessed. A frame too short to carry its
 * sub-operation is refused, never read as "operation 0" or padded. */
static void test_policy_refuses_every_mask_write_subcommand(void)
{
    for (unsigned op = 0; op < 16; op++) {
        uint8_t p[12] = { 0x73, 0, 0, 0, (uint8_t)op, 0, 0, 0, 0, 0, 0, 0 };
        assert(cmd_request_allowed(p, sizeof p) == (op == 1));
    }
    /* the operation is the whole u32, not its low byte */
    const uint8_t hi1[] = { 0x73, 0, 0, 0, 1, 1, 0, 0 };
    const uint8_t hi3[] = { 0x73, 0, 0, 0, 1, 0, 0, 0x80 };
    assert(cmd_request_allowed(hi1, sizeof hi1) == 0);
    assert(cmd_request_allowed(hi3, sizeof hi3) == 0);
    /* a truncated 0x73: op 1 is only op 1 when all four bytes are there */
    const uint8_t full[] = { 0x73, 0, 0, 0, 1, 0, 0, 0 };
    for (size_t n = 1; n < sizeof full; n++)
        assert(cmd_request_allowed(full, n) == 0);
    /* SET_MASK exactly as diagbarf itself sends it */
    const uint8_t setmask[] = { 0x73, 0, 0, 0, 3, 0, 0, 0, 0x0B, 0, 0, 0,
                                0x10, 0, 0, 0, 0xFF, 0xFF };
    assert(cmd_request_allowed(setmask, sizeof setmask) == 0);

    for (unsigned sub = 0; sub < 256; sub++) {
        uint8_t p[9] = { 0x7D, (uint8_t)sub, 0, 0, 0x78, 0, 0xFF, 0xFF, 0xFF };
        assert(cmd_request_allowed(p, sizeof p) == (sub >= 1 && sub <= 3));
    }
    const uint8_t bare7d[] = { 0x7D };
    assert(cmd_request_allowed(bare7d, sizeof bare7d) == 0);
    /* SET_ALL_RT_MASKS and per-range SET exactly as diagbarf sends them */
    const uint8_t setall[] = { 0x7D, 5, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF };
    const uint8_t setrt[]  = { 0x7D, 4, 0, 0, 0x78, 0, 0, 0, 0x1F, 0, 0, 0 };
    assert(cmd_request_allowed(setall, sizeof setall) == 0);
    assert(cmd_request_allowed(setrt, sizeof setrt) == 0);

    /* the event switch and the event mask SET stay closed; only GET opened */
    const uint8_t ev_on[]  = { 0x60, 0x01 };
    const uint8_t ev_set[] = { 0x82, 0, 0, 0, 0x10, 0, 0xFF, 0xFF };
    assert(cmd_request_allowed(ev_on, sizeof ev_on) == 0);
    assert(cmd_request_allowed(ev_set, sizeof ev_set) == 0);
    printf("ok policy_refuses_every_mask_write_subcommand\n");
}

/* The usbfs wire gate is the second lock on a USB-attached modem. With the
 * passthrough on it must pass the read-only queries and nothing new that
 * writes. (0x73 / 0x7D of any kind already pass it: diagbarf's own arming
 * goes out through the same gate. The request policy above is what keeps a
 * CLIENT's mask write from ever reaching it.) */
static void test_usbfs_gate_passes_the_readonly_queries(void)
{
    crc16_init();
    const uint8_t event_get[] = { 0x81, 0x00, 0x00, 0x00 };
    const uint8_t feature[]   = { 0x51 };
    const uint8_t ev_set[]    = { 0x82, 0, 0, 0, 0x10, 0, 0xFF, 0xFF };
    const uint8_t ev_on[]     = { 0x60, 0x01 };
    uint8_t f[64]; size_t n;
    int saved = g_cmd_passthrough;
    g_cmd_passthrough = 0;
    n = enc(event_get, sizeof event_get, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n) == 0);
    n = enc(feature, sizeof feature, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n) == 0);
    g_cmd_passthrough = 1;
    n = enc(event_get, sizeof event_get, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n) == 1);
    n = enc(feature, sizeof feature, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n) == 1);
    n = enc(ev_set, sizeof ev_set, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n) == 0);
    n = enc(ev_on, sizeof ev_on, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n) == 0);
    g_cmd_passthrough = saved;
    printf("ok usbfs_gate_passes_the_readonly_queries\n");
}

static void test_policy_refuses_control_ftm_and_other_subsystems(void)
{
    const uint8_t ctrl[] = { 0x29, 0x02, 0x00 };             /* CONTROL: reset/offline */
    const uint8_t ftm[]  = { 0x4B, 0x0B, 0x00, 0x00 };       /* FTM: can key a TX */
    const uint8_t qsh[]  = { 0x4B, 0x44, 0x01, 0x90 };       /* some other subsystem */
    const uint8_t v2[]   = { 0x80, 0x13, 0x00, 0x00 };       /* SUBSYS_CMD_VER_2 */
    const uint8_t short4b[] = { 0x4B, 0x13 };                /* no cmd code: malformed */
    assert(cmd_request_allowed(ctrl, sizeof ctrl) == 0);
    assert(cmd_request_allowed(ftm, sizeof ftm) == 0);
    assert(cmd_request_allowed(qsh, sizeof qsh) == 0);
    assert(cmd_request_allowed(v2, sizeof v2) == 0);
    assert(cmd_request_allowed(short4b, sizeof short4b) == 0);
    assert(cmd_request_allowed(ctrl, 0) == 0);
    printf("ok policy_refuses_control_ftm_and_other_subsystems\n");
}

/* The read-only time + qdb-pull families: DIAG_TS_F, the
 * DIAG_SERV file-transfer records, and the diag_id-binding query. Bytes are
 * exactly what the host-side time-anchor and DIAG_SERV clients build. */
static void test_policy_allows_ts_and_diag_serv_reads(void)
{
    const uint8_t ts[]    = { 0x1D };
    const uint8_t flist[] = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x00, 0x00 };
    const uint8_t open_[] = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x01, 0x00,
                              0x9f, 0x15, 0x32, 0xab, 0xb5, 0x7a, 0x58, 0x05,
                              0x46, 0x10, 0xc1, 0xb9, 0x17, 0x51, 0xbb, 0x34 };
    const uint8_t read_[] = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x02, 0x00,
                              0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0, 0, 0, 0 };
    const uint8_t close_[] = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x03, 0x00, 0x01, 0x00 };
    const uint8_t bind[]  = { 0x4B, 0x12, 0x22, 0x02, 0x01 };
    assert(cmd_request_allowed(ts, sizeof ts) == 1);
    assert(cmd_request_allowed(flist, sizeof flist) == 1);
    assert(cmd_request_allowed(open_, sizeof open_) == 1);
    assert(cmd_request_allowed(read_, sizeof read_) == 1);
    assert(cmd_request_allowed(close_, sizeof close_) == 1);
    assert(cmd_request_allowed(bind, sizeof bind) == 1);
    printf("ok policy_allows_ts_and_diag_serv_reads\n");
}

static void test_policy_scopes_diag_serv_to_the_file_reads(void)
{
    /* the widening is the four file-transfer records on 0x80/0x12/0x16 and the
     * one binding query on 0x4B/0x12 — nothing else on either subsystem */
    const uint8_t rec4[]   = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x04, 0x00 };
    const uint8_t othcmd[] = { 0x80, 0x12, 0x17, 0x08, 0x01, 0x00, 0x00, 0x00 };
    const uint8_t othsub[] = { 0x80, 0x13, 0x16, 0x08, 0x01, 0x00, 0x00, 0x00 };
    const uint8_t hdr7[]   = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x00 };
    const uint8_t dsub[]   = { 0x4B, 0x12, 0x0C, 0x02 };   /* other 0x4B/0x12 cmd */
    assert(cmd_request_allowed(rec4, sizeof rec4) == 0);
    assert(cmd_request_allowed(othcmd, sizeof othcmd) == 0);
    assert(cmd_request_allowed(othsub, sizeof othsub) == 0);
    assert(cmd_request_allowed(hdr7, sizeof hdr7) == 0);
    assert(cmd_request_allowed(dsub, sizeof dsub) == 0);
    printf("ok policy_scopes_diag_serv_to_the_file_reads\n");
}

/* ---- client request reassembly + forwarding ----------------------------- */

static void test_rx_forwards_frame_split_across_reads(void)
{
    crc16_init();
    int sv[2]; pair(sv);                 /* sv[0] = diagbarf src, sv[1] = modem */
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    uint8_t f[64]; size_t n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);

    assert(cmd_rx_feed(&rx, sv[0], f, 3, &st) == 0);
    uint8_t got[256];
    assert(drain(sv[1], got, sizeof got) == 0);        /* nothing until 0x7E */
    assert(cmd_rx_feed(&rx, sv[0], f + 3, n - 3, &st) == 0);
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == n && memcmp(got, f, n) == 0);         /* exactly one whole frame */
    assert(st.forwarded == 1 && st.refused == 0 && st.bad_crc == 0);
    close(sv[0]); close(sv[1]);
    printf("ok rx_forwards_frame_split_across_reads\n");
}

static void test_rx_forwards_byte_at_a_time_and_skips_flags(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    uint8_t f[64]; size_t n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);
    const uint8_t flag = 0x7E;                        /* idle/open flags are empty frames */
    assert(cmd_rx_feed(&rx, sv[0], &flag, 1, &st) == 0);
    for (size_t i = 0; i < n; i++)
        assert(cmd_rx_feed(&rx, sv[0], f + i, 1, &st) == 0);
    uint8_t got[256];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == n && memcmp(got, f, n) == 0);
    assert(st.forwarded == 1 && st.malformed == 0);
    close(sv[0]); close(sv[1]);
    printf("ok rx_forwards_byte_at_a_time_and_skips_flags\n");
}

static void test_rx_rejects_bad_crc(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    uint8_t f[64]; size_t n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);
    f[n - 2] ^= 0x01;                                 /* corrupt the FCS */
    assert(cmd_rx_feed(&rx, sv[0], f, n, &st) == 0);
    uint8_t got[256];
    assert(drain(sv[1], got, sizeof got) == 0);       /* never shipped */
    assert(st.bad_crc == 1 && st.forwarded == 0);
    close(sv[0]); close(sv[1]);
    printf("ok rx_rejects_bad_crc\n");
}

static void test_rx_refuses_policy_and_resyncs(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t mask[] = { 0x73, 0, 0, 0, 3, 0, 0, 0 };
    const uint8_t f3[]   = { 0x7D, 5, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF };
    const uint8_t ctrl[] = { 0x29, 0x02, 0x00 };
    const uint8_t ftm[]  = { 0x4B, 0x0B, 0x00, 0x00 };
    uint8_t stream[512]; size_t s = 0;
    s += enc(mask, sizeof mask, stream + s, sizeof stream - s);
    s += enc(f3,   sizeof f3,   stream + s, sizeof stream - s);
    s += enc(ctrl, sizeof ctrl, stream + s, sizeof stream - s);
    s += enc(ftm,  sizeof ftm,  stream + s, sizeof stream - s);
    size_t good_off = s;
    s += enc(EFS_HELLO, sizeof EFS_HELLO, stream + s, sizeof stream - s);
    assert(cmd_rx_feed(&rx, sv[0], stream, s, &st) == 0);   /* one read, 5 frames */
    uint8_t got[512];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == s - good_off);                        /* ONLY the EFS2 frame */
    assert(memcmp(got, stream + good_off, g) == 0);
    assert(st.refused == 4 && st.forwarded == 1);
    close(sv[0]); close(sv[1]);
    printf("ok rx_refuses_policy_and_resyncs\n");
}

static void test_rx_reencodes_canonically(void)
{
    /* A client that escapes a byte that needs no escaping (0x11 -> 7D 31) must
     * not get its spelling onto the wire: diagbarf ships the canonical encoding
     * of the DECODED bytes it policy-checked, so no decoder differential between
     * diagbarf and the modem can smuggle a different command through. */
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t pkt[] = { 0x4B, 0x13, 0x11, 0x00 };
    uint8_t canon[64]; size_t cn = enc(pkt, sizeof pkt, canon, sizeof canon);
    assert(canon[2] == 0x11);                         /* canonical: 0x11 literal */
    uint8_t odd[64]; size_t on = 0;
    odd[on++] = canon[0]; odd[on++] = canon[1];
    odd[on++] = 0x7D; odd[on++] = 0x11 ^ 0x20;        /* needless escape */
    memcpy(odd + on, canon + 3, cn - 3); on += cn - 3;
    assert(cmd_rx_feed(&rx, sv[0], odd, on, &st) == 0);
    uint8_t got[64];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == cn && memcmp(got, canon, cn) == 0);
    assert(st.forwarded == 1);
    close(sv[0]); close(sv[1]);
    printf("ok rx_reencodes_canonically\n");
}

static void test_rx_rejects_oversize_and_recovers(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    /* (a) a whole, CRC-valid frame whose payload exceeds CMD_MAX_REQ */
    static uint8_t big[CMD_MAX_REQ + 1];
    memset(big, 0x41, sizeof big);
    big[0] = 0x4B; big[1] = 0x13; big[2] = 0x05; big[3] = 0x00;
    static uint8_t bigenc[2 * (CMD_MAX_REQ + 4) + 8];
    /* hdlc_encap caps at 2046 payload bytes, so build this one by hand */
    uint16_t c = crc16(big, sizeof big);
    size_t o = 0;
    for (size_t i = 0; i < sizeof big + 2; i++) {
        uint8_t b = i < sizeof big ? big[i]
                  : (uint8_t)(i == sizeof big ? (c & 0xFF) : (c >> 8));
        if (b == 0x7D || b == 0x7E) { bigenc[o++] = 0x7D; bigenc[o++] = b ^ 0x20; }
        else bigenc[o++] = b;
    }
    bigenc[o++] = 0x7E;
    assert(cmd_rx_feed(&rx, sv[0], bigenc, o, &st) == 0);
    assert(st.oversize == 1 && st.forwarded == 0);
    /* (b) a runaway with NO delimiter overflows the buffer: discard to next 0x7E */
    static uint8_t junk[CMD_RX_CAP + 100];
    memset(junk, 0x42, sizeof junk);
    assert(cmd_rx_feed(&rx, sv[0], junk, sizeof junk, &st) == 0);
    const uint8_t flag = 0x7E;
    assert(cmd_rx_feed(&rx, sv[0], &flag, 1, &st) == 0);   /* ends the runaway */
    assert(st.oversize == 2);
    /* (c) the stream is usable again */
    uint8_t f[64]; size_t n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);
    assert(cmd_rx_feed(&rx, sv[0], f, n, &st) == 0);
    uint8_t got[128];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == n && memcmp(got, f, n) == 0);
    assert(st.forwarded == 1);
    close(sv[0]); close(sv[1]);
    printf("ok rx_rejects_oversize_and_recovers\n");
}

static void test_rx_reports_src_write_failure(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    close(sv[1]);                                     /* modem side gone */
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    uint8_t f[64]; size_t n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);
    signal(SIGPIPE, SIG_IGN);
    assert(cmd_rx_feed(&rx, sv[0], f, n, &st) == -1);  /* caller re-spawns src */
    close(sv[0]);
    printf("ok rx_reports_src_write_failure\n");
}

/* ---- no interleaving with diagbarf's own send_recv() --------------------- */

static void test_no_interleave_with_in_flight_send_recv(void)
{
    /* Half a client frame arrives; then diagbarf runs its own send_recv()
     * exchange on the SAME src; then the rest of the client frame arrives. The
     * wire must carry diagbarf's command whole, then the client's frame whole —
     * never client bytes spliced into the middle of diagbarf's frame. */
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_rx rx; cmd_rx_reset(&rx);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    uint8_t cf[64]; size_t cn = enc(EFS_HELLO, sizeof EFS_HELLO, cf, sizeof cf);
    assert(cmd_rx_feed(&rx, sv[0], cf, cn / 2, &st) == 0);

    /* the modem's reply to diagbarf's 0x73 is already queued, so send_recv()
     * writes its command, then reads the reply without blocking */
    const uint8_t reply[] = { 0x73, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
    uint8_t renc[64]; size_t rn = enc(reply, sizeof reply, renc, sizeof renc);
    assert(write(sv[1], renc, rn) == (ssize_t)rn);
    static struct rxbuf hrx; hrx.len = 0;
    const uint8_t rr[7] = { 0, 0, 0, 1, 0, 0, 0 };
    uint8_t resp[64];
    assert(send_recv(sv[0], &hrx, DIAG_LOG_CONFIG_F, rr, sizeof rr, 1000,
                     resp, sizeof resp) >= 0);

    assert(cmd_rx_feed(&rx, sv[0], cf + cn / 2, cn - cn / 2, &st) == 0);

    uint8_t own_pkt[8] = { DIAG_LOG_CONFIG_F };
    memcpy(own_pkt + 1, rr, sizeof rr);
    uint8_t own[64]; size_t on = enc(own_pkt, sizeof own_pkt, own, sizeof own);
    uint8_t got[256];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == on + cn);
    assert(memcmp(got, own, on) == 0);               /* diagbarf's frame, whole */
    assert(memcmp(got + on, cf, cn) == 0);           /* then the client's, whole */
    close(sv[0]); close(sv[1]);
    printf("ok no_interleave_with_in_flight_send_recv\n");
}

/* ---- response routing to the command client ---------------------------- */

static void test_router_routes_only_responses(void)
{
    crc16_init();
    int sv[2]; pair(sv);                 /* sv[0] = cmd client (diagbarf side) */
    static struct cmd_router rt; cmd_router_reset(&rt);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t logf[] = { 0x10, 0x00, 0x12, 0x00, 0x12, 0x00, 0xD9, 0xB2 };
    const uint8_t f3[]   = { 0x79, 0x00, 0x01, 0x02 };
    const uint8_t efs[]  = { 0x4B, 0x13, 0x00, 0x00, 1, 0, 0, 0 };
    const uint8_t qsr4[] = { 0x99, 0x01, 0x02 };
    const uint8_t nv[]   = { 0x26, 0x0A, 0x00, 0x11 };
    const uint8_t bad[]  = { 0x13, 0x4B, 0x0B, 0x00, 0x00 };
    const uint8_t evt[]  = { 0x60, 0x05, 0x00 };
    uint8_t stream[512], want[512];
    size_t s = 0, w = 0, k;
    /* a leading partial frame: the router starts resynced and must drop it */
    const uint8_t tail[] = { 0x4B, 0x13, 0x00, 0x7E };
    memcpy(stream, tail, sizeof tail); s += sizeof tail;
    s += enc(logf, sizeof logf, stream + s, sizeof stream - s);
    s += enc(f3,   sizeof f3,   stream + s, sizeof stream - s);
    k = enc(efs,   sizeof efs,  stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    s += enc(qsr4, sizeof qsr4, stream + s, sizeof stream - s);
    k = enc(nv,    sizeof nv,   stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    k = enc(bad,   sizeof bad,  stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    s += enc(evt,  sizeof evt,  stream + s, sizeof stream - s);

    assert(cmd_router_feed(&rt, stream, s, sv[0], &st) == 0);
    uint8_t got[512];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == w && memcmp(got, want, w) == 0);
    assert(st.routed == 3);
    close(sv[0]); close(sv[1]);
    printf("ok router_routes_only_responses\n");
}

/* Replies to the read-only mask queries reach the command client.
 * A 0x7D reply starts with the HDLC escape byte, so its opcode arrives on the
 * wire as the pair 7D 5D: the router must unescape before it classifies. The
 * event REPORT (0x60) and the log stream stay off the command socket. */
static void test_router_routes_readonly_mask_query_replies(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_router rt; cmd_router_attach(&rt, 1);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t logcfg[] = { 0x73, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0x0F };
    const uint8_t msgcfg[] = { 0x7D, 0x01, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00 };
    const uint8_t evget[]  = { 0x81, 0x00, 0x00, 0x00, 0x10, 0x00, 0xFF, 0xFF };
    const uint8_t feat[]   = { 0x51, 0x02, 0x00, 0x0F, 0x7E };   /* 0x7E in body */
    const uint8_t logf[]   = { 0x10, 0x00, 0x12, 0x00, 0x12, 0x00, 0xD9, 0xB2 };
    const uint8_t evt[]    = { 0x60, 0x05, 0x00 };
    const uint8_t evset[]  = { 0x82, 0x00, 0x00, 0x00 };
    /* replies to mask SETs: only diagbarf itself can have sent those requests,
     * so a late one must never be handed to a client as its answer */
    const uint8_t setmask[] = { 0x73, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0 };
    const uint8_t logoff[]  = { 0x73, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const uint8_t setrt[]   = { 0x7D, 0x04, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00 };
    const uint8_t setall[]  = { 0x7D, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00 };
    const uint8_t runt73[]  = { 0x73, 0, 0, 0, 1, 0 };   /* no whole operation */
    const uint8_t runt7d[]  = { 0x7D };
    uint8_t stream[512], want[512];
    size_t s = 0, w = 0, k;
    s += enc(logf, sizeof logf, stream + s, sizeof stream - s);
    s += enc(setmask, sizeof setmask, stream + s, sizeof stream - s);
    s += enc(setall, sizeof setall, stream + s, sizeof stream - s);
    s += enc(runt73, sizeof runt73, stream + s, sizeof stream - s);
    k = enc(logcfg, sizeof logcfg, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    k = enc(msgcfg, sizeof msgcfg, stream + s, sizeof stream - s);
    assert(stream[s] == 0x7D && stream[s + 1] == 0x5D);      /* escaped opcode */
    memcpy(want + w, stream + s, k); w += k; s += k;
    s += enc(evt, sizeof evt, stream + s, sizeof stream - s);
    k = enc(evget, sizeof evget, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    s += enc(evset, sizeof evset, stream + s, sizeof stream - s);
    s += enc(logoff, sizeof logoff, stream + s, sizeof stream - s);
    s += enc(setrt, sizeof setrt, stream + s, sizeof stream - s);
    s += enc(runt7d, sizeof runt7d, stream + s, sizeof stream - s);
    k = enc(feat, sizeof feat, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;

    /* one byte at a time: the escaped opcode is split across two feeds */
    for (size_t i = 0; i < s; i++)
        assert(cmd_router_feed(&rt, stream + i, 1, sv[0], &st) == 0);
    uint8_t got[512];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == w && memcmp(got, want, w) == 0);
    assert(st.routed == 4);
    close(sv[0]); close(sv[1]);
    printf("ok router_routes_readonly_mask_query_replies\n");
}

/* An operator who wants the old closed behaviour gets it with --cmd-block:
 * the request is refused and its reply is not routed either. */
/* The body filter alone, on raw frames: every 0x73 operation but 1 and every
 * 0x7D sub-command but 1..3 is kept off the command socket, a runt is, and a
 * frame of any other opcode is left to the opcode filter. */
static void test_reply_body_filter_is_exact(void)
{
    crc16_init();
    uint8_t f[64]; size_t n;
    for (unsigned op = 0; op < 8; op++) {
        const uint8_t r[] = { 0x73, 0, 0, 0, (uint8_t)op, 0, 0, 0, 0, 0, 0, 0 };
        n = enc(r, sizeof r, f, sizeof f);
        assert(cmd_reply_body_routable(f, n) == (op == 1));
    }
    const uint8_t hi[] = { 0x73, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0 };
    n = enc(hi, sizeof hi, f, sizeof f);
    assert(cmd_reply_body_routable(f, n) == 0);
    for (unsigned sub = 0; sub < 256; sub++) {
        const uint8_t r[] = { 0x7D, (uint8_t)sub, 0, 0, 0x78, 0, 0, 0 };
        n = enc(r, sizeof r, f, sizeof f);
        assert(cmd_reply_body_routable(f, n) == (sub >= 1 && sub <= 3));
    }
    /* 8 payload bytes are needed; with 6 the CRC must not be read as the op */
    const uint8_t r6[] = { 0x73, 0, 0, 0, 1, 0 };
    n = enc(r6, sizeof r6, f, sizeof f);
    assert(cmd_reply_body_routable(f, n) == 0);
    const uint8_t r8[] = { 0x73, 0, 0, 0, 1, 0, 0, 0 };
    n = enc(r8, sizeof r8, f, sizeof f);
    assert(cmd_reply_body_routable(f, n) == 1);
    const uint8_t r1[] = { 0x7D };
    n = enc(r1, sizeof r1, f, sizeof f);
    assert(cmd_reply_body_routable(f, n) == 0);
    const uint8_t r2[] = { 0x7D, 0x02 };
    n = enc(r2, sizeof r2, f, sizeof f);
    assert(cmd_reply_body_routable(f, n) == 1);
    const uint8_t nv[] = { 0x26, 0x0A, 0x00 };
    n = enc(nv, sizeof nv, f, sizeof f);
    assert(cmd_reply_body_routable(f, n) == 1);
    /* The two bytes before the 0x7E are the CRC, never payload. Hand-built
     * frames whose CRC position holds exactly what would pass as the field:
     * six payload bytes + "CRC" 00 00 is not a whole operation 1, and a bare
     * 0x7D + "CRC" 02 00 is not sub-command 2. */
    const uint8_t crc_as_op[]  = { 0x73, 0, 0, 0, 1, 0, 0x00, 0x00, 0x7E };
    const uint8_t crc_as_sub[] = { 0x7D, 0x5D, 0x02, 0x00, 0x7E };
    assert(cmd_reply_body_routable(crc_as_op, sizeof crc_as_op) == 0);
    assert(cmd_reply_body_routable(crc_as_sub, sizeof crc_as_sub) == 0);
    const uint8_t dangling[] = { 0x7D, 0x7E };
    assert(cmd_reply_body_routable(dangling, sizeof dangling) == 0);
    assert(cmd_reply_body_routable(dangling, 0) == 0);
    printf("ok reply_body_filter_is_exact\n");
}

static void test_cmd_block_closes_the_readonly_mask_queries(void)
{
    reset_cmd_rules();
    const uint8_t log_ranges[] = { 0x73, 0, 0, 0, 1, 0, 0, 0 };
    const uint8_t ssid_ranges[] = { 0x7D, 0x01 };
    assert(cmd_request_allowed(log_ranges, sizeof log_ranges) == 1);
    assert(cmd_response_routable(0x73) == 1 && cmd_response_routable(0x7D) == 1);
    assert(cmd_response_routable(0x81) == 1 && cmd_response_routable(0x51) == 1);
    assert(cmd_response_routable(0x60) == 0 && cmd_response_routable(0x82) == 0);
    assert(cmd_rules_parse("0x73,0x7d,0x81,0x51", g_cmd_block, &g_n_cmd_block) == 0);
    assert(cmd_request_allowed(log_ranges, sizeof log_ranges) == 0);
    assert(cmd_request_allowed(ssid_ranges, sizeof ssid_ranges) == 0);
    assert(cmd_response_routable(0x73) == 0 && cmd_response_routable(0x7D) == 0);
    assert(cmd_response_routable(0x81) == 0 && cmd_response_routable(0x51) == 0);
    reset_cmd_rules();
    printf("ok cmd_block_closes_the_readonly_mask_queries\n");
}

/* --cmd-allow cannot be the way to reach the log-range query: its rule shape
 * tests byte 1 and the u16 at bytes 2..3, and the 0x73 operation is the u32 at
 * bytes 4..7. Pinned so nobody documents `--cmd-allow 0x73` as a read-only
 * recipe: it opens SET_MASK. */
static void test_cmd_allow_0x73_would_open_mask_writes(void)
{
    reset_cmd_rules();
    const uint8_t setmask[] = { 0x73, 0, 0, 0, 3, 0, 0, 0, 0x0B, 0, 0, 0 };
    assert(cmd_request_allowed(setmask, sizeof setmask) == 0);
    assert(cmd_rules_parse("0x73", g_cmd_allow_extra, &g_n_cmd_allow_extra) == 0);
    assert(cmd_request_allowed(setmask, sizeof setmask) == 1);
    reset_cmd_rules();
    assert(cmd_request_allowed(setmask, sizeof setmask) == 0);
    printf("ok cmd_allow_0x73_would_open_mask_writes\n");
}

/* The audit line names the sub-operation, so a refused mask write and an
 * allowed range query are told apart in syslog. */
static void test_describe_names_the_mask_suboperation(void)
{
    char d[96];
    const uint8_t log_ranges[] = { 0x73, 0, 0, 0, 1, 0, 0, 0 };
    const uint8_t setmask[] = { 0x73, 0, 0, 0, 3, 0, 0, 0, 0x0B, 0, 0, 0 };
    const uint8_t shortlog[] = { 0x73, 0, 0 };
    const uint8_t setall[] = { 0x7D, 5, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF };
    cmd_describe(log_ranges, sizeof log_ranges, d, sizeof d);
    assert(strcmp(d, "op=0x73 log_op=1 len=8") == 0);
    cmd_describe(setmask, sizeof setmask, d, sizeof d);
    assert(strcmp(d, "op=0x73 log_op=3 len=12") == 0);
    cmd_describe(shortlog, sizeof shortlog, d, sizeof d);
    assert(strcmp(d, "op=0x73 len=3") == 0);
    cmd_describe(setall, sizeof setall, d, sizeof d);
    assert(strcmp(d, "op=0x7D sub=5 len=8") == 0);
    printf("ok describe_names_the_mask_suboperation\n");
}

static void test_router_routes_ts_and_diag_serv_replies(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_router rt; cmd_router_reset(&rt);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t logf[] = { 0x10, 0x00, 0x12, 0x00, 0x12, 0x00, 0xD9, 0xB2 };
    const uint8_t ts[]   = { 0x1D, 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t serv[] = { 0x80, 0x12, 0x16, 0x08, 0x01, 0x00, 0x00, 0x00, 0xAA };
    uint8_t stream[256], want[256];
    size_t s = 0, w = 0, k;
    s += enc(logf, sizeof logf, stream + s, sizeof stream - s);
    k = enc(ts, sizeof ts, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    s += enc(logf, sizeof logf, stream + s, sizeof stream - s);
    k = enc(serv, sizeof serv, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    assert(cmd_router_feed(&rt, stream, s, sv[0], &st) == 0);
    uint8_t got[256];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == w && memcmp(got, want, w) == 0);
    assert(st.routed == 2);
    close(sv[0]); close(sv[1]);
    printf("ok router_routes_ts_and_diag_serv_replies\n");
}

static void test_router_reassembles_at_every_split(void)
{
    crc16_init();
    const uint8_t logf[] = { 0x10, 0x7E, 0x7D, 0x01 };   /* escapes inside */
    const uint8_t efs[]  = { 0x4B, 0x13, 0x7E, 0x00, 0x7D, 0 };
    const uint8_t cfg[]  = { 0x7D, 0x05, 0x00 };         /* escaped opcode: not routable */
    uint8_t stream[256], want[128];
    size_t s = 0, w;
    s += enc(logf, sizeof logf, stream + s, sizeof stream - s);
    s += enc(cfg,  sizeof cfg,  stream + s, sizeof stream - s);
    w = enc(efs,   sizeof efs,  want, sizeof want);
    memcpy(stream + s, want, w); s += w;
    for (size_t cut = 1; cut < s; cut++) {
        int sv[2]; pair(sv);
        static struct cmd_router rt; cmd_router_reset(&rt);
        rt.state = CMD_RT_START;          /* stream begins on a frame boundary */
        struct cmd_stats st; memset(&st, 0, sizeof st);
        assert(cmd_router_feed(&rt, stream, cut, sv[0], &st) == 0);
        assert(cmd_router_feed(&rt, stream + cut, s - cut, sv[0], &st) == 0);
        uint8_t got[256];
        size_t g = drain(sv[1], got, sizeof got);
        assert(g == w && memcmp(got, want, w) == 0);
        close(sv[0]); close(sv[1]);
    }
    printf("ok router_reassembles_at_every_split\n");
}

static void test_router_drops_whole_frame_when_client_not_draining(void)
{
    /* A client that is not reading must never stall the firehose pump, and must
     * never receive a torn frame: a full socket buffer drops the WHOLE response. */
    crc16_init();
    int sv[2]; pair(sv);
    set_nonblock(sv[0]);
    static uint8_t fill[4096];
    memset(fill, 0x7E, sizeof fill);                  /* pure flags: harmless */
    while (write(sv[0], fill, sizeof fill) > 0) ;
    while (write(sv[0], fill, 1) > 0) ;                /* top up: truly full */
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    static struct cmd_router rt; cmd_router_reset(&rt);
    rt.state = CMD_RT_START;
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t efs[] = { 0x4B, 0x13, 0x00, 0x00, 1, 0, 0, 0 };
    uint8_t f[64]; size_t n = enc(efs, sizeof efs, f, sizeof f);
    assert(cmd_router_feed(&rt, f, n, sv[0], &st) == 0);   /* not fatal */
    assert(st.dropped == 1 && st.routed == 0);
    /* drain the filler; the next response arrives whole */
    static uint8_t sink[1 << 20];
    while (drain(sv[1], sink, sizeof sink) > 0) ;
    assert(cmd_router_feed(&rt, f, n, sv[0], &st) == 0);
    uint8_t got[64];
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == n && memcmp(got, f, n) == 0);
    assert(st.routed == 1);
    close(sv[0]); close(sv[1]);
    printf("ok router_drops_whole_frame_when_client_not_draining\n");
}

/* ---- usbfs wire gate interplay ------------------------------------------ */

static void test_usbfs_gate_unchanged_without_passthrough(void)
{
    crc16_init();
    g_cmd_passthrough = 0;
    uint8_t f[64]; size_t n;
    n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 0);   /* EFS2 refused by default */
    const uint8_t nvw[] = { 0x27, 0x0A, 0x00 };
    n = enc(nvw, sizeof nvw, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 0);
    const uint8_t mask[] = { 0x73, 0, 0, 0, 1 };
    n = enc(mask, sizeof mask, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 1);   /* own arming still ok */
    printf("ok usbfs_gate_unchanged_without_passthrough\n");
}

static void test_usbfs_gate_widened_only_to_allow_list(void)
{
    crc16_init();
    g_cmd_passthrough = 1;
    uint8_t f[64]; size_t n;
    n = enc(EFS_HELLO, sizeof EFS_HELLO, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 1);
    const uint8_t nvw[] = { 0x27, 0x0A, 0x00 };
    n = enc(nvw, sizeof nvw, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 1);
    const uint8_t ctrl[] = { 0x29, 0x02, 0x00 };
    n = enc(ctrl, sizeof ctrl, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 0);   /* reset: still never */
    const uint8_t ftm[] = { 0x4B, 0x0B, 0x00, 0x00 };
    n = enc(ftm, sizeof ftm, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 0);   /* FTM: still never */
    const uint8_t mask[] = { 0x73, 0, 0, 0, 1 };
    n = enc(mask, sizeof mask, f, sizeof f);
    assert(usbfs_out_frame_allowed(f, n - 1) == 1);
    g_cmd_passthrough = 0;
    printf("ok usbfs_gate_widened_only_to_allow_list\n");
}

/* ---- CLI seams ----------------------------------------------------------- */

static void test_cmd_listen_bare_port_is_loopback(void)
{
    struct sockaddr_storage ss; socklen_t sl;
    assert(parse_cmd_listen("43555", &ss, &sl) == 0);
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)&ss;
    assert(v4->sin_family == AF_INET);
    assert(ntohs(v4->sin_port) == 43555);
    assert(ntohl(v4->sin_addr.s_addr) == INADDR_LOOPBACK);
    assert(parse_cmd_listen("0.0.0.0:7", &ss, &sl) == 0);   /* explicit ADDR wins */
    assert(v4->sin_addr.s_addr == htonl(INADDR_ANY));
    assert(parse_cmd_listen("[::1]:7", &ss, &sl) == 0);
    assert(ss.ss_family == AF_INET6);
    assert(parse_cmd_listen("nope", &ss, &sl) < 0);
    printf("ok cmd_listen_bare_port_is_loopback\n");
}

static void test_stdin_source_cannot_take_commands(void)
{
    assert(source_accepts_commands("stdin") == 0);
    assert(source_accepts_commands("usbfs") == 1);
    assert(source_accepts_commands("socket-log") == 1);
    assert(source_accepts_commands("diag-dev") == 1);
    assert(source_accepts_commands("hdlc-chardev") == 1);
    printf("ok stdin_source_cannot_take_commands\n");
}

static void test_describe_names_the_audited_fields(void)
{
    char d[96];
    const uint8_t efs[] = { 0x4B, 0x13, 0x05, 0x00, 9 };
    cmd_describe(efs, sizeof efs, d, sizeof d);
    assert(strstr(d, "op=0x4B") && strstr(d, "subsys=0x13") && strstr(d, "cmd=0x0005"));
    const uint8_t nvw[] = { 0x27, 0x26, 0x02, 0 };
    cmd_describe(nvw, sizeof nvw, d, sizeof d);
    assert(strstr(d, "op=0x27") && strstr(d, "nv_item=550"));
    printf("ok describe_names_the_audited_fields\n");
}

/* ---- configurable allow/block rules (--cmd-allow/--cmd-block) -- */

static void reset_cmd_rules(void)
{
    g_n_cmd_allow_extra = 0;
    g_n_cmd_block = 0;
}

static void test_rules_parse_all_three_shapes(void)
{
    struct cmd_rule r[8];
    int n = 0;
    /* OP, OP/SUB, OP/SUB/CMD — hex and decimal, '/' and ':' separators */
    assert(cmd_rules_parse("0x9f,0x4b/0x12/0x218,1,0x80:0x12:0x16", r, &n) == 0);
    assert(n == 4);
    assert(r[0].op == 0x9f && !r[0].has_sub && !r[0].has_cmd);
    assert(r[1].op == 0x4b && r[1].has_sub && r[1].sub == 0x12 && r[1].has_cmd && r[1].cmd == 0x0218);
    assert(r[2].op == 1 && !r[2].has_sub);
    assert(r[3].op == 0x80 && r[3].has_sub && r[3].sub == 0x12 && r[3].has_cmd && r[3].cmd == 0x16);
    printf("ok rules_parse_all_three_shapes\n");
}

static void test_rules_parse_rejects_garbage(void)
{
    struct cmd_rule r[8];
    int n = 0;
    assert(cmd_rules_parse("", r, &n) < 0);
    assert(cmd_rules_parse("0x1ff", r, &n) < 0);          /* opcode > 0xFF */
    assert(cmd_rules_parse("0x4b/0x12/0x1ffff", r, &n) < 0); /* cmd > 0xFFFF */
    assert(cmd_rules_parse("nope", r, &n) < 0);
    assert(cmd_rules_parse("0x9f/", r, &n) < 0);          /* trailing sep, empty sub */
    printf("ok rules_parse_rejects_garbage\n");
}

static void test_cmd_allow_widens_the_policy(void)
{
    reset_cmd_rules();
    /* qlc's handshake opcodes the default refuses */
    const uint8_t op9f[]  = { 0x9f, 0x06, 0x9c };
    const uint8_t op01[]  = { 0x01, 0xf1, 0xe1 };
    const uint8_t serv1[] = { 0x4b, 0x12, 0x18, 0x02, 0x01 };    /* 0x4b/0x12/0x0218 */
    const uint8_t serv2[] = { 0x4b, 0x12, 0x33, 0x08, 0x01 };    /* 0x4b/0x12/0x0833 */
    /* refused before the widening */
    assert(cmd_request_allowed(op9f, sizeof op9f) == 0);
    assert(cmd_request_allowed(serv1, sizeof serv1) == 0);
    assert(cmd_rules_parse("0x9f,0x01,0x4b/0x12/0x218,0x4b/0x12/0x833",
                           g_cmd_allow_extra, &g_n_cmd_allow_extra) == 0);
    /* admitted after it */
    assert(cmd_request_allowed(op9f, sizeof op9f) == 1);
    assert(cmd_request_allowed(op01, sizeof op01) == 1);
    assert(cmd_request_allowed(serv1, sizeof serv1) == 1);
    assert(cmd_request_allowed(serv2, sizeof serv2) == 1);
    /* a DIFFERENT 0x4b/0x12 cmd stays refused — the rule is cmd-scoped */
    const uint8_t serv3[] = { 0x4b, 0x12, 0x99, 0x00, 0x01 };
    assert(cmd_request_allowed(serv3, sizeof serv3) == 0);
    /* and the replies to the widened opcodes now route back */
    assert(cmd_response_routable(0x9f) == 1);
    assert(cmd_response_routable(0x01) == 1);
    reset_cmd_rules();
    printf("ok cmd_allow_widens_the_policy\n");
}

static void test_cmd_block_wins_over_default_and_extra(void)
{
    reset_cmd_rules();
    const uint8_t verno[] = { 0x00, 0, 0, 0 };
    assert(cmd_request_allowed(verno, sizeof verno) == 1);       /* default-allowed */
    assert(cmd_rules_parse("0x00", g_cmd_block, &g_n_cmd_block) == 0);
    assert(cmd_request_allowed(verno, sizeof verno) == 0);       /* now blocked */
    assert(cmd_response_routable(0x00) == 0);                    /* reply also dropped */
    /* block beats an explicit allow of the same opcode */
    assert(cmd_rules_parse("0x00", g_cmd_allow_extra, &g_n_cmd_allow_extra) == 0);
    assert(cmd_request_allowed(verno, sizeof verno) == 0);
    reset_cmd_rules();
    printf("ok cmd_block_wins_over_default_and_extra\n");
}

static void test_empty_rules_are_identical_to_default(void)
{
    reset_cmd_rules();
    /* the shipped policy must be byte-for-byte unchanged with no flags */
    const uint8_t ctrl[] = { 0x29, 0x02, 0x00 };
    const uint8_t ftm[]  = { 0x4B, 0x0B, 0x00, 0x00 };
    const uint8_t verno[] = { 0x00 };
    assert(cmd_request_allowed(ctrl, sizeof ctrl) == 0);
    assert(cmd_request_allowed(ftm, sizeof ftm) == 0);
    assert(cmd_request_allowed(verno, sizeof verno) == 1);
    assert(cmd_request_allowed(verno, sizeof verno) == cmd_request_allowed_default(verno, sizeof verno));
    printf("ok empty_rules_are_identical_to_default\n");
}

/* ---- frame phase at attach: the first reply after connect -------- */

/* The stream phase is decided by the last byte read: 0x7E never occurs inside
 * an HDLC frame (it is escaped to 7D 5E), so a stream that last delivered a
 * 0x7E is between frames. An empty read changes nothing. */
static void test_stream_phase_follows_the_last_byte(void)
{
    const uint8_t whole[] = { 0x1D, 0x01, 0x02, 0x7E };
    const uint8_t part[]  = { 0x7E, 0x1D, 0x01 };
    const uint8_t esc[]   = { 0x1D, 0x7D, 0x5E };       /* an ESCAPED 0x7E */
    assert(stream_at_boundary(0, whole, sizeof whole) == 1);
    assert(stream_at_boundary(1, part, sizeof part) == 0);
    assert(stream_at_boundary(1, esc, sizeof esc) == 0);
    assert(stream_at_boundary(1, whole, 0) == 1);        /* empty: unchanged */
    assert(stream_at_boundary(0, whole, 0) == 0);
    printf("ok stream_phase_follows_the_last_byte\n");
}

/* recv_frame() is the reader during the arming handshake; the pump inherits the
 * phase it leaves behind. */
static void test_recv_frame_records_the_stream_phase(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct rxbuf rx; rx.len = 0; rx.at_boundary = 0;
    const uint8_t ts[] = { 0x1D, 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t f[64], out[64];
    size_t n = enc(ts, sizeof ts, f, sizeof f);

    assert(recv_frame(sv[0], &rx, 30, out, sizeof out) == 0);   /* nothing read */
    assert(rx.at_boundary == 0);                                /* still unknown */

    assert(write(sv[1], f, n) == (ssize_t)n);
    assert(recv_frame(sv[0], &rx, 500, out, sizeof out) == (int)sizeof ts);
    assert(rx.len == 0 && rx.at_boundary == 1);                 /* whole frames only */

    const uint8_t head[] = { 0x10, 0x00, 0x12 };                /* next frame begins */
    assert(write(sv[1], f, n) == (ssize_t)n);
    assert(write(sv[1], head, sizeof head) == (ssize_t)sizeof head);
    usleep(20000);                                              /* one read gets both */
    assert(recv_frame(sv[0], &rx, 500, out, sizeof out) == (int)sizeof ts);
    assert(rx.len == sizeof head && rx.at_boundary == 0);       /* mid-frame */
    close(sv[0]); close(sv[1]);
    printf("ok recv_frame_records_the_stream_phase\n");
}

/* A command client that connects while the stream is BETWEEN frames must get
 * the very next reply frame: it is the answer to its first request. */
static void test_router_attached_at_boundary_routes_the_first_frame(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_router rt; cmd_router_attach(&rt, 1);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t ts[] = { 0x1D, 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t f[64], got[64];
    size_t n = enc(ts, sizeof ts, f, sizeof f);
    assert(cmd_router_feed(&rt, f, n, sv[0], &st) == 0);
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == n && memcmp(got, f, n) == 0);
    assert(st.routed == 1);
    close(sv[0]); close(sv[1]);
    printf("ok router_attached_at_boundary_routes_the_first_frame\n");
}

/* A client that connects MID-frame must never see that frame's tail, even when
 * the tail happens to begin with a reply-class byte. The frame after it routes. */
static void test_router_attached_mid_frame_drops_only_the_partial(void)
{
    crc16_init();
    int sv[2]; pair(sv);
    static struct cmd_router rt; cmd_router_attach(&rt, 0);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t tail[] = { 0x1D, 0x13, 0x00, 0x7E };   /* looks like a reply */
    const uint8_t ts[]   = { 0x1D, 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t stream[128], f[64], got[64];
    size_t n = enc(ts, sizeof ts, f, sizeof f), s = 0;
    memcpy(stream, tail, sizeof tail); s += sizeof tail;
    memcpy(stream + s, f, n); s += n;
    assert(cmd_router_feed(&rt, stream, s, sv[0], &st) == 0);
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == n && memcmp(got, f, n) == 0);
    assert(st.routed == 1);
    close(sv[0]); close(sv[1]);
    printf("ok router_attached_mid_frame_drops_only_the_partial\n");
}

/* cmd_router_reset() stays the unknown-phase attach: a brand-new source that
 * has delivered nothing may begin mid-frame. */
static void test_router_reset_is_the_unknown_phase_attach(void)
{
    static struct cmd_router a, b;
    memset(&a, 0xEE, sizeof a.state + sizeof a.len);
    memset(&b, 0xEE, sizeof b.state + sizeof b.len);
    cmd_router_reset(&a);
    cmd_router_attach(&b, 0);
    assert(a.state == CMD_RT_SKIP && a.len == 0);
    assert(b.state == a.state && b.len == a.len);
    cmd_router_attach(&b, 1);
    assert(b.state == CMD_RT_START && b.len == 0);
    printf("ok router_reset_is_the_unknown_phase_attach\n");
}

/* A protected NV item answers DIAG_BAD_SPC_MODE_F (0x42) or
 * DIAG_BAD_SEC_MODE_F (0x47), not the request opcode. Dropping them turns
 * "refused: locked" into a timeout the client cannot tell from a dead link. */
static void test_router_routes_spc_and_security_rejects(void)
{
    crc16_init();
    reset_cmd_rules();
    assert(cmd_response_routable(0x42) == 1);
    assert(cmd_response_routable(0x47) == 1);
    assert(cmd_response_routable(0x43) == 0);            /* neighbours stay out */
    assert(cmd_response_routable(0x46) == 0);

    int sv[2]; pair(sv);
    static struct cmd_router rt; cmd_router_attach(&rt, 1);
    struct cmd_stats st; memset(&st, 0, sizeof st);
    const uint8_t spc[] = { 0x42, 0x26, 0x55, 0x00 };    /* reject echoing NV_READ 85 */
    const uint8_t sec[] = { 0x47, 0x26, 0x56, 0x00 };
    const uint8_t logf[] = { 0x10, 0x00, 0x12, 0x00, 0x12, 0x00, 0xD9, 0xB2 };
    uint8_t stream[256], want[256], got[256];
    size_t s = 0, w = 0, k;
    k = enc(spc, sizeof spc, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    s += enc(logf, sizeof logf, stream + s, sizeof stream - s);
    k = enc(sec, sizeof sec, stream + s, sizeof stream - s);
    memcpy(want + w, stream + s, k); w += k; s += k;
    assert(cmd_router_feed(&rt, stream, s, sv[0], &st) == 0);
    size_t g = drain(sv[1], got, sizeof got);
    assert(g == w && memcmp(got, want, w) == 0);
    assert(st.routed == 2);
    close(sv[0]); close(sv[1]);

    /* an opcode-level block still silences the reply, as for every other class */
    assert(cmd_rules_parse("0x42", g_cmd_block, &g_n_cmd_block) == 0);
    assert(cmd_response_routable(0x42) == 0);
    assert(cmd_response_routable(0x47) == 1);
    reset_cmd_rules();
    printf("ok router_routes_spc_and_security_rejects\n");
}

int main(void)
{
    test_policy_allows_efs2_std_and_alt();
    test_policy_allows_nv_and_readonly_identity();
    test_policy_refuses_mask_changing_opcodes();
    test_policy_refuses_control_ftm_and_other_subsystems();
    test_policy_allows_ts_and_diag_serv_reads();
    test_policy_scopes_diag_serv_to_the_file_reads();
    test_rx_forwards_frame_split_across_reads();
    test_rx_forwards_byte_at_a_time_and_skips_flags();
    test_rx_rejects_bad_crc();
    test_rx_refuses_policy_and_resyncs();
    test_rx_reencodes_canonically();
    test_rx_rejects_oversize_and_recovers();
    test_rx_reports_src_write_failure();
    test_no_interleave_with_in_flight_send_recv();
    test_router_routes_only_responses();
    test_router_reassembles_at_every_split();
    test_router_routes_ts_and_diag_serv_replies();
    test_router_drops_whole_frame_when_client_not_draining();
    test_usbfs_gate_unchanged_without_passthrough();
    test_usbfs_gate_widened_only_to_allow_list();
    test_cmd_listen_bare_port_is_loopback();
    test_stdin_source_cannot_take_commands();
    test_describe_names_the_audited_fields();
    test_rules_parse_all_three_shapes();
    test_rules_parse_rejects_garbage();
    test_cmd_allow_widens_the_policy();
    test_cmd_block_wins_over_default_and_extra();
    test_empty_rules_are_identical_to_default();
    test_stream_phase_follows_the_last_byte();
    test_recv_frame_records_the_stream_phase();
    test_router_attached_at_boundary_routes_the_first_frame();
    test_router_attached_mid_frame_drops_only_the_partial();
    test_router_reset_is_the_unknown_phase_attach();
    test_router_routes_spc_and_security_rejects();
    test_policy_allows_readonly_mask_queries();
    test_policy_refuses_every_mask_write_subcommand();
    test_usbfs_gate_passes_the_readonly_queries();
    test_router_routes_readonly_mask_query_replies();
    test_reply_body_filter_is_exact();
    test_cmd_block_closes_the_readonly_mask_queries();
    test_cmd_allow_0x73_would_open_mask_writes();
    test_describe_names_the_mask_suboperation();
    printf("all cmd-passthrough tests passed\n");
    return 0;
}
