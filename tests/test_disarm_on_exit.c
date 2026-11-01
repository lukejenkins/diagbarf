/* SPDX-License-Identifier: Apache-2.0 */
/* Host unit tests for diagbarf's stop-time disarm.
 * Build+run: make -C apps/diagbarf test-disarm
 *
 * Measured on an M3100 (SDX65): stopping diagbarf left its global mask live and
 * if03 streamed ~2 MB/s to nobody. The daemon now clears what it armed before
 * it drops the source. These tests pin the four command frames against the
 * reference Python builders, check that they reach the wire over a real
 * socketpair, and check that the residue read counts what arrives after the
 * settle (an ACK is not a disarm). Needs -pthread (a peer thread feeds residue). */
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>

#define DIAGBARF_FRAMING_TEST 1
#include "../diagbarf.c"

/* diagmunge reference bytes (opcode first):
 *   log  : LOG_CONFIG_F DISABLE           73 000000 00000000
 *   f3   : EXT_MSG_CONFIG_F SET_ALL 0     7d 05 0000 00000000
 *   qsh  : build_qsh_trace_maskset_set(()).hex()
 *          == 4b44019003000000010000000100000000000000
 *   event: EVENT_REPORT_F off             60 00 */
static const uint8_t REF_LOG[] = { 0x73, 0, 0, 0, 0, 0, 0, 0 };
static const uint8_t REF_F3[]  = { 0x7D, 0x05, 0, 0, 0, 0, 0, 0 };
static const uint8_t REF_QSH[] = { 0x4b, 0x44, 0x01, 0x90, 0x03, 0, 0, 0, 0x01, 0, 0, 0,
                                   0x01, 0, 0, 0, 0, 0, 0, 0 };
static const uint8_t REF_EVT[] = { 0x60, 0x00 };

static void assert_cmd(const struct disarm_cmd *c, const uint8_t *ref, size_t n) {
    assert(c->opcode == ref[0]);
    assert(c->len == n - 1);
    assert(memcmp(c->payload, ref + 1, n - 1) == 0);
}

static void test_full_plan_matches_the_reference_bytes(void) {
    struct disarm_cmd p[DISARM_MAX_CMDS];
    assert(disarm_plan(1, 1, 1, p, DISARM_MAX_CMDS) == 4);
    assert_cmd(&p[0], REF_LOG, sizeof REF_LOG);
    assert_cmd(&p[1], REF_F3, sizeof REF_F3);
    assert_cmd(&p[2], REF_QSH, sizeof REF_QSH);
    assert_cmd(&p[3], REF_EVT, sizeof REF_EVT);
    printf("ok disarm plan: log/f3/qsh/events match the reference bytes\n");
}

static void test_only_what_was_armed_is_disarmed(void) {
    struct disarm_cmd p[DISARM_MAX_CMDS];
    assert(disarm_plan(0, 0, 0, p, DISARM_MAX_CMDS) == 1);
    assert_cmd(&p[0], REF_LOG, sizeof REF_LOG);
    assert(disarm_plan(0, 1, 0, p, DISARM_MAX_CMDS) == 2);
    assert_cmd(&p[1], REF_QSH, sizeof REF_QSH);
    assert(disarm_plan(1, 1, 1, p, DISARM_MAX_CMDS - 1) == -1);   /* short cap */
    printf("ok disarm plan: only armed planes, short cap refused\n");
}

/* Read everything the daemon wrote and return the decoded opcodes in order. */
static int wire_opcodes(int fd, uint8_t *ops, int cap) {
    static uint8_t raw[16384];
    size_t n = 0;
    ssize_t got;
    while ((got = recv(fd, raw + n, sizeof raw - n, MSG_DONTWAIT)) > 0)
        n += (size_t)got;
    int nops = 0;
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        if (raw[i] != 0x7E) continue;
        uint8_t pkt[256];
        int plen = hdlc_decap(raw + start, i - start, pkt, sizeof pkt);
        if (plen > 0 && nops < cap) ops[nops++] = pkt[0];
        start = i + 1;
    }
    return nops;
}

static void test_every_command_reaches_the_wire_and_is_resent_unanswered(void) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    long left = disarm_on_exit(sv[0], rx, 1, 1, 1, 20, 20, 40);
    assert(left == 0);                       /* a silent peer reads as quiet */
    uint8_t ops[16];
    int n = wire_opcodes(sv[1], ops, 16);
    const uint8_t want[] = { 0x73, 0x73, 0x7D, 0x7D, 0x4B, 0x4B, 0x60, 0x60 };
    assert(n == (int)sizeof want);
    assert(memcmp(ops, want, sizeof want) == 0);
    free(rx);
    close(sv[0]); close(sv[1]);
    printf("ok disarm: 4 commands on the wire, each re-sent once when unanswered\n");
}

/* Two bursts: the tail drain inside the settle (must NOT count, it is the
 * ring flushing after a good disarm) and residue inside the window (must). */
struct feeder { int fd; int drain_ms; size_t drain_n; int late_ms; size_t late_n; };
static void *feed_later(void *arg) {
    struct feeder *f = arg;
    uint8_t junk[512];
    memset(junk, 0x10, sizeof junk);
    usleep((useconds_t)f->drain_ms * 1000);
    assert(write(f->fd, junk, f->drain_n) == (ssize_t)f->drain_n);
    usleep((useconds_t)(f->late_ms - f->drain_ms) * 1000);
    assert(write(f->fd, junk, f->late_n) == (ssize_t)f->late_n);
    return NULL;
}

static void test_residue_after_the_settle_is_counted(void) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    /* Commands time out at 5 ms each (2 sends x 1 plane), settle 100 ms, window
     * 400 ms; the peer drains 200 B ~30 ms in (settle) and 300 B ~250 ms in
     * (window). Only the 300 count. */
    struct feeder f = { sv[1], 30, 200, 250, 300 };
    pthread_t t;
    pthread_create(&t, NULL, feed_later, &f);
    long left = disarm_on_exit(sv[0], rx, 0, 0, 0, 5, 100, 400);
    pthread_join(t, NULL);
    assert(left == 300);
    free(rx);
    close(sv[0]); close(sv[1]);
    printf("ok disarm: residue counted, settle drain not (%ld B)\n", left);
}

static void test_a_closed_source_reads_unknown(void) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    close(sv[1]);
    struct rxbuf *rx = calloc(1, sizeof *rx);
    signal(SIGPIPE, SIG_IGN);                 /* the sends hit a closed peer */
    assert(disarm_on_exit(sv[0], rx, 0, 0, 0, 5, 10, 20) == -1);
    free(rx);
    close(sv[0]);
    printf("ok disarm: a source that closes while measuring reads -1, never quiet\n");
}

int main(void) {
    test_full_plan_matches_the_reference_bytes();
    test_only_what_was_armed_is_disarmed();
    test_every_command_reaches_the_wire_and_is_resent_unanswered();
    test_residue_after_the_settle_is_counted();
    test_a_closed_source_reads_unknown();
    printf("all disarm-on-exit tests passed\n");
    return 0;
}
