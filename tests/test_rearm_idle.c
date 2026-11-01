/* SPDX-License-Identifier: Apache-2.0 */
/* Host unit tests for diagbarf's LOG-liveness re-arm helpers.
 * Build+run: make -C apps/diagbarf test-rearm
 *
 * Measured on an R500L5: the firehose went 100% apps-side F3 (ss_id 65)
 * with every MPSS plane dark; a re-arm restored it. The signal is an HDLC
 * frame with opcode 0x10 (LOG), or a 0x98 wrapper whose INNER opcode (byte 8)
 * is 0x10. 0x79 F3, bare OR 0x98-wrapped, must NOT count as alive: with the
 * LOG mask disabled live, wrapped F3 kept flowing (measured bytes below).
 * DIAGBARF_FRAMING_TEST guard: pure functions only. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define DIAGBARF_FRAMING_TEST 1
#include "../diagbarf.c"

/* Measured headers (R500L5, SDX55): wrapped LOG vs wrapped F3. */
static const uint8_t W_LOG[] = { 0x98, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                 0x10, 0x00, 0x38, 0x00, 0x7E };
static const uint8_t W_F3[]  = { 0x98, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                 0x79, 0x00, 0x00, 0x00, 0x7E };

static int feed(const uint8_t *p, size_t n) {
    struct loglive s; loglive_reset(&s);
    return chunk_has_log_start(&s, p, n);
}

static void test_f3_only_stream_is_not_alive(void) {
    /* Bare apps F3 with 0x10 / 0x98 bytes INSIDE frames: the measured dead state. */
    uint8_t s[] = { 0x79, 1, 2, 0x7E, 0x79, 3, 0x10, 0x7E, 0x79, 0x98, 0x7E };
    assert(feed(s, sizeof s) == 0);
    /* 0x98-wrapped F3: what kept flowing with LOG disabled. */
    assert(feed(W_F3, sizeof W_F3) == 0);
    printf("ok F3-only (bare and 0x98-wrapped) is NOT alive\n");
}

static void test_log_and_wrapped_log_are_alive(void) {
    uint8_t a[] = { 0x79, 1, 0x7E, 0x10, 5, 6, 0x7E };
    assert(feed(a, sizeof a) == 1);
    assert(feed(W_LOG, sizeof W_LOG) == 1);
    printf("ok LOG 0x10 and 0x98-wrapped LOG (inner 0x10 @ byte 8) are alive\n");
}

static void test_escaped_header_bytes_are_unescaped(void) {
    /* A wrapper whose header carries an escape pair (7D 5E = one byte 7E): the
     * inner opcode must still be read at LOGICAL offset 8, not raw offset 8. */
    uint8_t e[] = { 0x98, 0x7D, 0x5E, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                    0x10, 0x00, 0x7E };
    assert(feed(e, sizeof e) == 1);
    printf("ok an escape pair counts as one header byte\n");
}

static void test_state_carries_across_reads(void) {
    struct loglive s; loglive_reset(&s);
    /* Wrapped LOG split mid-header across two reads. */
    assert(chunk_has_log_start(&s, W_LOG, 5) == 0);
    assert(chunk_has_log_start(&s, W_LOG + 5, sizeof W_LOG - 5) == 1);
    /* Delimiter at the end of one read, LOG opcode at the start of the next. */
    uint8_t c1[] = { 0x79, 1, 2, 0x7E }, c2[] = { 0x10, 9, 0x7E };
    loglive_reset(&s);
    assert(chunk_has_log_start(&s, c1, sizeof c1) == 0);
    assert(chunk_has_log_start(&s, c2, sizeof c2) == 1);
    printf("ok header state carries across reads\n");
}

static void test_rearm_due_needs_idle_and_rate_limit(void) {
    long idle = 60000;
    assert(!rearm_due(100000, 100000, 0, idle));         /* LOG just seen */
    assert(rearm_due(160000, 100000, 0, idle));          /* idle 60 s, arm old */
    assert(!rearm_due(160000, 100000, 130000, idle));    /* re-armed 30 s ago */
    assert(rearm_due(190000, 100000, 130000, idle));     /* next window */
    assert(!rearm_due(999999, 0, 0, 0));                 /* disabled */
    printf("ok rearm_due: idle window + once-per-window rate limit\n");
}

int main(void) {
    test_f3_only_stream_is_not_alive();
    test_log_and_wrapped_log_are_alive();
    test_escaped_header_bytes_are_unescaped();
    test_state_carries_across_reads();
    test_rearm_due_needs_idle_and_rate_limit();
    printf("all rearm-idle tests passed\n");
    return 0;
}
