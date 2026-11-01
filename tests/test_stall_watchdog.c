/* SPDX-License-Identifier: Apache-2.0 */
/* Host unit tests for the pump-stall fixes.
 * Build+run: make -C apps/diagbarf test-stall
 *
 * Measured on a CFW-3212: diagbarf stayed `active` while delivering
 * nothing, with ~1 MB queued on its own loopback input (:12398). The pump is
 * one thread, so anything that parks one iteration silences every sink.
 *
 *  1. udp_send_chunk() must never block on a full send buffer. A blocking
 *     AF_UNIX datagram socketpair whose peer never reads is a deterministic
 *     full buffer; the call must return and count the drops. alarm(5) is left
 *     at its default action, so a regression kills this test instead of
 *     hanging it.
 *  2. stall_line(), the signal handler's stdio-free formatter, renders the
 *     deadline and the epoch.
 * DIAGBARF_FRAMING_TEST guard: pure functions only. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define DIAGBARF_FRAMING_TEST 1
#include "../diagbarf.c"

static void test_full_udp_buffer_drops_instead_of_blocking(void) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    int small = 4096;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    assert(!(fcntl(sv[0], F_GETFL) & O_NONBLOCK));   /* fd stays BLOCKING */

    struct udp_sink s;
    memset(&s, 0, sizeof s);
    s.enabled = 1;
    s.fd = sv[0];
    s.destlen = 0;                       /* connected socket path */

    static uint8_t chunk[DGE_MAX_PAYLOAD * 8];
    memset(chunk, 0x55, sizeof chunk);
    alarm(5);                            /* a blocking send ends the test */
    for (int i = 0; i < 64; i++)
        udp_send_chunk(&s, chunk, sizeof chunk, 0);
    alarm(0);

    assert(s.drops > 0);
    assert(s.seq == 64u * 8u);           /* every datagram was attempted */
    close(sv[0]);
    close(sv[1]);
    printf("ok  full UDP buffer: returned, %lu dropped of %u\n", s.drops, s.seq);
}

static void test_stall_line_format(void) {
    char buf[160];
    size_t n = stall_line(buf, sizeof buf, 1761696000L, 60);
    assert(n == strlen(buf));
    assert(strstr(buf, "stall-watchdog: pump made no progress for 60 s"));
    assert(strstr(buf, "epoch=1761696000\n"));
    assert(buf[n - 1] == '\n');

    /* Truncation stays NUL-terminated and in bounds. */
    char tiny[8];
    n = stall_line(tiny, sizeof tiny, 1, 5);
    assert(n == sizeof tiny - 1 && tiny[n] == 0);
    printf("ok  stall_line: %s", buf);
}

int main(void) {
    test_full_udp_buffer_drops_instead_of_blocking();
    test_stall_line_format();
    printf("test_stall_watchdog: all passed\n");
    return 0;
}
