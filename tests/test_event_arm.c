/* SPDX-License-Identifier: Apache-2.0 */
/* Host unit tests for diagbarf's DIAG event-report arming helpers.
 * Build+run: make -C apps/diagbarf test-events
 *
 * Pins the on-wire bytes against diagmunge.diag_cmd (build_event_mask_get /
 * parse_event_mask_reply / build_event_mask_set), the Python reference the
 * diaggulp --events-enable path uses live:
 *   - 0x81 GET is opcode + 3 zero bytes (the only form an SDX62 answers);
 *   - a reply body is u8 status, u16 pad, u16le num_bits, mask in GET width
 *     ceil(n/8) OR SET width n/8+1; anything else is refused, never guessed;
 *   - the empty-mask fill on MDM9625 sets exactly ids 0..n-1, padded to
 *     the SET width.
 * DIAGBARF_FRAMING_TEST guard: pure functions, no daemon body / main(). */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define DIAGBARF_FRAMING_TEST 1
#include "../diagbarf.c"

static void test_get_payload_is_three_zero_bytes(void) {
    uint8_t b[8]; memset(b, 0xAA, sizeof b);
    assert(event_mask_get_payload(b, sizeof b) == 3);
    assert(b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0xAA);
    assert(event_mask_get_payload(b, 2) == 0);
    printf("ok 0x81 GET payload = 3 zero bytes\n");
}

static void test_parse_counts_armed_ids_ignoring_padding(void) {
    /* num_bits = 10 -> GET width 2. ids 0, 3, 9 set; bits 10..15 are padding
     * and set too — they must NOT count. */
    uint8_t body[] = { 0x00, 0x00, 0x00, 10, 0, 0x09, 0xFE };
    uint16_t nb = 0; int ns = -1;
    assert(parse_event_mask_body(body, sizeof body, &nb, &ns) == 0);
    assert(nb == 10);
    assert(ns == 3);
    printf("ok parse counts armed ids, ignores padding bits\n");
}

static void test_parse_accepts_set_width_and_refuses_misfits(void) {
    uint16_t nb; int ns;
    /* num_bits = 16 -> GET width 2, SET width 3: both accepted. */
    uint8_t get_w[] = { 0, 0, 0, 16, 0, 0xFF, 0xFF };
    uint8_t set_w[] = { 0, 0, 0, 16, 0, 0xFF, 0xFF, 0x00 };
    assert(parse_event_mask_body(get_w, sizeof get_w, &nb, &ns) == 0 && ns == 16);
    assert(parse_event_mask_body(set_w, sizeof set_w, &nb, &ns) == 0 && ns == 16);
    uint8_t wrong[] = { 0, 0, 0, 16, 0, 0xFF };          /* 1 byte: no fit */
    assert(parse_event_mask_body(wrong, sizeof wrong, &nb, &ns) == -1);
    uint8_t zero[] = { 0, 0, 0, 0, 0 };                   /* num_bits 0 */
    assert(parse_event_mask_body(zero, sizeof zero, &nb, &ns) == -1);
    assert(parse_event_mask_body(get_w, 4, &nb, &ns) == -1);  /* short header */
    printf("ok parse: GET+SET width accepted, misfits refused\n");
}

static void test_fill_all_sets_exactly_the_ids_padded_to_set_width(void) {
    uint8_t out[64]; memset(out, 0xAA, sizeof out);
    size_t n = build_event_mask_fill_all(10, out, sizeof out);
    /* hdr 5 + SET width 10/8+1 = 2 */
    assert(n == 7);
    uint8_t want[] = { 0, 0, 0, 10, 0, 0xFF, 0x03 };
    assert(memcmp(out, want, sizeof want) == 0);
    /* Round-trips through the parser as all 10 ids armed. */
    uint16_t nb; int ns;
    assert(parse_event_mask_body(out, (int)n, &nb, &ns) == 0 && nb == 10 && ns == 10);
    /* num_bits multiple of 8: SET width carries one extra all-zero byte. */
    n = build_event_mask_fill_all(16, out, sizeof out);
    assert(n == 8 && out[5] == 0xFF && out[6] == 0xFF && out[7] == 0x00);
    assert(build_event_mask_fill_all(0, out, sizeof out) == 0);
    assert(build_event_mask_fill_all(1000, out, sizeof out) == 0);  /* no fit */
    printf("ok fill-all: exact ids, SET width, refuses no-fit\n");
}

int main(void) {
    test_get_payload_is_three_zero_bytes();
    test_parse_counts_armed_ids_ignoring_padding();
    test_parse_accepts_set_width_and_refuses_misfits();
    test_fill_all_sets_exactly_the_ids_padded_to_set_width();
    printf("all event-arm tests passed\n");
    return 0;
}
