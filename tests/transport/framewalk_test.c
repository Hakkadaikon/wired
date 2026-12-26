#include "transport/packet/frame/pipeline/framewalk.h"

#include "app/datagram/datagram/datagram.h"
#include "test.h"
#include "transport/packet/frame/frame/ack.h"
#include "transport/packet/frame/frame/connctl.h"
#include "transport/packet/frame/frame/flowctl.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/frame/frame/ncid.h"
#include "transport/packet/frame/frame/stream_ctl.h"

/* RFC 9000 12.4: the walker yields each frame's type in order across a mix of
 * single-byte and length-bearing frames. */
static void test_framewalk_sequence(void) {
  u8  buf[64];
  usz n = 0;
  n += frame_put_simple(buf + n, sizeof(buf) - n, FRAME_PING);
  crypto_frame cf = {.offset = 0, .length = 3, .data = (const u8*)"abc"};
  n += frame_put_crypto(buf + n, sizeof(buf) - n, &cf);
  stream_frame sf = {
      .stream_id = 4,
      .offset    = 0,
      .length    = 2,
      .data      = (const u8*)"hi",
      .fin       = 1};
  n += frame_put_stream(buf + n, sizeof(buf) - n, &sf);
  n += frame_put_simple(buf + n, sizeof(buf) - n, FRAME_PADDING);

  framewalk it;
  framewalk_init(&it, buf, n);

  framewalk_item fr;

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PING && fr.start == buf && fr.remaining == n);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_CRYPTO);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK((fr.type & 0xf8) == FRAME_STREAM_BASE);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PADDING);

  CHECK(framewalk_next(&it, &fr) == 0);
}

/* An unmeasurable frame type stops the walk rather than misreading bytes. */
static void test_framewalk_unmeasurable(void) {
  u8        buf[1] = {0x21}; /* not a defined frame type (RFC 9000 19) */
  framewalk it;
  framewalk_init(&it, buf, sizeof(buf));
  framewalk_item fr;
  CHECK(framewalk_next(&it, &fr) == 0);
}

/* RFC 9221 5 regression: a 0x31 (explicit Length) DATAGRAM frame followed by
 * another frame must be measured correctly, so the walk continues to see the
 * second frame rather than truncating the rest of the packet. */
static void test_framewalk_datagram_len_then_ping(void) {
  u8             buf[64];
  usz            n  = 0;
  datagram_frame df = {.length = 3, .data = (const u8*)"xyz"};
  n += datagram_encode(wired_mspan_of(buf + n, sizeof(buf) - n), &df, 1);
  n += frame_put_simple(buf + n, sizeof(buf) - n, FRAME_PING);

  framewalk it;
  framewalk_init(&it, buf, n);
  framewalk_item fr;

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_DATAGRAM_LEN);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PING);

  CHECK(framewalk_next(&it, &fr) == 0);
}

/* RFC 9221 5: a 0x30 (no Length) DATAGRAM frame consumes the rest of the
 * packet, as it must be the last frame. */
static void test_framewalk_datagram_no_len_consumes_rest(void) {
  u8             buf[64];
  usz            n  = 0;
  datagram_frame df = {.length = 5, .data = (const u8*)"hello"};
  n += datagram_encode(wired_mspan_of(buf + n, sizeof(buf) - n), &df, 0);

  framewalk it;
  framewalk_init(&it, buf, n);
  framewalk_item fr;

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_DATAGRAM);
  CHECK(fr.remaining == n);

  CHECK(framewalk_next(&it, &fr) == 0);
}

/* RFC 9000 19.4/19.5, draft-ietf-quic-reliable-stream-reset: RESET_STREAM,
 * STOP_SENDING, and RESET_STREAM_AT must each be measured (not treated as
 * unmeasurable), so a payload coalescing one of them with a following frame
 * lets the walk continue instead of stopping. */
static void test_framewalk_reset_stream_then_ping(void) {
  u8                 buf[64];
  usz                n  = 0;
  reset_stream_frame rf = {.stream_id = 4, .error_code = 1, .final_size = 0};
  n += reset_stream_encode(buf + n, sizeof(buf) - n, &rf);
  n += frame_put_simple(buf + n, sizeof(buf) - n, FRAME_PING);

  framewalk it;
  framewalk_init(&it, buf, n);
  framewalk_item fr;

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_RESET_STREAM);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PING);

  CHECK(framewalk_next(&it, &fr) == 0);
}

static void test_framewalk_stop_sending_then_ping(void) {
  u8                 buf[64];
  usz                n  = 0;
  stop_sending_frame sf = {.stream_id = 4, .error_code = 2};
  n += stop_sending_encode(buf + n, sizeof(buf) - n, &sf);
  n += frame_put_simple(buf + n, sizeof(buf) - n, FRAME_PING);

  framewalk it;
  framewalk_init(&it, buf, n);
  framewalk_item fr;

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_STOP_SENDING);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PING);

  CHECK(framewalk_next(&it, &fr) == 0);
}

static void test_framewalk_reset_stream_at_then_ping(void) {
  u8                    buf[64];
  usz                   n  = 0;
  reset_stream_at_frame rf = {
      .stream_id = 4, .error_code = 3, .final_size = 10, .reliable_size = 5};
  n += reset_stream_at_encode(buf + n, sizeof(buf) - n, &rf);
  n += frame_put_simple(buf + n, sizeof(buf) - n, FRAME_PING);

  framewalk it;
  framewalk_init(&it, buf, n);
  framewalk_item fr;

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_RESET_STREAM_AT);

  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PING);

  CHECK(framewalk_next(&it, &fr) == 0);
}

/* Walk buf/n and assert it yields exactly [want_type, PING] then ends. */
static void fw_check_then_ping(const u8* buf, usz n, u64 want_type) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, buf, n);
  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == want_type);
  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_PING);
  CHECK(framewalk_next(&it, &fr) == 0);
}

/* RFC 9000 19.7/19.9-19.18 regression: every flow-control and connection-
 * management frame a real peer coalesces with request STREAM frames must be
 * measurable, or the walk stops and the rest of the packet -- including
 * STREAM/ACK frames -- is silently dropped while srvloop_note_app_rx still ACKs
 * the pn (permanent data loss: the peer never retransmits). quic-go coalesces
 * NEW_CONNECTION_ID with the first request's STREAM frames right after the
 * handshake, which is how the http3 interop test hit this. */
static void test_framewalk_flow_frames_then_ping(void) {
  u8  buf[64];
  usz n;

  n = max_data_encode(buf, sizeof buf, &(data_frame){77});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_MAX_DATA);

  n = data_blocked_encode(buf, sizeof buf, &(data_frame){77});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_DATA_BLOCKED);

  n = max_stream_data_encode(buf, sizeof buf, &(stream_data_frame){4, 524288});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_MAX_STREAM_DATA);

  n = stream_data_blocked_encode(
      buf, sizeof buf, &(stream_data_frame){4, 524288});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_STREAM_DATA_BLOCKED);

  n = max_streams_encode(buf, sizeof buf, &(streams_frame){10, 0});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_MAX_STREAMS_BIDI);

  n = max_streams_encode(buf, sizeof buf, &(streams_frame){10, 1});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_MAX_STREAMS_UNI);

  n = streams_blocked_encode(buf, sizeof buf, &(streams_frame){10, 0});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_STREAMS_BLOCKED_BIDI);

  n = streams_blocked_encode(buf, sizeof buf, &(streams_frame){10, 1});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_STREAMS_BLOCKED_UNI);
}

static void test_framewalk_conn_frames_then_ping(void) {
  u8       buf[64];
  usz      n;
  const u8 pathdata[PATH_DATA] = {1, 2, 3, 4, 5, 6, 7, 8};

  n = new_token_encode(
      buf, sizeof buf, &(new_token_frame){5, (const u8*)"token"});
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_NEW_TOKEN);

  n = retire_cid_encode(buf, sizeof buf, 7);
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_RETIRE_CID);

  n = path_encode(buf, sizeof buf, FRAME_PATH_CHALLENGE, pathdata);
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_PATH_CHALLENGE);

  n = path_encode(buf, sizeof buf, FRAME_PATH_RESPONSE, pathdata);
  n += frame_put_simple(buf + n, sizeof buf - n, FRAME_PING);
  fw_check_then_ping(buf, n, FRAME_PATH_RESPONSE);
}

/* The exact real-world shape: NEW_CONNECTION_ID coalesced ahead of a request
 * STREAM frame. The STREAM frame must still be reachable by the walk. */
static void test_framewalk_ncid_then_stream(void) {
  u8         buf[96];
  usz        n;
  ncid_frame nf = {.seq = 1, .retire_prior_to = 0, .cid_len = 8};
  for (usz i = 0; i < 8; i++) {
    nf.cid[i] = (u8)i;
  }
  for (usz i = 0; i < NCID_TOKEN; i++) {
    nf.token[i] = (u8)(0x40 + i);
  }
  n = ncid_encode(buf, sizeof buf, &nf);
  CHECK(n > 0);
  stream_frame sf = {
      .stream_id = 4,
      .offset    = 0,
      .length    = 2,
      .data      = (const u8*)"hi",
      .fin       = 1};
  n += frame_put_stream(buf + n, sizeof buf - n, &sf);

  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, buf, n);
  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK(fr.type == FRAME_NEW_CID);
  CHECK(framewalk_next(&it, &fr) == 1);
  CHECK((fr.type & 0xf8) == FRAME_STREAM_BASE);
  CHECK(framewalk_next(&it, &fr) == 0);
}

/* RFC 9000 9.1: PADDING, NEW_CONNECTION_ID, PATH_CHALLENGE and PATH_RESPONSE
 * are the probing frames; a payload of only those, in any mix, is probing. */
static void test_framewalk_probing_only(void) {
  static const u8 data[PATH_DATA] = {1, 2, 3, 4, 5, 6, 7, 8};
  u8              buf[128];
  usz             n;
  ncid_frame      nf = {.seq = 1, .retire_prior_to = 0, .cid_len = 8};
  n                  = ncid_encode(buf, sizeof buf, &nf);
  CHECK(framewalk_non_probing(wired_span_of(buf, n)) == 0);
  n = path_encode(buf, sizeof buf, FRAME_PATH_CHALLENGE, data);
  CHECK(framewalk_non_probing(wired_span_of(buf, n)) == 0);
  n = path_encode(buf, sizeof buf, FRAME_PATH_RESPONSE, data);
  CHECK(framewalk_non_probing(wired_span_of(buf, n)) == 0);
  n += ncid_encode(buf + n, sizeof buf - n, &nf);
  buf[n++] = FRAME_PADDING;
  CHECK(framewalk_non_probing(wired_span_of(buf, n)) == 0);
}

/* Any other frame makes the packet non-probing, ACK alone included; one
 * case per frame type, each after a probing PATH_CHALLENGE. */
static void test_framewalk_non_probing_each_type(void) {
  static const u8 data[PATH_DATA] = {1, 2, 3, 4, 5, 6, 7, 8};
  static const u8 frames[][5]     = {{FRAME_PING},    {FRAME_ACK, 0, 0, 0, 0},
                                     {0x08, 0, 'x'},  {0x06, 0, 1, 'x'},
                                     {0x04, 0, 0, 0}, {0x05, 0, 0},
                                     {0x07, 1, 'x'},  {0x10, 0},
                                     {0x11, 0, 0},    {0x12, 0},
                                     {0x14, 0},       {0x15, 0, 0},
                                     {0x16, 0},       {0x19, 0},
                                     {0x1c, 0, 0, 0}, {0x1e},
                                     {0x30}};
  static const u8 lens[] = {1, 5, 3, 4, 4, 3, 3, 2, 3, 2, 2, 3, 2, 2, 4, 1, 1};
  for (usz i = 0; i < sizeof lens; i++) {
    u8  buf[64];
    usz n = path_encode(buf, sizeof buf, FRAME_PATH_CHALLENGE, data);
    CHECK(framewalk_non_probing(wired_span_of(frames[i], lens[i])) == 1);
    bytes_memcpy(buf + n, frames[i], lens[i]);
    CHECK(framewalk_non_probing(wired_span_of(buf, n + lens[i])) == 1);
  }
}

/* RFC 9000 12.4: the Frame Type is a varint; a 2-byte type (0x40 prefix)
 * cut after its first byte cannot be measured, so the walk stops. */
static void test_framewalk_cut_type_varint(void) {
  const u8       buf[1] = {0x40};
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, buf, sizeof(buf));
  CHECK(framewalk_next(&it, &fr) == 0);
}

/* framewalk_kinds sets exactly the bits of the kinds present, however many
 * frames of a kind there are, and nothing for an empty payload. */
static void test_framewalk_kinds_bits(void) {
  /* PADDING, PING, MAX_DATA(5), PING, RETIRE_CONNECTION_ID(1),
   * PATH_CHALLENGE(8 bytes) */
  static const u8 pl[] = {0x00, 0x01, 0x10, 0x05, 0x01, 0x19, 0x01, 0x1a,
                          1,    2,    3,    4,    5,    6,    7,    8};
  u32 want = 1u << FK_PADDING | 1u << FK_PING | 1u << FK_MAX_DATA |
             1u << FK_RETIRE_CONNECTION_ID | 1u << FK_PATH_CHALLENGE;
  CHECK(framewalk_kinds(wired_span_of(pl, sizeof pl)) == want);
  CHECK(framewalk_kinds(wired_span_of(pl, 0)) == 0);
  /* a DATAGRAM without a length runs to the end of the payload */
  CHECK(
      framewalk_kinds(wired_span_of((const u8[]){0x01, 0x30, 9, 9}, 4)) ==
      (1u << FK_PING | 1u << FK_DATAGRAM));
}

/* One frame of each RFC 10069 kind, FK_PATH_ACK first. */
static const struct {
  u8 n;
  u8 b[32];
} g_fw_mp[] = {{6, {0x3e, 1, 9, 0, 0, 0}},     {4, {0x7e, 0x75, 1, 0}},
               {4, {0x7e, 0x76, 1, 0}},        {4, {0x7e, 0x77, 1, 0}},
               {30, {0x7e, 0x78, 1, 0, 0, 8}}, {4, {0x7e, 0x79, 1, 0}},
               {3, {0x7e, 0x7a, 1}},           {3, {0x7e, 0x7b, 1}},
               {4, {0x7e, 0x7c, 1, 0}}};
#define FW_MP_N (sizeof g_fw_mp / sizeof g_fw_mp[0])

/* RFC 10069 4: each frame is measured whole, so the walk goes on to the
 * PING behind it and reports the kind. */
static void test_framewalk_mp_measured(void) {
  for (usz i = 0; i < FW_MP_N; i++) {
    u8  buf[64];
    usz n = g_fw_mp[i].n;
    bytes_memcpy(buf, g_fw_mp[i].b, n);
    buf[n] = FRAME_PING;
    CHECK(
        framewalk_kinds(wired_span_of(buf, n + 1)) ==
        (1u << (FK_PATH_ACK + i) | 1u << FK_PING));
  }
}

/* RFC 10069 4.2-4.7: every frame but PATH_ACK is ack-eliciting (RFC 9000
 * 13.2 for PATH_ACK, an ACK of a named path). */
static void test_framewalk_mp_eliciting(void) {
  for (usz i = 0; i < FW_MP_N; i++) {
    int want = i != 0;
    CHECK(frame_ack_eliciting((frame_kind)(FK_PATH_ACK + i)) == want);
    CHECK(
        framewalk_ack_eliciting(wired_span_of(g_fw_mp[i].b, g_fw_mp[i].n)) ==
        want);
  }
}

/* RFC 9000 9.1: PATH_NEW_CONNECTION_ID probes as NEW_CONNECTION_ID does; any
 * other frame of the extension makes the packet non-probing. */
static void test_framewalk_mp_probing(void) {
  static const u8 data[PATH_DATA] = {1, 2, 3, 4, 5, 6, 7, 8};
  for (usz i = 0; i < FW_MP_N; i++) {
    u8  buf[64];
    usz n = path_encode(buf, sizeof buf, FRAME_PATH_CHALLENGE, data);
    bytes_memcpy(buf + n, g_fw_mp[i].b, g_fw_mp[i].n);
    CHECK(
        framewalk_non_probing(wired_span_of(buf, n + g_fw_mp[i].n)) ==
        (FK_PATH_ACK + i != FK_PATH_NEW_CONNECTION_ID));
  }
}

/* RFC 10069 4: the part of a payload a packet other than 1-RTT may use. */
static void test_framewalk_before_mp(void) {
  for (usz i = 0; i < FW_MP_N; i++) {
    u8  buf[64] = {FRAME_PING, FRAME_PING};
    usz n       = g_fw_mp[i].n;
    bytes_memcpy(buf + 2, g_fw_mp[i].b, n);
    buf[2 + n] = FRAME_PING;
    CHECK(framewalk_before_mp(wired_span_of(buf, n + 3)).n == 2);
    CHECK(framewalk_before_mp(wired_span_of(buf + 2, n + 1)).n == 0);
    CHECK(framewalk_before_mp(wired_span_of(buf, 2)).n == 2);
  }
}

void test_framewalk(void) {
  test_framewalk_before_mp();
  test_framewalk_mp_measured();
  test_framewalk_mp_eliciting();
  test_framewalk_mp_probing();
  test_framewalk_kinds_bits();
  test_framewalk_cut_type_varint();
  test_framewalk_sequence();
  test_framewalk_unmeasurable();
  test_framewalk_datagram_len_then_ping();
  test_framewalk_datagram_no_len_consumes_rest();
  test_framewalk_reset_stream_then_ping();
  test_framewalk_stop_sending_then_ping();
  test_framewalk_reset_stream_at_then_ping();
  test_framewalk_flow_frames_then_ping();
  test_framewalk_conn_frames_then_ping();
  test_framewalk_ncid_then_stream();
  test_framewalk_probing_only();
  test_framewalk_non_probing_each_type();
}
