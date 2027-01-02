/* The browser's media on its way into the room (wire.md 4 and 5): bytes equal
 * to the frontend's encoders, key frame pacing, and everything malformed a
 * browser may send. */
#include "chatrtc_fixture.h"
#include "test.h"

/* user2 connected as peer 7, against a hub that only records; its log
 * starts empty. */
static chatrtc_sess* rtx_up_join(void) {
  chatrtc_join j = {
      .path = wired_span_cstr(chrfx_path_a1),
      .room = wired_span_cstr(CHR_RA),
      .id   = 2};
  chatrtc_sess* s;
  rtx_init_with(rtx_stub);
  s = chatrtc_open(&rtx_c, rtx_now, &j);
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  rtx_logs_clear();
  return s;
}

static void rtx_up_step(u64 ms) { chatrtc_step(&rtx_c, rtx_now += ms); }

static int rtx_dg_is(usz i, wired_span want) {
  return rtx_is(rtx_nth(&rtx_up, 'd', 0, -1, i), want);
}

/* --- voice --- */

/* Object 0, then the next with the frame before in Property 0x79; after a
 * loss without it. */
static void test_chatrtc_voice_bytes(void) {
  rtx_up_join();
  rtx_voice(7, 9, 65534, 1000, RTX_SPAN(rtx_opus));
  rtx_voice(7, 9, 65535, 1960, RTX_SPAN(rtx_opus2));
  rtx_voice(7, 9, 1, 3880, RTX_SPAN(rtx_opus)); /* 0 lost */
  CHECK(rtx_dg_is(0, RTX_SPAN(chatrtcv_voice0)));
  CHECK(rtx_dg_is(1, RTX_SPAN(chatrtcv_voice1)));
  CHECK(rtx_dg_is(2, RTX_SPAN(chatrtcv_voice3)));
}

/* Object IDs go on past the 16 bits of the RTP sequence number. */
static void test_chatrtc_voice_wraps(void) {
  rtx_up_join();
  for (u32 i = 0; i < 65536; i++) {
    rtx_up.n = 0;
    rtx_voice(7, 9, (u16)(i + 77), i * 960, RTX_SPAN(rtx_opus));
  }
  rtx_voice(7, 9, 77, 65536u * 960, RTX_SPAN(rtx_opus2));
  CHECK(rtx_dg_is(1, RTX_SPAN(chatrtcv_voice_wrap)));
}

/* Sequence numbers in a row but time passed between (silence): the frame
 * before is not the 20 ms before. */
static void test_chatrtc_voice_silence_no_copy(void) {
  rtx_up_join();
  rtx_voice(7, 9, 1, 0, RTX_SPAN(rtx_opus));
  rtx_voice(7, 9, 2, 9600, RTX_SPAN(rtx_opus));
  CHECK(rtx_up.n == 2 && rtx_up.e[1].b[0] == 0x08);
}

/* A late packet has its own Object ID, without a copy; one from before the
 * first Object has none. */
static void test_chatrtc_voice_late(void) {
  rtx_up_join();
  rtx_voice(7, 9, 10, 0, RTX_SPAN(rtx_opus));
  rtx_voice(7, 9, 13, 2880, RTX_SPAN(rtx_opus));
  rtx_voice(7, 9, 11, 960, RTX_SPAN(rtx_opus));
  rtx_voice(7, 9, 9, (u32)-960, RTX_SPAN(rtx_opus));
  CHECK(rtx_up.n == 3);
  CHECK(rtx_up.e[2].b[0] == 0x08 && rtx_up.e[2].b[3] == 1);
  rtx_voice(7, 9, 14, 3840, RTX_SPAN(rtx_opus));
  CHECK(rtx_up.n == 4 && rtx_up.e[3].b[0] == 0x09 && rtx_up.e[3].b[3] == 4);
}

/* A new SSRC goes on behind the newest Object, its first frame alone. */
static void test_chatrtc_voice_new_ssrc(void) {
  rtx_up_join();
  rtx_voice(7, 9, 10, 0, RTX_SPAN(rtx_opus));
  rtx_voice(7, 8, 11, 960, RTX_SPAN(rtx_opus));
  rtx_voice(7, 8, 12, 1920, RTX_SPAN(rtx_opus));
  CHECK(rtx_up.e[1].b[0] == 0x08 && rtx_up.e[1].b[3] == 1);
  CHECK(rtx_up.e[2].b[0] == 0x09 && rtx_up.e[2].b[3] == 2);
}

/* Not one 20 ms frame, or none that fits a datagram: dropped and counted. */
static void test_chatrtc_voice_not_20ms(void) {
  static const u8 ms10[]           = {0xf0, 1};
  static const u8 two[]            = {0xf9, 1, 2};
  static const u8 cut[]            = {0xfb};
  static u8       big[RTP_PKT_MAX] = {0xf8};
  rtp_hdr         h                = {.payload = wired_span_of(rtx_opus, 4)};
  rtx_up_join();
  rtx_voice(7, 9, 1, 0, wired_span_of(big, 0));
  rtx_voice(7, 9, 2, 0, RTX_SPAN(ms10));
  rtx_voice(7, 9, 3, 0, RTX_SPAN(two));
  rtx_voice(7, 9, 4, 0, RTX_SPAN(cut));
  rtx_voice(7, 9, 5, 0, wired_span_of(big, sizeof big));
  rtx_voice(7, 9, 6, 0, wired_span_of(big, 1150 - 30));
  CHECK(rtx_up.n == 0 && rtx_c.drop_opus == 6);
  rtx_voice(7, 9, 7, 0, wired_span_of(big, 1150 - 31));
  rtx_voice(7, 9, 8, 960, wired_span_of(big, 1150 - 31)); /* no room for two */
  CHECK(rtx_up.n == 2 && rtx_up.e[1].b[0] == 0x08 && rtx_up.e[1].n <= 1150);
  chatrtc_on_rtp(&rtx_c, 7, 1, &h); /* not the microphone's m-line */
  chatrtc_on_rtp(&rtx_c, 6, 0, &h); /* nobody's peer */
  CHECK(rtx_up.n == 2);
}

/* --- video --- */

/* Everything sent on stream sid, in order; the number of events. */
static usz rtx_joined_up(u64 sid, wired_obuf* o, int* fin) {
  usz n = 0;
  *fin  = 0;
  for (usz i = 0; i < rtx_up.n; i++) {
    const rtx_ev* e = &rtx_up.e[i];
    if (e->op == 's' && e->sid == sid) {
      CHECK(e->n <= RTX_LOG_MAX);
      bytes_put(
          wired_mspan_of(o->p, o->cap), &o->len, wired_span_of(e->b, e->n));
      *fin |= e->flag;
      n++;
    }
  }
  return n;
}

static int rtx_stream_is(u64 sid, wired_span want, int want_fin) {
  static u8  b[8192];
  wired_obuf o = obuf_of(b, sizeof b);
  int        fin;
  return rtx_joined_up(sid, &o, &fin) != 0 && fin == want_fin &&
         bytes_span_eq(wired_span_of(o.p, o.len), want);
}

/* A key frame opens a Group on a stream of its own, a delta goes on with it,
 * the next key frame ends it. The announcement follows the first. */
static void test_chatrtc_video_bytes(void) {
  static u8 want[sizeof chatrtcv_camera_key + sizeof chatrtcv_video_delta];
  rtx_up_join();
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  CHECK(rtx_stream_is(6, RTX_SPAN(chatrtcv_camera_key), 0));
  CHECK(
      rtx_is(rtx_nth(&rtx_up, 's', 0, -1, 1), RTX_SPAN(chatrtcv_pubns_camera)));
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_delta));
  bytes_memcpy(want, chatrtcv_camera_key, sizeof chatrtcv_camera_key);
  bytes_memcpy(
      want + sizeof chatrtcv_camera_key, chatrtcv_video_delta,
      sizeof chatrtcv_video_delta);
  CHECK(rtx_stream_is(6, RTX_SPAN(want), 0));
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  CHECK(rtx_stream_is(6, RTX_SPAN(want), 1));
  CHECK(rtx_nth(&rtx_up, 's', 0, -1, 4)->sid == 10); /* its next Group */
}

/* The screen has its own alias, Groups and frame count: the vector is its
 * second Group and third frame. */
static void test_chatrtc_screen_bytes(void) {
  rtx_up_join();
  rtx_frame(7, 6, RTX_SPAN(chatrtcv_vp8_key));
  rtx_frame(7, 6, RTX_SPAN(chatrtcv_vp8_delta));
  rtx_frame(7, 6, RTX_SPAN(chatrtcv_vp8_key));
  CHECK(rtx_stream_is(10, RTX_SPAN(chatrtcv_screen_key), 0));
}

/* A long frame goes out in several deliveries, each ending between two
 * Objects, and is whole again at the other end. */
static void test_chatrtc_video_long_frame(void) {
  static u8 big[200000];
  usz       total = 0, chunks = 0;
  rtx_up_join();
  bytes_memcpy(big, chatrtcv_vp8_key, sizeof chatrtcv_vp8_key);
  rtx_frame(7, 3, RTX_SPAN(big));
  for (usz i = 0; i < rtx_up.n && rtx_up.e[i].sid == 6; i++) {
    const rtx_ev*  e   = &rtx_up.e[i];
    wired_span     b   = wired_span_of(e->b, RTX_LOG_MAX);
    moqdata_objseq q   = moqdata_objseq_of(0x50);
    usz            off = i == 0 ? 9 : 0; /* past the SUBGROUP_HEADER */
    moqdata_obj    o;
    CHECK(e->n <= CHATRTC_TX_BUF);
    CHECK(moqdata_obj_take(b, &off, &q, &o) == MOQDATA_OK);
    CHECK(be_get_be16(o.payload.p + 2) == chunks);
    CHECK(be_get_be16(o.payload.p + 4) == 417);
    total += e->n;
    chunks += (e->n - (i == 0 ? 9 + 8 : 0) + 493) / 494;
  }
  CHECK(chunks == 417 && total > sizeof big);
}

/* Nothing is shown before the first key frame, which is asked for at once. */
static void test_chatrtc_video_delta_first(void) {
  rtx_up_join();
  rtx_up_step(1);
  CHECK(rtx_br.n == 0); /* no video, no request */
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_delta));
  rtx_up_step(1);
  CHECK(rtx_up.n == 0 && rtx_count(&rtx_br, 'k', 7, 3) == 1);
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_delta));
  rtx_up_step(1999);
  CHECK(rtx_count(&rtx_br, 'k', 7, 3) == 1);
  rtx_up_step(1);
  CHECK(rtx_count(&rtx_br, 'k', 7, 3) == 2 && rtx_br.n == 2);
}

/* What is no usable VP8 frame opens nothing and crashes nothing. */
static void test_chatrtc_video_malformed(void) {
  u8 f[10];
  rtx_up_join();
  for (usz n = 0; n < sizeof f; n++) { /* a key frame header cut short */
    rtx_frame(7, 3, wired_span_of(chatrtcv_vp8_key, n));
  }
  bytes_memcpy(f, chatrtcv_vp8_key, sizeof f);
  f[3] = 0; /* start code */
  rtx_frame(7, 3, RTX_SPAN(f));
  f[3] = 0x9d;
  f[6] = 0; /* width 0, scale bits set */
  f[7] = 0xC0;
  rtx_frame(7, 3, RTX_SPAN(f));
  CHECK(rtx_up.n == 0);
  rtx_frame(7, 4, RTX_SPAN(chatrtcv_vp8_key)); /* a receive-only m-line */
  rtx_frame(7, 0, RTX_SPAN(chatrtcv_vp8_key));
  rtx_frame(6, 3, RTX_SPAN(chatrtcv_vp8_key));
  CHECK(rtx_up.n == 0);
  f[6] = 1;
  rtx_frame(7, 3, RTX_SPAN(f)); /* the shortest key frame: header alone */
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == 2);
}

/* A key frame every 2 s while video flows; one wanted by the hub at once,
 * but not twice a second. */
static void test_chatrtc_video_key_pacing(void) {
  chatrtc_sess* s = rtx_up_join();
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_delta));
  rtx_up_step(2500);
  CHECK(rtx_br.n == 0); /* alone in the room */
  s->mate[0].told = 1;
  s->mate[0].here = 1 << CHATRTC_CHAT; /* somebody over WebTransport */
  s->vup[0].due_ms += 2500;
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_delta));
  rtx_up_step(1999);
  CHECK(rtx_br.n == 0);
  rtx_up_step(1);
  CHECK(rtx_count(&rtx_br, 'k', 7, 3) == 1);
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  chatrtc_send(&rtx_c, chatrtc_wt(s), 8, RTX_SPAN(chatrtcv_update_ngr0), 0);
  CHECK(rtx_br.n == 1);
  rtx_up_step(1);
  CHECK(rtx_br.n == 1); /* asked 1 ms ago */
  rtx_up_step(998);
  CHECK(rtx_br.n == 1);
  rtx_up_step(1);
  CHECK(rtx_count(&rtx_br, 'k', 7, 3) == 2);
  rtx_up_step(1500); /* answered by no frame: not asked on and on */
  CHECK(rtx_br.n == 2);
}

/* NEW_GROUP_REQUEST for a Group that began already needs no key frame; one
 * on the chat track means nothing. */
static void test_chatrtc_video_group_already_there(void) {
  static const u8 one[] = {0x02, 0x04, 18, 1, 0x32, 1}; /* Group 1 */
  chatrtc_sess*   s     = rtx_up_join();
  chatrtc_send(&rtx_c, chatrtc_wt(s), 8, RTX_SPAN(one), 0);
  chatrtc_send(&rtx_c, chatrtc_wt(s), 0, RTX_SPAN(one), 0);
  rtx_up_step(1);
  CHECK(rtx_br.n == 0);
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == 2); /* both answered */
}

/* 3 s without a frame: the Group ends, the track is withdrawn; the next key
 * frame announces it anew. */
static void test_chatrtc_video_stops(void) {
  rtx_up_join();
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  rtx_up_step(2999);
  CHECK(rtx_count(&rtx_up, 'z', 0, -1) == 0);
  rtx_up_step(1);
  CHECK(rtx_stream_is(6, RTX_SPAN(chatrtcv_camera_key), 1));
  CHECK(rtx_nth(&rtx_up, 'z', 0, -1, 0)->sid == 24);
  rtx_up_step(10000);
  CHECK(rtx_count(&rtx_up, 'z', 0, -1) == 1);
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_delta)); /* the Group is over */
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == 3);
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  CHECK(rtx_up.e[rtx_up.n - 1].sid == 28);
}

/* --- chat --- */

static void test_chatrtc_text_bytes(void) {
  rtx_up_join();
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_cstr("h\xc3\xa9llo"));
  CHECK(rtx_stream_is(6, RTX_SPAN(chatrtcv_chat), 1));
}

/* Text of 1 to 4096 bytes; each message its own Group and id. */
static void test_chatrtc_text_bounds(void) {
  static u8 big[CHATRTC_TEXT_MAX + 1];
  rtx_up_join();
  bytes_memset(big, 'a', sizeof big);
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(big, 0));
  chatrtc_on_msg(&rtx_c, 7, 1, RTX_SPAN(big));
  chatrtc_on_msg(&rtx_c, 7, 0, wired_span_of(big, 1));
  chatrtc_on_msg(&rtx_c, 6, 1, wired_span_of(big, 1));
  CHECK(rtx_up.n == 0 && rtx_c.drop_msg == 3);
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(big, CHATRTC_TEXT_MAX));
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(big, 1));
  CHECK(rtx_up.n == 2 && rtx_up.e[0].n > CHATRTC_TEXT_MAX);
  CHECK(rtx_up.e[1].sid == 10 && rtx_up.e[0].b[7] + 1 == rtx_up.e[1].b[7]);
}

/* A NUL in front marks the product's own messages (wire.md 5), which no
 * browser may forge; a decoder drops a byte order mark before it. */
static void test_chatrtc_text_marker(void) {
  static const u8 nick[] = "\0nick:eve";
  static const u8 bom[]  = "\xef\xbb\xbf\0nick:eve";
  static const u8 in[]   = {'a', 0, 'b'};
  rtx_up_join();
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(nick, sizeof nick - 1));
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(nick, 1));
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(bom, sizeof bom - 1));
  CHECK(rtx_up.n == 0 && rtx_c.drop_msg == 3);
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_of(bom, 3));
  chatrtc_on_msg(&rtx_c, 7, 1, RTX_SPAN(in));
  CHECK(rtx_up.n == 2);
}

/* --- through the real hub --- */

static int rtx_nat_dg(wired_span want) {
  for (usz i = 0; i < rtx_nat.n; i++) {
    if (rtx_nat.e[i].op == 'd' && rtx_is(&rtx_nat.e[i], want)) {
      return 1;
    }
  }
  return 0;
}

/* user2 in the bridge, user3 in the bridge: voice, video and chat of one
 * reach the other through hub and gate. */
static void test_chatrtc_up_through_hub(void) {
  rtx_init(0);
  rtx_join(2, 7);
  chatrtc_sess* s = rtx_join(3, 8);
  rtx_steps(3, 1);
  rtx_voice(7, 9, 1, 0, RTX_SPAN(rtx_opus));
  CHECK(rtx_is(rtx_nth(&rtx_br, 'r', 8, 1, 0), RTX_SPAN(rtx_opus)));
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  rtx_steps(3, 1);
  rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
  rtx_steps(3, 1);
  CHECK(rtx_count(&rtx_br, 'r', 8, 4) >= 3);
  chatrtc_on_msg(&rtx_c, 7, 1, wired_span_cstr("hi"));
  rtx_step(1);
  CHECK(rtx_br.e[rtx_br.n - 1].op == 'm' && rtx_br.e[rtx_br.n - 1].n == 12);
  CHECK(!s->shut && rtx_reentered == 0);
}

/* A camera turned off for 3 s is withdrawn, which the hub answers on that
 * request's stream: the seat stays, and the camera can come back. */
static void test_chatrtc_camera_off_and_on(void) {
  rtx_init(0);
  chatrtc_sess* a = rtx_join(2, 7);
  chatrtc_sess* s = rtx_join(3, 8);
  rtx_steps(3, 1);
  for (int i = 0; i < 2; i++) {
    rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
    rtx_steps(3, 1);
    rtx_logs_clear();
    rtx_frame(7, 3, RTX_SPAN(chatrtcv_vp8_key));
    rtx_steps(3, 1);
    CHECK(rtx_count(&rtx_br, 'r', 8, 4) >= 1);
    rtx_steps(5, 1000);
    CHECK(a->used && !a->shut && s->used && !s->shut);
    CHECK(a->vup[0].ns_sid == 0);
  }
}

/* Random bytes as every kind of input: no session ends, the other one still
 * hears (run under ASan and UBSan). */
static void test_chatrtc_up_noise(void) {
  static u8 b[3000];
  u32       x = 1;
  rtx_init(0);
  chatrtc_sess* a = rtx_join(2, 7);
  chatrtc_sess* s = rtx_join(3, 8);
  rtx_steps(3, 1);
  for (int i = 0; i < 20000; i++) {
    usz n;
    x = x * 1103515245 + 12345;
    n = (x >> 8) % (i % 8 ? 40 : sizeof b);
    for (usz k = 0; k < n; k++) {
      x    = x * 1103515245 + 12345;
      b[k] = (u8)(x >> 16);
    }
    b[0] = (i & 3) == 1 ? 0xf8 : b[0];
    rtx_voice(7, (x >> 5) & 1, (u16)(x >> 16), x, wired_span_of(b, n));
    rtx_frame(7, (x >> 9) % 11, wired_span_of(b, n));
    chatrtc_on_msg(&rtx_c, 7, (x >> 4) & 1, wired_span_of(b, n));
    chatrtc_on_keyreq(&rtx_c, 7, (x >> 3) % 20);
    if (i % 50 == 0) {
      rtx_step(20);
      rtx_logs_clear();
    }
  }
  CHECK(!a->shut && !s->shut && rtx_reentered == 0);
  rtx_steps(3, 300);
  rtx_logs_clear();
  rtx_voice(7, 77, 1, 0, RTX_SPAN(rtx_opus));
  CHECK(rtx_is(rtx_nth(&rtx_br, 'r', 8, 1, 0), RTX_SPAN(rtx_opus)));
}

/* A native viewer gets the very bytes: alias, Object, property. */
static void test_chatrtc_up_to_native(void) {
  /* SUBSCRIBE of user3/audio by user2, Request ID 12 */
  u8 sub[sizeof chatrtcv_sub_audio];
  rtx_init(0);
  rtx_join(3, 8);
  rtx_nat_join();
  bytes_memcpy(sub, chatrtcv_sub_audio, sizeof sub);
  sub[2]              = 12;
  sub[sizeof sub - 8] = '3';
  rtx_nat_send(1, 24, RTX_SPAN(sub), 0);
  rtx_voice(8, 9, 1, 0, RTX_SPAN(rtx_opus));
  {
    u8 want[sizeof chatrtcv_voice0];
    bytes_memcpy(want, chatrtcv_voice0, sizeof want);
    want[1] = 4 + 2; /* user3's alias */
    CHECK(rtx_nat_dg(RTX_SPAN(want)));
  }
}

/* --- rates (rtc/chatrtc_bw.c) --- */

/* user1, user2, user3 (peers 5, 6, 7) in the real room; user1's camera is on
 * and the others watch it. */
static chatrtc_sess* rtx_bw_room(void) {
  chatrtc_sess* s;
  rtx_init(0);
  s = rtx_join(1, 5);
  rtx_join(2, 6);
  rtx_join(3, 7);
  rtx_steps(3, 1);
  rtx_frame(5, 3, RTX_SPAN(chatrtcv_vp8_key));
  rtx_steps(3, 1);
  rtx_logs_clear();
  return s;
}

/* 600 ms with the camera running; the newest limit of user1's camera, or -1
 * when none was asked for meanwhile. */
static i64 rtx_bw_next(void) {
  usz n;
  rtx_br.n = 0;
  rtx_frame(5, 3, RTX_SPAN(chatrtcv_vp8_delta));
  rtx_step(600);
  n = rtx_count(&rtx_br, 'l', 5, 3);
  CHECK(rtx_count(&rtx_br, 'l', 5, -1) == n && n <= 1);
  CHECK(rtx_count(&rtx_br, 'l', 6, -1) + rtx_count(&rtx_br, 'l', 7, -1) == 0);
  return n ? (i64)rtx_nth(&rtx_br, 'l', 5, 3, 0)->ts : -1;
}

/* The camera fits the fastest viewer, its voices aside: a slow one costs the
 * others nothing. Small changes are not passed on. */
static void test_chatrtc_bw_fastest_viewer(void) {
  rtx_bw_room();
  CHECK(rtx_bw_next() == -1); /* nothing known */
  rtx_kbps[6] = 2128;
  rtx_kbps[7] = 1128;
  CHECK(rtx_bw_next() == 2000); /* two voices of 64 */
  rtx_kbps[7] = 100;
  CHECK(rtx_bw_next() == -1);
  rtx_kbps[6] = 2178;
  CHECK(rtx_bw_next() == -1);
  rtx_kbps[6] = 1128;
  CHECK(rtx_bw_next() == 1000);
  rtx_kbps[6] = 90;
  CHECK(rtx_bw_next() == 300);
  rtx_kbps[6] = 0;
  CHECK(rtx_bw_next() == 0); /* as it likes */
}

/* Another section changes in a later offer: what was asked before it is
 * asked again, or taken back when no viewer has a limit any more (the peer
 * layer repeats the newest one until told otherwise). */
static void test_chatrtc_bw_after_reoffer(void) {
  chatrtc_sess* s = rtx_bw_room();
  chatrtc_lines l = s->line;
  CHECK(rtx_bw_next() == -1);
  rtx_kbps[6] = rtx_kbps[7] = 628;
  CHECK(rtx_bw_next() == 500);
  l.takes ^= 1 << 8; /* the last screen section */
  chatrtc_lines_set(s, &l);
  CHECK(rtx_bw_next() == 500);
  CHECK(rtx_bw_next() == -1);
  l.takes ^= 1 << 8;
  chatrtc_lines_set(s, &l);
  rtx_kbps[6] = 0;
  CHECK(rtx_bw_next() == 0);
  CHECK(rtx_bw_next() == -1);
}

/* While no viewer's path takes video the camera is asked for no key frame;
 * once one does, it is. */
static void test_chatrtc_bw_no_use_no_key(void) {
  rtx_bw_room();
  rtx_wants = 0;
  for (int i = 0; i < 5; i++) {
    rtx_br.n = 0;
    rtx_frame(5, 3, RTX_SPAN(chatrtcv_vp8_delta));
    rtx_step(2000);
    CHECK(rtx_count(&rtx_br, 'k', 5, 3) == 0);
  }
  rtx_wants = 1;
  rtx_step(20);
  CHECK(rtx_count(&rtx_br, 'k', 5, 3) == 1);
}

/* A participant whose path the bridge does not see has the full picture. */
static void test_chatrtc_bw_other_transport(void) {
  rtx_init(0);
  rtx_join(1, 5);
  rtx_join(3, 7);
  rtx_kbps[7] = 1064;
  rtx_steps(3, 1);
  rtx_frame(5, 3, RTX_SPAN(chatrtcv_vp8_key));
  rtx_steps(3, 1);
  CHECK(rtx_bw_next() == 1000);
  rtx_nat_join(); /* user2 over WebTransport */
  rtx_steps(3, 1);
  CHECK(rtx_bw_next() == 0);
}

void test_chatrtc_up(void) {
  test_chatrtc_bw_fastest_viewer();
  test_chatrtc_bw_after_reoffer();
  test_chatrtc_bw_no_use_no_key();
  test_chatrtc_bw_other_transport();
  test_chatrtc_voice_bytes();
  test_chatrtc_voice_wraps();
  test_chatrtc_voice_silence_no_copy();
  test_chatrtc_voice_late();
  test_chatrtc_voice_new_ssrc();
  test_chatrtc_voice_not_20ms();
  test_chatrtc_video_bytes();
  test_chatrtc_screen_bytes();
  test_chatrtc_video_long_frame();
  test_chatrtc_video_delta_first();
  test_chatrtc_video_malformed();
  test_chatrtc_video_key_pacing();
  test_chatrtc_video_group_already_there();
  test_chatrtc_video_stops();
  test_chatrtc_text_bytes();
  test_chatrtc_text_bounds();
  test_chatrtc_text_marker();
  test_chatrtc_up_through_hub();
  test_chatrtc_camera_off_and_on();
  test_chatrtc_up_noise();
  test_chatrtc_up_to_native();
}
