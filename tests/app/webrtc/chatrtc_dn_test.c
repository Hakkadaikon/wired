/* The room's media on its way to the browser: a native user2 (the frontend's
 * bytes) through the real hub and gate to user1 behind the bridge. */
#include "chatrtc_fixture.h"
#include "test.h"

/* user1 connected as peer 5, user2 native: its m-lines are 0, 3 and 6. */
static chatrtc_sess* rtx_dn_join(void) {
  chatrtc_sess* s;
  rtx_init(0);
  s = rtx_join(1, 5);
  rtx_nat_join();
  rtx_steps(2, 1);
  rtx_logs_clear();
  return s;
}

/* --- voice --- */

/* user2's voice Object seq, with prev as its 0x79 copy when given. */
static void rtx_dn_voice(u16 seq, const u8* prev, usz prev_n) {
  u8        p[16], b[64], props[16];
  usz       off = 0, n = 0;
  u64       type = 0;
  moqkvp    kv   = {.type = 0x79, .is_raw = 1, .raw = {prev, prev_n}};
  moqdg_obj g    = {
      .type = prev ? 0x09 : 0x08, .track_alias = 5, .object_id = seq};
  be_put_be16(p, seq);
  p[2] = 0xf8;
  p[3] = (u8)seq;
  if (prev) {
    moqkvp_put(wired_mspan_of(props, sizeof props), &n, &type, &kv);
  }
  g.payload = wired_span_of(p, 4);
  g.props   = wired_span_of(props, n);
  CHECK(moqdg_put(wired_mspan_of(b, sizeof b), &off, &g) == MOQDATA_OK);
  rtx_nat_dgram(wired_span_of(b, off));
}

static const rtx_ev* rtx_rtp_at(int m, usz i) {
  static const rtx_ev none;
  const rtx_ev*       e = rtx_nth(&rtx_br, 'r', 5, m, i);
  return e ? e : &none;
}

/* The frontend's own datagrams: Opus as it was, 960 samples on. */
static void test_chatrtc_dn_voice(void) {
  rtx_dn_join();
  rtx_nat_dgram(RTX_SPAN(chatrtcv_voice0));
  rtx_nat_dgram(RTX_SPAN(chatrtcv_voice1));
  CHECK(rtx_br.n == 2);
  CHECK(rtx_is(rtx_rtp_at(0, 0), RTX_SPAN(rtx_opus)));
  CHECK(rtx_is(rtx_rtp_at(0, 1), RTX_SPAN(rtx_opus2)));
  CHECK(rtx_rtp_at(0, 0)->flag == 1 && rtx_rtp_at(0, 1)->flag == 0);
  CHECK(rtx_rtp_at(0, 1)->ts - rtx_rtp_at(0, 0)->ts == 960);
}

/* One lost: its copy takes its place. Two lost, or no copy: a gap in the
 * sequence numbers, and the clock still right. */
static void test_chatrtc_dn_voice_loss(void) {
  u32 t0;
  rtx_dn_join();
  rtx_dn_voice(65534, 0, 0);
  t0 = rtx_rtp_at(0, 0)->ts;
  rtx_dn_voice(0, rtx_opus2, 2); /* 65535 lost */
  CHECK(rtx_br.n == 3 && rtx_is(rtx_rtp_at(0, 1), RTX_SPAN(rtx_opus2)));
  CHECK(rtx_rtp_at(0, 1)->ts == t0 + 960);
  CHECK(rtx_rtp_at(0, 2)->ts == t0 + 1920);
  rtx_dn_voice(2, 0, 0);
  CHECK(rtx_br.e[3].op == 's' && rtx_rtp_at(0, 3)->ts == t0 + 3840);
  rtx_dn_voice(5, rtx_opus2, 2);
  CHECK(rtx_br.e[5].op == 's' && rtx_br.n == 8);
  CHECK(rtx_rtp_at(0, 4)->ts == t0 + 5760 && rtx_rtp_at(0, 5)->ts == t0 + 6720);
  rtx_dn_voice(4, 0, 0); /* late */
  rtx_dn_voice(5, 0, 0); /* twice */
  CHECK(rtx_br.n == 8);
}

/* A pause, or a sender that starts over: the clock goes on by the time that
 * passed, with a marker. */
static void test_chatrtc_dn_voice_resumes(void) {
  u32 t0;
  rtx_dn_join();
  rtx_dn_voice(500, 0, 0);
  t0 = rtx_rtp_at(0, 0)->ts;
  rtx_step(1000);
  rtx_dn_voice(501, 0, 0);
  CHECK(rtx_rtp_at(0, 1)->flag == 1 && rtx_rtp_at(0, 1)->ts == t0 + 48000);
  rtx_dn_voice(0, 0, 0); /* 501 back */
  CHECK(rtx_rtp_at(0, 2)->flag == 1 && rtx_rtp_at(0, 2)->ts == t0 + 48960);
  rtx_dn_voice(1, 0, 0);
  CHECK(rtx_rtp_at(0, 3)->flag == 0 && rtx_br.n == 4);
}

/* Objects that are no Opus frame; the next good one is heard. */
static void test_chatrtc_dn_voice_malformed(void) {
  static const u8 empty[]  = {0x08, 5, 0, 1, 0};
  static const u8 one[]    = {0x08, 5, 0, 1, 0, 9};
  static const u8 noopus[] = {0x08, 5, 0, 1, 0, 0, 0xfb};
  static const u8 status[] = {0x28, 5, 0, 1, 3};
  chatrtc_sess*   s        = rtx_dn_join();
  rtx_nat_dgram(RTX_SPAN(one));
  rtx_nat_dgram(RTX_SPAN(empty));
  CHECK(rtx_br.n == 0);
  rtx_nat_dgram(RTX_SPAN(status));
  rtx_nat_dgram(RTX_SPAN(noopus));
  CHECK(rtx_count(&rtx_br, 'r', 5, -1) == 0);
  rtx_dn_voice(3, rtx_opus2, 0); /* an empty copy */
  CHECK(rtx_count(&rtx_br, 'r', 5, 0) == 1 && !s->shut);
}

/* --- video --- */

/* user2's camera is announced and subscribed to; the bridge has asked for a
 * Group. */
static chatrtc_sess* rtx_dn_camera(void) {
  /* PUBLISH_NAMESPACE .../user2/camera with Request ID 12 is stream 24 */
  chatrtc_sess* s = rtx_dn_join();
  rtx_nat_send(1, 24, RTX_SPAN(chatrtcv_pubns_camera), 0);
  rtx_steps(2, 1);
  CHECK(s->mate[0].sub[CHATRTC_CAMERA].st == CHATRTC_SUB_LIVE);
  rtx_br.n = 0;
  return s;
}

static u64 rtx_dn_sid; /* user2's data stream */

/* One chunk Object: seq idx count flags ts, the key part, two data bytes. */
static void rtx_dn_chunk(u16 seq, u16 idx, u16 count, int key) {
  static const u8 dim[] = {2, 0x80, 1, 0x68, 3, 'v', 'p', '8'};
  u8              p[32] = {0}, b[48];
  usz             n = 11, off = 0;
  be_put_be16(p, seq);
  be_put_be16(p + 2, idx);
  be_put_be16(p + 4, count);
  p[6] = (u8)key;
  if (key && idx == 0) {
    bytes_put(wired_mspan_of(p, sizeof p), &n, RTX_SPAN(dim));
  }
  p[n++] = (u8)seq;
  p[n++] = (u8)idx;
  moqdata_obj_put(wired_mspan_of(b, sizeof b), &off, 0, wired_span_of(p, n));
  rtx_nat_send(1, rtx_dn_sid, wired_span_of(b, off), 0);
}

static void rtx_dn_group(u64 sid, u64 group) {
  u8             b[32];
  usz            off = 0;
  moqdata_subhdr h   = {
      .type = 0x50, .track_alias = 19, .group_id = group, .priority = 128};
  moqdata_subhdr_put(wired_mspan_of(b, sizeof b), &off, &h);
  rtx_dn_sid = sid;
  rtx_nat_send(1, sid, wired_span_of(b, off), 0);
}

/* The frontend's own key frame (3 chunks) and delta: one RTP packet each,
 * which put together are the frames again. */
static void test_chatrtc_dn_video(void) {
  u8  f[1100];
  usz n = 0;
  rtx_dn_camera();
  rtx_nat_send(1, 26, RTX_SPAN(chatrtcv_camera_key), 0);
  rtx_nat_send(1, 26, RTX_SPAN(chatrtcv_video_delta), 0);
  CHECK(rtx_br.n == 4 && rtx_count(&rtx_br, 'r', 5, 3) == 4);
  for (usz i = 0; i < 3; i++) {
    const rtx_ev* e = rtx_rtp_at(3, i);
    CHECK(e->b[0] == (i ? 0x80 : 0x90) && e->b[1] == 0x80);
    CHECK(e->b[2] == 0x80 && e->b[3] == rtx_rtp_at(3, 0)->b[3]);
    CHECK(e->flag == (i == 2) && e->ts == rtx_rtp_at(3, 0)->ts);
    bytes_memcpy(f + n, e->b + 4, e->n - 4);
    n += e->n - 4;
  }
  CHECK(bytes_span_eq(wired_span_of(f, n), RTX_SPAN(chatrtcv_vp8_key)));
  CHECK(rtx_rtp_at(3, 0)->ts == (u32)(rtx_now * 90));
  CHECK(rtx_rtp_at(3, 3)->b[3] == rtx_rtp_at(3, 0)->b[3] + 1);
  CHECK(rtx_rtp_at(3, 3)->b[0] == 0x90 && rtx_rtp_at(3, 3)->flag == 1);
  CHECK(rtx_rtp_at(3, 3)->ts == rtx_rtp_at(3, 0)->ts + 1); /* same step */
}

/* An Object in pieces, a byte at a time, is the same frame. */
static void test_chatrtc_dn_video_in_pieces(void) {
  rtx_dn_camera();
  for (usz i = 0; i < sizeof chatrtcv_camera_key; i++) {
    rtx_nat_send(1, 26, wired_span_of(chatrtcv_camera_key + i, 1), 0);
  }
  rtx_step(1);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 3);
}

/* A missing chunk is one gap; nothing more until the next key frame. */
static void test_chatrtc_dn_video_gap(void) {
  rtx_dn_camera();
  rtx_dn_group(26, 100);
  rtx_dn_chunk(0, 0, 2, 1);
  rtx_dn_chunk(0, 1, 2, 1);
  rtx_dn_chunk(1, 0, 3, 0);
  rtx_dn_chunk(1, 2, 3, 0); /* chunk 1 missing */
  CHECK(rtx_br.n == 4 && rtx_br.e[3].op == 's' && rtx_br.e[3].m == 3);
  rtx_dn_chunk(2, 0, 1, 0);
  rtx_dn_chunk(3, 0, 1, 0);
  CHECK(rtx_br.n == 4);
  rtx_dn_group(30, 101);
  rtx_dn_chunk(4, 0, 1, 1);
  rtx_dn_chunk(5, 0, 1, 0);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 5);
  rtx_dn_chunk(7, 0, 1, 0); /* frame 6 missing */
  CHECK(rtx_br.e[rtx_br.n - 1].op == 's');
}

/* The old Group's tail after the new one began is dropped without a gap; a
 * new Group is shown from its key frame only. */
static void test_chatrtc_dn_video_old_group(void) {
  rtx_dn_camera();
  rtx_dn_group(26, 100);
  rtx_dn_chunk(0, 0, 1, 1);
  rtx_dn_group(30, 101);
  rtx_dn_chunk(2, 0, 1, 1);
  rtx_dn_sid = 26;
  rtx_dn_chunk(1, 0, 1, 0);
  CHECK(rtx_br.n == 2);
  rtx_dn_sid = 30;
  rtx_dn_chunk(3, 0, 1, 0);
  CHECK(rtx_br.n == 3 && rtx_count(&rtx_br, 'r', 5, 3) == 3);
}

/* A sender that comes back with an older clock is shown once the newer Group
 * stood still for 3 s. */
static void test_chatrtc_dn_video_restarted_sender(void) {
  chatrtc_sess* s   = rtx_dn_camera();
  chatrtc_obj   o   = {.group = 50};
  u8            p[] = {0, 9, 0,    0, 0,    1, 1,   0,   0,   0,
                       0, 2, 0x80, 1, 0x68, 3, 'v', 'p', '8', 7};
  o.payload         = RTX_SPAN(p);
  rtx_dn_group(26, 100);
  rtx_dn_chunk(0, 0, 1, 1);
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  CHECK(rtx_br.n == 1);
  rtx_step(3000);
  rtx_br.n = 0;
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 1);
}

/* A REQUEST_UPDATE on the stream of user2's camera PUBLISH (8). */
static int rtx_is_ngr(const rtx_ev* e) {
  return e->op == 's' && e->sid == 8 && e->b[0] == 0x02;
}

static usz rtx_ngr(void) {
  usz n = 0;
  for (usz i = 0; i < rtx_nat.n; i++) {
    n += rtx_is_ngr(&rtx_nat.e[i]) != 0;
  }
  return n;
}

/* user2 answers each of them, once (m: answered). */
static void rtx_nat_ok(void) {
  for (usz i = 0; i < rtx_nat.n; i++) {
    rtx_ev* e = &rtx_nat.e[i];
    if (rtx_is_ngr(e) && !e->m) {
      e->m = 1;
      rtx_nat_send(1, 8, RTX_SPAN(chatrtcv_request_ok), 0);
    }
  }
}

/* n steps of 20 ms, a PLI in each. */
static void rtx_pli_storm(int n) {
  while (n--) {
    chatrtc_on_keyreq(&rtx_c, 5, 3);
    rtx_step(20);
    rtx_nat_ok();
  }
}

/* A browser's PLI, and a picture that is broken, each ask the sender for a
 * Group, together at most every 2 s. */
static void test_chatrtc_dn_keyframe_requests(void) {
  rtx_dn_camera();
  CHECK(rtx_ngr() == 1); /* the first picture */
  rtx_nat_ok();
  rtx_dn_group(26, 100);
  rtx_dn_chunk(0, 0, 1, 1);
  rtx_steps(20, 100);
  CHECK(rtx_ngr() == 1);
  rtx_pli_storm(50); /* 1 s */
  CHECK(rtx_ngr() == 2);
  rtx_dn_group(30, 101);
  rtx_dn_chunk(1, 0, 1, 1);
  rtx_step(5000);
  CHECK(rtx_ngr() == 2); /* the key frame came, the PLIs are answered */
  rtx_pli_storm(1);
  CHECK(rtx_ngr() == 3);
  rtx_dn_group(34, 102);
  rtx_dn_chunk(2, 0, 1, 1);
  rtx_pli_storm(99);
  CHECK(rtx_ngr() == 3);
  rtx_pli_storm(1); /* 2 s after the last */
  CHECK(rtx_ngr() == 4);
  rtx_dn_group(38, 103);
  rtx_dn_chunk(3, 0, 1, 1);
  rtx_steps(50, 100);
  CHECK(rtx_ngr() == 4);
  chatrtc_on_keyreq(&rtx_c, 5, 4); /* nobody, no video, no m-line */
  chatrtc_on_keyreq(&rtx_c, 5, 1);
  chatrtc_on_keyreq(&rtx_c, 5, 9);
  chatrtc_on_keyreq(&rtx_c, 6, 3);
  rtx_steps(3, 100);
  CHECK(rtx_ngr() == 4);
}

/* A chunk the frontend's decoder would refuse counts as missing; the next key
 * frame is shown. */
static void test_chatrtc_dn_video_malformed(void) {
  static const u8 whole[] = {0, 1, 0,    0, 0,    1, 1,   0,   0,   0,
                             0, 2, 0x80, 1, 0x68, 3, 'v', 'p', '8', 7};
  chatrtc_sess*   s       = rtx_dn_camera();
  u8              p[sizeof whole];
  static u8       big[4000] = {0, 0, 0, 0, 0, 1, 0};
  chatrtc_obj     o         = {.group = 100};
  for (usz n = 0; n < sizeof whole; n++) {
    o.payload = wired_span_of(whole, n);
    chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  }
  o.payload = RTX_SPAN(p);
  bytes_memcpy(p, whole, sizeof p);
  p[3] = 1; /* idx == count */
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  p[3]  = 0;
  p[18] = '9'; /* another codec */
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  p[18] = '8';
  p[15] = 255; /* codec length past the end */
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  o.payload = RTX_SPAN(big);
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  CHECK(rtx_count(&rtx_br, 'r', 5, -1) == 0);
  o.payload = RTX_SPAN(whole);
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 1);
  big[1]    = 2; /* the next frame: the most a packet takes */
  o.payload = wired_span_of(big, 11 + 1100);
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 2);
  CHECK(rtx_rtp_at(3, 1)->n == 4 + 1100);
  big[1]    = 3; /* and the one after it: too long */
  o.payload = wired_span_of(big, 11 + 1101);
  chatrtc_vdn_obj(&rtx_c, s, 0, CHATRTC_CAMERA, &o);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 2);
}

/* --- chat --- */

/* user2's n-th message, as the frontend frames it: text "<n>". */
static void rtx_dn_text(u64 sid, u64 group) {
  u8             p[9] = {0xfe, 0, 0, 0, 0, 0, 0, 1, (u8)group}, b[40];
  usz            off  = 0;
  moqdata_subhdr h    = {
      .type = 0x50, .track_alias = 1, .group_id = group, .priority = 16};
  moqdata_subhdr_put(wired_mspan_of(b, sizeof b), &off, &h);
  moqdata_obj_put(wired_mspan_of(b, sizeof b), &off, 0, RTX_SPAN(p));
  rtx_nat_send(1, sid, wired_span_of(b, off), 1);
}

/* kind 0, from 2, the payload verbatim. */
static void rtx_want_text(usz i, u8 last) {
  const rtx_ev* e = rtx_nth(&rtx_br, 'm', 5, 0, i);
  CHECK(e && e->n == 11 && e->b[0] == 0 && e->b[1] == 2);
  CHECK(e && e->b[2] == 0xfe && e->b[10] == last);
}

/* Messages from before the join and after it: each once, in order, after the
 * "joined". */
static void test_chatrtc_dn_history_then_live(void) {
  rtx_init(0);
  rtx_nat_join();
  for (u64 i = 1; i <= 5; i++) {
    rtx_dn_text(22 + 4 * i, i);
  }
  rtx_step(1);
  rtx_join(1, 5);
  rtx_steps(10, 5);
  CHECK(rtx_nth(&rtx_br, 'm', 5, 0, 0)->b[0] == 1);
  for (u64 i = 6; i <= 8; i++) {
    rtx_dn_text(22 + 4 * i, i);
    rtx_step(1);
  }
  rtx_steps(10, 5);
  CHECK(rtx_count(&rtx_br, 'm', 5, 0) == 9);
  for (usz i = 1; i <= 8; i++) {
    rtx_want_text(i, (u8)i);
  }
  CHECK(rtx_reentered == 0);
}

/* A data channel that takes nothing yet: nothing is subscribed to, so the
 * history waits in the hub. */
static void test_chatrtc_dn_channel_opens_late(void) {
  rtx_init(0);
  rtx_nat_join();
  rtx_dn_text(26, 1);
  rtx_taking = 0;
  rtx_join(1, 5);
  rtx_steps(10, 5);
  rtx_taking = 1;
  rtx_steps(10, 5);
  CHECK(rtx_count(&rtx_br, 'm', 5, 0) == 2);
  rtx_want_text(1, 1);
}

/* The frontend's own message; an attachment's chunk, an empty Object and an
 * Object longer than any message are left out, what follows is not. */
static void test_chatrtc_dn_chat_payloads(void) {
  static u8     big[CHATRTC_OBJ_MAX + 1];
  static u8     wire[CHATRTC_OBJ_MAX + 64];
  chatrtc_obj   o   = {0};
  usz           off = 0;
  chatrtc_sess* s   = rtx_dn_join();
  rtx_nat_send(1, 26, RTX_SPAN(chatrtcv_chat), 1);
  rtx_steps(2, 1);
  CHECK(rtx_count(&rtx_br, 'm', 5, 0) == 1);
  chatrtc_msg_obj(&rtx_c, s, 0, CHATRTC_CHAT, &o);
  big[0]    = 0xfd;
  o.payload = wired_span_of(big, 20);
  chatrtc_msg_obj(&rtx_c, s, 0, CHATRTC_CHAT, &o);
  big[0]    = '{';
  o.payload = RTX_SPAN(big);
  chatrtc_msg_obj(&rtx_c, s, 0, CHATRTC_CHAT, &o);
  CHECK(rtx_count(&rtx_br, 'm', 5, 0) == 1);
  /* as the hub would hand over the longest one, header and all */
  {
    static const u8 hdr[] = {0x50, 1, 99, 16};
    bytes_put(RTX_MSPAN(wire), &off, RTX_SPAN(hdr));
    moqdata_obj_put(
        RTX_MSPAN(wire), &off, 0, wired_span_of(big, CHATRTC_OBJ_MAX));
  }
  CHECK(chatrtc_uni(&rtx_c, chatrtc_wt(s), wired_span_of(wire, off), 1) > 0);
  CHECK(rtx_count(&rtx_br, 'm', 5, 0) == 2);
  CHECK(rtx_br.e[rtx_br.n - 1].n == CHATRTC_OBJ_MAX + 2);
}

/* The product's own messages (the nickname's announcement) are not chat, bare
 * or framed as a text; one without text is. */
static void test_chatrtc_dn_chat_marker(void) {
  static const struct {
    u8  b[14];
    usz n, out;
  } t[] = {
      {{0, 'n', 'i', 'c', 'k', ':', 'e'}, 7, 0},
      {{0xef, 0xbb, 0xbf, 0, 'n'}, 5, 0},
      {{0xfe, 0, 0, 0, 1, 0, 0, 2, 0, 'n'}, 10, 0},
      {{0xfe, 0, 0, 0, 1, 0, 0, 5, 0xef, 0xbb, 0xbf, 0, 'n'}, 13, 0},
      {{0xfe, 0, 0, 0, 1, 1, 0, 0}, 8, 1},
      {{0xfe, 0, 0, 0, 1, 0, 0, 1, 'n'}, 9, 1},
      {{'n', 0}, 2, 1},
  };
  chatrtc_sess* s = rtx_dn_join();
  for (usz i = 0; i < sizeof t / sizeof t[0]; i++) {
    chatrtc_obj o = {.payload = wired_span_of(t[i].b, t[i].n)};
    usz         n = rtx_count(&rtx_br, 'm', 5, 0);
    chatrtc_msg_obj(&rtx_c, s, 0, CHATRTC_CHAT, &o);
    CHECK(rtx_count(&rtx_br, 'm', 5, 0) == n + t[i].out);
  }
  CHECK(rtx_c.drop_msg == 0);
}

/* A history with an attachment of 20000 bytes in the middle: it is skipped by
 * its length, whatever the pieces it comes in. */
static void rtx_dn_fetch(usz piece) {
  static u8     wire[30000], big[20000] = {0xfd};
  u8            t[9] = {0xfe, 0, 0, 0, 0, 0, 0, 1, 'a'};
  usz           off  = 0;
  i64           sid;
  chatrtc_sess* s   = rtx_dn_join();
  moqfetch_seq  seq = {.d23 = 1, .eor_timed_out = 1};
  moqfetch_hdr_put(RTX_MSPAN(wire), &off, s->mate[0].sub[CHATRTC_CHAT].rid);
  for (u64 i = 0; i < 3; i++) {
    moqfetch_obj o = {
        .flags        = 0x1f,
        .group        = i,
        .has_subgroup = 1,
        .priority     = 16,
        .payload      = i == 1 ? RTX_SPAN(big) : RTX_SPAN(t)};
    CHECK(moqfetch_obj_put(RTX_MSPAN(wire), &off, &seq, &o));
  }
  sid = chatrtc_uni(&rtx_c, chatrtc_wt(s), wired_span_of(wire, 1), 0);
  for (usz at = 1; at < off; at += piece) {
    chatrtc_send(
        &rtx_c, chatrtc_wt(s), (u64)sid,
        wired_span_of(wire + at, u64_min(piece, off - at)), 0);
  }
  CHECK(rtx_count(&rtx_br, 'm', 5, 0) == 2);
}

static void test_chatrtc_dn_history_skips_long(void) {
  rtx_dn_fetch(1);
  rtx_dn_fetch(8191);
  rtx_dn_fetch(30000);
}

/* --- hub streams that misbehave --- */

static i64 rtx_dn_uni(chatrtc_sess* s, wired_span d) {
  return chatrtc_uni(&rtx_c, chatrtc_wt(s), d, 0);
}

/* Unknown types, unknown aliases, garbage: read and dropped, the session
 * goes on. */
static void test_chatrtc_dn_bad_streams(void) {
  static const u8 type[]  = {0x0f, 1, 2, 3};
  static const u8 alias[] = {0x50, 63, 1, 16, 0, 2, 'h', 'i'};
  static const u8 fetch[] = {0x05, 63, 0x1f, 0, 0, 0, 16, 2, 'h', 'i'};
  static const u8 cut[]   = {0x50};
  /* A Properties Type with a length past everything */
  static const u8 props[] = {0x51, 1, 1, 16, 0, 0};
  chatrtc_sess*   s       = rtx_dn_join();
  rtx_dn_uni(s, RTX_SPAN(type));
  rtx_dn_uni(s, RTX_SPAN(alias));
  rtx_dn_uni(s, RTX_SPAN(fetch));
  rtx_dn_uni(s, RTX_SPAN(cut));
  rtx_dn_uni(s, RTX_SPAN(props));
  rtx_dn_uni(s, wired_span_of(0, 0));
  CHECK(rtx_br.n == 0 && !s->shut);
  rtx_nat_dgram(RTX_SPAN(chatrtcv_voice0));
  CHECK(rtx_br.n == 1);
}

/* An Object no buffer holds ends its stream, not the room: what follows on it
 * is dropped, other streams go on. */
static void test_chatrtc_dn_endless_object(void) {
  static const u8 head[] = {0x50, 1, 99, 16, 0, 0xc0, 0x80, 0x00}; /* 32768 */
  static const u8 next[] = {0x50, 1, 100, 16, 0, 2, 'h', 'i'};
  static u8       junk[20000];
  chatrtc_sess*   s   = rtx_dn_join();
  i64             sid = rtx_dn_uni(s, RTX_SPAN(head));
  for (int i = 0; i < 3; i++) {
    chatrtc_send(&rtx_c, chatrtc_wt(s), (u64)sid, RTX_SPAN(junk), 0);
  }
  CHECK(rtx_br.n == 0 && !s->shut);
  rtx_dn_uni(s, RTX_SPAN(next));
  CHECK(rtx_br.n == 1);
}

/* Objects are told apart by the alias SUBSCRIBE_OK names. */
static void test_chatrtc_dn_alias_of_subscribe_ok(void) {
  static const u8 ok99[] = {0x04, 0x02, 99, 0};
  u8              dg[sizeof chatrtcv_voice0];
  chatrtc_sess*   s = rtx_dn_join();
  chatrtc_sub*    b = &s->mate[0].sub[CHATRTC_AUDIO];
  bytes_memcpy(dg, chatrtcv_voice0, sizeof dg);
  dg[1] = 99;
  chatrtc_dgram(&rtx_c, chatrtc_wt(s), RTX_SPAN(dg));
  CHECK(rtx_br.n == 0);
  chatrtc_send(&rtx_c, chatrtc_wt(s), b->sid, RTX_SPAN(ok99), 0);
  chatrtc_dgram(&rtx_c, chatrtc_wt(s), RTX_SPAN(dg));
  CHECK(rtx_br.n == 1);
}

/* Nothing more of a participant once its announcement is gone, before the
 * step cancels the subscription. */
static void test_chatrtc_dn_stale_silent(void) {
  static const u8 done[] = {0x0e, 0x07, 1, 5, 'u', 's', 'e', 'r', '2'};
  chatrtc_sess*   s      = rtx_dn_join();
  chatrtc_send(&rtx_c, chatrtc_wt(s), s->subns_sid, RTX_SPAN(done), 0);
  rtx_nat_dgram(RTX_SPAN(chatrtcv_voice0));
  CHECK(rtx_br.n == 0);
}

/* More streams open than are read at once: the one idle the longest loses,
 * and what still comes on it is not taken for a new stream. */
static void test_chatrtc_dn_stream_slots(void) {
  static const u8 head[] = {0x50, 1, 99, 16};
  static const u8 body[] = {0, 2, 'h', 'i'};
  static const u8 fake[] = {0x50, 1, 99, 16, 0, 2, 'h', 'i'};
  chatrtc_sess*   s      = rtx_dn_join();
  i64             first  = rtx_dn_uni(s, RTX_SPAN(head));
  i64             kept   = rtx_dn_uni(s, RTX_SPAN(head));
  for (int i = 0; i < CHATRTC_RXS - 1; i++) {
    CHECK(
        chatrtc_send(&rtx_c, chatrtc_wt(s), (u64)kept, wired_span_of(0, 0), 0));
    rtx_dn_uni(s, RTX_SPAN(head));
  }
  chatrtc_send(&rtx_c, chatrtc_wt(s), (u64)first, RTX_SPAN(fake), 0);
  CHECK(rtx_br.n == 0);
  chatrtc_send(&rtx_c, chatrtc_wt(s), (u64)kept, RTX_SPAN(body), 1);
  CHECK(rtx_br.n == 1);
}

/* A browser that takes nothing: the hub keeps nothing for it, and everyone
 * else still hears. */
static void test_chatrtc_dn_dead_browser(void) {
  chatrtc_sess* s = rtx_dn_camera();
  chatrtc_sess* other;
  u64           sent;
  rtx_join(3, 6);
  rtx_steps(3, 1);
  rtx_taking = 0;
  for (u16 g = 0; g < 200; g++) {
    rtx_dn_group(30 + 4 * (u64)g, 1000 + g);
    rtx_dn_chunk(g, 0, 1, 1);
    rtx_nat_send(1, rtx_dn_sid, wired_span_of(0, 0), 1);
    rtx_dn_voice(g, 0, 0);
    rtx_dn_text(2002 + 4 * (u64)g, 5000 + g);
    sent = chatrtc_sent(&rtx_c, chatrtc_wt(s));
    rtx_step(20);
    rtx_nat_ok();
  }
  CHECK(!s->shut && sent > 200 * 30);
  rtx_taking = 1;
  rtx_logs_clear();
  rtx_dn_voice(200, 0, 0);
  other = &rtx_c.s[1];
  CHECK(!other->shut && rtx_count(&rtx_br, 'r', 6, 1) == 1);
  CHECK(rtx_count(&rtx_br, 'r', 5, 0) == 1 && rtx_reentered == 0);
}

/* Random chunks of the hub's side: streams, datagrams and control messages.
 * At worst the session ends (run under ASan and UBSan). */
static void test_chatrtc_dn_noise(void) {
  static u8     b[600];
  u32           x = 7;
  chatrtc_sess* s = rtx_dn_camera();
  for (int i = 0; i < 20000; i++) {
    static const u8 lead[] = {0x50, 0x05, 0x51, 0x08, 0x09, 0x0e, 0x04, 0x07};
    usz             n;
    x = x * 1103515245 + 12345;
    n = 2 + (x >> 8) % (i % 8 ? 30 : sizeof b - 2);
    for (usz k = 0; k < n; k++) {
      x    = x * 1103515245 + 12345;
      b[k] = (u8)(x >> 16) & (i & 1 ? 0xff : 0x1f);
    }
    b[0] = i & 2 ? lead[(x >> 20) & 7] : b[0];
    chatrtc_uni(&rtx_c, chatrtc_wt(s), wired_span_of(b, n), i & 4);
    chatrtc_send(
        &rtx_c, chatrtc_wt(s), 3 + 4 * (u64)((x >> 9) % 64),
        wired_span_of(b, n), 0);
    chatrtc_dgram(&rtx_c, chatrtc_wt(s), wired_span_of(b, n));
    if (i % 16 == 0) {
      chatrtc_send(
          &rtx_c, chatrtc_wt(s), 4 * (u64)((x >> 9) % 16), wired_span_of(b, n),
          0);
    }
    if (!chatrtc_live(s)) {
      s = rtx_dn_camera();
    }
    rtx_logs_clear();
  }
  CHECK(rtx_reentered == 0);
}

/* --- a later offer (rtc/chatrtc_line.c) --- */

/* Voice and camera go to the sections of the newest offer; the camera from a
 * key frame on, which its sender is asked for again. */
static void test_chatrtc_dn_sections_move(void) {
  chatrtc_sess* s = rtx_dn_camera();
  chatrtc_lines l = *rtx_lines(9);
  rtx_nat_ok();
  rtx_dn_group(26, 100);
  rtx_dn_chunk(0, 0, 1, 1);
  rtx_dn_voice(1, 0, 0);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 1);
  CHECK(rtx_count(&rtx_br, 'r', 5, 0) == 1);
  l.m[0] = 9;
  l.m[3] = 10;
  chatrtc_lines_set(s, &l);
  rtx_steps(2, 1);
  rtx_logs_clear();
  rtx_dn_voice(2, 0, 0);
  rtx_dn_group(30, 101);
  rtx_dn_chunk(1, 0, 1, 1);
  CHECK(rtx_count(&rtx_br, 'r', 5, 9) == 1);
  CHECK(rtx_count(&rtx_br, 'r', 5, 10) == 1);
  CHECK(rtx_br.n == 2 && !s->shut && !rtx_reentered);
}

/* A section the browser stops receiving on costs the room nothing more: the
 * subscription ends, and a new one begins when it receives again. */
static void test_chatrtc_dn_section_stops(void) {
  chatrtc_sess* s = rtx_dn_join();
  chatrtc_lines l = *rtx_lines(9);
  l.takes &= (u16)~1u;
  chatrtc_lines_set(s, &l);
  rtx_step(1);
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].st == CHATRTC_SUB_FREE);
  CHECK(s->mate[0].sub[CHATRTC_CHAT].st == CHATRTC_SUB_LIVE);
  rtx_dn_voice(1, 0, 0);
  CHECK(rtx_count(&rtx_br, 'r', 5, -1) == 0);
  chatrtc_lines_set(s, rtx_lines(9));
  rtx_steps(2, 1);
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].st == CHATRTC_SUB_LIVE);
  rtx_dn_voice(2, 0, 0);
  CHECK(rtx_count(&rtx_br, 'r', 5, 0) == 1);
  /* an offer that changes nothing leaves every subscription alone */
  u64 sid = s->mate[0].sub[CHATRTC_AUDIO].sid;
  chatrtc_lines_set(s, rtx_lines(9));
  rtx_steps(2, 1);
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].sid == sid);
}

/* --- rates --- */

/* While the path has no room for video its sender is not asked for a key
 * frame; once there is, it is. */
static void test_chatrtc_dn_no_room_no_key(void) {
  rtx_dn_camera();
  rtx_nat_ok();
  rtx_dn_group(26, 100);
  rtx_taking = 0;
  rtx_dn_chunk(0, 0, 1, 1); /* over the budget: the picture is broken */
  rtx_taking = 1;
  rtx_wants  = 0;
  rtx_nat.n  = 0;
  rtx_pli_storm(200);
  CHECK(rtx_ngr() == 0);
  rtx_wants = 1;
  rtx_step(20);
  CHECK(rtx_ngr() == 1);
}

static u16 rtx_pid(usz i) {
  return be_get_be16(rtx_rtp_at(3, i)->b + 2) & 0x7FFF;
}

/* Frames the path has no room for are no loss: no sequence number is left
 * out, and the next picture's PictureID follows the last one shown (RFC 7741
 * 4.2), also when the cut came inside a frame. */
static void test_chatrtc_dn_left_out_ids(void) {
  u16 first;
  rtx_dn_camera();
  rtx_nat_ok();
  rtx_dn_group(26, 100);
  rtx_dn_chunk(0, 0, 1, 1);
  first      = rtx_pid(0);
  rtx_taking = 0;
  rtx_dn_chunk(1, 0, 1, 0);
  rtx_dn_group(30, 101); /* and a whole Group */
  rtx_dn_chunk(0, 0, 1, 1);
  rtx_taking = 1;
  rtx_br.n   = 0;
  rtx_dn_chunk(1, 0, 1, 0);
  CHECK(rtx_br.n == 0); /* nothing before a key frame */
  rtx_dn_group(34, 102);
  rtx_dn_chunk(0, 0, 2, 1);
  CHECK(rtx_count(&rtx_br, 'r', 5, 3) == 1);
  CHECK(rtx_pid(0) == ((first + 1) & 0x7FFF));
  rtx_taking = 0;
  rtx_dn_chunk(0, 1, 2, 1); /* cut after its first packet */
  rtx_taking = 1;
  rtx_br.n   = 0;
  rtx_dn_group(38, 103);
  rtx_dn_chunk(0, 0, 1, 1);
  CHECK(rtx_pid(0) == ((first + 2) & 0x7FFF));
  CHECK(rtx_count(&rtx_br, 's', 5, 3) == 0);
}

void test_chatrtc_dn(void) {
  test_chatrtc_dn_left_out_ids();
  test_chatrtc_dn_sections_move();
  test_chatrtc_dn_section_stops();
  test_chatrtc_dn_no_room_no_key();
  test_chatrtc_dn_voice();
  test_chatrtc_dn_voice_loss();
  test_chatrtc_dn_voice_resumes();
  test_chatrtc_dn_voice_malformed();
  test_chatrtc_dn_video();
  test_chatrtc_dn_video_in_pieces();
  test_chatrtc_dn_video_gap();
  test_chatrtc_dn_video_old_group();
  test_chatrtc_dn_video_restarted_sender();
  test_chatrtc_dn_keyframe_requests();
  test_chatrtc_dn_video_malformed();
  test_chatrtc_dn_history_then_live();
  test_chatrtc_dn_channel_opens_late();
  test_chatrtc_dn_chat_payloads();
  test_chatrtc_dn_chat_marker();
  test_chatrtc_dn_history_skips_long();
  test_chatrtc_dn_bad_streams();
  test_chatrtc_dn_endless_object();
  test_chatrtc_dn_alias_of_subscribe_ok();
  test_chatrtc_dn_stale_silent();
  test_chatrtc_dn_stream_slots();
  test_chatrtc_dn_dead_browser();
  test_chatrtc_dn_noise();
}
