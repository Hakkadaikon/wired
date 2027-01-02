#include <string.h>

#include "app/webrtc/rtcpeer_fixture.h"

/* Offers that change a session that runs (RFC 3264 8, RFC 9429 5.8.3). */

static int rtcpert_send(usz m, const char* s) {
  return wired_rtc_send_rtp(
      &rtcpet_r, (usz)rtcpet_b1.peer, m, 960, 0, rtcpet_cs(s));
}

static int rtcpert_msg(const char* s) {
  return wired_rtc_send_msg(&rtcpet_r, (usz)rtcpet_b1.peer, 1, rtcpet_cs(s));
}

/* m hears s from the browser. */
static int rtcpert_hears(usz m, const char* s) {
  int     was = rtcpet_a.rtps;
  rtp_hdr h   = rtcpet_audio(&rtcpet_b1, m, s);
  rtcpet_feed(&rtcpet_b1.at, rtcpet_rtp_dg(&rtcpet_b1, m, h, 1));
  return rtcpet_a.rtps == was + 1 && rtcpet_a.m == m;
}

/* The browser gets s on section m, under the SSRC of the answer. */
static int rtcpert_gets(usz m, const char* s) {
  int was = rtcpet_b1.rtp_n;
  int ok  = rtcpert_send(m, s);
  rtcpet_pump(&rtcpet_b1);
  return ok && rtcpet_b1.rtp_n == was + 1 &&
         rtcpet_b1.rtp.ssrc == rtcpet_b1.ssrc[m];
}

/* The i-th m= line of the answer has port 0. */
static int rtcpert_rejected(int i) {
  const char* p = rtcpet_attr("\r\nm=", i);
  while (p && *p != ' ') {
    p++;
  }
  return p && p[1] == '0' && p[2] == ' ';
}

static int rtcpert_same_connection(void) {
  return rtcpet_a.ups == 1 && rtcpet_a.gones == 0;
}

/* ---- sections come and go ---- */

/* RFC 3264 8.1: new sections follow the old ones, on the same transport. */
static void test_rtcpeer_reoffer_adds_media(void) {
  rtcpet_up("Ad");
  rtcpet_turn(&rtcpet_b1, "AdAV");
  CHECK(!rtcpert_rejected(2) && !rtcpert_rejected(3));
  CHECK(rtcpert_hears(0, "old") && rtcpert_hears(2, "new"));
  CHECK(rtcpert_gets(0, "old") && rtcpert_gets(2, "new"));
  CHECK(rtcpert_gets(3, "\x10new"));
  CHECK(rtcpet_b1.ssrc[2] != rtcpet_b1.ssrc[0]);
  CHECK(rtcpert_same_connection() && rtcpet_b1.bad == 0);
}

/* RFC 8839 4.2.1.2: later answers name our address of the pair in use. */
static void test_rtcpeer_reoffer_default_address(void) {
  const rtcaddr v6 = {{0x20, 1, 0xd, 0xb8, [15] = 9}, 50000, 1};
  rtcpet_up("AVd");
  rtcpet_turn(&rtcpet_b1, "AVd");
  CHECK(rtcpet_attr("\r\nc=IN IP4 192.0.2.1\r", 2) != 0);
  rtcpet_move(&rtcpet_b1, &v6);
  rtcpet_turn(&rtcpet_b1, "AVd");
  CHECK(rtcpet_attr("\r\nc=IN IP6 2001:DB8:0:0:0:0:0:0\r", 2) != 0);
  CHECK(!rtcpet_attr("\r\nc=IN IP4 ", 0));
  rtcpet_move(&rtcpet_b1, &rtcpet_a1);
  rtcpet_turn(&rtcpet_b1, "AVd");
  CHECK(rtcpet_attr("\r\nc=IN IP4 192.0.2.1\r", 2) != 0);
}

/* A peer that began with a data channel alone has SRTP keys all the same:
 * browsers offer use_srtp always. */
static void test_rtcpeer_reoffer_media_after_data(void) {
  rtcpet_up("d");
  rtcpet_channel(&rtcpet_b1);
  rtcpet_turn(&rtcpet_b1, "dA");
  CHECK(rtcpert_hears(1, "new") && rtcpert_gets(1, "new"));
  CHECK(rtcpert_msg("still") && rtcpert_same_connection());
}

/* RFC 5764 4.2: without them there is nothing to send media with. */
static void test_rtcpeer_reoffer_media_without_keys(void) {
  rtcpet_up("d");
  rtcpet_slot(&rtcpet_b1)->g.out.profile = 0;
  CHECK(!rtcpet_reoffer(&rtcpet_b1, "dA", dtlsfx_cli_fp));
  CHECK(rtcpet_reoffer(&rtcpet_b1, "d", dtlsfx_cli_fp));
}

/* RFC 3264 8.2: port 0 in, port 0 out, and no more media for it. When it
 * comes back it goes on where it was (RFC 7714 8.4). */
static void test_rtcpeer_reoffer_stops_media(void) {
  u32 ssrc;
  u16 seq;
  rtcpet_up("AAd");
  CHECK(rtcpert_gets(1, "before") && rtcpert_hears(1, "before"));
  ssrc = rtcpet_b1.ssrc[1];
  seq  = rtcpet_b1.rtp.seq;
  rtcpet_turn(&rtcpet_b1, "Axd");
  CHECK(rtcpert_rejected(1) && !rtcpert_rejected(0) && !rtcpert_rejected(2));
  CHECK(!rtcpert_send(1, "no") && !rtcpert_hears(1, "no"));
  CHECK(rtcpert_gets(0, "on") && rtcpert_hears(0, "on"));
  rtcpet_turn(&rtcpet_b1, "AAd");
  CHECK(rtcpert_gets(1, "again") && rtcpert_hears(1, "again"));
  CHECK(rtcpet_b1.ssrc[1] == ssrc);
  CHECK(rtcpet_b1.rtp.seq == (u16)(seq + 1));
  CHECK(rtcpert_same_connection() && rtcpet_b1.bad == 0);
}

/* RFC 9429 5.2.2: a later section of another kind may take the place. It
 * sends under a new SSRC. */
static void test_rtcpeer_reoffer_recycles_section(void) {
  u32 was;
  rtcpet_up("AAd");
  was = rtcpet_b1.ssrc[1];
  rtcpet_turn(&rtcpet_b1, "Axd");
  rtcpet_o.mid_up[1] = 4;
  rtcpet_turn(&rtcpet_b1, "AVd");
  CHECK(rtcpet_b1.ssrc[1] && rtcpet_b1.ssrc[1] != was);
  CHECK(rtcpert_gets(1, "\x10video"));
  CHECK(rtcpet_b1.rtp.ext.n && rtcpet_b1.rtp.ext.p[1] == '5');
  CHECK(!rtcpert_hears(1, "audio"));
  CHECK(rtcpert_hears(0, "on") && rtcpert_same_connection());
}

/* RFC 3264 8.4: held, and back again. */
static void test_rtcpeer_reoffer_holds(void) {
  static const struct {
    char kind;
    int  gets, hears;
  } t[]        = {{'i', 0, 0}, {'s', 0, 1}, {'a', 1, 0}, {'A', 1, 1}};
  char kinds[] = "Ad";
  rtcpet_up("Ad");
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    kinds[0] = t[i].kind;
    rtcpet_turn(&rtcpet_b1, kinds);
    CHECK(!rtcpert_rejected(0));
    CHECK(rtcpert_hears(0, "x") == t[i].hears);
    CHECK(rtcpert_send(0, "x") == t[i].gets);
  }
  CHECK(rtcpert_same_connection());
}

/* A third audio section is taken, but not received on; those that are heard
 * stay so, in whatever order they come back. */
static void test_rtcpeer_reoffer_keeps_receivers(void) {
  rtcpet_up("aAA");
  rtcpet_turn(&rtcpet_b1, "AAA");
  CHECK(!rtcpert_hears(0, "no"));
  CHECK(rtcpert_hears(1, "b") && rtcpert_hears(2, "c"));
  rtcpet_turn(&rtcpet_b1, "AxA");
  CHECK(rtcpert_hears(0, "a") && rtcpert_hears(2, "c"));
}

/* ---- the data channel ---- */

/* RFC 8841 9.3: port 0 ends the association and leaves the connection. */
static void test_rtcpeer_reoffer_stops_data(void) {
  rtcpet_up("Ad");
  rtcpet_channel(&rtcpet_b1);
  CHECK(rtcpert_msg("x"));
  rtcpet_turn(&rtcpet_b1, "Ax");
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.chan == -1); /* the browser got the ABORT */
  CHECK(!rtcpert_msg("no"));
  CHECK(rtcpert_gets(0, "on") && rtcpert_hears(0, "on"));
  rtcpet_wait(&rtcpet_b1, 2000);
  CHECK(rtcpert_same_connection());
}

static void test_rtcpeer_reoffer_adds_data(void) {
  rtcpet_up("A");
  CHECK(!rtcpert_msg("no"));
  rtcpet_turn(&rtcpet_b1, "Ad");
  CHECK(rtcpet_attr("a=sctp-port:5000\r", 0) != 0);
  rtcpet_channel(&rtcpet_b1);
  CHECK(rtcpert_msg("yes"));
  rtcpet_wait(&rtcpet_b1, 50);
  CHECK(rtcpet_b1.msgs == 1 && rtcpert_same_connection());
}

/* RFC 8841 10.3: another a=sctp-port is another association, which needs
 * another pair of ports. An offer that names the same one keeps it. */
static void test_rtcpeer_reoffer_restarts_data(void) {
  rtcpet_up("Ad");
  rtcpet_channel(&rtcpet_b1);
  rtcpet_turn(&rtcpet_b1, "AdA");
  CHECK(rtcpet_attr("a=sctp-port:5000\r", 0) && rtcpert_msg("same"));
  rtcpet_o.sctp = 5002;
  rtcpet_turn(&rtcpet_b1, "AdA");
  CHECK(rtcpet_attr("a=sctp-port:5001\r", 0) != 0);
  CHECK(!rtcpert_msg("no"));
  rtcpet_pump(&rtcpet_b1);
  rtcpet_b1.msgs = 0;
  rtcpet_channel_at(&rtcpet_b1, 5002, 5001);
  CHECK(rtcpert_msg("new"));
  rtcpet_wait(&rtcpet_b1, 50);
  CHECK(rtcpet_b1.msgs == 1 && rtcpert_same_connection());
}

/* ---- payload types ---- */

/* RFC 3264 8.3.2: a new number for the codec is fine, and the old one is
 * still heard; a number never changes its codec. */
static void test_rtcpeer_reoffer_payload_types(void) {
  rtp_hdr h;
  rtcpet_up("AVd");
  rtcpet_o.opus = 109;
  rtcpet_turn(&rtcpet_b1, "AVd");
  CHECK(rtcpert_gets(0, "new") && rtcpet_b1.rtp.pt == 109);
  CHECK(rtcpert_hears(0, "new"));
  h    = rtcpet_audio(&rtcpet_b1, 0, "old");
  h.pt = 111;
  rtcpet_feed(&rtcpet_b1.at, rtcpet_rtp_dg(&rtcpet_b1, 0, h, 1));
  CHECK(rtcpet_a.rtps == 2);
  h    = rtcpet_audio(&rtcpet_b1, 0, "other codec");
  h.pt = 96;
  rtcpet_feed(&rtcpet_b1.at, rtcpet_rtp_dg(&rtcpet_b1, 0, h, 1));
  CHECK(rtcpet_a.rtps == 2);
  rtcpet_o.vp8 = 111;
  CHECK(!rtcpet_reoffer(&rtcpet_b1, "AVd", dtlsfx_cli_fp));
}

/* ---- refused offers ---- */

static rtcpeer_gen rtcpert_was;

static void rtcpert_keep(void) {
  bytes_memcpy(&rtcpert_was, &rtcpet_slot(&rtcpet_b1)->g, sizeof rtcpert_was);
  rtcpet_drop();
}

/* Not one octet of the peer changed, and nothing was sent. */
static int rtcpert_untouched(void) {
  return rtcpet_out_n == 0 &&
         bytes_span_eq(
             wired_span_of((const u8*)&rtcpert_was, sizeof rtcpert_was),
             wired_span_of(
                 (const u8*)&rtcpet_slot(&rtcpet_b1)->g, sizeof rtcpert_was));
}

static int rtcpert_refuses(const char* kinds) {
  int ok = !rtcpet_reoffer(&rtcpet_b1, kinds, dtlsfx_cli_fp);
  return ok && rtcpet_ans_n == 0 && rtcpert_untouched();
}

/* RFC 3264 8: as many sections at least, each as it was. */
static void test_rtcpeer_reoffer_refuses_sections(void) {
  rtcpet_up("AVd");
  rtcpert_keep();
  CHECK(rtcpert_refuses("AV"));  /* one is missing */
  CHECK(rtcpert_refuses("VAd")); /* other kinds */
  CHECK(rtcpert_refuses("AdV")); /* in other places */
  CHECK(rtcpert_refuses("xxx")); /* none left */
  rtcpet_o.mid_up[1] = 5;        /* another a=mid */
  CHECK(rtcpert_refuses("AVd"));
  rtcpet_o.mid_up[1] = 0;
  rtcpet_o.ext       = 5; /* RFC 8285 7: another ID */
  CHECK(rtcpert_refuses("AVd"));
  rtcpet_o.ext = 4;
  CHECK(rtcpet_reoffer(&rtcpet_b1, "AVd", dtlsfx_cli_fp));
}

/* An offer whose i-th audio section has a codec that is not taken. */
static int rtcpert_reoffer_without(int i) {
  static const char opus[] = "opus/48000/2";
  wired_obuf        o      = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
  char*             p      = rtcpet_sdp;
  usz               n;
  rtcpet_o.ver++;
  n = rtcpet_offer(&rtcpet_b1, "AVAd", dtlsfx_cli_fp);
  while ((p = strstr(p, opus)) != 0 && i-- > 0) {
    p++;
  }
  CHECK(p != 0);
  bytes_memcpy(p, "G722/80000/2", sizeof opus - 1);
  n = (usz)wired_rtc_reoffer(
      &rtcpet_r, rtcpet_now, (usz)rtcpet_b1.peer,
      wired_span_of((const u8*)rtcpet_sdp, n), &o);
  rtcpet_ans[o.len] = 0;
  rtcpet_ans_n      = o.len;
  return (int)n;
}

/* RFC 9143 7.3.3: the offerer-tagged section, the first of the group, is not
 * rejected alone in a later offer: the offer is refused as a whole. Another
 * section is rejected. */
static void test_rtcpeer_reoffer_tagged_kept(void) {
  rtcpet_up("AVAd");
  rtcpert_keep();
  CHECK(!rtcpert_reoffer_without(0));
  CHECK(rtcpet_ans_n == 0 && rtcpert_untouched());
  CHECK(rtcpert_hears(0, "on") && rtcpert_gets(0, "on"));
  CHECK(rtcpert_reoffer_without(1));
  CHECK(rtcpert_rejected(2) && !rtcpert_rejected(0) && !rtcpert_rejected(1));
}

/* RFC 3264 8, 11: the session id stays and the version goes up, unless the
 * offer is the last one again. */
static void test_rtcpeer_reoffer_version(void) {
  rtcpet_up("Ad");
  rtcpet_o.ver = 9; /* more than one step: some offers never reach us */
  rtcpet_turn(&rtcpet_b1, "Ad"); /* 10 */
  CHECK(rtcpet_attr(" 1 IN IP4", 0) != 0);
  rtcpert_keep();
  rtcpet_o.ver = 10 - 1; /* rtcpet_reoffer adds one */
  CHECK(rtcpet_reoffer(&rtcpet_b1, "Ad", dtlsfx_cli_fp));
  CHECK(rtcpet_attr(" 1 IN IP4", 0) != 0 && rtcpert_untouched());
  rtcpet_o.ver = 10 - 1;
  CHECK(rtcpert_refuses("AdA"));
  rtcpet_o.ver = 10 - 2;
  CHECK(rtcpert_refuses("Ad"));
  rtcpet_o.ver  = 20;
  rtcpet_o.sess = 78;
  CHECK(rtcpert_refuses("Ad"));
}

/* RFC 8839 4.4.2.1: the agents' options change with a restart only. */
static void test_rtcpeer_reoffer_ice_options(void) {
  rtcpet_reset();
  rtcpet_o.ice_opt = "trickle";
  rtcpet_o.pacing  = 50;
  rtcpet_connect(&rtcpet_b1, "Ad");
  rtcpert_keep();
  rtcpet_o.ice_opt = "ice2";
  CHECK(rtcpert_refuses("Ad"));
  rtcpet_o.ice_opt = "trickle";
  rtcpet_o.pacing  = 20;
  CHECK(rtcpert_refuses("Ad"));
  rtcpet_o.ice_opt = "ice2";
  rtcpet_b1.ufrag[3]++;
  rtcpet_b1.pwd[0]++;
  rtcpet_turn(&rtcpet_b1, "Ad");
  rtcpet_move(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* An answer that does not fit: the offer did not happen, and may come
 * again. */
static void test_rtcpeer_reoffer_no_room(void) {
  static u8 tiny[300];
  usz       n;
  rtcpet_up("Ad");
  rtcpert_keep();
  rtcpet_o.ver++;
  rtcpet_b1.ufrag[3]++;
  n = rtcpet_offer(&rtcpet_b1, "xdVA", dtlsfx_cli_fp);
  for (usz cap = 0; cap <= sizeof tiny; cap += 50) {
    wired_obuf o = obuf_of(tiny, cap);
    CHECK(!wired_rtc_reoffer(
        &rtcpet_r, rtcpet_now, (usz)rtcpet_b1.peer,
        wired_span_of((u8*)rtcpet_sdp, n), &o));
    CHECK(o.len == 0 && rtcpert_untouched());
  }
  rtcpet_o.ver--;
  rtcpet_turn(&rtcpet_b1, "xdVA");
  CHECK(rtcpert_gets(3, "yes"));
}

/* ---- from callbacks ---- */

static const char* rtcpert_next;
static int         rtcpert_ok, rtcpert_more;

/* Another offer while the peer is at work, and one right behind it. */
static void rtcpert_inside(usz peer) {
  (void)peer;
  if (rtcpert_next) {
    const char* k = rtcpert_next;
    rtcpert_next  = 0;
    rtcpert_ok    = rtcpet_reoffer(&rtcpet_b1, k, dtlsfx_cli_fp);
    rtcpert_more  = rtcpet_reoffer(&rtcpet_b1, k, dtlsfx_cli_fp);
  }
}

static void test_rtcpeer_reoffer_from_on_msg(void) {
  rtcpet_up("Ad");
  rtcpet_channel(&rtcpet_b1);
  rtcpet_in_msg = rtcpert_inside;
  rtcpert_next  = "Ax";
  CHECK(rtcdc_send(
      &rtcpet_b1.dc, rtcpet_now, (u16)rtcpet_b1.chan, 1, rtcpet_cs("bye"),
      rtcpet_dio(&rtcpet_b1)));
  CHECK(rtcpert_ok && !rtcpert_more);
  CHECK(!rtcpert_msg("no") && rtcpert_same_connection());
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.chan == -1);
  CHECK(rtcpet_reoffer(&rtcpet_b1, "Ax", dtlsfx_cli_fp));
}

/* Packets behind a gap come out in one go; the second of them is no longer
 * wanted. */
static void test_rtcpeer_reoffer_from_on_rtp(void) {
  static u8  gap[200];
  wired_span dg;
  rtcpet_up("Ad");
  CHECK(rtcpert_hears(0, "1"));
  dg = rtcpet_rtp_dg(&rtcpet_b1, 0, rtcpet_audio(&rtcpet_b1, 0, "2"), 1);
  bytes_memcpy(gap, dg.p, dg.n);
  dg.p = gap;
  for (int i = 0; i < 2; i++) {
    rtp_hdr late = rtcpet_audio(&rtcpet_b1, 0, "3");
    rtcpet_feed(&rtcpet_b1.at, rtcpet_rtp_dg(&rtcpet_b1, 0, late, 1));
  }
  CHECK(rtcpet_a.rtps == 1);
  rtcpet_in_rtp = rtcpert_inside;
  rtcpert_next  = "xd";
  rtcpet_feed(&rtcpet_b1.at, dg);
  CHECK(rtcpert_ok && rtcpet_a.rtps == 2);
  CHECK(rtcpert_same_connection());
}

/* ---- SSRCs ---- */

/* RFC 7714 8.4: none of ours comes a second time under the key. When the
 * list of them is full, an offer that needs a new one is refused and the
 * session goes on. */
static void test_rtcpeer_reoffer_ssrc_history(void) {
  const rtcpeer_gen* g;
  int                n = 0;
  rtcpet_up("Axd");
  g = &rtcpet_slot(&rtcpet_b1)->g;
  while (n < 100 &&
         rtcpet_reoffer(&rtcpet_b1, n % 2 ? "AVd" : "AAd", dtlsfx_cli_fp)) {
    rtcpet_turn(&rtcpet_b1, "Axd");
    n++;
  }
  CHECK(g->issued_n == SRTP_SSRC_MAX && n == SRTP_SSRC_MAX - 2);
  for (usz i = 0; i < g->issued_n; i++) {
    CHECK(!u32_in(g->issued[i], g->issued, i));
  }
  rtcpet_turn(&rtcpet_b1, "Axd");
  CHECK(rtcpert_gets(0, "on") && rtcpert_hears(0, "on"));
  CHECK(rtcpert_same_connection());
}

/* ---- what belongs to a section ---- */

/* A video packet of section m comes. */
static void rtcpert_films(usz m) {
  rtp_hdr h = rtcpet_audio(&rtcpet_b1, m, "\x10v");
  h.pt      = 96;
  rtcpet_feed(&rtcpet_b1.at, rtcpet_rtp_dg(&rtcpet_b1, m, h, 1));
}

/* What a REMB makes of 50 Mbit/s, which is no limit: 18 bits of it. */
#define RTCPERT_OPEN 49999

/* The last REMB of the next 2 s in kbit/s, 0 = none. */
static u64 rtcpert_told(void) {
  u64      bps = 0;
  usz      off = 0;
  rtcp_pkt k;
  rtcpet_listen(&rtcpet_b1);
  rtcpet_wait(&rtcpet_b1, 2000);
  while (rtcp_next(rtcpet_heard(&rtcpet_b1), &off, &k)) {
    (void)rtcp_get_remb(&k, &bps);
  }
  return bps / 1000;
}

/* Two cameras, the first at most 500 kbit/s; what has no limit has 2500 then,
 * and the voice 64. */
static void rtcpert_limited(void) {
  rtcpet_up("AVVd");
  rtcpet_o.remb = 1;
  rtcpet_turn(&rtcpet_b1, "AVVd");
  rtcpert_films(1);
  rtcpert_films(2);
  CHECK(wired_rtc_limit(&rtcpet_r, (usz)rtcpet_b1.peer, 1, 500));
  CHECK(rtcpert_told() == 3064);
}

/* wired_rtc_limit is for the stream it was asked for: it ends when the
 * browser stops to send there, or stops to take REMB, or sends another one in
 * its place (RFC 3264 8.2). */
static void test_rtcpeer_reoffer_ends_limit(void) {
  static const char* const t[] = {"AvVd", "AjVd", "AxVd", "AVVd"};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    rtcpert_limited();
    rtcpet_turn(&rtcpet_b1, t[i]);
    CHECK(rtcpert_told() == (i < 3 ? RTCPERT_OPEN : 3064));
  }
  rtcpert_limited(); /* rejected, and another camera there */
  rtcpet_turn(&rtcpet_b1, "AxVd");
  rtcpet_o.mid_up[1] = 9;
  rtcpet_turn(&rtcpet_b1, "AVVd");
  rtcpert_films(1);
  CHECK(rtcpert_told() == RTCPERT_OPEN);
  rtcpert_limited();
  rtcpet_o.remb = 0;
  rtcpet_turn(&rtcpet_b1, "AVVd");
  CHECK(rtcpert_told() == 0);
  rtcpet_o.remb = 1;
  rtcpet_turn(&rtcpet_b1, "AVVd");
  CHECK(rtcpert_told() == RTCPERT_OPEN);
}

/* No limit is always possible; a limit only where something is sent. */
static void test_rtcpeer_limit_zero(void) {
  rtcpert_limited();
  rtcpet_turn(&rtcpet_b1, "AvVd");
  for (usz m = 0; m < 5; m++) {
    CHECK(wired_rtc_limit(&rtcpet_r, (usz)rtcpet_b1.peer, m, 0));
    CHECK(wired_rtc_limit(&rtcpet_r, (usz)rtcpet_b1.peer, m, 9) == (m == 2));
  }
  CHECK(wired_rtc_limit(&rtcpet_r, (usz)rtcpet_b1.peer, ~(usz)0, 0));
  CHECK(!wired_rtc_limit(&rtcpet_r, 9999, 0, 0));
}

/* A key frame is asked for only where one can be sent: not on a section that
 * was cut or asked, and is then held; but when it goes on. */
static void test_rtcpeer_reoffer_held_asks_no_key(void) {
  for (int cut = 0; cut < 2; cut++) {
    int was;
    rtcpet_up("AVd");
    if (cut) {
      rtcpeer_cc_take(rtcpet_slot(&rtcpet_b1));
      (void)rtcpeer_cc_do_cut(rtcpet_slot(&rtcpet_b1), 1);
    } else {
      rtcpeer_key_want(rtcpet_slot(&rtcpet_b1), 1);
    }
    was = rtcpet_a.keyreqs;
    rtcpet_turn(&rtcpet_b1, "Ajd");
    rtcpet_wait(&rtcpet_b1, 10000);
    CHECK(rtcpet_a.keyreqs == was);
    rtcpet_turn(&rtcpet_b1, "AVd");
    rtcpet_wait(&rtcpet_b1, 400);
    CHECK(rtcpet_a.keyreqs == was + cut);
  }
}

static void rtcpert_pli(u32 media) {
  u8         buf[100];
  wired_obuf o = obuf_of(buf, sizeof buf);
  CHECK(rtcp_put_pli(&o, 1000, media));
  rtcpet_rtcp(&rtcpet_b1, &o);
  rtcpet_wait(&rtcpet_b1, 2 * WIRED_RTC_KEYREQ_MS);
}

/* A browser that asked just before the hold reached us: nobody is told to
 * send a key frame that goes nowhere. Afterwards it may ask again. */
static void test_rtcpeer_reoffer_held_key(void) {
  rtcpet_br* b = &rtcpet_b1;
  u32        ssrc;
  rtcpet_up("AVd");
  ssrc = b->ssrc[1];
  rtcpet_turn(b, "Ajd");
  rtcpert_pli(ssrc);
  CHECK(rtcpet_a.keyreqs == 0);
  rtcpet_turn(b, "AVd");
  CHECK(b->ssrc[1] == ssrc);
  rtcpert_pli(ssrc);
  CHECK(rtcpet_a.keyreqs == 1 && rtcpet_a.m == 1);
}

/* Nobody was in a slot yet, whatever its memory held. */
static void test_rtcpeer_tally_before_first(void) {
  wired_rtc_cfg   cfg;
  wired_rtc_tally t;
  rtcpet_reset();
  cfg = rtcpet_r.cfg;
  bytes_memset(&rtcpet_slots[0].last, 0xff, sizeof rtcpet_slots[0].last);
  rtcpet_slots[0].last.id = 0;
  CHECK(wired_rtc_init(&rtcpet_r, &cfg, rtcpet_slots, RTCPET_PEERS));
  CHECK(!wired_rtc_tally_of(&rtcpet_r, 0, 0, &t));
}

void test_rtcpeer_reoffer(void) {
  test_rtcpeer_reoffer_ends_limit();
  test_rtcpeer_limit_zero();
  test_rtcpeer_reoffer_held_asks_no_key();
  test_rtcpeer_reoffer_held_key();
  test_rtcpeer_tally_before_first();
  test_rtcpeer_reoffer_adds_media();
  test_rtcpeer_reoffer_default_address();
  test_rtcpeer_reoffer_media_after_data();
  test_rtcpeer_reoffer_media_without_keys();
  test_rtcpeer_reoffer_stops_media();
  test_rtcpeer_reoffer_recycles_section();
  test_rtcpeer_reoffer_holds();
  test_rtcpeer_reoffer_keeps_receivers();
  test_rtcpeer_reoffer_stops_data();
  test_rtcpeer_reoffer_adds_data();
  test_rtcpeer_reoffer_restarts_data();
  test_rtcpeer_reoffer_payload_types();
  test_rtcpeer_reoffer_refuses_sections();
  test_rtcpeer_reoffer_tagged_kept();
  test_rtcpeer_reoffer_version();
  test_rtcpeer_reoffer_ice_options();
  test_rtcpeer_reoffer_no_room();
  test_rtcpeer_reoffer_from_on_msg();
  test_rtcpeer_reoffer_from_on_rtp();
  test_rtcpeer_reoffer_ssrc_history();
}
