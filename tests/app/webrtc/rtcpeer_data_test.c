#include "app/rtcsdp_offers.h"
#include "app/webrtc/rtcpeer_fixture.h"

/* Configuration, offers and answers, addresses, and the data channel. */

static void test_rtcpeer_config(void) {
  static wired_rtc r;
  wired_rtc_cfg    c = rtcpet_cfg();
  CHECK(!wired_rtc_init(&r, &c, rtcpet_slots, 0));
  CHECK(!wired_rtc_init(&r, &c, rtcpet_slots, WIRED_RTC_PEERS_MAX + 1));
  c.addr_n = 0;
  CHECK(!wired_rtc_init(&r, &c, rtcpet_slots, 1));
  c.addr_n = 3;
  CHECK(!wired_rtc_init(&r, &c, rtcpet_slots, 1));
  c        = rtcpet_cfg();
  c.cert.n = 0;
  CHECK(!wired_rtc_init(&r, &c, rtcpet_slots, 1));
  c.cert.n = DTLS_CERT_MAX + 1;
  CHECK(!wired_rtc_init(&r, &c, rtcpet_slots, 1));
}

/* RFC 8445 5.1.1.1: addresses no browser may be sent to, and loopback only
 * when asked for. The neighbours of each range are taken. */
static void test_rtcpeer_config_addresses(void) {
  static const struct {
    rtcaddr a;
    u8      ok; /* bit 0: taken, bit 1: with .loopback = 1 */
  } t[] = {
      {{{127, 0, 0, 1}, 1, 0}, 2},
      {{{127, 255, 255, 254}, 1, 0}, 2},
      {{{126, 255, 255, 255}, 1, 0}, 3},
      {{{128, 0, 0, 1}, 1, 0}, 3},
      {{{0, 0, 0, 0}, 1, 0}, 0},
      {{{1, 0, 0, 1}, 1, 0}, 3},
      {{{10, 0, 0, 1}, 1, 0}, 3},
      {{{0}, 1, 1}, 0},                               /* :: */
      {{{[15] = 1}, 1, 1}, 2},                        /* ::1 */
      {{{[12] = 192, 0, 2, 1}, 1, 1}, 0},             /* ::192.0.2.1 */
      {{{[11] = 1, 192, 0, 2, 1}, 1, 1}, 3},          /* ::1:c000:201 */
      {{{[10] = 0xff, 0xff, 192, 0, 2, 1}, 1, 1}, 0}, /* ::ffff: */
      {{{[10] = 0xff, 0xff, 127, 0, 0, 1}, 1, 1}, 0},
      {{{[10] = 0xff, 0xfe, 192, 0, 2, 1}, 1, 1}, 3},
      {{{0xfe, 0x80, [15] = 1}, 1, 1}, 0}, /* link-local */
      {{{0xfe, 0xbf, [15] = 1}, 1, 1}, 0},
      {{{0xfe, 0xc0, [15] = 1}, 1, 1}, 0}, /* site-local */
      {{{0xfe, 0xff, [15] = 1}, 1, 1}, 0},
      {{{0xfe, 0x7f, [15] = 1}, 1, 1}, 3},
      {{{0xfd, 0, [15] = 1}, 1, 1}, 3}, /* unique local */
      {{{0x20, 1, 0xd, 0xb8, [15] = 1}, 1, 1}, 3},
  };
  static wired_rtc r;
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    wired_rtc_cfg c = rtcpet_cfg();
    c.addr[1]       = t[i].a;
    CHECK(wired_rtc_init(&r, &c, rtcpet_slots, 1) == (t[i].ok & 1));
    c.loopback = 1;
    CHECK(wired_rtc_init(&r, &c, rtcpet_slots, 1) == t[i].ok >> 1);
    c         = rtcpet_cfg();
    c.addr_n  = 1; /* the second one is not looked at */
    c.addr[1] = (rtcaddr){0};
    CHECK(wired_rtc_init(&r, &c, rtcpet_slots, 1));
  }
}

/* A dual-stack socket's addresses. */
static void test_rtcpeer_addresses(void) {
  static const u8 v4[16] = {0, 0, 0,    0,    0,   0, 0,   0,
                            0, 0, 0xff, 0xff, 203, 0, 113, 7};
  static const u8 v6[16] = {0x20, 1, 0xd, 0xb8, 1, 2, 3, 4,
                            5,    6, 7,   8,    9, 1, 2, 3};
  u8              b[16];
  rtcaddr         a = wired_rtc_addr_in(v4, 50001);
  CHECK(rtcaddr_eq(&a, &rtcpet_a1) && !a.v6);
  wired_rtc_addr_out(&a, b);
  CHECK(bytes_span_eq(wired_span_of(b, 16), wired_span_of(v4, 16)));
  a = wired_rtc_addr_in(v6, 9);
  CHECK(a.v6 && a.port == 9);
  wired_rtc_addr_out(&a, b);
  CHECK(bytes_span_eq(wired_span_of(b, 16), wired_span_of(v6, 16)));
}

static int rtcpet_offer_text(const char* s) {
  wired_obuf o      = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
  int        p      = wired_rtc_accept(&rtcpet_r, rtcpet_now, rtcpet_cs(s), &o);
  rtcpet_ans[o.len] = 0;
  return p;
}

static int rtcpet_count(const char* key) {
  int n = 0;
  while (rtcpet_attr(key, n)) {
    n++;
  }
  return n;
}

/* createOffer() of both browsers: what the answer promises. */
static void test_rtcpeer_browser_offers(void) {
  const char* offers[2] = {rtcsdpt_chrome, rtcsdpt_firefox};
  for (int i = 0; i < 2; i++) {
    rtcpet_reset();
    CHECK(rtcpet_offer_text(offers[i]) == 0);
    CHECK(rtcpet_count("a=ice-lite\r") == 1);
    CHECK(rtcpet_count("a=setup:passive\r") >= 1);
    CHECK(rtcpet_count("a=rtcp-mux\r") == 2);
    CHECK(rtcpet_count("a=ssrc:") == 2);
    CHECK(rtcpet_count("a=sendrecv\r") == 2);
    CHECK(rtcpet_count("2C:19:4A:C1:75:C4:DF:50:") >= 1);
    CHECK(rtcpet_count("192.0.2.1 4433 typ host") == 1);
    CHECK(rtcpet_count("a=tls-id:") == 0); /* neither offers one */
    CHECK(rtcpet_count(" ack ccfb\r") == 0);
    CHECK(rtcpet_out_n == 0);
  }
}

/* RFC 7022 5: 96 random bits in the CNAME, other ones for each peer. */
static void test_rtcpeer_cname(void) {
  char a[2][64];
  for (int i = 0; i < 2; i++) {
    rtcpet_reset();
    CHECK(rtcpet_accept(&rtcpet_b1, "AV") >= 0);
    rtcpet_word(a[i], sizeof a[i], rtcpet_attr(" cname:", 0));
    CHECK(wired_cstr_len(a[i]) == 96 / 4);
  }
  CHECK(!wired_span_eq(rtcpet_cs(a[0]), rtcpet_cs(a[1])));
}

/* Refused offers leave nothing, at every length of a good one too. */
static void test_rtcpeer_refused_offers(void) {
  static u8  tiny[100];
  wired_obuf o = obuf_of(tiny, sizeof tiny);
  usz        n;
  rtcpet_reset();
  CHECK(rtcpet_offer_text("") == -1 && rtcpet_offer_text("hello") == -1);
  n = rtcpet_offer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp);
  for (usz i = 0; i < n; i += 13) {
    wired_obuf a = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
    int        p = wired_rtc_accept(
        &rtcpet_r, rtcpet_now, wired_span_of((u8*)rtcpet_sdp, i), &a);
    CHECK((p >= 0) == (a.len > 0));
    if (p >= 0) {
      wired_rtc_close(&rtcpet_r, (usz)p);
    }
  }
  rtcpet_drop();
  rtcpet_a.gones = 0;
  CHECK(
      wired_rtc_accept(
          &rtcpet_r, rtcpet_now, wired_span_of((u8*)rtcpet_sdp, n), &o) == -1);
  CHECK(o.len == 0 && rtcpet_used() == 0 && rtcpet_calls() == 0);
  rng_test_fail_after(0);
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) == -1);
  for (int i = 1; i < 12; i++) {
    rng_test_fail_after(i);
    CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) == -1);
  }
  rng_test_fail_after(-1);
  CHECK(rtcpet_used() == 0 && rtcpet_calls() == 0);
}

/* More sections than there are buffers: sent to, not received from. */
static void test_rtcpeer_too_many_senders(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, "AAAVVVV") >= 0);
  CHECK(rtcpet_count("a=sendrecv\r") == 4);
  CHECK(rtcpet_count("a=sendonly\r") == 3);
  CHECK(rtcpet_b1.ssrc[6] != 0);
}

/* The history of sent packets is shared out evenly. */
static void test_rtcpeer_history_shares(void) {
  static const char* const kinds[4] = {
      "v", "vvv", "avvvvvvad", "vvvvvvvvvvvvvvvv"};
  static const usz want[4] = {512, 256, 128, 64};
  for (usz i = 0; i < 4; i++) {
    usz n = 0;
    rtcpet_reset();
    CHECK(rtcpet_accept(&rtcpet_b1, kinds[i]) >= 0);
    for (usz m = 0; m < RTCSDP_MEDIA_MAX; m++) {
      const rtptx_hist* h = &rtcpet_slots[0].g.tx[m].hist;
      CHECK(h->n == 0 || h->n == want[i]);
      CHECK(
          h->n == 0 ||
          h->slots + h->n <= rtcpet_slots[0].st.hist + RTCPEER_HIST);
      n += h->n;
    }
    CHECK(n <= RTCPEER_HIST && n >= want[i]);
  }
}

/* ---- the data channel ---- */

static int rtcpet_msg_to(int text, const char* s) {
  return wired_rtc_send_msg(&rtcpet_r, (usz)rtcpet_b1.peer, text, rtcpet_cs(s));
}

static int rtcpet_msg_from(int text, wired_span m) {
  return rtcdc_send(
      &rtcpet_b1.dc, rtcpet_now, (u16)rtcpet_b1.chan, text, m,
      rtcpet_dio(&rtcpet_b1));
}

/* RFC 8261 5, RFC 8899: messages use the packets the path was found to
 * carry. The largest ones to probe are 1352 and 1412
 * octets, and DTLS adds 22. */
static void test_rtcpeer_data_path_size(void) {
  static u8 msg[20000];
  static const struct {
    usz path;
    u16 pkt;
  } t[] = {{1 << 16, 1412}, {1380, 1352}, {1200, 1132}};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    const sctp* s = &rtcpet_slots[0].dc.s;
    rtcpet_path   = t[i].path;
    rtcpet_up(rtcpet_all);
    rtcpet_channel(&rtcpet_b1);
    for (int k = 0; k < 100; k++) { /* three probes of 16 s for a size */
      rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
      rtcpet_wait(&rtcpet_b1, 2000);
    }
    CHECK(s->plpmtu == t[i].pkt);
    rtcpet_b1.msg_n = 0;
    CHECK(wired_rtc_send_msg(
        &rtcpet_r, (usz)rtcpet_b1.peer, 0, wired_span_of(msg, sizeof msg)));
    rtcpet_wait(&rtcpet_b1, 200);
    CHECK(rtcpet_b1.msg_n == sizeof msg);
  }
  rtcpet_path = 1 << 16;
}

/* RFC 8899 3: a probe has to go unfragmented. Where the network may fragment
 * it, none is sent, not after a move to another address either, and no
 * datagram is longer than WIRED_RTC_MTU. */
static void test_rtcpeer_data_no_df(void) {
  static const u8 msg[20000];
  for (int no_df = 0; no_df < 2; no_df++) {
    rtcpet_reset();
    rtcpet_r.cfg.no_df = (u8)no_df;
    rtcpet_connect(&rtcpet_b1, rtcpet_all);
    rtcpet_channel(&rtcpet_b1);
    for (int k = 0; k < 20; k++) {
      if (k == 10) {
        rtcpeer_data_moved(rtcpet_slot(&rtcpet_b1));
      }
      rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
      rtcpet_wait(&rtcpet_b1, 2000);
    }
    rtcpet_b1.msg_n = 0;
    CHECK(wired_rtc_send_msg(
        &rtcpet_r, (usz)rtcpet_b1.peer, 0, wired_span_of(msg, sizeof msg)));
    rtcpet_wait(&rtcpet_b1, 200);
    CHECK(rtcpet_b1.msg_n == sizeof msg);
    CHECK((rtcpet_longest <= WIRED_RTC_MTU) == no_df);
  }
}

/* Nothing goes out before the browser has opened its channel. */
static void test_rtcpeer_data_messages(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  CHECK(!rtcpet_msg_to(1, "early"));
  rtcpet_channel(b);
  CHECK(rtcpet_msg_to(1, "text") && rtcpet_msg_to(0, ""));
  rtcpet_wait(b, 50);
  CHECK(b->msgs == 2 && b->text == 0 && b->msg_n == 0);
  CHECK(rtcpet_msg_from(1, rtcpet_cs("")));
  CHECK(rtcpet_a.msgs == 1 && rtcpet_a.text == 1 && rtcpet_a.msg_n == 0);
  CHECK(rtcpet_msg_from(0, rtcpet_cs("bin")));
  CHECK(rtcpet_a.msgs == 2 && rtcpet_a.text == 0 && rtcpet_a.msg_n == 3);
}

/* 60 KB each way, in 1200-octet datagrams. */
static void test_rtcpeer_data_large(void) {
  static u8  m[60000];
  rtcpet_br* b = &rtcpet_b1;
  for (usz i = 0; i < sizeof m; i++) {
    m[i] = (u8)(i * 31 >> 3);
  }
  rtcpet_up("d");
  rtcpet_channel(b);
  CHECK(wired_rtc_send_msg(&rtcpet_r, 0, 0, wired_span_of(m, sizeof m)));
  CHECK(rtcpet_msg_from(0, wired_span_of(m, sizeof m)));
  rtcpet_wait(b, 2000);
  CHECK(b->msgs == 1 && b->msg_n == sizeof m);
  CHECK(bytes_span_eq(
      wired_span_of(b->msg, b->msg_n), wired_span_of(m, sizeof m)));
  CHECK(rtcpet_a.msgs == 1 && rtcpet_a.msg_n == sizeof m);
  CHECK(bytes_span_eq(
      wired_span_of(rtcpet_a.msg, rtcpet_a.msg_n), wired_span_of(m, sizeof m)));
}

/* A browser that does not read: messages are refused, nothing grows. */
static void test_rtcpeer_data_full(void) {
  static u8 m[30000];
  int       taken = 0;
  rtcpet_up("d");
  rtcpet_channel(&rtcpet_b1);
  for (int i = 0; i < 100; i++) {
    taken += wired_rtc_send_msg(&rtcpet_r, 0, 0, wired_span_of(m, sizeof m));
    rtcpet_drop();
  }
  CHECK(taken > 0 && taken <= (int)(SCTP_TX_BYTES / sizeof m));
}

/* The next channel the browser opens takes over when the first is closed. */
static void test_rtcpeer_data_channel_closes(void) {
  const rtcdc_opt opt = {0, 0, 0, 0};
  rtcpet_br*      b   = &rtcpet_b1;
  rtcpet_up("d");
  rtcpet_channel(b);
  rtcdc_close(&b->dc, rtcpet_now, (u16)b->chan, rtcpet_dio(b));
  rtcpet_wait(b, 300);
  CHECK(!rtcpet_msg_to(1, "x") && rtcpet_a.gones == 0);
  CHECK(
      rtcdc_open(
          &b->dc, rtcpet_now, &opt, rtcpet_cs("2"), rtcpet_cs(""),
          rtcpet_dio(b)) >= 0);
  rtcpet_wait(b, 50);
  CHECK(rtcpet_msg_to(1, "x"));
}

/* The association ends, and the whole connection with it: both browsers
 * see the DTLS alert. */
static void test_rtcpeer_association_ends(void) {
  for (int i = 0; i < 2; i++) {
    rtcpet_br* b = &rtcpet_b1;
    rtcpet_up(rtcpet_all);
    rtcpet_channel(b);
    rtcpet_use(b);
    if (i) {
      rtcdc_abort(&b->dc, rtcpet_now, rtcpet_dio(b));
    } else {
      static const u8 down[20] = {19, 136, 19, 136, 0, 0, 0, 0, 0, 0,
                                  0,  0,   7,  0,   0, 8, 0, 0, 0, 0};
      u8              p[20];
      bytes_memcpy(p, down, 20);
      be_put_be32(p + 4, rtcpet_slots[0].dc.s.my_tag);
      be_put_be32(p + 16, rtcpet_slots[0].dc.s.tx_tsn - 1);
      dtlst_put_rec(23, dtlst_c.tx, wired_span_of(p, 20));
      b->chan = -2;
      rtcpet_pump(b);
      p[12] = 14; /* SHUTDOWN COMPLETE */
      p[15] = 4;
      dtlst_put_rec(23, dtlst_c.tx, wired_span_of(p, 16));
    }
    CHECK(rtcpet_a.gones == 1 && rtcpet_used() == 0);
    rtcpet_pump(b);
    CHECK(dtlst_c.alert == 0);
  }
}

/* An offer without m=application has no association. */
static void test_rtcpeer_no_data_section(void) {
  rtcpet_up("AV");
  CHECK(rtcpet_out_n == 0 && !rtcpet_msg_to(1, "x"));
  rtcpet_use(&rtcpet_b1);
  dtlst_put_rec(23, dtlst_c.tx, rtcpet_cs("no SCTP here"));
  CHECK(rtcpet_out_n == 0 && rtcpet_used() == 1);
  rtcpet_move(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  wired_rtc_close(&rtcpet_r, 0);
  CHECK(rtcpet_a.gones == 1);
}

void test_rtcpeer_data(void) {
  test_rtcpeer_config();
  test_rtcpeer_config_addresses();
  test_rtcpeer_addresses();
  test_rtcpeer_browser_offers();
  test_rtcpeer_cname();
  test_rtcpeer_refused_offers();
  test_rtcpeer_too_many_senders();
  test_rtcpeer_history_shares();
  test_rtcpeer_data_path_size();
  test_rtcpeer_data_no_df();
  test_rtcpeer_data_messages();
  test_rtcpeer_data_large();
  test_rtcpeer_data_full();
  test_rtcpeer_data_channel_closes();
  test_rtcpeer_association_ends();
  test_rtcpeer_no_data_section();
  dtlst_to = 0;
}
