#include "test.h"

/* Multipath QUIC (RFC 10069) on the server's shipping path. Reuses the lp_*
 * (srvloop_test.c), sr_* and rfcpin_* (srvrun_test.c) fixtures. */

/* What the server sends while the extension is not negotiated: a whole
 * connection's 1-RTT payloads, hashed in order. */
typedef struct {
  srvrun_conn* c;
  srvrun_state st;
  sr_net       net;
  sha256_ctx   h;
  u64          pn;              /* next client packet number */
  u64          end;             /* largest STREAM 0 end seen */
  u64          kinds;           /* union of framewalk_kinds */
  int          resent;          /* STREAM 0 frames starting below end */
  u8           chal[PATH_DATA]; /* the last PATH_CHALLENGE on address B */
  int          redraw;          /* the SETTINGS drew the one-byte identifier */
} mpoff;

static int mpoff_body_handler(
    void*                       hctx,
    const wired_h3reqdrive_req* req,
    u64                         offset,
    wired_obuf*                 body_out,
    const char**                ct,
    int*                        more,
    u64*                        total_size) {
  (void)hctx;
  (void)req;
  (void)offset;
  (void)ct;
  (void)more;
  (void)total_size;
  for (usz i = 0; i < 4000; i++) {
    body_out->p[i] = (u8)i;
  }
  body_out->len = 4000;
  return 1;
}

/* The control stream's SETTINGS end with a random reserved identifier and its
 * value 0 (RFC 9114 7.2.4.1). One of the 256 is a byte shorter, which moves
 * every length around it: the connection is then opened again. */
static usz mpoff_settings_random_len(mpoff* m, const u8* p, usz n) {
  stream_frame sf;
  if (!frame_get_stream(p, n, &sf) || sf.stream_id != 3 || sf.offset) {
    return 0;
  }
  m->redraw = sf.data[sf.length - 3] >> 6 != 1;
  return 3;
}

/* How many bytes at the end of frame p[0..n) are random: a connection ID and
 * its reset token, challenge data, an address token, a session ticket. */
static usz mpoff_random_len(mpoff* m, u64 type, const u8* p, usz n) {
  ncid_frame      nc;
  crypto_frame    cr;
  new_token_frame nt;
  if (type == FRAME_NEW_CID) {
    CHECK(ncid_decode(p, n, &nc) == n);
    return (usz)nc.cid_len + NCID_TOKEN;
  }
  if (type == FRAME_NEW_TOKEN) {
    CHECK(new_token_decode(p, n, &nt) == n);
    return (usz)nt.length;
  }
  if (type == FRAME_CRYPTO) {
    CHECK(frame_get_crypto(p, n, &cr) == n);
    return (usz)cr.length;
  }
  if (frame_classify(type) == FK_STREAM) {
    return mpoff_settings_random_len(m, p, n);
  }
  return type == FRAME_PATH_CHALLENGE ? PATH_DATA : 0;
}

static void mpoff_note_stream(mpoff* m, u64 type, const u8* p, usz n) {
  stream_frame sf;
  if (frame_classify(type) != FK_STREAM || !frame_get_stream(p, n, &sf) ||
      sf.stream_id != 0) {
    return;
  }
  m->resent += sf.offset < m->end;
  m->end = u64_max(m->end, sf.offset + sf.length);
}

/* Hash one opened payload, its random fields zeroed. */
static void mpoff_payload(mpoff* m, u8 from, u8* pl, usz n) {
  framewalk      it;
  framewalk_item fr;
  u8             head[3] = {from, (u8)(n >> 8), (u8)n};
  framewalk_init(&it, pl, n);
  while (framewalk_next(&it, &fr)) {
    u8* p    = pl + (fr.start - pl);
    usz len  = fr.remaining - it.remaining;
    usz rand = mpoff_random_len(m, fr.type, p, len);
    if (fr.type == FRAME_PATH_CHALLENGE && from == 'b') {
      bytes_memcpy(m->chal, p + len - rand, rand);
    }
    mpoff_note_stream(m, fr.type, p, len);
    bytes_memset(p + len - rand, 0, rand);
  }
  CHECK(it.remaining == 0);
  m->kinds |= framewalk_kinds(wired_span_of(pl, n));
  sha256_update(&m->h, head, sizeof head);
  sha256_update(&m->h, pl, n);
}

/* Open datagram pkt[0..n), long header packets skipped, and hash it. */
static void mpoff_packet(mpoff* m, u8 from, u8* pkt, usz n) {
  const u8* pl;
  usz       pll, off = 0;
  while (off < n && (pkt[off] & 0x80)) {
    lhdr h;
    CHECK(lhdr_parse(wired_span_of(pkt + off, n - off), 0, &h) == 1);
    off += h.pn_off + (usz)h.length;
  }
  if (client_open_onertt(&g_sl_f, pkt + off, n - off, &pl, &pll) != 1) {
    CHECK(0);
    return;
  }
  mpoff_payload(m, from, (u8*)pl, pll);
}

static void mpoff_drain(mpoff* m, u8 from, i64 fd) {
  u8  pkt[PMTU_MAX];
  usz n;
  while ((n = rfcpin_recv(fd, pkt)) != 0) {
    mpoff_packet(m, from, pkt, n);
  }
}

/* ms milliseconds of the run loop, one tick each. */
static void mpoff_run(mpoff* m, int ms) {
  for (int i = 0; i < ms; i++) {
    g_srvrun_env.step_now_ms++;
    srvrun_tick_slot(
        &(srvrun_step_ctx){&g_sl_cfg, 0, &m->st, g_srvrun_env.step_now_ms, 0},
        0);
    mpoff_drain(m, 'a', m->net.afd);
    mpoff_drain(m, 'b', m->net.bfd);
  }
}

/* The client sends pl from peer; then the loop runs for 5 ms. */
static void mpoff_send(mpoff* m, const sockaddr* peer, const u8* pl, usz n) {
  u8              pkt[1400];
  srvrun_step_ctx ctx = {&g_sl_cfg, peer, &m->st, g_srvrun_env.step_now_ms, 0};
  n = client_seal_onertt_pn(&g_sl_f, m->pn++, pl, n, pkt, sizeof pkt);
  srvrun_serve_slot(&ctx, 0, wired_mspan_of(pkt, n));
  srvrun_sess_on_step(&ctx, 0);
  mpoff_run(m, 5);
}

static void mpoff_open(mpoff* m, conntable* table) {
  do {
    *m   = (mpoff){0};
    m->c = sr_sl_fixture();
    sha256_init(&m->h);
    mpoff_packet(m, 'a', g_sl_conf, g_sl_conf_len);
  } while (m->redraw);
  m->st = (srvrun_state){table, m->c};
  m->pn = g_sl_pn;
  conntable_init(table, WIRED_CONNTABLE_CAP);
  sr_net_open(&m->net, m->c);
  g_sl_cfg.fd              = m->net.sfd;
  g_sl_cfg.handler         = mpoff_body_handler;
  g_srvrun_env.step_now_on = 1;
  g_srvrun_env.step_now_ms = 1000;
  srvrun_test_pin_date(1700000000);
}

static void mpoff_close(mpoff* m) {
  sr_net_close(&m->net);
  g_sl_cfg.fd              = -1;
  g_srvrun_env.step_now_on = 0;
  srvrun_test_pin_date(0);
}

/* GET, then an ACK naming every packet but the last but one, a slice of the
 * response, which is declared lost and sent again. */
static void mpoff_get_with_loss(mpoff* m) {
  u8        pl[512];
  usz       hlen;
  u64       last;
  ack_frame a = {.n_ranges = 2};
  mpoff_send(m, &m->net.a, pl, sr_sl_headers(0, "GET", 1, pl, 512, &hlen));
  CHECK(m->end > 4000 && m->resent == 0);
  last        = m->c->l.tx_pn - 1;
  a.ranges[0] = (ack_range){last, last};
  a.ranges[1] = (ack_range){last - 2, 0};
  mpoff_send(m, &m->net.a, pl, ack_encode(pl, sizeof pl, &a));
  mpoff_run(m, 50);
  CHECK(m->resent > 0);
  a.n_ranges  = 1;
  a.ranges[0] = (ack_range){m->c->l.tx_pn - 1, 0};
  mpoff_send(m, &m->net.a, pl, ack_encode(pl, sizeof pl, &a));
}

/* The client's address changes from A to B, which answers the challenge. */
static void mpoff_rebind(mpoff* m) {
  u8 pl[1 + PATH_DATA];
  mpoff_send(m, &m->net.b, g_sr_ping, 1);
  mpoff_send(
      m, &m->net.b, pl,
      path_encode(pl, sizeof pl, FRAME_PATH_RESPONSE, m->chal));
  CHECK(sr_peer_is(m->c, &m->net.b));
}

/* Recorded at commit 33ff9bb68, before any part of RFC 10069. The room profile
 * announces other limits. */
static const u8 MP_OFF_WIRE_SHA256[SHA256_DIGEST] = {
#ifdef WIRED_PROFILE_MOQT_ROOM
    0xb1, 0xd5, 0x48, 0x97, 0xbb, 0x81, 0xe8, 0xf9, 0x81, 0xe8, 0x61,
    0xa4, 0xe6, 0xdf, 0x57, 0x5f, 0x07, 0x2e, 0x84, 0xb3, 0xad, 0x54,
    0xdf, 0x1c, 0x9f, 0x60, 0x02, 0x45, 0x1b, 0x0b, 0x1f, 0x53
#else
    0xa2, 0xe2, 0xb6, 0xb3, 0xe0, 0xed, 0xcd, 0xf1, 0x0d, 0xb4, 0x45,
    0x80, 0x83, 0xe2, 0x22, 0x0c, 0x33, 0x2c, 0xe1, 0xb8, 0x27, 0x5b,
    0x91, 0x6b, 0xf9, 0xab, 0x7e, 0x86, 0x9f, 0xcc, 0xf3, 0x4b
#endif
};

/* RFC 10069 2: without initial_max_path_id from both endpoints nothing of
 * the extension is used, so every payload the server sends stays what it was
 * before the extension existed. A new digest is a change on the wire. */
static void test_srvrun_mp_off_wire(void) {
  static mpoff m;
  conntable    table[WIRED_CONNTABLE_CAP];
  u8           got[SHA256_DIGEST];
  mpoff_open(&m, table);
  mpoff_get_with_loss(&m);
  mpoff_send(&m, &m.net.a, g_sr_ping, 1);
  mpoff_rebind(&m);
  srvrun_send_app_close(&g_sl_cfg, m.c, H3_NO_ERROR, wired_span_of(0, 0));
  mpoff_drain(&m, 'b', m.net.bfd);
  CHECK(
      (~m.kinds & (1u << FK_ACK | 1u << FK_STREAM | 1u << FK_HANDSHAKE_DONE |
                   1u << FK_PATH_CHALLENGE | 1u << FK_CONNECTION_CLOSE)) == 0);
  sha256_final(&m.h, got);
  CHECK(ct_diffn(got, MP_OFF_WIRE_SHA256, sizeof got) == 0);
  mpoff_close(&m);
}

/* One frame of each RFC 10069 type. */
static const struct {
  u8 n;
  u8 b[32];
} g_srvmp_frames[] = {
    {6, {0x3e, 0, 0, 0, 0, 0}}, {9, {0x3f, 0, 0, 0, 0, 0, 1, 0, 0}},
    {4, {0x7e, 0x75, 0, 0}},    {4, {0x7e, 0x76, 0, 0}},
    {4, {0x7e, 0x77, 0, 0}},    {30, {0x7e, 0x78, 0, 0, 0, 8}},
    {4, {0x7e, 0x79, 0, 0}},    {3, {0x7e, 0x7a, 0}},
    {3, {0x7e, 0x7b, 0}},       {4, {0x7e, 0x7c, 0, 0}}};
#define SRVMP_FRAMES (sizeof g_srvmp_frames / sizeof g_srvmp_frames[0])

static u64 srvmp_error(int level, u8 byte0, int mp, usz i) {
  static wired_srvloop l;
  return srvloop_payload_error(
      &l, level, byte0, wired_span_of(g_srvmp_frames[i].b, g_srvmp_frames[i].n),
      mp);
}

/* RFC 10069 2: not negotiated, each frame is an unknown type (RFC 9000 12.4)
 * in every packet type; a client's 1-RTT packet with one closes the
 * connection and nothing behind the frame is processed. */
static void test_srvloop_mp_off_unknown(void) {
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    struct lp_fix f;
    u8            out[1024], pl[40];
    wired_obuf    ob = {out, sizeof out, 0};
    usz           n  = g_srvmp_frames[i].n;
    bytes_memcpy(pl, g_srvmp_frames[i].b, n);
    n += max_data_encode(pl + n, sizeof pl - n, &(data_frame){77});
    lp_confirm(&f, &ob);
    srvloop_np_step(&f, 5, pl, n);
    CHECK(f.l.mp_on == 0);
    CHECK(f.l.transport_error == ERR_FRAME_ENCODING_ERROR);
    CHECK(f.l.max_data_seen_flag == 0);
    CHECK(srvmp_error(LEVEL_INITIAL, 0xc3, 0, i) == ERR_FRAME_ENCODING_ERROR);
    CHECK(srvmp_error(LEVEL_HANDSHAKE, 0xe3, 0, i) == ERR_FRAME_ENCODING_ERROR);
    CHECK(srvmp_error(LEVEL_ONERTT, 0xd3, 0, i) == ERR_FRAME_ENCODING_ERROR);
  }
}

/* A client's encoded initial_max_path_id (RFC 10069 2.1): 0, the maximum
 * 2^32-1, one above it, and values that are not one varint. */
static const u8 g_srvmp_tp0[]     = {0x3e, 1, 0};
static const u8 g_srvmp_tp_max[]  = {0x3e, 8,    0xc0, 0,    0,
                                     0,    0xff, 0xff, 0xff, 0xff};
static const u8 g_srvmp_tp_over[] = {0x3e, 8, 0xc0, 0, 0, 1, 0, 0, 0, 0};
static const u8 g_srvmp_tp_bad[]  = {0x3e, 2, 0, 0};
static const u8 g_srvmp_tp_none[] = {0x3e, 0};
#define SRVMP_SPAN(a) wired_span_of(a, sizeof(a))

/* The handshake up to the server's flight with max_paths on this side and
 * tp in the ClientHello. */
static void srvmp_flight(struct lp_fix* f, u32 max_paths, wired_span tp) {
  bytes_memset(f, 0, sizeof *f);
  g_lp_max_paths = max_paths;
  g_lp_client_mp = tp;
  lp_make_client_hello(f);
  lp_drive_to_flight(f);
  g_lp_max_paths = 0;
  g_lp_client_mp = wired_span_of(0, 0);
}

/* A client Handshake packet: frame i when i is not negative, then the
 * Finished. */
static void srvmp_finish(struct lp_fix* f, int i) {
  u8           pl[256], pkt[PMTU_MAX], out[1500];
  usz          n  = 0, len;
  wired_obuf   ob = {out, sizeof out, 0};
  aes128       hp;
  protect_keys pk = {lp_hs_key(f, KS_CLIENT_HS), &hp, 0};
  aes128_init(&hp, pk.keys->hp);
  lp_make_client_finished(f);
  if (i >= 0) {
    n = g_srvmp_frames[i].n;
    bytes_memcpy(pl, g_srvmp_frames[i].b, n);
  }
  n += frame_put_crypto(
      pl + n, sizeof pl - n, &(crypto_frame){0, f->cli_fin_len, f->cli_fin});
  tx_desc t = {
      0xe0,
      SRVMP_SPAN(g_cli_scid),
      SRVMP_SPAN(g_cli_scid),
      0,
      {0, 0},
      1,
      wired_span_of(pl, n),
      0};
  t.dcid = wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len);
  t.scid = wired_span_of(g_cli_scid, 6);
  len    = tx_packet(&pk, &t, wired_mspan_of(pkt, sizeof pkt));
  CHECK(len != 0);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(pkt, len), &ob);
}

/* The value of the server's initial_max_path_id, one more; 0 without it. */
static u64 srvmp_server_param(const struct lp_fix* f) {
  /* EncryptedExtensions: type, 3-byte length, 2-byte list length */
  const u8* p = f->flight + 6;
  usz       n = (usz)be_get_be16(f->flight + 4);
  CHECK(f->flight[0] == 8);
  while (n >= 4) {
    usz     el  = (usz)be_get_be16(p + 2);
    u64     v   = 0;
    stp_out out = {&v, 0};
    if (be_get_be16(p) == 0x39) {
      return stp_parse(wired_span_of(p + 4, el), 0x3e, &out) ? v + 1 : 0;
    }
    p += 4 + el;
    n -= 4 + el;
  }
  CHECK(0); /* no quic_transport_parameters */
  return 0;
}

/* RFC 10069 2: the server offers the extension only to a client that did; if
 * either side does not, it stays off. */
static void test_sdrv_mp_not_offered(void) {
  static struct lp_fix f;
  srvmp_flight(&f, 4, wired_span_of(0, 0));
  CHECK(srvmp_server_param(&f) == 0);
  CHECK(f.s.sdrv.mp_on == 0);
  srvmp_flight(&f, 0, SRVMP_SPAN(g_srvmp_tp0));
  CHECK(srvmp_server_param(&f) == 0);
  CHECK(f.s.sdrv.mp_on == 0);
  srvmp_flight(&f, 4, SRVMP_SPAN(g_srvmp_tp0));
  CHECK(srvmp_server_param(&f) == 3 + 1);
  CHECK(f.s.sdrv.mp_on == 1);
}

/* RFC 10069 2, 4: the same with a real handshake. Any of the frames beside
 * the client's Finished closes; without one the extension is in effect from
 * the end of the handshake on. */
static void srvmp_level_handshake(void) {
  static struct lp_fix f;
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    srvmp_flight(&f, 1, SRVMP_SPAN(g_srvmp_tp0));
    srvmp_finish(&f, (int)i);
    CHECK(f.l.transport_error == ERR_PROTOCOL_VIOLATION);
    CHECK(wired_server_is_confirmed(&f.s) == 0);
    CHECK(f.l.mp_on == 0);
    srvmp_flight(&f, 1, wired_span_of(0, 0));
    srvmp_finish(&f, (int)i);
    CHECK(f.l.transport_error == ERR_FRAME_ENCODING_ERROR);
  }
  srvmp_flight(&f, 1, SRVMP_SPAN(g_srvmp_tp0));
  CHECK(f.l.mp_on == 0);
  srvmp_finish(&f, -1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  CHECK(f.l.mp_on == 1);
  srvloop_np_step(&f, 5, g_srvmp_frames[2].b, g_srvmp_frames[2].n);
  CHECK(f.l.transport_error == 0);
  srvmp_flight(&f, 1, wired_span_of(0, 0));
  srvmp_finish(&f, -1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  CHECK(f.l.mp_on == 0);
}

/* RFC 10069 4: negotiated, each frame in an Initial, Handshake or 0-RTT
 * packet is a PROTOCOL_VIOLATION, also while the handshake runs (mp_on is
 * still 0); in a 1-RTT packet it is accepted. */
static void test_srvloop_mp_on_level(void) {
  srvmp_level_handshake();
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    CHECK(srvmp_error(LEVEL_INITIAL, 0xc3, 1, i) == ERR_PROTOCOL_VIOLATION);
    CHECK(srvmp_error(LEVEL_HANDSHAKE, 0xe3, 1, i) == ERR_PROTOCOL_VIOLATION);
    CHECK(srvmp_error(LEVEL_ONERTT, 0xd3, 1, i) == ERR_PROTOCOL_VIOLATION);
    CHECK(srvmp_error(LEVEL_ONERTT, 0x43, 1, i) == 0);
  }
}

/* pl = frame i, then f[0..n), then PADDING up to 1170 bytes. */
static wired_span srvmp_boot_pl(usz i, const u8* f, usz n) {
  static u8 pl[1170];
  bytes_memset(pl, 0, sizeof pl);
  bytes_memcpy(pl, g_srvmp_frames[i].b, g_srvmp_frames[i].n);
  bytes_memcpy(pl + g_srvmp_frames[i].n, f, n);
  return wired_span_of(pl, sizeof pl);
}

/* Seal a client Initial holding pl into out, from a client whose connection
 * ID has scid_len bytes. */
static usz srvmp_initial(u8 scid_len, wired_span pl, wired_mspan out) {
  initial_keys k  = srvrec_client_ini_keys();
  protect_keys pk = {&k, 0, 0};
  aes128       hp;
  tx_desc      t = {
      0xc0,
      wired_span_of(g_sr_odcid, 8),
      wired_span_of(g_cli_scid, scid_len),
      1,
      {0, 0},
      1,
      pl,
      0};
  aes128_init(&hp, k.hp);
  pk.hp = &hp;
  return tx_packet(&pk, &t, out);
}

/* Give a boot one datagram: an Initial holding pl, then, when pad is not 0,
 * one of that many PADDING bytes. */
static void srvmp_feed(
    wired_srvboot_acc* a, u8 scid_len, wired_span pl, usz pad) {
  static const u8 zero[PMTU_MAX];
  u8              dg[PMTU_MAX];
  usz             n = srvmp_initial(scid_len, pl, wired_mspan_of(dg, PMTU_MAX));
  CHECK(n != 0);
  if (pad) {
    usz m = srvmp_initial(
        scid_len, wired_span_of(zero, pad),
        wired_mspan_of(dg + n, sizeof dg - n));
    CHECK(m != 0);
    n += m;
  }
  CHECK(wired_srvboot_acc_feed(a, wired_mspan_of(dg, n)));
}

/* How much CRYPTO a client's first Initial, holding pl, gives the boot. */
static usz srvmp_first_initial(wired_span pl) {
  static wired_srvboot_acc a;
  wired_srvboot_acc_reset(&a);
  srvmp_feed(&a, 6, pl, 0);
  return a.cr.received_to;
}

/* What a client's first Initials hold: tp beside the usual transport
 * parameters, tail behind the ClientHello, early in an Initial of its own
 * before it, and pad bytes of PADDING in a second Initial of its datagram. */
typedef struct {
  wired_span tp;
  u8         scid_len;
  wired_span tail;
  wired_span early;
  usz        pad;
} srvmp_ini;

static struct {
  wired_server      s;
  wired_srvloop     l;
  wired_srvboot_acc a;
  u8                ch[512];
  usz               ch_len;
} g_srvmp_boot;

static void srvmp_client_hello(const srvmp_ini* in, const u8 rnd[32]) {
  u8         tp[32], pub[32];
  wired_obuf tob = obuf_of(tp + in->tp.n, sizeof tp - in->tp.n);
  usz        n   = in->tp.n;
  bytes_memcpy(tp, in->tp.p, n);
  n += tparam_put_blob(
      &tob, TP_INITIAL_SOURCE_CONNECTION_ID,
      wired_span_of(g_cli_scid, in->scid_len));
  wired_x25519_base(pub, rnd);
  g_srvmp_boot.ch_len = tls_client_hello(
      &(clienthello_in){rnd, pub, wired_span_of(0, 0), wired_span_of(tp, n)},
      &(wired_obuf){g_srvmp_boot.ch, sizeof g_srvmp_boot.ch, 0});
  CHECK(g_srvmp_boot.ch_len != 0);
}

/* wired_srvboot_accept_acc's answer to in with max_paths configured. */
static int srvmp_accept(u32 max_paths, const srvmp_ini* in) {
  static u8          init[1500], flight[4096];
  u8                 seed[32], rnd[32], pl[1170];
  usz                n;
  wired_srvboot_id   id;
  wired_obuf         io   = obuf_of(init, sizeof init);
  wired_obuf         fo   = obuf_of(flight, sizeof flight);
  wired_srvboot_out  out  = {&io, &fo, {0}, 0, 0};
  wired_srvboot_conn conn = {&g_srvmp_boot.s, &g_srvmp_boot.l};
  bytes_memset(&g_srvmp_boot, 0, sizeof g_srvmp_boot);
  sr_make_id(&id, seed, rnd);
  id.max_paths = max_paths;
  srvmp_client_hello(in, rnd);
  wired_srvboot_acc_reset(&g_srvmp_boot.a);
  if (in->early.n) {
    bytes_memset(pl, 0, sizeof pl);
    bytes_memcpy(pl, in->early.p, in->early.n);
    srvmp_feed(&g_srvmp_boot.a, in->scid_len, SRVMP_SPAN(pl), 0);
  }
  bytes_memset(pl, 0, sizeof pl);
  n = frame_put_crypto(
      pl, sizeof pl, &(crypto_frame){0, g_srvmp_boot.ch_len, g_srvmp_boot.ch});
  CHECK(n != 0);
  bytes_memcpy(pl + n, in->tail.p, in->tail.n);
  srvmp_feed(
      &g_srvmp_boot.a, in->scid_len, wired_span_of(pl, sizeof pl - 2 * in->pad),
      in->pad);
  return wired_srvboot_accept_acc(&conn, &id, &g_srvmp_boot.a, &out);
}

static u64 srvmp_accept_error(void) {
  return sdrv_last_error(&g_srvmp_boot.s.sdrv);
}

/* RFC 10069 2.1: initial_max_path_id up to 2^32-1 turns the extension on;
 * above that, or not one varint (RFC 9000 7.4), is a
 * TRANSPORT_PARAMETER_ERROR. */
static void test_sdrv_mp_param(void) {
  const sdrv* d = &g_srvmp_boot.s.sdrv;
  CHECK(srvmp_accept(4, &(srvmp_ini){.scid_len = 6}) == 1);
  CHECK(d->mp_on == 0);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp0), .scid_len = 6}) == 1);
  CHECK(d->mp_on == 1);
  CHECK(d->peer_max_path_id == 0);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp_max), .scid_len = 6}) ==
      1);
  CHECK(d->mp_on == 1);
  CHECK(d->peer_max_path_id == 0xffffffff);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp_over), .scid_len = 6}) ==
      0);
  CHECK(srvmp_accept_error() == 0x8);
  CHECK(d->mp_on == 0);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp_bad), .scid_len = 6}) ==
      0);
  CHECK(srvmp_accept_error() == 0x8);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp_none), .scid_len = 6}) ==
      0);
  CHECK(srvmp_accept_error() == 0x8);
}

/* RFC 10069 2.1: the parameter in a packet with a zero-length connection ID,
 * the source or the destination, is a PROTOCOL_VIOLATION. */
static void test_sdrv_mp_empty_cid(void) {
  sdrv* d = &g_srvmp_boot.s.sdrv;
  CHECK(srvmp_accept(4, &(srvmp_ini){.scid_len = 0}) == 1);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp0), .scid_len = 0}) == 0);
  CHECK(srvmp_accept_error() == ERR_PROTOCOL_VIOLATION);
  CHECK(
      srvmp_accept(
          4, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp0), .scid_len = 6}) == 1);
  d->odcid_len = 0;
  CHECK(
      sdrv_ch_check_max_path_id(d, g_srvmp_boot.ch, g_srvmp_boot.ch_len) == 0);
  CHECK(srvmp_accept_error() == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 7.4.2: with the option off the parameter is an unknown one,
 * whatever its value and the connection IDs. */
static void test_sdrv_mp_off_ignored(void) {
  CHECK(
      srvmp_accept(
          0, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp_over), .scid_len = 6}) ==
      1);
  CHECK(g_srvmp_boot.s.sdrv.mp_on == 0);
  CHECK(
      srvmp_accept(
          0, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp_bad), .scid_len = 6}) ==
      1);
  CHECK(
      srvmp_accept(
          0, &(srvmp_ini){.tp = SRVMP_SPAN(g_srvmp_tp0), .scid_len = 0}) == 1);
  CHECK(g_srvmp_boot.s.sdrv.mp_on == 0);
}

/* RFC 10069 4: a frame of the extension in any Initial up to the one that
 * completes the ClientHello closes, once both sides turn out to offer the
 * extension: behind the ClientHello, there with another Initial after it, and
 * in an Initial before it. Offered by one side only, it is an unknown type as
 * before. */
static void test_srvrun_mp_boot_same_initial(void) {
  wired_span tp = SRVMP_SPAN(g_srvmp_tp0);
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    wired_span fr = wired_span_of(g_srvmp_frames[i].b, g_srvmp_frames[i].n);
    const srvmp_ini at[] = {
        {.scid_len = 6, .tail = fr},
        {.scid_len = 6, .tail = fr, .pad = 300},
        {.scid_len = 6, .early = fr}};
    for (usz k = 0; k < sizeof at / sizeof at[0]; k++) {
      srvmp_ini in = at[k];
      CHECK(srvmp_accept(4, &in) == 1);
      in.tp = tp;
      CHECK(srvmp_accept(0, &in) == 1);
      CHECK(srvmp_accept(4, &in) == 0);
      CHECK(srvmp_accept_error() == ERR_PROTOCOL_VIOLATION);
    }
  }
}

/* A new attempt does not inherit the frame another one sent: not in a slot
 * freed and claimed again, nor in one whose boot bound no datagram yet. */
static void test_srvrun_mp_boot_fresh(void) {
  srvrec_bootfix  f;
  u8              dg[PMTU_MAX];
  static const u8 pl[1170];
  usz n = srvmp_initial(6, SRVMP_SPAN(pl), wired_mspan_of(dg, sizeof dg));
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot.mp_cut = 1;
  srvrun_free_slot(srvrun_test_envcfg(), &f.st, 0);
  CHECK(f.c->boot.mp_cut == 0);
  f.c->boot.mp_cut = 1;
  CHECK(srvrun_boot_feed(f.c, wired_mspan_of(dg, n), 0) == 1);
  CHECK(f.c->boot.mp_cut == 0);
}

/* RFC 9000 12.4, RFC 10069 4: at boot, what follows a frame of the extension
 * in an Initial is not read, as after any unknown type; what comes before it
 * is. */
static void test_srvrun_mp_boot_first_initial(void) {
  static const u8 crypto[] = {0x06, 0, 4, 1, 0, 0, 0};
  static const u8 ping[]   = {0x01, 0x01, 0x01};
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    CHECK(srvmp_first_initial(srvmp_boot_pl(i, crypto, sizeof crypto)) == 0);
  }
  CHECK(srvmp_first_initial(wired_span_of(crypto, sizeof crypto)) == 4);
  {
    u8 both[1170] = {0};
    bytes_memcpy(both, crypto, sizeof crypto);
    bytes_memcpy(both + sizeof crypto, g_srvmp_frames[2].b, 4);
    bytes_memcpy(both + sizeof crypto + 4, ping, sizeof ping);
    CHECK(srvmp_first_initial(wired_span_of(both, sizeof both)) == 4);
  }
}

/* The same for an Initial that arrives while the flight is out: neither a
 * CONNECTION_CLOSE, nor an ACK of the ServerHello, nor CRYPTO past the
 * ClientHello takes effect behind such a frame. */
static void test_srvrun_mp_boot_later_initial(void) {
  static const u8 close[] = {0x1c, 0, 0, 0};
  initial_keys    k       = srvrec_client_ini_keys();
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    srvrec_bootfix f;
    u8             dg[PMTU_MAX], tail[32];
    ack_frame      a = {.n_ranges = 1};
    wired_span     pl;
    usz            n;
    srvrec_boot(&f, 3 * 1220, 0, 0);
    f.c->boot_rx_bytes = 100000;
    pl                 = srvmp_boot_pl(i, close, sizeof close);
    srvrun_serve(
        &f.ctx, wired_mspan_of(dg, srvrec_client_pkt(f.c, &k, 0xc0, pl, dg)));
    CHECK(f.c->l.peer_closed == 0);
    srvrec_boot(&f, 3 * 1220, 0, 0);
    f.c->boot_rx_bytes = 100000;
    a.ranges[0] = (ack_range){f.c->ini_next_pn - 1, f.c->ini_next_pn - 1};
    n           = ack_encode(tail, sizeof tail, &a);
    /* CRYPTO, 2-byte offset past the ClientHello, 1 byte */
    tail[n]     = 0x06;
    tail[n + 1] = 0x60;
    tail[n + 2] = 0;
    tail[n + 3] = 1;
    tail[n + 4] = 0;
    CHECK(f.c->s.ini_rx_end < 0x2000);
    pl = srvmp_boot_pl(i, tail, n + 5);
    srvrun_serve(
        &f.ctx, wired_mspan_of(dg, srvrec_client_pkt(f.c, &k, 0xc0, pl, dg)));
    CHECK(f.c->boot_ini_acked == 0);
    CHECK(f.c->closing == 0);
  }
}

/* RFC 10069 4: with the extension offered by both sides such an Initial
 * closes the connection. */
static void test_srvrun_mp_boot_later_closes(void) {
  initial_keys k = srvrec_client_ini_keys();
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    srvrec_bootfix f;
    u8             dg[PMTU_MAX];
    int            is_app = -1;
    wired_span     pl     = srvmp_boot_pl(i, 0, 0);
    srvrec_boot(&f, 3 * 1220, 0, 0);
    f.c->boot_rx_bytes = 100000;
    f.c->s.sdrv.mp_on  = 1;
    srvrun_serve(
        &f.ctx, wired_mspan_of(dg, srvrec_client_pkt(f.c, &k, 0xc0, pl, dg)));
    CHECK(sr_close_code(f.c, &is_app) == ERR_PROTOCOL_VIOLATION);
    CHECK(is_app == 0);
  }
}

/* A run takes max_paths up to what this build serves and its path table
 * holds; over AF_XDP only one path. */
static void test_srvrun_mp_gate(void) {
  static const struct {
    u32 n, ready;
    int xdp, ok;
  } t[] = {
      {0, 0, 0, 1},
      {0, 0, 1, 1},
      {1, 0, 0, 0},
      {1, 1, 0, 1},
      {1, 1, 1, 1},
      {2, 9, 1, 0},
      {WIRED_PATH_SLOTS, 9, 0, 1},
      {WIRED_PATH_SLOTS + 1, 9, 0, 0}};
  wired_srvboot_id id  = {0};
  wired_srvrun_opt opt = {0};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    CHECK(srvrun_paths_ok(t[i].n, t[i].ready, t[i].xdp) == t[i].ok);
  }
  id.scid_len = 8;
  CHECK(srvrun_max_paths(&id) == WIRED_TEST_MAX_PATHS);
  CHECK(srvrun_start_ok(&id, &opt) == srvkeys_ready());
  id.max_paths = SRVRUN_PATHS_READY + 1;
  CHECK(srvrun_max_paths(&id) == SRVRUN_PATHS_READY + 1);
  CHECK(srvrun_start_ok(&id, &opt) == 0);
  id.max_paths = 1; /* RFC 10069 2.1: no zero-length connection ID */
  id.scid_len  = 0;
  CHECK(srvrun_start_ok(&id, &opt) == 0);
}

void test_srvrun_mp(void) {
  test_sdrv_mp_param();
  test_sdrv_mp_empty_cid();
  test_sdrv_mp_off_ignored();
  test_sdrv_mp_not_offered();
  test_srvrun_mp_gate();
  test_srvrun_mp_boot_same_initial();
  test_srvrun_mp_boot_fresh();
  test_srvrun_mp_boot_later_closes();
  test_srvrun_mp_boot_first_initial();
  test_srvrun_mp_boot_later_initial();
  test_srvloop_mp_off_unknown();
  test_srvloop_mp_on_level();
  test_srvrun_mp_off_wire();
}
