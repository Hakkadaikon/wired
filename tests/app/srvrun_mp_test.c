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
  last        = m->c->l.path[0].tx_pn - 1;
  a.ranges[0] = (ack_range){last, last};
  a.ranges[1] = (ack_range){last - 2, 0};
  mpoff_send(m, &m->net.a, pl, ack_encode(pl, sizeof pl, &a));
  mpoff_run(m, 50);
  CHECK(m->resent > 0);
  a.n_ranges  = 1;
  a.ranges[0] = (ack_range){m->c->l.path[0].tx_pn - 1, 0};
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
  l.path[0].tx_pn = 1; /* a PATH_ACK of number 0 is no error */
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

static mpath g_srvmp_mp;

/* The handshake up to the server's flight with max_paths on this side and
 * tp in the ClientHello. */
static void srvmp_flight(struct lp_fix* f, u32 max_paths, wired_span tp) {
  bytes_memset(f, 0, sizeof *f);
  g_lp_max_paths = max_paths;
  g_lp_client_mp = tp;
  lp_make_client_hello(f);
  lp_drive_to_flight(f);
  mpath_init(&g_srvmp_mp, 1, 0);
  f->l.mp        = &g_srvmp_mp;
  g_lp_max_paths = 0;
  g_lp_client_mp = wired_span_of(0, 0);
}

/* A client Handshake packet: frame i when i is not negative, then the
 * Finished. Returns its length. */
static usz srvmp_finish_pkt(struct lp_fix* f, int i, u8 pkt[PMTU_MAX]) {
  u8           pl[256];
  usz          n = 0, len;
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
  len    = tx_packet(&pk, &t, wired_mspan_of(pkt, PMTU_MAX));
  CHECK(len != 0);
  return len;
}

/* The same, stepped. The server's answer goes to out; returns its length. */
static usz srvmp_finish(struct lp_fix* f, int i, u8 out[1500]) {
  u8         pkt[PMTU_MAX];
  usz        len = srvmp_finish_pkt(f, i, pkt);
  wired_obuf ob  = {out, 1500, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(pkt, len), &ob);
  return ob.len;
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
  u8                   out[1500];
  for (usz i = 0; i < SRVMP_FRAMES; i++) {
    srvmp_flight(&f, 1, SRVMP_SPAN(g_srvmp_tp0));
    srvmp_finish(&f, (int)i, out);
    CHECK(f.l.transport_error == ERR_PROTOCOL_VIOLATION);
    CHECK(wired_server_is_confirmed(&f.s) == 0);
    CHECK(f.l.mp_on == 0);
    srvmp_flight(&f, 1, wired_span_of(0, 0));
    srvmp_finish(&f, (int)i, out);
    CHECK(f.l.transport_error == ERR_FRAME_ENCODING_ERROR);
  }
  srvmp_flight(&f, 1, SRVMP_SPAN(g_srvmp_tp0));
  CHECK(f.l.mp_on == 0);
  srvmp_finish(&f, -1, out);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  CHECK(f.l.mp_on == 1);
  srvloop_np_step(&f, 5, g_srvmp_frames[2].b, g_srvmp_frames[2].n);
  CHECK(f.l.transport_error == 0);
  srvmp_flight(&f, 1, wired_span_of(0, 0));
  srvmp_finish(&f, -1, out);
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

/* A run takes max_paths up to what its path table holds; over AF_XDP several
 * paths need server IDs with room for the routing byte. One path is the same as
 * none. */
static void test_srvrun_mp_gate(void) {
  static const struct {
    u32 n;
    u8  cid;
    int xdp, ok;
  } t[] = {
      {0, 8, 0, 1},
      {0, 8, 1, 1},
      {1, 1, 0, 1},
      {1, NCID_ROUTE_MIN_LEN - 1, 1, 1},
      {2, NCID_ROUTE_MIN_LEN - 1, 1, 0},
      {WIRED_PATH_SLOTS, 1, 0, 1},
      {WIRED_PATH_SLOTS, NCID_ROUTE_MIN_LEN, 1, 1},
      {WIRED_PATH_SLOTS, NCID_ROUTE_MIN_LEN - 1, 1, WIRED_PATH_SLOTS == 1},
      {WIRED_PATH_SLOTS + 1, 8, 0, 0},
      {WIRED_PATH_SLOTS + 1, 8, 1, 0},
      {~0u, 8, 0, 0}};
  wired_srvboot_id id  = {0};
  wired_srvrun_opt opt = {0};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    id.max_paths = t[i].n;
    id.scid_len  = t[i].cid;
    CHECK(
        wired_srvrun_config_ok(&id, &opt, t[i].xdp) ==
        (t[i].ok && srvkeys_ready()));
  }
  id.scid_len = 8;
  for (u32 n = 0; n < 4; n++) {
    id.max_paths = n;
    CHECK(srvrun_max_paths(&id) == (n > 1 ? n : 0));
  }
  id.max_paths = WIRED_PATH_SLOTS;
  CHECK(wired_srvrun_config_ok(&id, &opt, 0) == srvkeys_ready());
  id.max_paths = WIRED_PATH_SLOTS + 1;
  CHECK(wired_srvrun_config_ok(&id, &opt, 0) == 0);
  id.max_paths = 1; /* RFC 10069 2.1: no zero-length connection ID */
  id.scid_len  = 0;
  CHECK(wired_srvrun_config_ok(&id, &opt, 0) == 0);
}

/* A run given an AF_XDP driver checks its configuration as one over AF_XDP. */
static void test_srvrun_mp_gate_reads_driver(void) {
  static wired_srvxdp xdp;
  wired_srvboot_id    id  = {0};
  wired_srvrun_opt    opt = {.xdp = &xdp};
  wired_srvrun_obs    obs = {0};
  wired_srvboot_id*   pid = &id;
  const char*         wt  = 0;
  id.max_paths            = 1;
  id.scid_len             = 8;
  opt.qmux_port           = 1; /* needs the poll(2) driver */
  CHECK(srvrun_start_config(&g_srvrun_env, &pid, &obs, &wt, &opt) == 0);
}

#if WIRED_PATH_SLOTS > 1
/* Path ID 5 on slot 1 beside path ID 0 on slot 0, both usable, each with its
 * own client connection ID. */
#define SRVMP_ID 5

static void srvmp_two_paths(wired_srvloop* l) {
  srvloop_path* p = &l->path[1];
  mpath_init(&g_srvmp_mp, 2, SRVMP_ID);
  g_srvmp_mp.slot[1].id = SRVMP_ID;
  g_srvmp_mp.slot[1].st = MPATH_OPEN;
  g_srvmp_mp.local_max  = SRVMP_ID;
  l->mp                 = &g_srvmp_mp;
  l->mp_on              = 1;
  p->path_id            = SRVMP_ID;
  p->cli_scid_len       = l->path[0].cli_scid_len;
  bytes_memset(p->cli_scid, 0xc1, p->cli_scid_len);
}

/* 1 if the short-header packet pkt names slot's client connection ID. */
static int srvmp_dcid_is(const wired_srvloop* l, int slot, const u8* pkt) {
  const srvloop_path* p = &l->path[slot];
  return p->cli_scid_len && !ct_diffn(pkt + 1, p->cli_scid, p->cli_scid_len);
}

/* The client's 1-RTT packet pn on path_id with payload pl. */
static usz srvmp_client_pkt(
    const wired_server* s,
    u32                 path_id,
    u64                 pn,
    int                 spin,
    wired_span          pl,
    wired_mspan         pkt) {
  const initial_keys* k;
  aes128              hp;
  wired_obuf          o = obuf_of(pkt.p, pkt.n);
  hspkt_onertt_desc   d = {wired_span_of(s->sdrv.iscid, s->sdrv.iscid_len),
                           pn,
                           pl,
                           0,
                           spin,
                           0,
                           path_id};
  CHECK(keysched_get(&s->sched, KS_CLIENT_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  CHECK(hspkt_onertt_build(&(protect_keys){k, &hp, 0}, &d, &o));
  return o.len;
}

/* The same, carrying a PING. */
static usz srvmp_client_ping(
    struct lp_fix* f, u32 path_id, u64 pn, int spin, u8* pkt, usz cap) {
  static const u8 ping[24] = {FRAME_PING};
  return srvmp_client_pkt(
      &f->s, path_id, pn, spin, SRVMP_SPAN(ping), wired_mspan_of(pkt, cap));
}

/* Step the client's packet pn with payload pl on slot. */
static void srvmp_step_pl(
    const wired_srvloop_conn* k, int slot, u64 pn, wired_span pl) {
  u8         pkt[1500], out[1500];
  wired_obuf ob = obuf_of(out, sizeof out);
  usz        n  = srvmp_client_pkt(
      k->s, k->l->path[slot].path_id, pn, 0, pl,
      wired_mspan_of(pkt, sizeof pkt));
  k->l->rxp = (u8)slot;
  wired_srvloop_step(k, wired_mspan_of(pkt, n), &ob);
}

/* The payload of the server's packet pkt, opened in copy as one of path_id, to
 * a client ID of cid_len bytes; empty when it does not open. */
static wired_span srvmp_client_open_cid(
    const wired_server* s,
    u32                 path_id,
    u8                  cid_len,
    wired_span          pkt,
    u8                  copy[1500]) {
  const initial_keys*    k;
  aes128                 hp;
  wired_span             pl = {0, 0};
  hspkt_onertt_open_desc d = {wired_mspan_of(copy, pkt.n), cid_len, 0, path_id};
  bytes_memcpy(copy, pkt.p, pkt.n);
  CHECK(keysched_get(&s->sched, KS_SERVER_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  return hspkt_onertt_open(&(protect_keys){k, &hp, 0}, &d, &pl)
             ? pl
             : wired_span_of(0, 0);
}

static wired_span srvmp_client_open(
    const wired_server* s, u32 path_id, wired_span pkt, u8 copy[1500]) {
  return srvmp_client_open_cid(s, path_id, 6, pkt, copy);
}

static int srvmp_client_opens(struct lp_fix* f, u32 path_id, wired_span pkt) {
  u8 copy[1500];
  return srvmp_client_open(&f->s, path_id, pkt, copy).n != 0;
}

/* Step the client's PING on slot; 1 if it was processed. */
static int srvmp_step_ping(
    struct lp_fix* f, int slot, u32 path_id, u64 pn, int spin) {
  u8         pkt[128], out[1500];
  u32        before = f->l.rx_admitted[LEVEL_ONERTT];
  wired_obuf ob     = obuf_of(out, sizeof out);
  usz        n      = srvmp_client_ping(f, path_id, pn, spin, pkt, sizeof pkt);
  f->l.rxp          = (u8)slot;
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(pkt, n), &ob);
  return f->l.rx_admitted[LEVEL_ONERTT] != before;
}

/* The server's next 1-RTT packet, sent on slot. */
static void srvmp_server_ping(struct lp_fix* f, int slot, wired_obuf* ob) {
  static const u8       ping[24] = {FRAME_PING};
  wired_srvloop_send_in in;
  f->l.txp = (u8)slot;
  in       = (wired_srvloop_send_in){
      srvloop_tx_dcid(&f->l),
      f->l.path[slot].tx_pn++,
      -1,
      wired_span_of(ping, sizeof ping),
      0,
      0,
      0,
      0};
  CHECK(srvloop_send_onertt_rec(&f->l, &f->s, &in, ob) == 1);
}

/* RFC 10069 2.4: the path ID is part of the nonce, in both directions. The
 * packet that confirms the handshake is path ID 0's. */
static void test_srvloop_mp_nonce_used(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  const u8*            pkts[4];
  usz                  offs[4], lens[4];
  pktlist              plist = {pkts, offs, lens, 4};
  lp_confirm(&f, &ob);
  CHECK(udploop_split(wired_span_of(out, ob.len), &plist) == 2);
  CHECK(srvmp_client_opens(&f, 0, wired_span_of(pkts[1], lens[1])) == 1);
  srvmp_two_paths(&f.l);
  srvmp_server_ping(&f, 1, &ob);
  CHECK(srvmp_dcid_is(&f.l, 1, out));
  CHECK(srvmp_client_opens(&f, SRVMP_ID, wired_span_of(ob.p, ob.len)) == 1);
  CHECK(srvmp_client_opens(&f, 0, wired_span_of(ob.p, ob.len)) == 0);
  srvmp_server_ping(&f, 0, &ob);
  CHECK(srvmp_dcid_is(&f.l, 0, out));
  CHECK(srvmp_client_opens(&f, 0, wired_span_of(ob.p, ob.len)) == 1);
  CHECK(srvmp_step_ping(&f, 0, SRVMP_ID, 0, 0) == 0);
  CHECK(f.s.ku_auth_fail == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 0, 0) == 1);
  CHECK(srvmp_step_ping(&f, 0, 0, 0, 0) == 1);
}

/* RFC 9000 17.4: the spin bit belongs to a path. */
static void test_srvloop_mp_spin(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.s.spin_off[0] = f.s.spin_off[1] = 0;
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 0, 1) == 1);
  srvmp_server_ping(&f, 0, &ob);
  CHECK((out[0] & 0x20) == 0);
  srvmp_server_ping(&f, 1, &ob);
  CHECK((out[0] & 0x20) != 0);
  f.s.spin_off[1]  = 1; /* its own draw: off, sending 0 */
  f.s.spin_rand[1] = 0;
  srvmp_server_ping(&f, 1, &ob);
  CHECK((out[0] & 0x20) == 0);
}

/* RFC 10069 1: each path numbers its packets from 0, both ways, and its ACK
 * and recovery state is its own. */
static void test_srvloop_mp_numbers(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  u64                  tx0;
  usz                  sent0;
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  srvmp_server_ping(&f, 0, &ob);
  tx0   = f.l.path[0].tx_pn;
  sent0 = f.l.path[0].sent.count;
  CHECK(tx0 >= 2 && f.l.path[1].tx_pn == 0);
  srvmp_server_ping(&f, 1, &ob);
  CHECK(f.l.path[1].tx_pn == 1 && f.l.path[0].tx_pn == tx0);
  CHECK(f.l.path[1].sent.count == 1 && f.l.path[0].sent.count == sent0);
  CHECK(sentmeta_find(&f.l.path[1].sent, pnkey_of(1, 0)) != SENTMETA_CAP);
  CHECK(srvmp_step_ping(&f, 0, 0, 7, 0) == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 7, 0) == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 7, 0) == 0); /* now a duplicate */
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 3, 0) == 1);
  CHECK(f.l.path[0].app_rx_hi == 7 && f.l.path[0].app_rx_pn == 7);
  CHECK(f.l.path[1].app_rx_hi == 7 && f.l.path[1].app_rx_pn == 3);
  CHECK(srvmp_step_ping(&f, 0, 0, 3, 0) == 1);
}

/* The PATH_ACK frame for path_id in pl; 1 if there is one. */
static int srvmp_path_ack(wired_span pl, u32 path_id, ack_frame* a) {
  framewalk      it;
  framewalk_item fr;
  u64            id;
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    if (mpfr_ack_decode(fr.start, fr.remaining, &id, a) && id == path_id) {
      return 1;
    }
  }
  return 0;
}

/* The ACK the server owes for slot, now. */
static ack_frame srvmp_ack(struct lp_fix* f, int slot) {
  u8        buf[SRVRUN_ACK_ROOM];
  ack_frame a = {0};
  usz       n = wired_srvloop_ack_peek(&f->l, buf, sizeof buf);
  CHECK(srvmp_path_ack(wired_span_of(buf, n), f->l.path[slot].path_id, &a));
  return a;
}

/* RFC 9000 13.2, 13.4: the ranges, the delay, the ECN counts and the pruning
 * floor of an ACK are those of the path it is for. */
static void test_srvloop_mp_ack(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  ack_frame            a;
  usz                  n;
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.ackst.ack_defer = 1;
  f.l.rx_ecn          = 2; /* ECT(0) */
  f.l.now_ms          = 1000;
  CHECK(srvmp_step_ping(&f, 0, 0, 3, 0) == 1);
  f.l.rx_ecn = 3; /* CE */
  f.l.now_ms = 1010;
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 10, 0) == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 12, 0) == 1);
  f.l.now_ms = 1018;
  a          = srvmp_ack(&f, 1);
  CHECK(a.n_ranges == 2 && a.ranges[0].hi == 12 && a.ranges[1].lo == 10);
  CHECK(a.ack_delay == 8000 >> 3);
  CHECK(a.has_ecn && a.ect0 == 0 && a.ce == 2);
  a = srvmp_ack(&f, 0);
  CHECK(a.n_ranges == 1 && a.ranges[0].hi == 3 && a.ranges[0].lo == 3);
  CHECK(a.ack_delay == 18000 >> 3);
  CHECK(a.has_ecn && a.ect0 == 1 && a.ce == 0);
  /* The client has an ACK for slot 1 that left on slot 0 as packet 9. */
  f.l.path[1].ackd_pn1[0]     = pnkey_of(0, 9) + 1;
  f.l.path[1].ackd_largest[0] = 10;
  srvloop_ackd_on_acked(&f.l, 9, 9);
  CHECK(f.l.path[1].floor1 == 11 && f.l.path[0].floor1 == 0);
  CHECK(srvmp_ack(&f, 1).n_ranges == 1);
  wired_srvloop_ack_mark_sent(&f.l);
  CHECK(f.l.path[1].app_ack_policy.pending == 0);
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
  /* a packet that leaves anyway carries what every path owes */
  CHECK(srvmp_step_ping(&f, 0, 0, 4, 0) == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 13, 0) == 1);
  n = srvloop_app_ack_append(&f.l, out, sizeof out);
  CHECK(framewalk_kinds(wired_span_of(out, n)) == 1u << FK_PATH_ACK);
  CHECK(srvmp_path_ack(wired_span_of(out, n), 0, &a) == 1);
  CHECK(f.l.path[1].app_ack_policy.pending == 0);
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
}

/* RFC 9000 19.3, RFC 10069 4.1: an acknowledgement of [lo, hi]; a PATH_ACK
 * for id, a plain ACK when id is negative. */
static usz srvmp_put_ack(u8* b, i64 id, u64 lo, u64 hi) {
  ack_frame a = {.n_ranges = 1, .ranges = {{.lo = lo, .hi = hi}}};
  return id < 0 ? ack_encode(b, 64, &a) : mpfr_ack_encode(b, 64, (u64)id, &a);
}

/* Step the client's packet pn on slot with only such an acknowledgement. */
static void srvmp_step_ack(
    const wired_srvloop_conn* k, int slot, u64 pn, i64 id, u64 lo, u64 hi) {
  u8 b[64];
  srvmp_step_pl(k, slot, pn, wired_span_of(b, srvmp_put_ack(b, id, lo, hi)));
}

/* The Handshake and the 1-RTT packet that end a handshake: 0-RTT packet 4 is
 * acknowledged in the second. */
static void srvmp_ack_form(wired_span tp, int mp) {
  static struct lp_fix f;
  u8                   out[1500], copy[1500];
  const u8*            pkts[4];
  usz                  offs[4], lens[4], n;
  pktlist              plist = {pkts, offs, lens, 4};
  wired_span           pl    = {0, 0};
  ack_frame            a     = {0};
  aes128               hp;
  protect_keys         k = {&f.hs_keys[1], &hp, 0};
  srvmp_flight(&f, 1, tp);
  g_srvmp_mp              = (mpath){0};
  f.l.path[0].app_rx_pn   = 4;
  f.l.path[0].app_rx_seen = 1;
  mpath_init(&g_srvmp_mp, 1, 0);
  f.l.mp = &g_srvmp_mp;
  srvloop_step_note_ack_owed(&f.l, 1, LEVEL_ONERTT);
  n = srvmp_finish(&f, -1, out);
  CHECK(udploop_split(wired_span_of(out, n), &plist) == 2);
  aes128_init(&hp, k.keys->hp);
  CHECK(hspkt_open(&k, wired_mspan_of(out, lens[0]), 0, &pl) == 1);
  CHECK(pl.p[0] == 0x02);
  pl = srvmp_client_open(&f.s, 0, wired_span_of(pkts[1], lens[1]), copy);
  CHECK(srvmp_path_ack(pl, 0, &a) == mp);
  CHECK((framewalk_kinds(pl) >> FK_ACK & 1) == !mp);
  CHECK(!mp || a.ranges[0].hi == 4);
}

/* RFC 10069 2.3: PATH_ACK instead of ACK once the handshake is over, for
 * 0-RTT packets too; the Handshake packet's stays an ACK. */
static void test_srvloop_mp_ack_form(void) {
  static struct lp_fix f;
  u8                   out[1500], buf[64];
  wired_obuf           ob = obuf_of(out, sizeof out);
  srvmp_ack_form(SRVMP_SPAN(g_srvmp_tp0), 1);
  srvmp_ack_form(wired_span_of(0, 0), 0);
  for (int mp = 0; mp < 2; mp++) {
    lp_confirm(&f, &ob);
    f.l.ackst.ack_defer = 1;
    if (mp) {
      srvmp_two_paths(&f.l);
    }
    CHECK(srvmp_step_ping(&f, 0, 0, 0, 0) == 1);
    CHECK(wired_srvloop_ack_peek(&f.l, buf, sizeof buf) != 0);
    CHECK(buf[0] == (mp ? 0x3e : 0x02) && buf[1] == 0 && buf[2] == 0);
  }
}

/* RFC 10069 2.3: an ACK frame is for path ID 0, whatever path it is on. */
static void test_srvloop_mp_ack_plain(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  wired_srvloop_conn   k  = {&f.l, &f.s};
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  srvmp_server_ping(&f, 1, &ob);
  srvmp_step_ack(&k, 1, 0, -1, 0, 0);
  CHECK(f.l.transport_error == 0);
  CHECK(f.l.path[0].ack_n == 1 && f.l.path[1].ack_n == 0);
  mpath_free(&g_srvmp_mp, 0); /* path 0 is finished */
  srvmp_step_ack(&k, 1, 1, -1, 0, 0);
  CHECK(f.l.transport_error == 0);
  CHECK(f.l.path[0].ack_n == 0 && f.l.path[1].ack_n == 0);
}

/* RFC 9000 13.1, RFC 10069 4: the numbers acknowledged were sent on that very
 * path, and the path ID was permitted. */
static void test_srvloop_mp_ack_checked(void) {
  static const struct {
    i64 id;
    u64 pn, err;
    u8  n0, n1; /* ranges recorded for each slot */
  } rows[] = {
      {0, 3, 0, 1, 0},
      {0, 1, 0, 1, 0}, /* skipped on the other path only */
      {0, 4, ERR_PROTOCOL_VIOLATION, 0, 0},
      {SRVMP_ID, 2, 0, 0, 1},
      {SRVMP_ID, 1, ERR_PROTOCOL_VIOLATION, 0, 0},
      {SRVMP_ID, 3, ERR_PROTOCOL_VIOLATION, 0, 0}, /* path 0 sent a 3 */
      {SRVMP_ID - 1, 3, 0, 0, 0},                  /* finished */
      {SRVMP_ID + 1, 0, ERR_PROTOCOL_VIOLATION, 0, 0}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    static struct lp_fix f;
    u8                   out[1500];
    wired_obuf           ob = obuf_of(out, sizeof out);
    lp_confirm(&f, &ob);
    srvmp_two_paths(&f.l);
    f.l.path[0].tx_pn          = 4;
    f.l.path[1].tx_pn          = 3;
    f.l.path[1].pn_skipped1[0] = 1 + 1;
    srvmp_step_ack(
        &(wired_srvloop_conn){&f.l, &f.s}, 0, 0, rows[i].id, rows[i].pn,
        rows[i].pn);
    CHECK(f.l.transport_error == rows[i].err);
    CHECK(f.l.path[0].ack_n == rows[i].n0 && f.l.path[1].ack_n == rows[i].n1);
  }
}

/* The server's packet pn on slot, carrying every acknowledgement it owes. */
static void srvmp_send_acks(struct lp_fix* f, int slot, u64 pn) {
  u8                    pl[SRVRUN_ACK_ROOM], out[1500];
  wired_obuf            ob = obuf_of(out, sizeof out);
  usz                   n  = wired_srvloop_ack_peek(&f->l, pl, sizeof pl);
  wired_srvloop_send_in in;
  f->l.txp              = (u8)slot;
  f->l.path[slot].tx_pn = pn + 1;
  in                    = (wired_srvloop_send_in){
      srvloop_tx_dcid(&f->l), pn, -1, wired_span_of(pl, n), 0, 0, 0, 0};
  CHECK(n != 0 && srvloop_send_onertt_rec(&f->l, &f->s, &in, &ob) == 1);
}

/* RFC 9000 13.2.3: what the server stops reporting for a path is decided by
 * the packet that carried its PATH_ACK, not by one of the same number. */
static void test_srvloop_mp_ack_floor(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  wired_srvloop_conn   k  = {&f.l, &f.s};
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.ackst.ack_defer = 1;
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 0, 0) == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 2, 0) == 1);
  srvmp_send_acks(&f, 0, 50); /* lost */
  f.l.path[1].tx_pn = 51;
  srvmp_step_ack(&k, 0, 0, SRVMP_ID, 50, 50);
  CHECK(f.l.path[1].floor1 == 0);
  CHECK(srvmp_ack(&f, 1).n_ranges == 2);
  srvmp_step_ack(&k, 0, 1, 0, 50, 50);
  CHECK(f.l.path[1].floor1 == 3 && f.l.path[0].floor1 == 0);
}

/* One packet with an acknowledgement for each path raises both floors. */
static void test_srvloop_mp_ack_floor_two(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.ackst.ack_defer = 1;
  CHECK(srvmp_step_ping(&f, 0, 0, 7, 0) == 1);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 2, 0) == 1);
  srvmp_send_acks(&f, 1, 9);
  srvmp_step_ack(&(wired_srvloop_conn){&f.l, &f.s}, 0, 8, SRVMP_ID, 9, 9);
  CHECK(f.l.path[0].floor1 == 8 && f.l.path[1].floor1 == 3);
}

/* An acknowledgement that does not fit stays owed. */
static void test_srvloop_mp_ack_room(void) {
  static struct lp_fix f;
  u8                   out[1500], buf[SRVRUN_ACK_ROOM];
  wired_obuf           ob = obuf_of(out, sizeof out);
  usz                  one, two;
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.ackst.ack_defer = 1;
  for (u64 pn = 0; pn < 128; pn += 2) { /* as many ranges as are reported */
    CHECK(srvmp_step_ping(&f, 0, 0, pn, 0) == 1);
  }
  one = wired_srvloop_ack_peek(&f.l, buf, sizeof buf);
  for (u64 pn = 0; pn < 128; pn += 2) {
    CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, pn, 0) == 1);
  }
  two = wired_srvloop_ack_peek(&f.l, buf, sizeof buf);
  CHECK(one > 64 && two >= 2 * one);
  CHECK(wired_srvloop_ack_peek(&f.l, buf, two - 1) == one);
  wired_srvloop_ack_mark_sent(&f.l);
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
  CHECK(f.l.path[1].app_ack_policy.pending != 0);
}

/* RFC 9000 9.3: the highest non-probing number is the path's own. */
static void test_srvloop_mp_non_probing(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 9, 0) == 1);
  CHECK(f.l.step_np_new == 1 && f.l.path[1].np_hi == 9);
  CHECK(srvmp_step_ping(&f, 0, 0, 4, 0) == 1);
  CHECK(f.l.step_np_new == 1 && f.l.path[0].np_hi == 4);
  CHECK(srvmp_step_ping(&f, 1, SRVMP_ID, 8, 0) == 1);
  CHECK(f.l.step_np_new == 0 && f.l.path[1].np_hi == 9);
}

/* RFC 9002 6.2.4, RFC 9000 21.4: a send uses up its own path's probe
 * allowance and skips a number of its own path. */
static void test_srvloop_mp_send_state(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  u64                  tx0;
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  tx0                        = f.l.path[0].tx_pn;
  f.l.now_ms                 = 5000;
  f.l.path[0].last_elicit_ms = 4000;
  f.l.path[0].probe_n = f.l.path[1].probe_n = 2;
  srvloop_test_pin_pn_skip_rng(1, 0, 0);
  srvmp_server_ping(&f, 1, &ob);
  srvmp_server_ping(&f, 1, &ob);
  srvloop_test_pin_pn_skip_rng(0, 0, 0);
  CHECK(f.l.path[1].probe_n == 0 && f.l.path[0].probe_n == 2);
  CHECK(f.l.path[1].last_elicit_ms == 5000);
  CHECK(f.l.path[0].last_elicit_ms == 4000);
  CHECK(f.l.path[1].pn_skipped1[0] == 2 + 1 && f.l.path[1].tx_pn == 3);
  CHECK(f.l.path[0].pn_skipped1[0] == 0 && f.l.path[0].tx_pn == tx0);
}

/* The handshake is path 0's, whatever path the datagram came in on. */
static void test_srvloop_mp_handshake_window(void) {
  static struct lp_fix f;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.rxp = 1;
  CHECK(srvloop_step_dup(&f.l, LEVEL_HANDSHAKE) == 1);
  f.l.hs_rx_pn = 50;
  CHECK(srvloop_step_dup(&f.l, LEVEL_HANDSHAKE) == 0);
  srvloop_step_note_ack_owed(&f.l, 1, LEVEL_HANDSHAKE);
  CHECK(srvloop_step_dup(&f.l, LEVEL_HANDSHAKE) == 1);
  CHECK(recvpn_seen(&f.l.path[1].ack_recv.r[PNS_HANDSHAKE], 50) == 0);
}

/* A step clears every path's outputs, and a used slot starts over with the
 * next connection. */
static void test_srvloop_mp_reset(void) {
  static struct lp_fix f;
  static wired_srvloop fresh;
  u8                   out[1500];
  wired_obuf           ob = obuf_of(out, sizeof out);
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.path[1].ack_n        = 3;
  f.l.path[1].ecn_ack_seen = 1;
  CHECK(srvmp_step_ping(&f, 0, 0, 0, 0) == 1);
  CHECK(f.l.path[1].ack_n == 0 && f.l.path[1].ecn_ack_seen == 0);
  bytes_memset(&f.l.path[1], 0xff, sizeof f.l.path[1]);
  f.l.rxp = f.l.txp = 1;
  srvloop_paths_init(&f.l);
  srvloop_paths_init(&fresh);
  CHECK(f.l.rxp == 0 && f.l.txp == 0 && f.l.mp_on == 0);
  CHECK(fresh.path[1].path_id == 1);
  CHECK(
      ct_diffn(
          (const u8*)&f.l.path[1], (const u8*)&fresh.path[1],
          sizeof fresh.path[1]) == 0);
}

/* RFC 9000 12.3: a path out of packet numbers ends the connection, silently. */
static void test_srvrun_mp_pn_limit(void) {
  static mpoff m;
  conntable    table[WIRED_CONNTABLE_CAP];
  mpoff_open(&m, table);
  srvmp_two_paths(&m.c->l);
  m.kinds              = 0;
  m.c->l.path[1].tx_pn = PN_LIMIT - 1;
  srvrun_sweep_idle(&g_sl_cfg, &m.st, g_srvrun_env.step_now_ms);
  CHECK(m.c->up == 1);
  m.c->l.path[1].tx_pn = PN_LIMIT;
  srvrun_sweep_idle(&g_sl_cfg, &m.st, g_srvrun_env.step_now_ms);
  CHECK(m.c->up == 0);
  mpoff_drain(&m, 'a', m.net.afd);
  CHECK((m.kinds & 1u << FK_CONNECTION_CLOSE) == 0);
  mpoff_close(&m);
}

/* A send session drained after wired_sendsess_forget, checked byte by byte
 * against the pieces handed out. */
#define SRVMP_FULL (WIRED_SENDSESS_LOG + SENDSESS_REQUEUE_CAP)
#define SRVMP_LEN (SRVMP_FULL * 20)
/* Slices that can exist with a full log (SENDSESS_REQUEUE_CAP). */
#define SRVMP_SLICES (WIRED_SENDSESS_LOG + 2)
typedef struct {
  srvrun_conn       c;
  wired_sendsess    s;
  u8                bytes[SRVMP_LEN];
  u8                taken[SRVMP_LEN]; /* times each byte was handed out */
  u8                acked[SRVMP_LEN];
  wired_sendq_slice sent[SRVMP_FULL]; /* by packet number on slot 0 */
  u64               pn, ack;          /* next to send, next to acknowledge */
  usz               flying;           /* bytes sent and not acknowledged */
} srvmp_full;

/* A piece of n bytes at off: into the log as packet pn of slot 1, or, with
 * the log full, onto the requeue. */
static void srvmp_full_put(srvmp_full* t, usz off, usz n, u64 pn) {
  wired_sendq_slice sl = {off, n, 0};
  if (wired_sendsess_sent(&t->s, &sl, pnkey_of(1, pn), 0)) {
    return;
  }
  t->s.requeue_pn[t->s.requeue_n] = pnkey_of(1, pn) + 1;
  t->s.requeue[t->s.requeue_n++]  = sl;
}

static void srvmp_full_mark(u8* at, const wired_sendq_slice* sl) {
  for (usz i = 0; i < sl->len; i++) {
    at[sl->offset + i]++;
  }
}

static usz srvmp_full_lowest(const srvmp_full* t) {
  usz i = 0;
  while (i < t->s.q.len && t->acked[i]) {
    i++;
  }
  return i;
}

static void srvmp_full_check(const srvmp_full* t) {
  usz sum = 0;
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    sum += wired_sendsess_inflight_slot(&t->s, i);
  }
  CHECK(sum == t->flying && wired_sendsess_inflight_bytes(&t->s) == sum);
  CHECK(wired_sendsess_inflight_slot(&t->s, 0) == t->flying);
  CHECK(
      wired_sendsess_ring_room(&t->s, SRVMP_LEN) ==
      SRVMP_LEN - (t->s.q.len - srvmp_full_lowest(t)));
}

static void srvmp_full_send(srvmp_full* t) {
  wired_sendq_slice* sl = &t->sent[t->pn];
  CHECK(wired_sendsess_take(&t->s, sl) == 1);
  CHECK(sl->len <= t->s.q.chunk);
  CHECK(wired_sendsess_sent(&t->s, sl, pnkey_of(0, t->pn), 0) == 1);
  srvmp_full_mark(t->taken, sl);
  t->flying += sl->len;
  t->pn++;
}

static void srvmp_full_ack(srvmp_full* t) {
  srvmp_full_mark(t->acked, &t->sent[t->ack]);
  t->flying -= t->sent[t->ack].len;
  wired_sendsess_ack(&t->s, t->ack, t->ack);
  t->ack++;
}

/* Send one packet, or acknowledge one when the log is full. 0 if neither can
 * be done: nothing would ever be sent again. */
static int srvmp_full_step(srvmp_full* t) {
  if (srvrun_pump_gate_ok(&t->c, &t->s, 0)) {
    srvmp_full_send(t);
    return t->pn < SRVMP_FULL;
  }
  if (t->ack == t->pn) {
    return 0;
  }
  srvmp_full_ack(t);
  return 1;
}

/* The slot's packets are forgotten, then everything goes out once more. */
static void srvmp_full_drain(srvmp_full* t, usz pieces) {
  int once = 1;
  CHECK(wired_sendsess_forget(&t->s, 1) == pieces);
  wired_sendsess_ack_requeued(&t->s, pnkey_of(1, 0), pnkey_of(1, SRVMP_FULL));
  wired_sendsess_ack(&t->s, pnkey_of(1, 0), pnkey_of(1, SRVMP_FULL));
  CHECK(wired_sendsess_inflight(&t->s) == pieces - SENDSESS_REQUEUE_CAP);
  CHECK(wired_sendsess_done(&t->s) == 0);
  srvmp_full_check(t);
  while (srvrun_has_requeued(&t->s) && srvmp_full_step(t)) {
    srvmp_full_check(t);
  }
  while (t->ack < t->pn) {
    srvmp_full_ack(t);
  }
  srvmp_full_check(t);
  for (usz i = 0; i < t->s.q.len; i++) {
    once &= t->taken[i] == 1;
  }
  CHECK(once);
  CHECK(wired_sendsess_done(&t->s) == 1);
}

static srvmp_full* srvmp_full_new(usz len, usz chunk) {
  static srvmp_full t;
  bytes_memset(&t, 0, sizeof t);
  wired_sendsess_arm(&t.s, t.bytes, len, chunk);
  t.s.q.cur = len;
  return &t;
}

/* RFC 9000 13.3: no byte is lost or sent twice, with both arrays full. */
static void test_sendsess_mp_forget_full(void) {
  srvmp_full* t = srvmp_full_new(SRVMP_FULL * 20, 20);
  for (u64 i = 0; i < SRVMP_FULL; i++) {
    srvmp_full_put(t, i * 20, 20, i);
  }
  CHECK(t->s.requeue_n == SENDSESS_REQUEUE_CAP);
  srvmp_full_drain(t, SRVMP_FULL);
}

/* Late ACKs can empty the requeue while the log still holds a lost slice:
 * that slice alone is work for the pump. */
static void test_srvrun_mp_lost_is_work(void) {
  static wired_sendsess s;
  static srvrun_wtsend  w;
  CHECK(srvrun_has_requeued(&s) == 0);
  s.lost_n      = 1;
  w.sess.lost_n = 1;
  CHECK(srvrun_has_requeued(&s) == 1);
  CHECK(srvrun_wtsend_has_work(&w) == 1);
}

/* The most pieces a session can hold while one still has to be split:
 * SRVMP_SLICES slices, all but the first split in two for a smaller packet
 * size. */
static void test_sendsess_mp_forget_split(void) {
  srvmp_full* t  = srvmp_full_new(SRVMP_SLICES * 20, 12);
  u64         pn = 0;
  srvmp_full_put(t, 0, 20, pn++);
  for (usz i = 1; i < SRVMP_SLICES; i++) {
    srvmp_full_put(t, i * 20, 12, pn++);
    srvmp_full_put(t, i * 20 + 12, 8, pn++);
  }
  CHECK(t->s.requeue_n == SENDSESS_REQUEUE_CAP - 1);
  srvmp_full_drain(t, 2 * SRVMP_SLICES - 1);
}

/* c's slot 1 as a second open path (srvmp_two_paths), RTT not measured. */
static void srvmp_open_second(srvrun_conn* c) {
  static const sockaddr peer = {0};
  srvrun_cfg            cfg  = srvrec_cfg();
  srvmp_two_paths(&c->l);
  c->mp   = g_srvmp_mp;
  c->l.mp = &c->mp;
  srvrun_pth_init(&cfg, &c->pth[1], &peer, -1);
  c->pth[1].mig = (srvrun_mig){.spare = 1, .next = 2}; /* IDs issued */
}

/* What concerns the whole connection waits for its slowest path; one that is
 * abandoned does not count. */
static void test_srvrun_mp_max_pto(void) {
  static srvrun_conn c;
  mpath_init(&c.mp, 2, 1);
  c.pth[0].rtt.smoothed_rtt = 50000;
  c.pth[0].rtt.rttvar       = 5000;
  c.pth[1].rtt.smoothed_rtt = 400000;
  c.pth[1].rtt.rttvar       = 5000;
  CHECK(srvrun_mp_max_pto_ms(&c) == 95); /* slot 1 is idle */
  c.mp.slot[1].st = MPATH_VALIDATING;
  CHECK(srvrun_mp_max_pto_ms(&c) == 445);
  c.mp.slot[1].st = MPATH_OPEN;
  CHECK(srvrun_mp_max_pto_ms(&c) == 445);
  c.mp.slot[1].st = MPATH_RETAINED;
  CHECK(srvrun_mp_max_pto_ms(&c) == 95);
}

/* Back on the arrival path when it is open, else the lowest open one. */
static void test_srvrun_mp_tx_default(void) {
  static const struct {
    u8  st0, st1, rxp;
    int in_step, want;
  } rows[] = {
      {MPATH_OPEN, MPATH_OPEN, 0, 1, 0},
      {MPATH_OPEN, MPATH_OPEN, 1, 1, 1},
      {MPATH_OPEN, MPATH_OPEN, 1, 0, 0},
      {MPATH_OPEN, MPATH_VALIDATING, 1, 1, 0},
      {MPATH_RETAINED, MPATH_OPEN, 0, 1, 1},
      {MPATH_RETAINED, MPATH_OPEN, 0, 0, 1},
      {MPATH_RETAINED, MPATH_RETAINED, 1, 1, 0}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    static srvrun_conn c;
    mpath_init(&c.mp, 2, 1);
    c.mp.slot[0].st = rows[i].st0;
    c.mp.slot[1].st = rows[i].st1;
    c.l.rxp         = rows[i].rxp;
    c.l.txp         = 3;
    srvrun_mp_tx_default(&c, rows[i].in_step);
    CHECK(c.l.txp == rows[i].want);
  }
}

/* The poll wakes for the earliest timer of any usable path. */
static void test_srvrun_mp_wake_earliest_path(void) {
  srvrun_state st = srvwake_state();
  srvrun_conn* c  = &st.conns[0];
  c->up           = 1;
  mpath_init(&c->mp, 2, 1);
  c->pth[0].loss_time_us = 1011000;
  c->pth[1].loss_time_us = 1004000;
  CHECK(srvwake_wait(&st, 1000) == 11); /* slot 1 is idle */
  c->mp.slot[1].st = MPATH_OPEN;
  CHECK(srvwake_wait(&st, 1000) == 4);
  c->pth[0].loss_time_us = 0;
  c->pth[1].loss_time_us = 0;
  CHECK(srvrun_slot_waiting(c) == 0);
  ackpolicy_on_eliciting(&c->l.path[1].app_ack_policy, 990);
  CHECK(srvrun_slot_waiting(c) == 1);
  CHECK(srvwake_wait(&st, 1000) == 15);
  for (u8 st1 = MPATH_IDLE; st1 <= MPATH_RETAINED; st1++) {
    c->mp.slot[1].st = st1; /* whatever became of the path */
    CHECK(srvrun_slot_waiting(c) == 1 && srvwake_wait(&st, 1000) == 15);
  }
  ackpolicy_on_ack_sent(&c->l.path[1].app_ack_policy);
  CHECK(srvrun_slot_waiting(c) == 1); /* its slot is to be freed */
  c->mp.slot[1].st = MPATH_IDLE;
  CHECK(srvrun_slot_waiting(c) == 0);
}

/* A PTO of the second path probes on it and backs off only its own timer. */
static void test_srvrun_mp_pto_own_path(void) {
  struct lp_fix f;
  srvrun_conn*  c = sr_test_conns();
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           tx0, tx1;
  srvrec_bare(c, &f, &ob);
  srvmp_open_second(c);
  c->l.txp    = 1;
  c->l.now_ms = 1000;
  CHECK(srvrun_seal_max_data(c, 5000, &ob) == 1);
  tx0 = c->l.path[0].tx_pn;
  tx1 = c->l.path[1].tx_pn;
  srvrec_pto_tick(c, srvrun_pto_at_ms(c, 1) - 1);
  CHECK(c->l.path[1].pto_count == 0);
  srvrec_pto_tick(c, srvrun_pto_at_ms(c, 1));
  CHECK(c->l.path[1].pto_count == 1 && c->l.path[0].pto_count == 0);
  CHECK(c->l.path[1].tx_pn == tx1 + 1 && c->l.path[0].tx_pn == tx0);
  CHECK(c->l.txp == 0);
}

/* A path's challenge timer resends on that path and leaves the default. */
static void test_srvrun_mp_path_tick(void) {
  struct lp_fix   f;
  srvrun_conn*    c = sr_test_conns();
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 1000, 0};
  pathsel*        p   = &c->pth[1].path;
  u64             tx0;
  pathsel_key     k;
  srvrec_bare(c, &f, &ob);
  srvmp_open_second(c);
  c->l.txp = 1;
  srvrun_path_seed(&cfg, c);
  k = p->last_valid;
  srvrun_path_arm(&cfg, c, pathsel_claim(p, &k, &k), 1000);
  c->l.txp = 0;
  CHECK(srvrun_slot_waiting(c) == 1);
  tx0 = c->l.path[0].tx_pn;
  CHECK(c->l.path[1].tx_pn == 1 && p->slot[0].tries == 0);
  ctx.now_ms = 3000; /* one initial PTO (1024 ms) later, not yet three */
  srvrun_path_tick(&ctx, c);
  CHECK(p->slot[0].tries == 1 && c->l.path[1].tx_pn == 2);
  CHECK(c->l.path[0].tx_pn == tx0 && c->l.txp == 0);
}

/* A loss on the second path closes its window only, and only its own bytes
 * are in flight on it. */
static void test_srvrun_mp_loss_own_path(void) {
  static u8       body[4 * SRVRUN_CHUNK];
  struct lp_fix   f;
  srvrun_conn*    c = sr_test_conns();
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 1000, 0};
  u64             cwnd0, cwnd1;
  srvrec_conn(c, &f, body, sizeof body, &ob);
  srvmp_open_second(c);
  srvrec_log(c, pnkey_of(0, 7), 900);
  srvrec_log(c, pnkey_of(1, 3), 900);
  srvrec_log(c, pnkey_of(1, 4), 900);
  srvrun_acct_resync(c);
  CHECK(c->pth[0].acct_inflight == SRVRUN_CHUNK);
  CHECK(c->pth[1].acct_inflight == 2 * SRVRUN_CHUNK);
  c->pth[1].largest_acked  = pnkey_of(1, 7); /* 3 past the newer one */
  c->pth[1].loss_time_us   = 1000000;
  cwnd0                    = c->pth[0].cc.cwnd;
  cwnd1                    = c->pth[1].cc.cwnd;
  c->pth[0].next_send_ms   = 5000; /* nothing is resent in this tick */
  c->pth[0].srtt_ms        = 100;
  c->pth[0].pace_refill_us = 1000000;
  srvrun_loss_timer_slot(&ctx, 0);
  CHECK(c->pth[1].cc.cwnd < cwnd1 && c->pth[0].cc.cwnd == cwnd0);
  srvrun_acct_resync(c);
  CHECK(c->pth[1].acct_inflight == 0);
}

/* The client's PING pn on slot, sealed under k with the Key Phase bit phase. */
static void srvmp_ku_pkt(
    const wired_server* s,
    const initial_keys* k,
    int                 phase,
    int                 slot,
    u64                 pn,
    wired_obuf*         o) {
  static const u8   ping[24] = {FRAME_PING};
  aes128            hp;
  hspkt_onertt_desc d = {
      wired_span_of(s->sdrv.iscid, s->sdrv.iscid_len),
      pn,
      wired_span_of(ping, sizeof ping),
      phase,
      0,
      0,
      slot ? SRVMP_ID : 0};
  aes128_init(&hp, k->hp);
  CHECK(hspkt_onertt_build(&(protect_keys){k, &hp, 0}, &d, o));
}

/* Feed it to s; 1 if it opened. */
static int srvmp_ku_recv(
    wired_server* s, const initial_keys* k, int phase, int slot, u64 pn) {
  u8                     pkt[128];
  wired_obuf             o = obuf_of(pkt, sizeof pkt);
  wired_srvloop_recv_out ro;
  srvmp_ku_pkt(s, k, phase, slot, pn, &o);
  s->rx_slot    = (u8)slot;
  s->rx_path_id = slot ? SRVMP_ID : 0;
  return wired_srvloop_recv(
      s, &(wired_srvloop_recv_in){wired_mspan_of(pkt, o.len), 9, 0}, &ro);
}

/* The client's keys of generations 0 to 2. */
static void srvmp_ku_keys(const wired_server* s, initial_keys k[3]) {
  u8 s1[HKDF_PRK], s2[HKDF_PRK];
  k[0] = s->ku.cur;
  kuswitch_next_keys(s->ku_secret, &k[1], s1);
  kuswitch_next_keys(s1, &k[2], s2);
  bytes_memcpy(k[1].hp, k[0].hp, INITIAL_HP);
  bytes_memcpy(k[2].hp, k[0].hp, INITIAL_HP);
}

/* RFC 10069 2.5: the key is chosen from the numbers of the packet's own path.
 * Number 3 follows 2 there; path 0 is at 1000. */
static void test_srvloop_mp_ku_other_path(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  k[3];
  lp_confirm(&f, &ob);
  srvmp_ku_keys(&f.s, k);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 0, 1000) == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 1, 2) == 1);
  CHECK(f.s.ku.generation == 1 && f.s.ku.have_old == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[2], 0, 1, 3) == 1);
  CHECK(f.s.ku.generation == 2 && f.s.ku_auth_fail == 0);
}

/* The client updated on path 0; path 1 has sent nothing under the new keys, so
 * whatever its number, a packet with the old Key Phase bit is a late one. */
static void test_srvloop_mp_ku_silent_path(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  k[3];
  lp_confirm(&f, &ob);
  srvmp_ku_keys(&f.s, k);
  CHECK(srvmp_ku_recv(&f.s, &k[0], 0, 1, 40) == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 0, 10) == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[0], 0, 1, 50) == 1);
  CHECK(f.s.ku_auth_fail == 0 && f.s.ku_error == 0);
  CHECK(f.s.ku.generation == 1 && f.s.ku_send.generation == 1);
}

/* The same once the old keys are gone: a late packet is dropped, which is no
 * error, and the next update opens. */
static void test_srvloop_mp_ku_silent_path_later(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  k[3];
  lp_confirm(&f, &ob);
  srvmp_ku_keys(&f.s, k);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 0, 10) == 1);
  srvloop_ku_discard_old(&f.s);
  CHECK(srvmp_ku_recv(&f.s, &k[0], 0, 1, 50) == 0);
  CHECK(f.s.ku_error == 0 && f.s.ku_auth_fail == 1);
  CHECK(f.s.ku.generation == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[2], 0, 1, 51) == 1);
  CHECK(f.s.ku.generation == 2);
}

/* Number 0 alone under the current keys is something seen on the path. */
static void test_srvloop_mp_ku_number_zero(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  k[3];
  lp_confirm(&f, &ob);
  srvmp_ku_keys(&f.s, k);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 1, 0) == 1);
  CHECK(f.s.ku.have_old == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[2], 0, 1, 1) == 1);
  CHECK(f.s.ku.generation == 2);
}

/* RFC 9001 6.4: old keys above a number that had the new ones are an error,
 * but numbers of two paths have no order. */
static void test_srvloop_mp_ku_error_same_path(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  k[3];
  lp_confirm(&f, &ob);
  srvmp_ku_keys(&f.s, k);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 1, 7) == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[1], 1, 1, 9) == 1);
  CHECK(srvmp_ku_recv(&f.s, &k[0], 0, 0, 8) == 1);
  CHECK(f.s.ku_error == 0);
  CHECK(srvmp_ku_recv(&f.s, &k[0], 0, 1, 8) == 0);
  CHECK(f.s.ku_error == ERR_KEY_UPDATE_ERROR);
}

/* A client socket on loopback port, its address in *at. */
static i64 srvmp_client_sock(u16 port, sockaddr* at) {
  i64 fd = wired_udp_socket();
  wired_udp_addr(at, port, (const u8[4]){127, 0, 0, 1});
  CHECK(wired_udp_bind(fd, at) >= 0);
  return fd;
}

/* n ack-eliciting packets sent on slot at t. */
static void srvmp_ctrl(srvrun_conn* c, int slot, int n, u64 t) {
  u8 out[256];
  c->l.txp    = (u8)slot;
  c->l.now_ms = t;
  for (int i = 0; i < n; i++) {
    wired_obuf ob = obuf_of(out, sizeof out);
    CHECK(srvrun_seal_max_data(c, 5000, &ob) == 1);
  }
}

static void srvmp_feed_step(srvrun_conn* c, u64 now_ms) {
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, now_ms, 0};
  srvrun_feed_acks(&ctx, &cfg, c);
}

/* RFC 10069 4.1: the PATH_ACK frames of one packet free the packets of their
 * own paths, and each gives its path an RTT sample. */
static void test_srvrun_mp_ack_two(void) {
  ack_frame     late = {.n_ranges = 1, .ranges = {{.lo = 2, .hi = 4}}};
  struct lp_fix f;
  srvrun_conn*  c = sr_test_conns();
  u8            obuf[1024], b[128];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  usz           n;
  u64           tx0;
  srvrec_bare(c, &f, &ob);
  srvmp_open_second(c);
  tx0 = c->l.path[0].tx_pn;
  srvmp_ctrl(c, 0, 8, 1000);
  srvmp_ctrl(c, 1, 5, 1030);
  c->l.path[0].pto_count = c->l.path[1].pto_count = 2;
  c->l.ackst.hs_done_pn1                          = pnkey_of(1, 2) + 1;
  n = srvmp_put_ack(b, 0, tx0, tx0 + 5);
  n += srvmp_put_ack(b + n, SRVMP_ID, 0, 1);
  srvmp_step_pl(&(wired_srvloop_conn){&c->l, &c->s}, 1, 0, wired_span_of(b, n));
  srvmp_feed_step(c, 1100);
  CHECK(c->l.path[0].sent.count == 2 && c->l.path[1].sent.count == 3);
  CHECK(
      sentmeta_find(&c->l.path[1].sent, pnkey_of(1, 1)) == SENTMETA_CAP &&
      sentmeta_find(&c->l.path[1].sent, pnkey_of(1, 2)) != SENTMETA_CAP);
  CHECK(c->pth[0].largest_acked == tx0 + 5);
  CHECK(c->pth[1].largest_acked == pnkey_of(1, 1));
  CHECK(c->pth[0].latest_rtt_ms == 100 && c->pth[1].latest_rtt_ms == 70);
  CHECK(c->pth[1].rtt_from_pn == pnkey_of(1, 5));
  CHECK(c->pth[1].hs.round_end_pn == pnkey_of(1, 5)); /* RFC 9406 4.2 */
  CHECK(c->l.path[0].pto_count == 0 && c->l.path[1].pto_count == 0);
  CHECK(c->l.ackst.hs_done_pn1 != 0);
  c->l.path[0].pto_count = 2;
  /* RFC 9002 5.3: 80 ms, of which the client held the ACK 10: still 70 */
  late.ack_delay = 10000 >> 3;
  n              = mpfr_ack_encode(b, sizeof b, SRVMP_ID, &late);
  srvmp_step_pl(&(wired_srvloop_conn){&c->l, &c->s}, 0, 0, wired_span_of(b, n));
  srvmp_feed_step(c, 1110);
  CHECK(c->pth[1].rtt.smoothed_rtt == 70000);
  CHECK(c->l.path[0].sent.count == 2 && c->l.path[1].sent.count == 0);
  CHECK(c->l.path[0].pto_count == 2 && c->pth[0].latest_rtt_ms == 100);
  CHECK(c->l.ackst.hs_done_pn1 == 0);
}

/* RFC 9002 7, B.5: stream data acknowledged on the second path grows that
 * window and is progress; its loss closes that window. */
static void test_srvrun_mp_ack_cc(void) {
  static u8     body[8 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn*  c = sr_test_conns();
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_rxmark m  = {0};
  u64           cwnd0, cwnd1;
  srvrec_conn(c, &f, body, sizeof body, &ob);
  srvmp_open_second(c);
  c->l.path[1].tx_pn = 8;
  for (u64 pn = 0; pn < 6; pn++) {
    srvrec_log(c, pnkey_of(1, pn), 900);
  }
  cwnd0      = c->pth[0].cc.cwnd;
  cwnd1      = c->pth[1].cc.cwnd;
  m.rx_fresh = c->l.ackst.rx_fresh;
  m.rx_dg    = c->l.rx_datagram_n;
  srvmp_step_ack(&(wired_srvloop_conn){&c->l, &c->s}, 0, 0, SRVMP_ID, 0, 0);
  CHECK(srvrun_rx_progress(&m, c) == 1);
  srvmp_feed_step(c, 1000);
  CHECK(c->pth[1].cc.cwnd == cwnd1 + SRVRUN_CHUNK);
  CHECK(c->pth[0].cc.cwnd == cwnd0);
  srvmp_step_ack(&(wired_srvloop_conn){&c->l, &c->s}, 0, 1, SRVMP_ID, 5, 5);
  srvmp_feed_step(c, 1010);
  CHECK(c->pth[1].cc.in_recovery == 1 && c->pth[0].cc.in_recovery == 0);
  CHECK(c->pth[0].cc.cwnd == cwnd0);
}

/* The packet size and the start of the congestion controller (RFC 9000 9.4)
 * that an acknowledgement is held against are its path's. */
static void test_srvrun_mp_ack_own_state(void) {
  static u8     body[4 * 1300];
  struct lp_fix f;
  srvrun_conn*  c = sr_test_conns();
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           cwnd1;
  srvrec_conn(c, &f, body, sizeof body, &ob);
  wired_sendsess_arm(&c->resp[0].sess, body, sizeof body, 1300);
  srvmp_open_second(c);
  srvmp_ctrl(c, 1, 2, 900);
  srvrec_log(c, pnkey_of(1, 2), 900);
  srvrec_log(c, pnkey_of(1, 3), 900);
  c->l.path[1].tx_pn        = 5;
  c->pth[1].mig.cc_from_pn  = pnkey_of(1, 3);
  c->pth[0].pmtu_probe_pn   = 4;
  c->pth[0].pmtu_probe_size = 1400;
  c->pth[1].pmtu_probe_pn   = pnkey_of(1, 4);
  c->pth[1].pmtu_probe_size = 1400;
  c->pth[0].pmtu.validated  = PMTU_BASE;
  cwnd1                     = c->pth[1].cc.cwnd;
  srvmp_step_ack(&(wired_srvloop_conn){&c->l, &c->s}, 0, 0, SRVMP_ID, 0, 2);
  srvmp_feed_step(c, 1000);
  CHECK(c->pth[1].ackstep.newly == 0 && c->pth[1].cc.cwnd == cwnd1);
  srvmp_step_ack(&(wired_srvloop_conn){&c->l, &c->s}, 0, 1, SRVMP_ID, 3, 4);
  srvmp_feed_step(c, 1000);
  CHECK(c->pth[1].cc.cwnd == cwnd1 + 1300);
  CHECK(c->pth[1].pmtu.big_acked_pn == pnkey_of(1, 3 + 1));
  CHECK(c->pth[1].pmtu.validated == 1400);
  CHECK(c->pth[1].pmtu_probe_pn == SRVRUN_PMTU_NO_PROBE);
  CHECK(c->pth[0].pmtu.validated == PMTU_BASE && c->pth[0].pmtu_probe_pn == 4);
}

/* RFC 9000 13.4.2: counts below the packets acknowledged end the marking of
 * the path they are for. */
static void test_srvrun_mp_ack_ecn(void) {
  struct lp_fix f;
  srvrun_conn*  c = sr_test_conns();
  u8            obuf[1024], b[128];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  ack_frame     a  = {.n_ranges = 1, .has_ecn = 1};
  usz           n;
  srvrec_bare(c, &f, &ob);
  srvmp_open_second(c);
  ecn_track_init(&c->pth[0].ecn);
  c->l.path[0].tx_pn = 0;
  srvmp_ctrl(c, 0, 3, 1000);
  srvmp_ctrl(c, 1, 3, 1000);
  a.ranges[0] = (ack_range){.lo = 0, .hi = 2};
  a.ect0      = 3;
  n           = mpfr_ack_encode(b, sizeof b, 0, &a);
  a.ect0      = 2;
  n += mpfr_ack_encode(b + n, sizeof b - n, SRVMP_ID, &a);
  srvmp_step_pl(&(wired_srvloop_conn){&c->l, &c->s}, 0, 0, wired_span_of(b, n));
  srvmp_feed_step(c, 1100);
  CHECK(c->pth[0].ecn.enabled == 1 && c->pth[0].ecn.prev.ect0 == 3);
  CHECK(c->pth[1].ecn.enabled == 0);
}

/* RFC 9000 13.2.1: what a path still being validated owes leaves on the open
 * path, also when a packet of another path came later. */
static void test_srvrun_mp_ack_txp(void) {
  struct lp_fix   f;
  srvrun_conn*    c = sr_test_conns();
  u8              obuf[1024], pkt[PMTU_MAX], copy[1500];
  wired_obuf      ob = {obuf, sizeof obuf, 0};
  i64             sfd, fd[2];
  usz             n;
  ack_frame       a = {0};
  srvrun_cfg      cfg;
  srvrun_state    st = {0, c};
  srvrun_step_ctx ctx;
  sfd = wired_udp_socket();
  cfg = rfcpin_cfg(sfd);
  ctx = (srvrun_step_ctx){&cfg, 0, &st, 1000, 0};
  srvrec_bare(c, &f, &ob);
  srvmp_open_second(c);
  c->up = 1;
  for (int i = 0; i < 2; i++) {
    fd[i]           = srvmp_client_sock((u16)(4468 + i), &c->pth[i].peer);
    c->pth[i].tx_fd = sfd;
  }
  c->mp.slot[1].st     = MPATH_VALIDATING;
  c->l.now_ms          = 1000;
  c->l.ackst.ack_defer = 1;
  srvmp_step_pl(
      &(wired_srvloop_conn){&c->l, &c->s}, 1, 0,
      wired_span_of((const u8*)"\x01", 1));
  srvrun_mp_tx_default(c, 1);
  CHECK(c->l.txp == 0);
  srvrun_ack_tick_slot(&ctx, 0);
  CHECK(rfcpin_recv(fd[0], pkt) == 0); /* the delay is not over */
  c->l.rxp    = 0;
  c->l.now_ms = 1000 + WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  srvrun_ack_tick_slot(&ctx, 0);
  n = rfcpin_recv(fd[0], pkt);
  CHECK(srvmp_path_ack(
      srvmp_client_open(&c->s, 0, wired_span_of(pkt, n), copy), SRVMP_ID, &a));
  CHECK(a.n_ranges == 1 && a.ranges[0].hi == 0);
  CHECK(rfcpin_recv(fd[1], pkt) == 0);
  CHECK(c->l.path[1].app_ack_policy.pending == 0);
  wired_udp_close(sfd);
  wired_udp_close(fd[0]);
  wired_udp_close(fd[1]);
}

/* Seal a PING as number pn on slot. */
static void srvmp_ku_send(srvrun_conn* c, int slot, u64 pn) {
  u8                    out[256];
  wired_obuf            ob = obuf_of(out, sizeof out);
  const srvloop_path*   p  = &c->l.path[slot];
  wired_srvloop_send_in in = {
      wired_span_of(p->cli_scid, p->cli_scid_len),
      pn,
      -1,
      wired_span_of((const u8*)"\x01", 1),
      0,
      0,
      0,
      0};
  c->s.tx_slot    = (u8)slot;
  c->s.tx_path_id = p->path_id;
  CHECK(wired_srvloop_send_onertt(&c->s, &in, &ob));
}

/* A connection with a second path whose server started a key update. */
static srvrun_conn* srvmp_ku_conn(struct lp_fix* f) {
  static u8    obuf[1024];
  wired_obuf   ob = {obuf, sizeof obuf, 0};
  srvrun_conn* c  = sr_test_conns();
  srvrec_bare(c, f, &ob);
  srvmp_open_second(c);
  c->pth[0].largest_acked = 0;
  srvloop_ku_rotate_send(&c->s);
  return c;
}

static void srvmp_ku_space_step(srvrun_conn* c, u64 now_ms) {
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, now_ms, 0};
  srvrun_sess_on_step(&ctx, 0);
}

/* One step at now_ms with key the largest acknowledged of its path. */
static void srvmp_ku_acked(srvrun_conn* c, u64 key, u64 now_ms) {
  c->pth[pnkey_slot(key)].largest_acked = key;
  c->pth[pnkey_slot(key)].any_acked     = 1;
  srvmp_ku_space_step(c, now_ms);
}

/* An ACK on any path confirms the server's update, even of the first packet
 * of a path (number 0), which nothing acknowledged before. */
static void test_srvrun_mp_ku_ack_any(void) {
  struct lp_fix f;
  srvrun_conn*  c = srvmp_ku_conn(&f);
  srvmp_ku_send(c, 0, 20);
  srvmp_ku_send(c, 1, 0);
  srvmp_ku_acked(c, pnkey_of(0, 19), 1000);
  CHECK(c->s.ku_acked_gen == 0);
  srvmp_ku_acked(c, pnkey_of(1, 0), 1100);
  CHECK(c->s.ku_acked_gen == 1 && c->s.ku_acked_at_ms == 1100);
}

/* RFC 9001 6.1: a path in a reused slot 0 sends number 0 under the new keys;
 * only an ACK of it confirms the update. */
static void test_srvrun_mp_ku_ack_zero(void) {
  struct lp_fix f;
  srvrun_conn*  c = srvmp_ku_conn(&f);
  srvmp_ku_send(c, 0, 0);
  c->l.path[0].tx_pn = 1;
  srvmp_ku_space_step(c, 1000);
  CHECK(c->s.ku_acked_gen == 0);
  srvrun_feed_ack_range(c, 0, 0);
  srvmp_ku_space_step(c, 1100);
  CHECK(c->s.ku_acked_gen == 1 && c->s.ku_acked_at_ms == 1100);
}

/* The client's answer to the server's update, on another path, does not
 * forget which numbers went out under the new keys. */
static void test_srvrun_mp_ku_own_update(void) {
  struct lp_fix f;
  initial_keys  k[3];
  srvrun_conn*  c = srvmp_ku_conn(&f);
  srvmp_ku_keys(&c->s, k);
  srvmp_ku_send(c, 1, 40);
  CHECK(c->s.ku_send_lo_pn[0] == ~(u64)0 && c->s.ku_send_lo_pn[1] == 40);
  CHECK(srvmp_ku_recv(&c->s, &k[1], 1, 0, 30) == 1);
  CHECK(c->s.ku.generation == 1 && c->s.ku_send.generation == 1);
  CHECK(c->s.ku_send_lo_pn[1] == 40);
  srvmp_ku_acked(c, pnkey_of(1, 39), 1000);
  CHECK(c->s.ku_acked_gen == 0);
  srvmp_ku_acked(c, pnkey_of(1, 40), 1100);
  CHECK(c->s.ku_acked_gen == 1);
}

/* PTOs of 50 and 400 ms (srtt + 4 * rttvar + 25 ms max_ack_delay). */
static void srvmp_ku_ptos(srvrun_conn* c) {
  static const u64 srtt[2] = {20000, 370000};
  for (int i = 0; i < 2; i++) {
    c->pth[i].rtt.smoothed_rtt = srtt[i];
    c->pth[i].rtt.rttvar       = 1250;
  }
  CHECK(srvrun_pto_deadline_ms(c, 0, 0) == 50);
  CHECK(srvrun_pto_deadline_ms(c, 1, 0) == 400);
}

/* RFC 10069 2.5: three times the largest PTO before the old keys go and the
 * next update may start. */
static void test_srvrun_mp_ku_wait(void) {
  struct lp_fix f;
  initial_keys  k[3];
  srvrun_conn*  c = srvmp_ku_conn(&f);
  srvmp_ku_keys(&c->s, k);
  srvmp_ku_ptos(c);
  srvmp_ku_send(c, 1, 40);
  CHECK(srvmp_ku_recv(&c->s, &k[1], 1, 0, 30) == 1);
  srvrun_ku_note_rotation(c, 1000);
  srvmp_ku_acked(c, pnkey_of(1, 40), 1000);
  CHECK(c->ku_rotated_at_ms == 1000 && c->s.ku_acked_at_ms == 1000);
  srvmp_ku_acked(c, pnkey_of(1, 40), 2199);
  CHECK(c->s.ku.have_old == 1 && c->s.ku_wait == 1);
  srvmp_ku_acked(c, pnkey_of(1, 40), 2200);
  CHECK(c->s.ku.have_old == 0 && c->s.ku_wait == 0);
}

/* RFC 9001 6.5: old keys that expired in silence are not tried on the first
 * packet after it, here a second update on another path. */
static void test_srvrun_mp_ku_silence(void) {
  struct lp_fix   f;
  initial_keys    k[3];
  u8              pkt[128];
  wired_obuf      o   = obuf_of(pkt, sizeof pkt);
  srvrun_conn*    c   = srvmp_ku_conn(&f);
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 2200, 0};
  srvmp_ku_keys(&c->s, k);
  srvmp_ku_ptos(c);
  c->up = 1;
  CHECK(srvmp_ku_recv(&c->s, &k[1], 1, 0, 10) == 1);
  srvrun_ku_note_rotation(c, 1000);
  CHECK(c->s.ku.have_old == 1 && c->s.ku.generation == 1);
  srvmp_ku_pkt(&c->s, &k[2], 0, 1, 5, &o);
  c->l.rxp = 1;
  srvrun_on_step_live(&ctx, c, wired_mspan_of(pkt, o.len));
  CHECK(c->s.ku.generation == 2 && c->s.ku_auth_fail == 0);
}

/* RFC 10069 2.6: the closing state lasts three times the largest PTO. */
static void test_srvrun_mp_closing_time(void) {
  struct lp_fix f;
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_conn*  c   = srvmp_ku_conn(&f);
  srvmp_ku_ptos(c);
  c->l.now_ms = 1000;
  CHECK(srvrun_close_send(&cfg, c, wired_span_of((const u8*)"\x1c", 1)) == 1);
  CHECK(c->closing_until_ms == 2200);
}

/* RFC 10069 7.3: the AEAD limits count the packets of all paths together. */
static void test_srvloop_mp_aead_limits(void) {
  struct lp_fix f;
  initial_keys  k[3];
  srvrun_conn*  c = srvmp_ku_conn(&f);
  srvmp_ku_keys(&c->s, k);
  srvmp_ku_send(c, 0, 20);
  srvmp_ku_send(c, 1, 0);
  CHECK(c->s.ku_send_count == 2);
  CHECK(srvmp_ku_recv(&c->s, &k[2], 0, 0, 30) == 0);
  CHECK(srvmp_ku_recv(&c->s, &k[2], 0, 1, 1) == 0);
  CHECK(c->s.ku_auth_fail == 2);
}

/* What leaves on the second path goes to its peer, through the batch and past
 * it, and counts in its window and pacer only. */
static void test_srvrun_mp_send_own_path(void) {
  static const u8 body[800] = {0};
  struct lp_fix   f;
  srvrun_conn*    c = sr_test_conns();
  u8              obuf[1024], pkt[PMTU_MAX];
  wired_obuf      ob = {obuf, sizeof obuf, 0};
  i64             sfd, fd[2];
  srvrun_cfg      cfg;
  sfd = wired_udp_socket();
  cfg = rfcpin_cfg(sfd);
  srvrec_conn(c, &f, (u8*)body, sizeof body, &ob);
  srvmp_open_second(c);
  c->wtx.send_free           = 0; /* in_use set by hand */
  c->wtsend[0].in_use        = 1;
  c->wtsend[0].stream_id     = 19;
  c->wtsend[0].stream_credit = 5000;
  wired_sendsess_arm(&c->wtsend[0].sess, body, sizeof body, SRVRUN_CHUNK);
  for (int i = 0; i < 2; i++) {
    fd[i]                 = srvmp_client_sock((u16)(4466 + i), &c->pth[i].peer);
    c->pth[i].tx_fd       = sfd;
    c->pth[i].srtt_ms     = 50;
    c->pth[i].pace_tokens = 5000;
    c->pth[i].pace_refill_us = 1000000;
  }
  c->pth[0].rtt.smoothed_rtt = 60000;
  c->pth[1].rtt.smoothed_rtt = 50000;
  c->l.txp                   = 1;
  rfcpin_pump(c, sfd, 1000);
  CHECK(c->pth[1].pmtu_probe_pn == pnkey_of(1, 0));
  CHECK(rfcpin_recv(fd[1], pkt) == c->pth[1].pmtu_probe_size);
  CHECK(rfcpin_recv(fd[1], pkt) > sizeof body); /* the response */
  CHECK(rfcpin_recv(fd[1], pkt) > sizeof body); /* the WT stream */
  CHECK(c->pth[1].acct_inflight == 2 * sizeof body);
  CHECK(c->pth[1].pace_tokens == 5000 - 2 * sizeof body);
  CHECK(c->pth[0].acct_inflight == 0 && c->pth[0].pace_tokens == 5000);
  ob.len = 0;
  CHECK(srvrun_seal_max_data(c, 5000, &ob) == 1);
  srvrun_send_now(&cfg, c, wired_span_of(ob.p, ob.len), "");
  CHECK(rfcpin_recv(fd[1], pkt) == ob.len);
  CHECK(rfcpin_recv(fd[0], pkt) == 0);
  wired_udp_close(sfd);
  wired_udp_close(fd[0]);
  wired_udp_close(fd[1]);
}
/* --- picoquic's packets (picoquic_mp_golden.h) --- */

#include "picoquic_mp_golden.h"

/* The PATH_NEW_CONNECTION_ID frames in picoquic's log. */
static const struct {
  u8 path_id, seq, cid[8], token[16];
} g_picomp_log[11] = {
    {0,
     1,
     {0x2c, 0x57, 0xe8, 0x35, 0xfc, 0x47, 0x44, 0xbd},
     {0xef, 0x70, 0xf9, 0xee, 0x99, 0x7e, 0x43, 0xa2, 0x9e, 0x78, 0x98, 0x3a,
      0xe1, 0xd8, 0xc1, 0x51}},
    {0,
     2,
     {0x33, 0xea, 0x5c, 0x29, 0x0e, 0x33, 0x17, 0x81},
     {0x07, 0x83, 0x29, 0x92, 0xc3, 0x31, 0x00, 0xab, 0x3a, 0x3e, 0xeb, 0x72,
      0x70, 0x59, 0x08, 0xf4}},
    {0,
     3,
     {0xdb, 0xb7, 0x30, 0x2b, 0x55, 0x88, 0xb6, 0xfc},
     {0xb3, 0x11, 0xfb, 0x46, 0xb0, 0x5b, 0x1e, 0x86, 0x85, 0xac, 0xa2, 0xcf,
      0xb1, 0xe8, 0x40, 0x24}},
    {1,
     0,
     {0xda, 0x43, 0x82, 0x0d, 0x1f, 0xa1, 0x1e, 0x60},
     {0x0a, 0x5f, 0x79, 0x7f, 0x19, 0x3e, 0xa8, 0x1f, 0xf7, 0x45, 0x66, 0x4b,
      0x60, 0xd1, 0xa2, 0x05}},
    {1,
     1,
     {0xfc, 0x9d, 0x14, 0x41, 0x17, 0x6a, 0xe8, 0xd2},
     {0xd8, 0x51, 0x13, 0x5d, 0x2b, 0xed, 0x2b, 0xaf, 0x7a, 0x19, 0x4f, 0x60,
      0x3e, 0xeb, 0xcf, 0x51}},
    {1,
     2,
     {0x62, 0x80, 0x87, 0xab, 0x13, 0x5f, 0x46, 0xf8},
     {0x73, 0xc6, 0xea, 0xb4, 0xd7, 0xcc, 0x72, 0xaa, 0xfa, 0x81, 0x6a, 0xb7,
      0xab, 0x9e, 0x78, 0x87}},
    {1,
     3,
     {0x6a, 0x54, 0x97, 0x1c, 0xef, 0xc5, 0x05, 0x8e},
     {0xf9, 0x55, 0xd4, 0xf1, 0x4a, 0xf1, 0x99, 0x1b, 0xe3, 0x77, 0xfa, 0x24,
      0xf9, 0x16, 0x00, 0xf6}},
    {2,
     0,
     {0xb9, 0xe5, 0xa2, 0x6a, 0xf9, 0x18, 0xf5, 0x95},
     {0xd0, 0xde, 0x74, 0x9f, 0xab, 0xf2, 0x36, 0x0a, 0x80, 0x54, 0x1e, 0xeb,
      0xe4, 0x65, 0xd5, 0xca}},
    {2,
     1,
     {0xe4, 0x75, 0xc0, 0x6d, 0x86, 0xd0, 0xdf, 0x48},
     {0x35, 0x6a, 0x2e, 0xc5, 0x38, 0xab, 0x4a, 0x8a, 0x8a, 0x8c, 0xab, 0x20,
      0x7a, 0x04, 0x03, 0x32}},
    {2,
     2,
     {0x15, 0xd0, 0xb1, 0x77, 0x3b, 0x8b, 0x43, 0x07},
     {0x3a, 0x5d, 0x76, 0xdb, 0xb0, 0x23, 0xd7, 0x4d, 0xf0, 0x8d, 0x39, 0xaa,
      0x95, 0x72, 0x07, 0x93}},
    {2,
     3,
     {0x12, 0xdf, 0xe2, 0xd9, 0x78, 0x4b, 0xcd, 0x37},
     {0x97, 0xc4, 0x45, 0xdd, 0x3c, 0x98, 0x7f, 0x3e, 0xa3, 0x6a, 0x87, 0xed,
      0x4e, 0xd3, 0x38, 0x54}}};

static void srvmp_pico_ncid(void) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, g_picomp_ncid, sizeof g_picomp_ncid);
  for (usz i = 0; i < 11; i++) {
    ncid_frame f  = {0};
    u64        id = 99;
    CHECK(framewalk_next(&it, &fr) == 1);
    CHECK(mpfr_ncid_decode(fr.start, fr.remaining, &id, &f) != 0);
    CHECK(id == g_picomp_log[i].path_id && f.seq == g_picomp_log[i].seq);
    CHECK(f.retire_prior_to == 0 && f.cid_len == 8);
    CHECK(ct_diffn(f.cid, g_picomp_log[i].cid, 8) == 0);
    CHECK(ct_diffn(f.token, g_picomp_log[i].token, 16) == 0);
  }
  CHECK(framewalk_next(&it, &fr) == 1 && frame_classify(fr.type) == FK_STREAM);
}

/* The PATH_ACK frame at p: its ranges, the largest first, and ECT(0). */
static usz srvmp_pico_ack(
    const u8* p, usz n, u64 path_id, usz ranges, const ack_range* r, u64 ect0) {
  ack_frame f   = {0};
  u64       id  = 99;
  usz       len = mpfr_ack_decode(p, n, &id, &f);
  CHECK(len != 0 && id == path_id && f.ack_delay == 0);
  CHECK(f.has_ecn && f.ect0 == ect0 && f.ect1 == 0 && f.ce == 0);
  CHECK(f.n_ranges == ranges);
  for (usz i = 0; i < ranges; i++) {
    CHECK(f.ranges[i].hi == r[i].hi && f.ranges[i].lo == r[i].lo);
  }
  return len;
}

/* RFC 10069 4: what picoquic wrote, read with our decoders, is what its own log
 * says it sent. */
static void test_mp_picoquic_packets(void) {
  static const u8 chal[8] = {0x36, 0x70, 0x98, 0xa0, 0x89, 0xab, 0xc0, 0x0f};
  static wired_srvloop l;
  mpath                mp;
  mpfr_pair            ab = {0};
  u8                   d[8];
  usz                  n;
  CHECK(
      path_decode(
          g_picomp_challenge, sizeof g_picomp_challenge, FRAME_PATH_CHALLENGE,
          d) != 0);
  CHECK(ct_diff8(d, chal) == 0);
  CHECK(
      framewalk_kinds(SRVMP_SPAN(g_picomp_challenge)) ==
      (1u << FK_PATH_CHALLENGE | 1u << FK_PADDING));
  n = srvmp_pico_ack(
      g_picomp_ack, sizeof g_picomp_ack, 0, 2,
      (const ack_range[]){{43, 42}, {40, 0}}, 43);
  srvmp_pico_ack(
      g_picomp_ack + n, sizeof g_picomp_ack - n, 1, 1,
      (const ack_range[]){{0, 0}}, 1);
  srvmp_pico_ncid();
  n = srvmp_pico_ack(
      g_picomp_abandon, sizeof g_picomp_abandon, 1, 1,
      (const ack_range[]){{1012, 913}}, 1011);
  n += srvmp_pico_ack(
      g_picomp_abandon + n, sizeof g_picomp_abandon - n, 0, 1,
      (const ack_range[]){{1263, 1242}}, 1257);
  CHECK(
      mpfr_pair_decode(
          g_picomp_abandon + n, sizeof g_picomp_abandon - n, &ab) != 0);
  CHECK(ab.type == MPFR_PATH_ABANDON && ab.v[0] == 0 && ab.v[1] == 0x3e);
  mpath_init(&mp, 2, 3);
  l.mp    = &mp;
  l.mp_on = 1;
  CHECK(srvloop_gather_mp(&l, g_picomp_abandon, sizeof g_picomp_abandon) == 1);
  CHECK(mp.slot[0].abandon_rx == 1 && mp.slot[1].abandon_rx == 0);
}

#endif

/* RFC 10069 5: one more path costs a connection less than 16 KB. */
static void test_srvrun_mp_size(void) {
  CHECK(sizeof(srvloop_path) + sizeof(srvrun_pth) < 16384);
}

/* A slot used before starts like the first path of a new connection, byte for
 * byte but for the pmtu member, which has padding. */
static void test_srvrun_mp_pth_init(void) {
  static srvrun_pth used;
  const usz         pmtu  = __builtin_offsetof(srvrun_pth, pmtu);
  const usz         rest  = __builtin_offsetof(srvrun_pth, pmtu_probe_pn);
  const sockaddr    peer  = {.port_be = 7};
  srvrun_cfg        cfg   = srvrec_cfg();
  srvrun_state      st    = {0, sr_test_conns()};
  srvrun_step_ctx   ctx   = {&cfg, &peer, &st, 5, 0};
  const u8*         fresh = (const u8*)&st.conns[0].pth[0];
  srvrun_conn_fresh(&ctx, &st.conns[0], 0);
  bytes_memset(&used, 0xa5, sizeof used);
  srvrun_pth_init(&cfg, &used, &peer, srvrun_rx_fd(&cfg));
  CHECK(ct_diffn((const u8*)&used, fresh, pmtu) == 0);
  CHECK(
      ct_diffn((const u8*)&used + rest, fresh + rest, sizeof used - rest) == 0);
  CHECK(used.pmtu.validated == PMTU_BASE && used.pmtu.big_acked_pn == 0);
  CHECK(used.peer.port_be == 7 && used.tx_fd == -1);
  CHECK(used.pmtu_probe_pn == SRVRUN_PMTU_NO_PROBE);
  CHECK(st.conns[0].mp.n == 1 && st.conns[0].mp.slot[0].st == MPATH_OPEN);
  CHECK(st.conns[0].l.mp == &st.conns[0].mp);
}

/* The timers of a connection with one path, in numbers: PTO = 50 + 4 * 5 + 25
 * ms (RFC 9002 6.2.1), loss_time rounded up, the ACK one delay window after
 * its packet, and 1.25 * 12000 / 50 = 300 bytes per ms from the pacer. */
static void test_srvrun_mp_one_path_timers(void) {
  srvrun_state st     = srvwake_state();
  srvrun_conn* c      = &st.conns[0];
  srvrun_pth*  p      = &c->pth[0];
  c->up               = 1;
  p->rtt.smoothed_rtt = 50000;
  p->rtt.rttvar       = 5000;
  CHECK(srvrun_pto_deadline_ms(c, 0, 0) == 95);
  CHECK(srvrun_pto_deadline_ms(c, 0, 2) == 380);
  CHECK(srvrun_mp_max_pto_ms(c) == 95);
  c->l.path[0].last_elicit_ms = 1000;
  c->l.path[0].pto_count      = 1;
  CHECK(srvrun_pto_at_ms(c, 0) == 1190);
  p->loss_time_us = 1019001;
  CHECK(srvrun_loss_at_ms(c, 0) == 1020);
  CHECK(srvwake_wait(&st, 1000) == 20);
  ackpolicy_on_eliciting(&c->l.path[0].app_ack_policy, 992);
  CHECK(srvrun_ack_at_ms(c, 0) == 1017);
  CHECK(srvwake_wait(&st, 1000) == 17);
  p->srtt_ms        = 50;
  p->cc.cwnd        = 12000;
  p->pace_refill_us = 1000000;
  p->pace_debt      = 3000;
  CHECK(srvrun_pace_stream_at_us(c, 0) == 1011000);
  CHECK(srvrun_pace_dg_at_us(c, 0, 1000) != 0);
}

void test_srvrun_mp(void) {
#if WIRED_PATH_SLOTS > 1
  test_mp_picoquic_packets();
  test_srvrun_mp_max_pto();
  test_srvrun_mp_tx_default();
  test_srvrun_mp_wake_earliest_path();
  test_srvrun_mp_pto_own_path();
  test_srvrun_mp_path_tick();
  test_srvrun_mp_loss_own_path();
  test_srvrun_mp_send_own_path();
  test_srvloop_mp_ku_other_path();
  test_srvloop_mp_ku_silent_path();
  test_srvloop_mp_ku_silent_path_later();
  test_srvloop_mp_ku_number_zero();
  test_srvloop_mp_ku_error_same_path();
  test_srvrun_mp_ku_ack_any();
  test_srvrun_mp_ku_ack_zero();
  test_srvrun_mp_ku_silence();
  test_srvrun_mp_ku_own_update();
  test_srvrun_mp_ku_wait();
  test_srvrun_mp_closing_time();
  test_srvloop_mp_aead_limits();
  test_srvloop_mp_nonce_used();
  test_srvloop_mp_spin();
  test_srvloop_mp_numbers();
  test_srvloop_mp_ack();
  test_srvloop_mp_ack_form();
  test_srvloop_mp_ack_plain();
  test_srvloop_mp_ack_checked();
  test_srvloop_mp_ack_floor();
  test_srvloop_mp_ack_floor_two();
  test_srvloop_mp_ack_room();
  test_srvrun_mp_ack_two();
  test_srvrun_mp_ack_cc();
  test_srvrun_mp_ack_own_state();
  test_srvrun_mp_ack_ecn();
  test_srvrun_mp_ack_txp();
  test_srvloop_mp_non_probing();
  test_srvloop_mp_send_state();
  test_srvloop_mp_handshake_window();
  test_srvloop_mp_reset();
  test_srvrun_mp_pn_limit();
  test_sendsess_mp_forget_full();
  test_sendsess_mp_forget_split();
  test_srvrun_mp_lost_is_work();
#endif
  test_srvrun_mp_size();
  test_srvrun_mp_pth_init();
  test_srvrun_mp_one_path_timers();
  test_sdrv_mp_param();
  test_sdrv_mp_empty_cid();
  test_sdrv_mp_off_ignored();
  test_sdrv_mp_not_offered();
  test_srvrun_mp_gate();
  test_srvrun_mp_gate_reads_driver();
  test_srvrun_mp_boot_same_initial();
  test_srvrun_mp_boot_fresh();
  test_srvrun_mp_boot_later_closes();
  test_srvrun_mp_boot_first_initial();
  test_srvrun_mp_boot_later_initial();
  test_srvloop_mp_off_unknown();
  test_srvloop_mp_on_level();
  test_srvrun_mp_off_wire();
}
