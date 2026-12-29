/* @file
 * WebTransport flow control, teardown, per-session resources of srvrun
 * (draft-ietf-webtrans-http3-16 4.4/4.8/5.6.5/6/8). Reuses srvrun_test.c's
 * fixtures (sr_wtsend_fixture, sr_wt_send_cfg), included earlier in the
 * same unity TU.
 *
 * Test list:
 * - exporter: equals RFC 9846 7.5 TLS-Exporter("EXPORTER-WebTransport",
 *   hand-serialized Exporter Context) over the live connection's secret;
 *   two sessions differ; SHA-384 suite uses SHA-384; no secret / no
 *   connection -> 0; label over 255 -> 0.
 * - WT_DATA_BLOCKED: an open or a stream send refused by the session data
 *   limit puts WT_DATA_BLOCKED(limit) on the CONNECT stream; a second
 *   refusal at the same limit sends nothing more; a raised limit that
 *   blocks again sends one naming the new limit; a send within the limit
 *   sends none.
 * - RESET_STREAM_AT: a peer that advertised reset_stream_at gets a
 *   server-opened WT stream reset as STREAM[0, header) + RESET_STREAM_AT
 *   (Reliable Size = header length) on the kept (resent) packet, both on
 *   the app-latched path and the session-teardown path; without the TP, or
 *   on a client-opened stream (no header on our half), plain RESET_STREAM;
 *   Reliable Size never exceeds the bytes sent; the frame equals aiomoqt's
 *   captured RESET_STREAM_AT byte for byte (same code and sizes).
 * - deferred reset (draft-ietf-webtrans-http3-17 4.4, reliable-stream-reset-11
 *   4): a reset before the header went out (app reset, session sweep, peer
 *   STOP_SENDING; pump not run yet, or stream credit short) sends nothing
 *   until the pump sent the header, then STREAM[0, 3) + RESET_STREAM_AT
 *   (final 3, reliable 3) and frees the slot; meanwhile app writes fail, a
 *   repeat reset is a no-op, an ACKed header is not reaped, a full latch
 *   does not refuse it, a header partly sent or longer than the first round
 *   is written whole; a session close (srvrun_close_wt_session_slot) keeps
 *   the deferred reset, names the closed session after slot reuse, and
 *   still sends a server bidi's STOP_SENDING; deferred resets can fill the
 *   send slots until credit arrives.
 * - shutdown close: a live WT session gets WT_CLOSE_SESSION + FIN on its
 *   CONNECT stream and no CONNECTION_CLOSE yet; the wait holds until the
 *   peer FINs (or resets) that CONNECT stream; raw / closing / sessionless
 *   connections wait for nothing.
 * - fairness (decision table over ready streams per session, one pump pass
 *   each): {3, 1} -> each session sends 1 per pass, session 0 rotating its
 *   three streams; {2, 2} -> 2 each; {3, 0} (one session) -> all 3.
 *   Opening: with two sessions each may hold at most half the send table;
 *   with one session the whole table.
 * - idle answer (may the loop sleep?): comes from the "known empty" flags;
 *   each function that takes a resp[], wtsend[] or rst[] entry clears its
 *   flag; agrees with a walk of the tables after each of 3000 operations;
 *   nothing known on a fresh or reused slot; a stream queued by another
 *   connection's callback wakes the loop and is sent. */

#include "wt_reset_peer_golden.h"

static srvrun_cfg g_wtf_cfg;

/* RFC 9846 7.5 composed by hand over suite's hash: Derive-Secret(secret,
 * label, "") then HKDF-Expand-Label(.., "exporter", Hash(ctx), out.n). */
static void wtf_ref_exporter(
    u16 suite, const u8* secret, wired_span ctx, wired_mspan out) {
  const tls_hash* h = tls_hash_of(suite);
  u8              empty[TLS_HASH_MAX], derived[TLS_HASH_MAX], ch[TLS_HASH_MAX];
  hkdf_label      dl = {"EXPORTER-WebTransport", 21, {0, 0}};
  hkdf_label      el = {"exporter", 8, {0, 0}};
  h->digest((const u8*)"", 0, empty);
  dl.ctx = wired_span_of(empty, h->len);
  CHECK(h->expand_label(secret, &dl, wired_mspan_of(derived, h->len)));
  h->digest(ctx.p, ctx.n, ch);
  el.ctx = wired_span_of(ch, h->len);
  CHECK(h->expand_label(derived, &el, out));
}

/* The Exporter Context for session 4, label "lbl", context "ctx", written
 * out byte by byte (draft-ietf-webtrans-http3-16 4.8 Figure 6). */
static const u8 wtf_ctx4[] = {0, 0,   0,   0,   0, 0,   0,   4,
                              3, 'l', 'b', 'l', 3, 'c', 't', 'x'};

static void test_srvrun_wt_exporter_matches_tls_exporter(void) {
  struct lp_fix f;
  wired_obuf    ob = {0};
  u8            obuf[1024], got[40], want[40], other[40];
  srvrun_conn*  c;
  const u8*     secret;
  wired_span    lbl = wired_span_of((const u8*)"lbl", 3);
  wired_span    ctx = wired_span_of((const u8*)"ctx", 3);
  ob                = (wired_obuf){obuf, sizeof obuf, 0};
  c                 = sr_wtsend_fixture(&f, &ob);
  CHECK(keysched_exporter_secret(&c->s.sched, &secret));
  CHECK(
      wired_server_wt_exporter(
          &c->wt, lbl, ctx, wired_mspan_of(got, sizeof got)) == 1);
  wtf_ref_exporter(
      c->s.sched.suite, secret, wired_span_of(wtf_ctx4, sizeof wtf_ctx4),
      wired_mspan_of(want, sizeof want));
  CHECK(ct_diffn(got, want, sizeof got) == 0);
  /* a second session on the same connection gets its own material */
  wired_wt_session_init(&c->wt1, 8);
  c->wt1_active = 1;
  CHECK(
      wired_server_wt_exporter(
          &c->wt1, lbl, ctx, wired_mspan_of(other, sizeof other)) == 1);
  CHECK(ct_diffn(got, other, sizeof got) != 0);
}

/* TLS_AES_256_GCM_SHA384 runs the exporter over SHA-384 (RFC 9846 7.1). */
static void test_srvrun_wt_exporter_sha384_suite(void) {
  struct lp_fix f;
  wired_obuf    ob = {0};
  u8            obuf[1024], got[48], want[48];
  srvrun_conn*  c;
  u8            secret[48];
  wired_span    lbl = wired_span_of((const u8*)"lbl", 3);
  wired_span    ctx = wired_span_of((const u8*)"ctx", 3);
  ob                = (wired_obuf){obuf, sizeof obuf, 0};
  c                 = sr_wtsend_fixture(&f, &ob);
  c->s.sched.suite  = 0x1302;
  for (usz i = 0; i < sizeof secret; i++) {
    c->s.sched.exporter_secret[i] = secret[i] = (u8)(i * 7 + 1);
  }
  CHECK(
      wired_server_wt_exporter(
          &c->wt, lbl, ctx, wired_mspan_of(got, sizeof got)) == 1);
  wtf_ref_exporter(
      0x1302, secret, wired_span_of(wtf_ctx4, sizeof wtf_ctx4),
      wired_mspan_of(want, sizeof want));
  CHECK(ct_diffn(got, want, sizeof got) == 0);
}

/* No live connection, no exporter secret yet, or an over-long label. */
static void test_srvrun_wt_exporter_refusals(void) {
  struct lp_fix    f;
  wired_obuf       ob = {0};
  u8               obuf[1024], out[32], big[256] = {0};
  srvrun_conn*     c;
  wired_wt_session stray = {0};
  wired_span       e     = wired_span_of(0, 0);
  wired_mspan      o     = wired_mspan_of(out, sizeof out);
  ob                     = (wired_obuf){obuf, sizeof obuf, 0};
  c                      = sr_wtsend_fixture(&f, &ob);
  CHECK(wired_server_wt_exporter(&stray, e, e, o) == 0);
  CHECK(wired_server_wt_exporter(&c->wt, wired_span_of(big, 256), e, o) == 0);
  CHECK(wired_server_wt_exporter(&c->wt, wired_span_of(big, 255), e, o) == 1);
  c->s.sched.stage = 1;
  CHECK(wired_server_wt_exporter(&c->wt, e, e, o) == 0);
}

/* Every WT_DATA_BLOCKED value DATA-framed on w's CONNECT-stream bytes, in
 * order, into lim[]; returns how many (other capsules are skipped). */
static usz wtf_data_blocked_sent(const srvrun_wtsend* w, u64* lim, usz cap) {
  wired_span all = wired_span_of(w->roundbuf, w->sess.q.len);
  usz        off = 0, k = 0;
  while (off < all.n && k < cap) {
    h3_frame fr;
    usz      n  = h3_frame_get(wired_span_of(all.p + off, all.n - off), &fr);
    usz      at = 0;
    CHECK(n != 0);
    if (n == 0) {
      return k;
    }
    k += wtcapsule_decode_data_blocked(
             wired_span_of(fr.payload, fr.payload_len), &at, &lim[k]) == 1;
    off += n;
  }
  return k;
}

static void test_srvrun_wt_data_limited_send_emits_data_blocked_once(void) {
  struct lp_fix   f;
  wired_obuf      ob = {0};
  u8              obuf[1024];
  static const u8 pay[] = {0x54, 0x04, 'h', 'i'};
  wired_span      p     = wired_span_of(pay, sizeof pay);
  srvrun_conn*    c;
  u64             lim[4];
  i64             id;
  ob                 = (wired_obuf){obuf, sizeof obuf, 0};
  c                  = sr_wtsend_fixture(&f, &ob);
  c->wt.flow_control = 1;
  CHECK(wired_wt_session_set_max_streams(&c->wt, 0, 10) == 1);
  CHECK(wired_wt_session_set_max_data(&c->wt, 6) == 1);
  id = wired_server_wt_open_uni_stream(&c->wt, p); /* 4 of 6 bytes */
  CHECK(id == 15);
  CHECK(srvrun_wtsend_find(c, 4) == 0); /* within the limit: nothing */
  CHECK(wired_server_wt_stream_send(&c->wt, (u64)id, p, 0) <= 0);
  CHECK(wired_server_wt_open_uni_stream(&c->wt, p) == -1);
  CHECK(srvrun_wtsend_find(c, 4) != 0);
  CHECK(wtf_data_blocked_sent(srvrun_wtsend_find(c, 4), lim, 4) == 1);
  CHECK(lim[0] == 6);
  CHECK(wired_wt_session_set_max_data(&c->wt, 7) == 1);
  CHECK(wired_server_wt_stream_send(&c->wt, (u64)id, p, 0) <= 0);
  CHECK(wtf_data_blocked_sent(srvrun_wtsend_find(c, 4), lim, 4) == 2);
  CHECK(lim[1] == 7);
}

/* The newest kept packet's frames (srvrun_rst_keep), 0 when none. */
static const srvrun_rst* wtf_kept_last(const srvrun_conn* c) {
  const srvrun_rst* best = 0;
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    const srvrun_rst* e = &c->rst[i];
    if (e->pln && (!best || e->pn > best->pn)) {
      best = e;
    }
  }
  return best;
}

/* uni stream 15 of session 4: header 0x54 (2-byte varint) + 4, then "hi" */
static const u8 wtf_uni_pay[] = {0x40, 0x54, 0x04, 'h', 'i'};

/* A fixture with stream 15 opened and its 5 bytes sent. */
static srvrun_conn* wtf_sent_uni(struct lp_fix* f, wired_obuf* ob, int rsa) {
  srvrun_conn* c                 = sr_wtsend_fixture(f, ob);
  c->s.sdrv.peer_reset_stream_at = rsa;
  CHECK(
      wired_server_wt_open_uni_stream(
          &c->wt, wired_span_of(wtf_uni_pay, sizeof wtf_uni_pay)) == 15);
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 15) == sizeof wtf_uni_pay);
  return c;
}

/* e holds STREAM(id, off 0, the 3 header bytes hdr) + RESET_STREAM_AT(id,
 * code, final, reliable 3). */
static void wtf_check_reset_at(
    const srvrun_rst* e, u64 id, const u8* hdr, u64 code, u64 final) {
  stream_frame          sf;
  reset_stream_at_frame ra;
  usz                   sn;
  CHECK(e != 0);
  if (!e) {
    return;
  }
  sn = frame_get_stream(e->pl, e->pln, &sf);
  CHECK(sn != 0);
  CHECK(sf.stream_id == id && sf.offset == 0 && sf.length == 3);
  CHECK(ct_diffn(sf.data, hdr, 3) == 0);
  CHECK(reset_stream_at_decode(e->pl + sn, e->pln - sn, &ra) == e->pln - sn);
  CHECK(ra.stream_id == id && ra.error_code == code);
  CHECK(ra.final_size == final && ra.reliable_size == 3);
}

static void test_srvrun_wt_reset_stream_at_covers_header(void) {
  struct lp_fix f;
  wired_obuf    ob = {0};
  u8            obuf[1024], o[1500];
  wired_obuf    out = obuf_of(o, sizeof o);
  srvrun_conn*  c;
  ob = (wired_obuf){obuf, sizeof obuf, 0};
  c  = wtf_sent_uni(&f, &ob, 1);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(srvrun_seal_wt_stream_reset(c, 0, &out) == 1);
  wtf_check_reset_at(
      wtf_kept_last(c), 15, wtf_uni_pay, wired_wterrmap_to_http3(7), 5);
  /* exactly the header sent: nothing owed, latched at once */
  ob                             = (wired_obuf){obuf, sizeof obuf, 0};
  c                              = sr_wtsend_fixture(&f, &ob);
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(
      wired_server_wt_open_uni_stream(&c->wt, wired_span_of(wtf_uni_pay, 3)) ==
      15);
  sr_prio_pump();
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(c->wt_stream_reset_n == 1 && srvrun_wtsend_find(c, 15) == 0);
  /* teardown path: the session-close sweep resets its own streams */
  ob = (wired_obuf){obuf, sizeof obuf, 0};
  c  = wtf_sent_uni(&f, &ob, 1);
  srvrun_send_wt_busy_reset(&g_wtf_cfg, c, 15, WTERR_SESSION_GONE);
  wtf_check_reset_at(wtf_kept_last(c), 15, wtf_uni_pay, WTERR_SESSION_GONE, 5);
}

/* 4.4: the reset this server sends is, byte for byte, the RESET_STREAM_AT
 * aiomoqt sent for the same code, Final Size and Reliable Size
 * (wt_reset_peer_golden.h: WT code 1 = 0x52e4a40fa8dc, final 94,
 * reliable 3 = the stream header), bar the stream id (15 here, 4 there). */
static void test_srvrun_wt_reset_stream_at_matches_peer_bytes(void) {
  static const u8   pay[94] = {0x40, 0x54, 0x04};
  struct lp_fix     f;
  u8                obuf[1024], o[1500], peer[sizeof wt_aiomoqt_reset_at];
  wired_obuf        ob  = {obuf, sizeof obuf, 0};
  wired_obuf        out = obuf_of(o, sizeof o);
  srvrun_conn*      c   = sr_wtsend_fixture(&f, &ob);
  const srvrun_rst* e;
  bytes_memcpy(peer, wt_aiomoqt_reset_at, sizeof peer);
  peer[1]                        = 0x0f; /* stream 15 */
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(
      wired_server_wt_open_uni_stream(&c->wt, wired_span_of(pay, sizeof pay)) ==
      15);
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 15) == sizeof pay);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 1) == 1);
  CHECK(srvrun_seal_wt_stream_reset(c, 0, &out) == 1);
  e = wtf_kept_last(c);
  CHECK(e != 0 && e->pln > sizeof peer);
  CHECK(e && ct_diffn(e->pl + e->pln - sizeof peer, peer, sizeof peer) == 0);
}

/* Stream 15 opened (open_uni_stream: held open for appends) on a peer
 * that negotiated reset_stream_at, nothing pumped yet. */
static srvrun_conn* wtf_unsent_uni(struct lp_fix* f, wired_obuf* ob) {
  srvrun_conn* c                 = sr_wtsend_fixture(f, ob);
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(
      wired_server_wt_open_uni_stream(
          &c->wt, wired_span_of(wtf_uni_pay, sizeof wtf_uni_pay)) == 15);
  return c;
}

/* Without the peer's reset_stream_at TP: RESET_STREAM (0x04), never 0x24
 * (reliable-stream-reset-11 3), and nothing waits for the header, sent or
 * not; a client-initiated bidi carries no header on our half: RESET_STREAM
 * (Reliable Size 0, reliable-stream-reset-11 5). With the TP, a WT stream's
 * reset never goes out short of its header (the _defers tests below); the
 * builder still never claims a Reliable Size past the Final Size. */
static void test_srvrun_wt_reset_stream_at_fallbacks(void) {
  struct lp_fix      f;
  wired_obuf         ob = {0};
  u8                 obuf[1024], o[1500], p[SRVRUN_RST_PL];
  wired_obuf         out = obuf_of(o, sizeof o);
  srvrun_conn*       c;
  const srvrun_rst*  e;
  reset_stream_frame rs;
  srvrun_wt_reset_in in = {8, 1, 0, 4};
  ob                    = (wired_obuf){obuf, sizeof obuf, 0};
  c                     = wtf_sent_uni(&f, &ob, 0);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(srvrun_seal_wt_stream_reset(c, 0, &out) == 1);
  e = wtf_kept_last(c);
  CHECK(e != 0 && e->pl[0] == 0x04);
  CHECK(e && reset_stream_decode(e->pl, e->pln, &rs) == e->pln);
  CHECK(rs.final_size == 5);
  ob                             = (wired_obuf){obuf, sizeof obuf, 0};
  c                              = wtf_unsent_uni(&f, &ob);
  c->s.sdrv.peer_reset_stream_at = 0; /* unsent, no TP: not deferred */
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(c->wt_stream_reset_n == 1 && srvrun_wtsend_find(c, 15) == 0);
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(srvrun_wt_reset_frames(c, &in, p, sizeof p) != 0);
  CHECK(p[0] == 0x04);
  in.stream_id = 15;
  in.final     = 2; /* the builder caps Reliable Size at the Final Size */
  CHECK(srvrun_wt_reset_frames(c, &in, p, sizeof p) != 0);
  CHECK(p[0] != 0x04);
}

/* The pump sends the deferred header hdr of stream id and nothing past it;
 * the next drain sends STREAM[0, 3) + RESET_STREAM_AT(code, final 3,
 * reliable 3) and frees the slot. */
static void wtf_release_deferred(
    srvrun_conn* c, u64 id, const u8* hdr, u64 code) {
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, id) == 3);
  srvrun_drain_wt_stream_reset(&g_wtf_cfg, c);
  wtf_check_reset_at(wtf_kept_last(c), id, hdr, code, 3);
  CHECK(srvrun_wtsend_find(c, id) == 0);
}

/* A stream FIN'd short of its WT header has its final size fixed: a reset
 * must not complete the header past it (RFC 9000 4.5). With the FIN not yet
 * sent, the header is completed and the FIN dropped. */
static void test_srvrun_wt_reset_after_short_fin(void) {
  struct lp_fix  f;
  u8             obuf[1024];
  wired_obuf     ob;
  srvrun_conn*   c;
  srvrun_wtsend* w;
  for (int sent = 0; sent < 2; sent++) {
    ob                             = (wired_obuf){obuf, sizeof obuf, 0};
    c                              = sr_wtsend_fixture(&f, &ob);
    w                              = &c->wtsend[0];
    c->s.sdrv.peer_reset_stream_at = 1;
    CHECK(
        wired_server_wt_open_uni_stream(
            &c->wt, wired_span_of(wtf_uni_pay, 1)) == 15);
    sr_prio_pump();
    CHECK(wired_server_wt_stream_fin(&c->wt, 15) == 1);
    if (sent) {
      sr_prio_pump();
    }
    CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
    CHECK(w->in_use == !sent && c->wt_stream_reset_n == (usz)sent);
    CHECK(sent || (w->append_open && !w->fin_only_pending));
  }
}

/* draft-ietf-webtrans-http3-17 4.4: an app reset before the pump ran waits
 * for the header (Reliable Size == header length, never 0 or short); the
 * app sees the stream gone at once (writes fail, not in flight), a repeat
 * reset is a no-op, and a fully ACKed header is not reaped as finished. */
static void test_srvrun_wt_reset_before_header_defers(void) {
  struct lp_fix  f;
  u8             obuf[1024];
  wired_obuf     ob = {obuf, sizeof obuf, 0};
  srvrun_conn*   c  = wtf_unsent_uni(&f, &ob);
  wired_span     p  = wired_span_of(wtf_uni_pay, 2);
  srvrun_wtsend* w  = srvrun_wtsend_find(c, 15);
  CHECK(wired_server_wt_stream_fin(&c->wt, 15) == 1); /* the reset drops it */
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(c->wt_stream_reset_n == 0);
  CHECK(w && w->append_open && !w->fin_only_pending);
  CHECK(wired_server_wt_stream_inflight(&c->wt, 15) == 0);
  CHECK(wired_server_wt_stream_send(&c->wt, 15, p, 0) <= 0);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 8) == 1);
  CHECK(c->wt_stream_reset_n == 0);
  srvrun_drain_wt_stream_reset(&g_wtf_cfg, c);
  CHECK(wtf_kept_last(c) == 0);
  sr_prio_pump();
  sr_wtsend_ack_all_inflight(c, &w->sess, 0);
  srvrun_reap_one_wtsend(c, w);
  CHECK(srvrun_wtsend_find(c, 15) == w);
  srvrun_drain_wt_stream_reset(&g_wtf_cfg, c);
  wtf_check_reset_at(
      wtf_kept_last(c), 15, wtf_uni_pay, wired_wterrmap_to_http3(7), 3);
  CHECK(srvrun_wtsend_find(c, 15) == 0);
}

/* A full receive window relayed with a held fragment is copied, not held as
 * a view (SRVRUN_WTSEND_BUF's comment): 65536 is 16 bytes too small. */
_Static_assert(
    SRVRUN_WTSEND_BUF >= WIRED_MOQTREL_HEADROOM,
    "one relayed round fits the send slot's staging");

/* A payload above SRVRUN_WTSEND_BUF is the app's view, free again once the
 * reset returns: the deferred header is the slot's own copy. A one-shot
 * stream (FIN planned) with its reset deferred is not reaped as finished. */
static void test_srvrun_wt_deferred_reset_copies_view_header(void) {
  static u8      big[SRVRUN_WTSEND_BUF + 1] = {0x40, 0x54, 0x04};
  struct lp_fix  f;
  u8             obuf[1024];
  wired_obuf     ob = {obuf, sizeof obuf, 0};
  srvrun_conn*   c  = sr_wtsend_fixture(&f, &ob);
  srvrun_wtsend* w;
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(wired_server_wt_open_uni(&c->wt, wired_span_of(big, sizeof big)) == 15);
  w = srvrun_wtsend_find(c, 15);
  CHECK(w && w->view_round);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  big[1] = 0; /* the app reuses its buffer */
  CHECK(w && w->sess.q.p == w->roundbuf && !w->view_round);
  CHECK(w && ct_diffn(w->roundbuf, wtf_uni_pay, 3) == 0);
  big[1] = 0x54;
  sr_prio_pump(); /* a one-shot stream's ACKed header is not "finished" */
  sr_wtsend_ack_all_inflight(c, &w->sess, 0);
  srvrun_reap_one_wtsend(c, w);
  CHECK(srvrun_wtsend_find(c, 15) == w);
  srvrun_drain_wt_stream_reset(&g_wtf_cfg, c);
  wtf_check_reset_at(
      wtf_kept_last(c), 15, wtf_uni_pay, wired_wterrmap_to_http3(7), 3);
}

/* reliable-stream-reset-11 4: with the header blocked by flow control no
 * reset goes out; once credit arrives the header and then the reset do. */
static void test_srvrun_wt_reset_waits_for_header_credit(void) {
  struct lp_fix  f;
  u8             obuf[1024];
  wired_obuf     ob = {obuf, sizeof obuf, 0};
  srvrun_conn*   c  = wtf_unsent_uni(&f, &ob);
  srvrun_wtsend* w  = srvrun_wtsend_find(c, 15);
  w->stream_credit  = 0;
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 15) == 0);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  sr_prio_pump();
  srvrun_drain_wt_stream_reset(&g_wtf_cfg, c);
  CHECK(wtf_kept_last(c) == 0);
  CHECK(srvrun_wtsend_final_size(c, 15) == 0);
  w->stream_credit = 1u << 24; /* MAX_STREAM_DATA */
  CHECK(wtf_kept_last(c) == 0);
  wtf_release_deferred(c, 15, wtf_uni_pay, wired_wterrmap_to_http3(7));
}

/* server bidi 1 of session 4: header 0x41 (2-byte varint) + 4, then "hi" */
static const u8 wtf_bidi_pay[] = {0x40, 0x41, 0x04, 'h', 'i'};

/* How many kept packets are exactly STOP_SENDING(id, code). */
static int wtf_kept_stop(const srvrun_conn* c, u64 id, u64 code) {
  int k = 0;
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    const srvrun_rst*  e = &c->rst[i];
    stop_sending_frame ss;
    usz                n = e->pln ? stop_sending_decode(e->pl, e->pln, &ss) : 0;
    k += n == e->pln && n && ss.stream_id == id && ss.error_code == code;
  }
  return k;
}

/* Close session slot 0 the production way, then give the slot to a new
 * session on CONNECT stream 8 before the deferred header goes out: the
 * header must still name session 4. */
static void wtf_close_and_reuse(srvrun_conn* c) {
  srvrun_close_wt_session_slot(&g_wtf_cfg, c, 0, WTERR_SESSION_GONE);
  CHECK(c->wt_active == 0);
  wired_wt_session_init(&c->wt, 8);
  wired_wt_session_establish(&c->wt);
  c->wt_active = 1;
}

/* draft-ietf-webtrans-http3-17 6 through srvrun_close_wt_session_slot: an
 * app reset deferred for its header survives the close with the app's code
 * (the send side still gets reset), a stream the close sweeps before its
 * header went out is deferred the same way with WT_SESSION_GONE, and the
 * header keeps naming the closed session after its slot is reused. */
static void test_srvrun_wt_session_close_keeps_deferred_reset(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_conn*  c  = wtf_unsent_uni(&f, &ob);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  wtf_close_and_reuse(c);
  CHECK(srvrun_wtsend_find(c, 15) != 0);
  CHECK(!wtf_kept_stop(c, 15, WTERR_SESSION_GONE)); /* uni: no receive half */
  wtf_release_deferred(c, 15, wtf_uni_pay, wired_wterrmap_to_http3(7));
  ob = (wired_obuf){obuf, sizeof obuf, 0};
  c  = wtf_unsent_uni(&f, &ob);
  wtf_close_and_reuse(c);
  CHECK(srvrun_wtsend_find(c, 15) != 0);
  CHECK(!wtf_kept_stop(c, 15, WTERR_SESSION_GONE));
  wtf_release_deferred(c, 15, wtf_uni_pay, WTERR_SESSION_GONE);
}

/* Server bidi 1 on a peer that negotiated reset_stream_at, nothing pumped. */
static srvrun_conn* wtf_unsent_bidi(struct lp_fix* f, wired_obuf* ob) {
  srvrun_conn* c                 = sr_wtsend_fixture(f, ob);
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(
      wired_server_wt_open_bidi_stream(
          &c->wt, wired_span_of(wtf_bidi_pay, sizeof wtf_bidi_pay)) == 1);
  return c;
}

/* draft-ietf-webtrans-http3-17 6 "abort reading": a server bidi whose
 * reset waits for its header still gets STOP_SENDING(WT_SESSION_GONE) at
 * close -- swept with its header unsent, or reset by the app first -- and
 * its RESET_STREAM_AT covering the header once the header is out. */
static void test_srvrun_wt_session_close_stops_deferred_bidi(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_conn*  c  = wtf_unsent_bidi(&f, &ob);
  wtf_close_and_reuse(c);
  CHECK(wtf_kept_stop(c, 1, WTERR_SESSION_GONE) == 1);
  CHECK(srvrun_wtsend_find(c, 1) != 0);
  wtf_release_deferred(c, 1, wtf_bidi_pay, WTERR_SESSION_GONE);
  ob = (wired_obuf){obuf, sizeof obuf, 0};
  c  = wtf_unsent_bidi(&f, &ob);
  CHECK(wired_server_wt_stream_reset(&c->wt, 1, 7) == 1);
  CHECK(!wtf_kept_stop(c, 1, WTERR_SESSION_GONE));
  wtf_close_and_reuse(c);
  CHECK(wtf_kept_stop(c, 1, WTERR_SESSION_GONE) == 1);
  wtf_release_deferred(c, 1, wtf_bidi_pay, wired_wterrmap_to_http3(7));
}

/* Server bidi 1 opened while wt_streams[] is full: no receive slot. */
static srvrun_conn* wtf_unsent_bidi_no_rx(struct lp_fix* f, wired_obuf* ob) {
  srvrun_conn* c                 = sr_wtsend_fixture(f, ob);
  c->s.sdrv.peer_reset_stream_at = 1;
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_WT_STREAMS; i++) {
    c->l.wt_streams[i].in_use          = 1;
    c->l.wt_streams[i].stream_id       = 1001 + 4 * (u64)i;
    c->l.wt_streams[i].wt_session_slot = -1;
  }
  CHECK(
      wired_server_wt_open_bidi_stream(
          &c->wt, wired_span_of(wtf_bidi_pay, sizeof wtf_bidi_pay)) == 1);
  CHECK(wired_srvloop_wt_slot_find(&c->l, 1) < 0);
  return c;
}

/* draft-ietf-webtrans-http3-17 6 with no receive slot to sweep: the
 * send-side sweep still sends the deferred bidi exactly one STOP_SENDING,
 * whether the app reset it first or the close found its header unsent. */
static void test_srvrun_wt_session_close_stops_deferred_bidi_no_rx(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_conn*  c  = wtf_unsent_bidi_no_rx(&f, &ob);
  CHECK(wired_server_wt_stream_reset(&c->wt, 1, 7) == 1);
  wtf_close_and_reuse(c);
  CHECK(wtf_kept_stop(c, 1, WTERR_SESSION_GONE) == 1);
  srvrun_close_wt_session_slot(&g_wtf_cfg, c, 0, WTERR_SESSION_GONE);
  CHECK(wtf_kept_stop(c, 1, WTERR_SESSION_GONE) == 1); /* reused slot */
  wtf_release_deferred(c, 1, wtf_bidi_pay, wired_wterrmap_to_http3(7));
  ob = (wired_obuf){obuf, sizeof obuf, 0};
  c  = wtf_unsent_bidi_no_rx(&f, &ob);
  wtf_close_and_reuse(c);
  CHECK(wtf_kept_stop(c, 1, WTERR_SESSION_GONE) == 1);
  wtf_release_deferred(c, 1, wtf_bidi_pay, WTERR_SESSION_GONE);
}

/* The deferred header is written at stream offset 0 whatever went out: a
 * stream credit of 1 (the pump's chunk gate sends nothing), one header
 * byte already sent (cursor set by hand: the gate never sends a 1-byte
 * slice), and a first round shorter than the header. */
static void test_srvrun_wt_deferred_reset_partial_header(void) {
  struct lp_fix  f;
  u8             obuf[1024];
  wired_obuf     ob = {obuf, sizeof obuf, 0};
  srvrun_conn*   c  = wtf_unsent_uni(&f, &ob);
  srvrun_wtsend* w  = srvrun_wtsend_find(c, 15);
  w->stream_credit  = 1;
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 15) == 0);
  w->sess.q.cur = 1;
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(w->sess.q.len == 3 && w->sess.q.cur == 1);
  w->stream_credit = 1u << 24;
  wtf_release_deferred(c, 15, wtf_uni_pay, wired_wterrmap_to_http3(7));
  ob                             = (wired_obuf){obuf, sizeof obuf, 0};
  c                              = sr_wtsend_fixture(&f, &ob);
  c->s.sdrv.peer_reset_stream_at = 1;
  CHECK(
      wired_server_wt_open_uni_stream(&c->wt, wired_span_of(wtf_uni_pay, 2)) ==
      15);
  w = srvrun_wtsend_find(c, 15);
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(w && ct_diffn(w->roundbuf, wtf_uni_pay, 3) == 0);
  wtf_release_deferred(c, 15, wtf_uni_pay, wired_wterrmap_to_http3(7));
  /* past its first epoch the header's bytes are not at q.p: never deferred
   * (unreachable while open payloads start with the header, srvrun.h) */
  ob = (wired_obuf){obuf, sizeof obuf, 0};
  c  = wtf_unsent_uni(&f, &ob);
  srvrun_wtsend_find(c, 15)->sess.stream_base_offset = 1;
  /* if ever reached, Reliable Size < header violates 4.4; unreachable now */
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(c->wt_stream_reset_n == 1 && srvrun_wtsend_find(c, 15) == 0);
}

/* A reset that only defers needs no latch entry: a full latch takes it. */
static void test_srvrun_wt_deferred_reset_ignores_full_latch(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob     = {obuf, sizeof obuf, 0};
  srvrun_conn*  c      = wtf_unsent_uni(&f, &ob);
  c->wt_stream_reset_n = SRVRUN_WT_RESET_LATCH;
  CHECK(wired_server_wt_stream_reset(&c->wt, 15, 7) == 1);
  CHECK(c->wt_stream_reset_n == SRVRUN_WT_RESET_LATCH);
  CHECK(srvrun_wtsend_find(c, 15) != 0);
  c->wt_stream_reset_n = 0;
  CHECK(wtf_kept_last(c) == 0);
  wtf_release_deferred(c, 15, wtf_uni_pay, wired_wterrmap_to_http3(7));
}

/* srvrun.h's limit: with the peer withholding stream credit, deferred
 * resets keep their send slots until every slot is taken; once credit
 * arrives the headers and resets go out and opens work again. */
static void test_srvrun_wt_deferred_resets_fill_send_slots(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_conn*  c  = sr_wtsend_fixture(&f, &ob);
  wired_span    p  = wired_span_of(wtf_uni_pay, sizeof wtf_uni_pay);
  i64           id = 0;
  usz           n  = 0;
  c->s.sdrv.peer_reset_stream_at             = 1;
  c->s.sdrv.peer_initial_max_stream_data_uni = 0;
  for (; n <= SRVRUN_WT_SEND_SLOTS; n++) {
    id = wired_server_wt_open_uni_stream(&c->wt, p);
    if (id < 0) {
      break;
    }
    CHECK(wired_server_wt_stream_reset(&c->wt, (u64)id, 7) == 1);
  }
  CHECK(id < 0 && n == SRVRUN_WT_SEND_SLOTS);
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    c->wtsend[i].stream_credit = 1u << 24;
  }
  for (usz i = 0; i < 4 * SRVRUN_WT_SEND_SLOTS && id < 0; i++) {
    sr_prio_pump();
    c->pth[0].next_send_ms = 0;
    srvrun_drain_wt_stream_reset(&g_wtf_cfg, c);
    id = wired_server_wt_open_uni_stream(&c->wt, p);
  }
  CHECK(id >= 0);
}

/* RFC 9000 3.5: a peer STOP_SENDING before the header went out is answered
 * with the header and RESET_STREAM_AT once the pump sent it -- not with a
 * short reset; a second STOP_SENDING while deferred changes nothing. */
static void test_srvrun_wt_stop_before_header_defers(void) {
  struct lp_fix   f;
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_conn*    c   = wtf_unsent_uni(&f, &ob);
  srvrun_state    st  = {g_srvrun_table, g_srvrun_state.conns};
  srvrun_step_ctx ctx = {&g_wtf_cfg, 0, &st, 0, 0};
  c->l.peer_resets[0] = (wired_srvloop_reset){15, 0x99, 1};
  c->l.peer_reset_n   = 1;
  srvrun_answer_peer_stops(&ctx, c);
  CHECK(srvrun_wtsend_find(c, 15) != 0);
  srvrun_answer_peer_stops(&ctx, c);
  CHECK(wtf_kept_last(c) == 0);
  wtf_release_deferred(c, 15, wtf_uni_pay, 0x99);
}

static void test_srvrun_wt_shutdown_waits_for_connect_close(void) {
  srvrun_conn* c    = sr_sl_fixture();
  usz          hlen = sr_sl_send_headers(c, 0, "CONNECT", 0);
  CHECK(c->wt_active == 1);
  CHECK(srvrun_wt_close_waiting(&g_sl_st) == 0);
  srvrun_wt_close_all_live(&g_sl_cfg, &g_sl_st);
  CHECK(g_sl_closes == 1);
  CHECK(src_connect_fin_sent(c)); /* WT_CLOSE_SESSION, then FIN */
  CHECK(c->closing == 0);         /* no CONNECTION_CLOSE yet */
  CHECK(srvrun_wt_close_waiting(&g_sl_st) == 1);
  src_connect_send(c, hlen, 0, 0, 1); /* the peer closes its side */
  CHECK(srvrun_wt_close_waiting(&g_sl_st) == 0);
}

/* A peer RESET_STREAM of the CONNECT stream also ends the wait; a closing
 * connection waits for nothing. */
static void test_srvrun_wt_shutdown_wait_ends_on_reset_or_closing(void) {
  srvrun_conn*       c = sr_sl_fixture();
  u8                 pl[32];
  reset_stream_frame rs = {0, 0, 0};
  usz                n;
  rs.final_size = sr_sl_send_headers(c, 0, "CONNECT", 0);
  srvrun_wt_close_all_live(&g_sl_cfg, &g_sl_st);
  CHECK(srvrun_wt_close_waiting(&g_sl_st) == 1);
  n = reset_stream_encode(pl, sizeof pl, &rs);
  CHECK(n != 0);
  sr_sl_step(c, pl, n);
  CHECK(srvrun_wt_close_waiting(&g_sl_st) == 0);
  c             = sr_sl_fixture();
  rs.final_size = sr_sl_send_headers(c, 0, "CONNECT", 0);
  srvrun_wt_close_all_live(&g_sl_cfg, &g_sl_st);
  c->closing = 1;
  CHECK(srvrun_wt_close_waiting(&g_sl_st) == 0);
}

static u8 wtf_body[8 * SRVRUN_CHUNK];

/* Session slot 1 (CONNECT stream 8) next to the fixture's slot 0. */
static void wtf_second_session(srvrun_conn* c) {
  wired_wt_session_init(&c->wt1, 8);
  wired_wt_session_establish(&c->wt1);
  c->wt1_active                          = 1;
  c->s.sdrv.peer_initial_max_streams_uni = 1000;
}

/* Open n0 uni streams on session 0, then n1 on session 1 (slots in that
 * order) and run `passes` WT pump passes. */
static srvrun_conn* wtf_fair_run(
    struct lp_fix* f, wired_obuf* ob, int n0, int n1, int passes) {
  srvrun_conn*    c   = sr_wtsend_fixture(f, ob);
  srvrun_cfg      cfg = sr_wt_send_cfg();
  srvrun_state    st  = {g_srvrun_table, g_srvrun_state.conns};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
  wired_span      b   = wired_span_of(wtf_body, sizeof wtf_body);
  wtf_second_session(c);
  c->conn_credit = 1u << 24; /* room for every pass's slices */
  for (int i = 0; i < n0; i++) {
    CHECK(wired_server_wt_open_uni_stream(&c->wt, b) > 0);
  }
  for (int i = 0; i < n1; i++) {
    CHECK(wired_server_wt_open_uni_stream(&c->wt1, b) > 0);
  }
  for (int p = 0; p < passes; p++) {
    srvrun_pump_wt_round(&ctx, c);
  }
  return c;
}

static void test_srvrun_wt_fair_pass_equal_per_session(void) {
  static const struct {
    int n0, n1, passes;
    u64 want[4]; /* slices in flight on send slots 0..3 */
  } rows[] = {
      {3, 1, 1, {1, 0, 0, 1}}, {3, 1, 2, {1, 1, 0, 2}}, {3, 1, 3, {1, 1, 1, 3}},
      {3, 1, 4, {2, 1, 1, 4}}, {2, 2, 1, {1, 1, 1, 1}}, {2, 2, 2, {2, 2, 2, 2}},
      {3, 0, 1, {1, 1, 1, 0}}, {2, 0, 2, {2, 2, 0, 0}}, {0, 2, 2, {2, 2, 0, 0}},
  };
  for (usz r = 0; r < sizeof rows / sizeof rows[0]; r++) {
    struct lp_fix f;
    u8            obuf[1024];
    wired_obuf    ob = obuf_of(obuf, sizeof obuf);
    srvrun_conn*  c =
        wtf_fair_run(&f, &ob, rows[r].n0, rows[r].n1, rows[r].passes);
    for (usz k = 0; k < 4; k++) {
      CHECK(sr_inflight(c, k) == rows[r].want[k]);
    }
  }
}

/* Opens session s gets before a refusal. */
static int wtf_opens_until_refused(wired_wt_session* s) {
  wired_span b = wired_span_of(wtf_body, 8);
  int        n = 0;
  while (n <= SRVRUN_WT_SEND_SLOTS &&
         wired_server_wt_open_uni_stream(s, b) > 0) {
    n++;
  }
  return n;
}

static void test_srvrun_wt_open_capped_per_session(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = sr_wtsend_fixture(&f, &ob);
  wtf_second_session(c);
  CHECK(wtf_opens_until_refused(&c->wt) == SRVRUN_WT_SEND_SLOTS / 2);
  CHECK(wtf_opens_until_refused(&c->wt1) == SRVRUN_WT_SEND_SLOTS / 2);
  ob = obuf_of(obuf, sizeof obuf);
  c  = sr_wtsend_fixture(&f, &ob); /* one session: the whole table */
  c->s.sdrv.peer_initial_max_streams_uni = 1000;
  CHECK(wtf_opens_until_refused(&c->wt) == SRVRUN_WT_SEND_SLOTS);
}

/* A MOQT request stream keeps its reply half open for the request's whole
 * life (moqtrun.h), so a full room parks one keep-open reply per client
 * bidi stream it can hold (WIRED_SRVLOOP_MAX_WT_STREAMS) -- and the
 * session must still open its relay streams: 3 voice + 12 chat in flight
 * (SRVRUN_WT_SEND_SLOTS's own budget). Four sharers' 15 requests each once
 * filled the table and starved every relay open (#244). */
static void test_srvrun_wt_replies_leave_relay_slots(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob                       = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c                        = sr_wtsend_fixture(&f, &ob);
  wired_span    b                        = wired_span_of(wtf_body, 8);
  int           replies                  = 0;
  c->s.sdrv.peer_initial_max_streams_uni = 1000;
  for (u64 k = 1; k <= WIRED_SRVLOOP_MAX_WT_STREAMS; k++) { /* 4: CONNECT */
    replies += wired_server_wt_stream_reply_open(&c->wt, 4 + 4 * k, b);
  }
  CHECK(replies == WIRED_SRVLOOP_MAX_WT_STREAMS);
  CHECK(wtf_opens_until_refused(&c->wt) >= 15);
}

/* srvrun_wtsend_live marks exactly the in-use send slots, first and last
 * included, and agrees with the full scan across claims and frees: a slot
 * it has seen free shows again once claimed. */
static void test_srvrun_wtsend_live_matches_in_use(void) {
  srvrun_conn* c = sr_sl_fixture();
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    c->wtsend[i].in_use = 0;
  }
  c->wtx.send_free = 0;
  CHECK(srvrun_wtsend_live(c) == 0);
  c->wtx.send_free                           = 0; /* in_use set by hand */
  c->wtsend[0].in_use                        = 1;
  c->wtsend[7].in_use                        = 1;
  c->wtsend[SRVRUN_WT_SEND_SLOTS - 1].in_use = 1;
  CHECK(
      srvrun_wtsend_live(c) ==
      ((u64)1 | (u64)1 << 7 | (u64)1 << (SRVRUN_WT_SEND_SLOTS - 1)));
  CHECK(srvrun_wtsend_claim(c, 0) == &c->wtsend[1]);
  c->wtsend[7].in_use = 0;
  CHECK(srvrun_wtsend_live(c) == srvrun_wtsend_live_scan(c));
  CHECK(srvrun_wtsend_live(c) & 2);
  CHECK(srvrun_wtsend_claim(c, 0) == &c->wtsend[2]);
  CHECK(srvrun_wtsend_claim(c, 0) == &c->wtsend[3]);
  CHECK(srvrun_wtsend_live(c) == srvrun_wtsend_live_scan(c));
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    c->wtsend[i].in_use = 0;
  }
  CHECK(srvrun_wtsend_live(c) == 0);
}

/* The ACK-range walk reaches every send slot an ACK can do something for
 * -- one with a slice in flight, one with only a requeued slice whose first
 * copy the range covers -- wherever it sits, and the loss walk reaches the
 * in-flight one. */
static void test_srvrun_ack_walk_reaches_live_sessions(void) {
  static const u8   body[10];
  srvrun_conn*      c   = sr_sl_fixture();
  wired_sendq_slice sl  = {0, 10, 0};
  srvrun_cfg        cfg = sr_wt_send_cfg();
  srvrun_loss_span  span;
  wired_sendsess*   fl;
  wired_sendsess*   rq;
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    c->wtsend[i].in_use = 0;
  }
  c->wtx.send_free = 0;
  CHECK(srvrun_wtsend_live(c) == 0); /* every slot now known free */
  fl = &srvrun_wtsend_claim(c, 0)->sess;
  rq = &c->wtsend[SRVRUN_WT_SEND_SLOTS - 1].sess;
  c->wtsend[SRVRUN_WT_SEND_SLOTS - 1].in_use = 1; /* by hand: last slot */
  c->wtx.send_free                           = 0;
  wired_sendsess_arm(fl, body, sizeof body, 10);
  wired_sendsess_arm(rq, body, sizeof body, 10);
  CHECK(wired_sendsess_sent(fl, &sl, 5, 100));
  rq->requeue[0]    = sl;
  rq->requeue_pn[0] = 7 + 1; /* lost on pn 7 */
  rq->requeue_n     = 1;
  srvrun_ack_range_wt(c, 6, 7); /* covers the requeued one only */
  CHECK(rq->requeue_n == 0 && wired_sendsess_inflight(fl) == 1);
  CHECK(wired_sendsess_sent(fl, &sl, 9, 100));
  c->pth[0].largest_acked = 9;
  bytes_memset(&span, 0, sizeof span);
  srvrun_ack_range_wt(c, 9, 9);
  CHECK(wired_sendsess_inflight(fl) == 1); /* pn 5 is still out */
  c->pth[0].largest_acked =
      5 + 3; /* RFC 9002 6.1.1: pn 5 is past the threshold */
  CHECK(srvrun_reap_losses_wt(&cfg, c, 0, 200, &span) == 1);
  CHECK(wired_sendsess_inflight(fl) == 0);
}

/* srvrun_dgring_best stops at the first entry nothing can outrank, and
 * still names the entry a walk of the whole ring would: most urgent first,
 * oldest within an urgency. Every entry targets a connection that is down,
 * so each one is ready to leave. */
static void test_srvrun_dgring_best_matches_full_walk(void) {
  wired_srvrun_env* env      = &g_srvrun_env;
  usz               n0       = env->dgring_n;
  usz               h0       = env->dgring_head;
  int               up0      = g_srvrun_state.conns[0].up;
  u32               rng      = 0x64677267;
  usz               zero     = 0;
  srvrun_state      st       = {g_srvrun_table, g_srvrun_state.conns};
  g_srvrun_state.conns[0].up = 0;
  env->dgring_head           = SRVRUN_DGRING_CAP - 2; /* wraps */
  for (usz round = 0; round < 200; round++) {
    usz want;
    env->dgring_n = 1 + round % 6;
    want          = env->dgring_n;
    for (usz i = 0; i < env->dgring_n; i++) {
      srvrun_dgring_entry* e = srvrun_dgring_at(env, i);
      rng                    = rng * 1664525u + 1013904223u;
      e->conn_slot           = 0;
      e->urgency             = (u8)(rng >> 29); /* 0..7 */
      zero += e->urgency == 0;
      if (want == env->dgring_n ||
          e->urgency < srvrun_dgring_at(env, want)->urgency) {
        want = i;
      }
    }
    CHECK(srvrun_dgring_best(env, &st, 0) == want);
  }
  CHECK(zero > 0);
  env->dgring_n = 0;
  CHECK(srvrun_dgring_best(env, &st, 0) == 0);
  env->dgring_n              = n0;
  env->dgring_head           = h0;
  g_srvrun_state.conns[0].up = up0;
}

/* RFC 9000 13.2.1: a pending App-space ACK rides the MAX_STREAM_DATA packet
 * instead of costing a packet of its own. */
static void test_srvrun_ack_rides_max_stream_data(void) {
  static const u8 pl[] = {0x0a, 6, 1, 0x21}; /* client uni stream 6, no FIN */
  srvrun_conn*    c    = sr_sl_fixture_uni_silent();
  u8              ack[SRVRUN_ACK_ROOM];
  u64             pn;
  sr_sl_step(c, pl, sizeof pl);
  CHECK(c->closing == 0);
  CHECK(wired_srvloop_ack_peek(&c->l, ack, sizeof ack) > 0);
  pn = c->l.path[0].tx_pn;
  srvrun_send_max_stream_data(&g_sl_cfg, c, 6, 1u << 20);
  CHECK(c->l.path[0].tx_pn == pn + 1);
  CHECK(wired_srvloop_ack_peek(&c->l, ack, sizeof ack) == 0);
}

/* RFC 9000 13.2.1: during a bulk send the next slice is cut short by the
 * pending ACK's length, so the ACK rides it instead of costing a packet of
 * its own. Nothing pending, or a resend queued: the slice keeps its size. */
static void test_srvrun_slice_leaves_room_for_pending_ack(void) {
  static const u8   pl[] = {0x0a, 6, 1, 0x21}; /* client uni stream 6 */
  static u8         body[8192];
  srvrun_conn*      c = sr_sl_fixture_uni_silent();
  u8                ack[SRVRUN_ACK_ROOM];
  wired_sendq_slice sl;
  usz               mps = srvrun_mps(c), al;
  wired_sendsess_arm(&c->resp[0].sess, body, sizeof body, mps);
  c->l.ackst.ack_defer = 1;
  CHECK(srvrun_take_slice(c, &c->resp[0].sess, &sl) == 1);
  CHECK(sl.len == mps); /* no ACK pending */
  sr_sl_step(c, pl, sizeof pl);
  c->l.ackst.ack_defer = 1;
  al                   = wired_srvloop_ack_peek(&c->l, ack, sizeof ack);
  CHECK(al > 0);
  CHECK(srvrun_take_slice(c, &c->resp[0].sess, &sl) == 1);
  CHECK(sl.len == mps - al);
  CHECK(srvrun_slice_ack_peek(c, &sl, ack) == al); /* it fits */
  CHECK(c->resp[0].sess.q.chunk == mps);           /* restored */
  c->l.ackst.ack_defer = 0;
  CHECK(srvrun_take_slice(c, &c->resp[0].sess, &sl) == 1);
  CHECK(sl.len == mps); /* not deferring: nothing to make room for */
}

/* resp_idle is set by a refresh that finds no response in use and cleared
 * by the next claim, so the pump's response half is skipped only while
 * there is nothing for it to visit. */
static void test_srvrun_resp_idle_tracks_claims(void) {
  srvrun_conn* c = sr_sl_fixture();
  srvrun_resp* r;
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    c->resp[i].in_use = 0;
  }
  c->wtx.resp_idle = 0;
  srvrun_prio_refresh(c);
  CHECK(c->wtx.resp_idle == 1);
  r = srvrun_resp_claim(c, 400);
  CHECK(r != 0);
  CHECK(c->wtx.resp_idle == 0);
  srvrun_prio_refresh(c);
  CHECK(c->wtx.resp_idle == 0);
  r->sess.stream_base_offset = 700; /* a claimed response is counted ... */
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == srvrun_conn_consumed_bytes(c));
  CHECK(c->acct_consumed >= 700);
  r->in_use = 0;
  srvrun_prio_refresh(c);
  CHECK(c->wtx.resp_idle == 1);
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) { /* ... the order is back */
    CHECK(c->prio_order[i] == i);
  }
  c->prio_order[0] = 9; /* an idle refresh leaves the standing order alone */
  srvrun_prio_refresh(c);
  CHECK(c->prio_order[0] == 9);
  c->prio_order[0] = 0;
  srvrun_acct_resync(c); /* and the freed response is no longer counted */
  CHECK(c->acct_consumed == srvrun_conn_consumed_bytes(c));
  CHECK(c->pth[0].acct_inflight == srvrun_inflight_bytes_all(c));
}

/* wtx.rst_none is set by a retry walk that finds no kept packet and
 * cleared by the next keep, so the walk is skipped only while the table is
 * empty; the ACK of the kept packet frees its entry. */
static void test_srvrun_rst_none_tracks_kept(void) {
  srvrun_conn*    c    = sr_sl_fixture();
  static const u8 pl[] = {0x01};
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    c->rst[i].pln = 0;
  }
  c->wtx.rst_none = 0;
  CHECK(srvrun_rst_retry(0, c, 0) == 1);
  CHECK(c->wtx.rst_none == 1);
  srvrun_rst_keep(c, pl, sizeof pl);
  CHECK(c->wtx.rst_none == 0);
  CHECK(c->rst[0].pln == 1);
  srvrun_rst_ack(c, c->rst[0].pn, c->rst[0].pn);
  CHECK(c->rst[0].pln == 0);
  CHECK(srvrun_rst_retry(0, c, 0) == 1);
  CHECK(c->wtx.rst_none == 1);
}

/* RFC 9000 4.1: a released send slot's bytes stay counted against the
 * peer's MAX_DATA. Stream 15 sends its 3 bytes and is released; with the
 * credit then one byte short of another chunk, stream 19 must send
 * nothing (counting only live slots, 3 bytes of room reappear). */
static void test_srvrun_conn_credit_keeps_released_wtsend(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_conn*  c  = wtf_sent_uni(&f, &ob, 0);
  wired_span    p  = wired_span_of(wtf_uni_pay, sizeof wtf_uni_pay);
  usz           c1;
  srvrun_acct_resync(c);
  c1 = c->acct_consumed;
  srvrun_wtsend_release(c, 15);
  c->conn_credit = c1 + srvrun_mps(c) - 1;
  CHECK(wired_server_wt_open_uni_stream(&c->wt, p) == 19);
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 19) == 0);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == c1);
  CHECK(srvrun_conn_consumed_bytes(c) == c1);
  /* the same through a FIN ACKed and reaped (srvrun_reap_one_wtsend) */
  ob                                     = (wired_obuf){obuf, sizeof obuf, 0};
  c                                      = wtf_sent_uni(&f, &ob, 0);
  srvrun_wtsend_find(c, 15)->append_open = 0; /* its last round, FIN */
  srvrun_acct_resync(c);
  c1 = c->acct_consumed;
  sr_wtsend_ack_all_inflight(c, &srvrun_wtsend_find(c, 15)->sess, 0);
  srvrun_reap_one_wtsend(c, srvrun_wtsend_find(c, 15));
  CHECK(srvrun_wtsend_find(c, 15) == 0);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == c1);
}

/* A CONNECT-stream capsule slot continues the stream at the 2xx's end
 * (srvrun_wt_connect_sender): only the bytes it sends itself are counted,
 * live or freed -- the 2xx bytes below it were its response slot's. */
static void test_srvrun_conn_credit_capsule_slot_counts_own_bytes(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob     = {obuf, sizeof obuf, 0};
  srvrun_conn*  c      = sr_wtsend_fixture(&f, &ob);
  const u8      cap[4] = {1, 2, 3, 4};
  usz           c0;
  u64           n;
  c->s.sdrv.peer_initial_max_stream_data_bidi_local = 1u << 24;
  sr_prio_pump();
  c->wt_connect_sent_len[0] = 100;
  srvrun_acct_resync(c);
  c0 = c->acct_consumed;
  CHECK(srvrun_send_wt_capsule(c, 0, wired_span_of(cap, sizeof cap), 0) == 1);
  n = c->wt_connect_sent_len[0] - 100;
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 4) == 100 + n);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == c0 + n);
  sr_wtsend_ack_all_inflight(c, &srvrun_wtsend_find(c, 4)->sess, 0);
  srvrun_reap_one_wtsend(c, srvrun_wtsend_find(c, 4)); /* epoch ACKed */
  CHECK(srvrun_wtsend_find(c, 4) == 0);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == c0 + n);
  CHECK(srvrun_send_wt_capsule(c, 0, wired_span_of(cap, sizeof cap), 0) == 1);
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 4) == 100 + 2 * n);
  srvrun_wt_connect_sender_drop(c, 0);
  CHECK(srvrun_wtsend_find(c, 4) == 0);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == c0 + 2 * n);
  CHECK(srvrun_conn_consumed_bytes(c) == c0 + 2 * n);
}

/* RFC 9000 4.5 on the CONNECT stream: a capsule stuck behind connection
 * credit was never sent, so the reset's Final Size is what went out (here
 * the 100 bytes before the capsule slot), the slot ends with the reset, and
 * the server counts exactly the bytes the peer will. */
static void test_srvrun_connect_reset_final_size_is_sent_bytes(void) {
  struct lp_fix      f;
  u8                 obuf[1024];
  wired_obuf         ob     = {obuf, sizeof obuf, 0};
  srvrun_conn*       c      = sr_wtsend_fixture(&f, &ob);
  const u8           cap[4] = {1, 2, 3, 4};
  reset_stream_frame rs     = {0, 0, 0};
  const srvrun_rst*  e;
  usz                c0;
  c->s.sdrv.peer_initial_max_stream_data_bidi_local = 1u << 24;
  sr_prio_pump();
  c->wt_connect_sent_len[0] = 100;
  srvrun_acct_resync(c);
  c0             = c->acct_consumed;
  c->conn_credit = c0; /* no room for another chunk */
  CHECK(srvrun_send_wt_capsule(c, 0, wired_span_of(cap, sizeof cap), 0) == 1);
  c->pth[0].next_send_ms = 0;
  sr_prio_pump();
  CHECK(srvrun_wtsend_final_size(c, 4) == 100);
  srvrun_reset_connect_stream_code(&g_wtf_cfg, c, 0, 7);
  e = wtf_kept_last(c);
  CHECK(e && reset_stream_decode(e->pl, e->pln, &rs) > 0);
  CHECK(rs.stream_id == 4 && rs.final_size == 100);
  CHECK(srvrun_wtsend_find(c, 4) == 0);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == c0 + (rs.final_size - 100));
}

/* RFC 9000 4.5: a reset response's Final Size (bytes sent) stays counted
 * after its slot is freed (srvrun_resp_stop). */
static void test_srvrun_conn_credit_keeps_reset_resp(void) {
  struct lp_fix   f;
  u8              obuf[1024];
  wired_obuf      ob                 = {obuf, sizeof obuf, 0};
  srvrun_conn*    c                  = sr_wtsend_fixture(&f, &ob);
  srvrun_cfg      cfg                = sr_wt_send_cfg();
  srvrun_state    st                 = {g_srvrun_table, g_srvrun_state.conns};
  srvrun_step_ctx ctx                = {&cfg, 0, &st, 0, 0};
  c->resp[0].in_use                  = 1;
  c->resp[0].stream_id               = 0;
  c->resp[0].sess.stream_base_offset = 100;
  c->resp[0].sess.q.cur              = 20;
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == 120);
  CHECK(srvrun_resp_stop(&ctx, c, &c->resp[0], 0) == 1);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == 120);
  CHECK(srvrun_conn_consumed_bytes(c) == 120);
  /* a finished response reaped (srvrun_resp_reap) stays counted too */
  c->resp[0]                         = (srvrun_resp){0};
  c->resp[0].in_use                  = 1;
  c->resp[0].sess.active             = 1;
  c->resp[0].sess.stream_base_offset = 100;
  c->resp[0].sess.q.len              = 20;
  c->resp[0].sess.q.cur              = 20;
  CHECK(srvrun_resp_reap(&ctx, c, 0, &c->resp[0]) == 1);
  srvrun_acct_resync(c);
  CHECK(c->acct_consumed == 240);
}

/* ===== the turns streams take when the window admits one slice a time =====
 * Test list (RFC 9218 10, 10.1):
 * - a worse class that waits gets one slice in SRVRUN_WT_SHARE, not more
 * - several waiting classes split that one slice, in turn
 * - equal classes send evenly, whatever their slots; an open and a one-shot
 *   stream too
 * - no turn is spent on a waiting stream that cannot send
 * - the share follows the flow order: a flow's later group still waits
 * - with little connection credit left the better class gets all of it
 * - a new stream in a used slot does not inherit the old stream's wait
 * - turns and share stay even while the u32 slice counter wraps */

static u8 wtf_long[600 * SRVRUN_CHUNK];

/* Three streams with a body each larger than the runs below (15, 19, 23 on
 * slots 0..2). */
static srvrun_conn* wtf_turn_fixture(struct lp_fix* f, wired_obuf* ob) {
  srvrun_conn* c = sr_wtsend_fixture(f, ob);
  wired_span   b = wired_span_of(wtf_long, sizeof wtf_long);
  c->s.sdrv.peer_initial_max_streams_uni = 1000;
  c->conn_credit                         = 1u << 24;
  CHECK(wired_server_wt_open_uni_stream(&c->wt, b) == 15);
  CHECK(wired_server_wt_open_uni(&c->wt, b) == 19);
  CHECK(wired_server_wt_open_uni_stream(&c->wt, b) == 23);
  return c;
}

/* n turns, each with a window of one packet: got[i] counts the slices of
 * slot i, each acknowledged before the next turn. */
static void wtf_turns(srvrun_conn* c, int n, int got[3]) {
  for (int i = 0; i < 3; i++) {
    got[i] = 0;
  }
  for (int t = 0; t < n; t++) {
    c->pth[0].cc.cwnd = SR_WIN(1);
    sr_prio_pump();
    for (usz i = 0; i < 3; i++) {
      got[i] += (int)sr_inflight(c, i);
      sr_wtsend_ack_all_inflight(c, &c->wtsend[i].sess, 0);
    }
  }
  CHECK(got[0] + got[1] + got[2] == n);
}

static void test_srvrun_wt_waiting_class_gets_share(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  sr_sched(c, 15, 4, 0x8080, 1, 0, 0);
  sr_sched(c, 19, 4, 0x80ff, 2, 0, 0);
  c->wtsend[2].stream_credit = 0;
  wtf_turns(c, 10 * SRVRUN_WT_SHARE, got);
  CHECK(got[1] >= 9 && got[1] <= 10);
  CHECK(got[2] == 0);
}

static void test_srvrun_wt_waiting_classes_split_share(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  sr_sched(c, 15, 6, 0, 0, 0, 0);
  sr_sched(c, 19, 5, 0, 0, 0, 0);
  sr_sched(c, 23, 4, 0, 0, 0, 0);
  wtf_turns(c, 20 * SRVRUN_WT_SHARE, got);
  CHECK(got[0] >= 9 && got[0] <= 10);
  CHECK(got[1] >= 9 && got[1] <= 10);
}

static void test_srvrun_wt_equal_class_takes_turns(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  wtf_turns(c, 90, got);
  CHECK(got[0] == 30 && got[1] == 30 && got[2] == 30);
}

static void test_srvrun_wt_share_keeps_flow_order(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  sr_sched(c, 15, 5, 0, 7, 2, 0);
  sr_sched(c, 19, 5, 0, 7, 1, 0);
  sr_sched(c, 23, 4, 0, 8, 0, 0);
  wtf_turns(c, 10 * SRVRUN_WT_SHARE, got);
  CHECK(got[0] == 0);
  CHECK(got[1] >= 9 && got[1] <= 10);
}

/* draft-ietf-moq-transport-22 3.1.3.1: scarce connection credit goes to the
 * control streams, the better class here. */
static void test_srvrun_wt_no_share_of_scarce_credit(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  sr_sched(c, 15, 5, 0, 0, 0, 0);
  sr_sched(c, 19, 5, 0, 0, 0, 0);
  wtf_turns(c, SRVRUN_WT_SHARE - 1, got);
  c->conn_credit =
      srvrun_conn_consumed_bytes(c) + (SRVRUN_WT_SHARE - 1) * srvrun_mps(c);
  wtf_turns(c, SRVRUN_WT_SHARE - 1, got);
  CHECK(got[2] == SRVRUN_WT_SHARE - 1);
}

static void test_srvrun_wt_reused_slot_waits_its_turn(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  wtf_turns(c, 30, got);
  c->wtsend[0].in_use = 0;
  CHECK(
      wired_server_wt_open_uni(
          &c->wt, wired_span_of(wtf_long, sizeof wtf_long)) == 27);
  CHECK(c->wtsend[0].in_use && c->wtsend[0].stream_id == 27);
  wtf_turns(c, 1, got);
  CHECK(got[1] == 1);
}

static void test_srvrun_wt_turns_survive_counter_wrap(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = wtf_turn_fixture(&f, &ob);
  int           got[3];
  c->wtx.slices = c->wtx.shared = 0u - 5 * SRVRUN_WT_SHARE;
  for (int i = 0; i < 3; i++) {
    c->wtsend[i].served = c->wtx.slices;
  }
  sr_sched(c, 15, 5, 0, 0, 0, 0);
  wtf_turns(c, 10 * SRVRUN_WT_SHARE, got);
  CHECK(c->wtx.slices == 5 * SRVRUN_WT_SHARE);
  CHECK(got[0] >= 9 && got[0] <= 10);
  CHECK(got[1] - got[2] <= 1 && got[2] - got[1] <= 1);
}

/* The loop asks wtx.resp_idle, wtx.send_free and wtx.rst_none whether it may
 * sleep, so a flag still set over a taken entry would strand its data. */

/* 1 if a walk of every resp[] and wtsend[] entry finds one in use. */
static int idf_scan_send(const srvrun_conn* c) {
  int found = srvrun_wtsend_live_scan(c) != 0;
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    found |= c->resp[i].in_use != 0;
  }
  return found;
}

/* The same over rst[]. */
static int idf_scan_rst(const srvrun_conn* c) {
  int found = 0;
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    found |= c->rst[i].pln != 0;
  }
  return found;
}

/* The flags' answers are the full walks', and no flag stands over an entry in
 * use (which another entry's answer could hide). */
static void idf_agree(const srvrun_conn* c) {
  int resp = 0;
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    resp |= c->resp[i].in_use != 0;
  }
  CHECK(srvrun_has_outbound(c) == idf_scan_send(c));
  CHECK(srvrun_rst_pending(c) == idf_scan_rst(c));
  CHECK(!(c->wtx.resp_idle && resp));
  CHECK((c->wtx.send_free & srvrun_wtsend_live_scan(c)) == 0);
  CHECK(!(c->wtx.rst_none && idf_scan_rst(c)));
}

/* The walks of one step, which set the flags of the tables they find empty. */
static void idf_walk(srvrun_conn* c) {
  srvrun_prio_refresh(c);
  srvrun_wtsend_live(c);
  CHECK(srvrun_rst_retry(&g_wtf_cfg, c, c->l.now_ms) == 1);
}

/* 1 if every flag stands. */
static int idf_all_set(const srvrun_conn* c) {
  return c->wtx.resp_idle && c->wtx.rst_none && srvrun_wtsend_maybe(c) == 0;
}

/* Release every entry by hand and let the walks set every flag. */
static void idf_empty(srvrun_conn* c) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    c->resp[i].in_use = 0;
  }
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    c->wtsend[i].in_use = 0;
  }
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    c->rst[i].pln = 0;
  }
  idf_walk(c);
  CHECK(idf_all_set(c));
  CHECK(srvrun_has_outbound(c) == 0 && srvrun_rst_pending(c) == 0);
}

static srvrun_conn* idf_fixture(struct lp_fix* f, wired_obuf* ob) {
  srvrun_conn* c                                    = sr_wtsend_fixture(f, ob);
  g_wtf_cfg                                         = sr_wt_send_cfg();
  c->s.sdrv.peer_initial_max_streams_uni            = 1u << 20;
  c->s.sdrv.peer_initial_max_stream_data_bidi_local = 1u << 24;
  c->conn_credit                                    = 1u << 24;
  idf_empty(c);
  return c;
}

/* The idle answer comes from the flags, not from a walk of the tables. */
static void test_srvrun_idle_answer_reads_flags(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob    = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c     = idf_fixture(&f, &ob);
  c->resp[3].in_use   = 1; /* by hand: no walk may see them */
  c->wtsend[3].in_use = 1;
  c->rst[3].pln       = 1;
  CHECK(srvrun_has_outbound(c) == 0 && srvrun_rst_pending(c) == 0);
  c->wtx.resp_idle = 0;
  CHECK(srvrun_has_outbound(c) == 1);
  c->wtx.resp_idle = 1;
  c->wtx.send_free = 0;
  CHECK(srvrun_has_outbound(c) == 1);
  c->wtx.rst_none = 0;
  CHECK(srvrun_rst_pending(c) == 1);
}

static void idf_take_resp(srvrun_conn* c) {
  CHECK(srvrun_resp_claim(c, 400) != 0);
}

static void idf_take_uni(srvrun_conn* c) {
  CHECK(wired_server_wt_open_uni(&c->wt, wired_span_of(wtf_body, 8)) > 0);
}

static void idf_take_bidi(srvrun_conn* c) {
  CHECK(
      wired_server_wt_open_bidi_stream(&c->wt, wired_span_of(wtf_body, 8)) > 0);
}

static void idf_take_reply(srvrun_conn* c) {
  CHECK(
      wired_server_wt_stream_reply_open(
          &c->wt, 8, wired_span_of(wtf_body, 8)) == 1);
}

static void idf_take_rst(srvrun_conn* c) {
  static const u8 pl[] = {0x01};
  srvrun_rst_keep(c, pl, sizeof pl);
}

static void (*const g_idf_take[])(srvrun_conn* c) = {
    idf_take_resp, idf_take_uni, idf_take_bidi, idf_take_reply, idf_take_rst};

/* Whatever takes an entry right after the walks of the step set every flag,
 * the loop keeps waking; with the entry released it may sleep again. */
static void test_srvrun_idle_flag_cleared_by_each_taker(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = idf_fixture(&f, &ob);
  for (usz i = 0; i < sizeof g_idf_take / sizeof g_idf_take[0]; i++) {
    g_idf_take[i](c);
    CHECK(srvrun_has_outbound(c) || srvrun_rst_pending(c));
    CHECK(srvrun_slot_waiting(c) == 1);
    idf_agree(c);
    idf_empty(c);
  }
  /* every wtsend[] entry has a bit of its own */
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    CHECK(srvrun_wtsend_claim(c, 0) == &c->wtsend[i]);
    idf_agree(c);
    CHECK(srvrun_wtsend_maybe(c) == ~(u64)0 >> (63 - i));
  }
}

/* Acknowledge all that c sent and reap what that ends. */
static void idf_ack(srvrun_conn* c) {
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    if (c->wtsend[i].in_use) {
      sr_wtsend_ack_all_inflight(c, &c->wtsend[i].sess, c->l.now_ms);
    }
  }
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (c->rst[i].pln) {
      srvrun_rst_ack(c, c->rst[i].pn, c->rst[i].pn);
    }
  }
  srvrun_reap_wtsends(c);
}

/* The stream resets the application latched go out, and answer its responses:
 * every claimed one is stopped. */
static void idf_release(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_wt_app_pending_slot(ctx, 0);
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    if (c->resp[i].in_use) {
      srvrun_resp_stop(ctx, c, &c->resp[i], 0);
    }
  }
}

/* One pseudo-random operation of a connection's life. */
static void idf_op(const srvrun_step_ctx* ctx, srvrun_conn* c, u32 r) {
  wired_span b = wired_span_of(wtf_body, 8);
  switch (r % 10) {
    case 0:
      srvrun_resp_claim(c, 4 * (u64)(r >> 8));
      break;
    case 1:
      wired_server_wt_open_uni(&c->wt, b);
      break;
    case 2:
      wired_server_wt_open_uni_stream(&c->wt, b);
      break;
    case 3:
      wired_server_wt_stream_reply(&c->wt, 4 * (u64)(r >> 8), b);
      break;
    case 4: /* a stream of the table, in use or not */
      wired_server_wt_stream_reset(
          &c->wt, c->wtsend[(r >> 8) % SRVRUN_WT_SEND_SLOTS].stream_id, 1);
      break;
    case 5:
      idf_take_rst(c);
      break;
    case 6:
      srvrun_pump_sess(ctx, 0);
      break;
    case 7:
      idf_walk(c);
      break;
    case 8:
      idf_ack(c);
      break;
    default:
      idf_release(ctx, c);
  }
}

/* Over 3000 operations in a fixed pseudo-random order the flags answer what a
 * full walk does after each one; once the session closes and everything is
 * released the answer is "nothing" again. */
static void test_srvrun_idle_flags_match_scan(void) {
  struct lp_fix   f;
  u8              obuf[1024];
  wired_obuf      ob    = obuf_of(obuf, sizeof obuf);
  srvrun_conn*    c     = idf_fixture(&f, &ob);
  srvrun_state    st    = {g_srvrun_table, g_srvrun_state.conns};
  srvrun_step_ctx ctx   = {&g_wtf_cfg, 0, &st, 10, 0};
  u32             rng   = 0x69646c65;
  int             taken = 0;
  for (int k = 0; k < 3000; k++) {
    int idle   = idf_all_set(c);
    ctx.now_ms = c->l.now_ms = 10 + (u64)k;
    rng                      = rng * 1664525u + 1013904223u;
    idf_op(&ctx, c, rng >> 8);
    idf_agree(c);
    taken += idle && !idf_all_set(c);
    if (k % 50 == 49) { /* often enough back to an idle connection */
      idf_release(&ctx, c);
      idf_ack(c);
      idf_agree(c);
      idf_empty(c);
    }
  }
  CHECK(taken >= 30);
  CHECK(c->closing == 0 && c->up);
  idf_take_uni(c);
  idf_take_resp(c);
  srvrun_close_wt_session_slot(&g_wtf_cfg, c, 0, WTERR_SESSION_GONE);
  idf_agree(c);
  for (int k = 0; k < 4; k++) {
    srvrun_pump_sess(&ctx, 0);
    idf_release(&ctx, c);
    idf_ack(c);
    idf_agree(c);
  }
  idf_walk(c);
  CHECK(srvrun_has_outbound(c) == 0 && srvrun_rst_pending(c) == 0);
  CHECK(idf_all_set(c));
}

/* A slot claimed for a new connection starts with nothing known empty,
 * whatever its last connection left, with its tables released or not. */
static void test_srvrun_idle_flags_clear_on_slot_reuse(void) {
  wired_srvboot_id id;
  u8               seed[32], rnd[32], dcid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  sockaddr         peer = {0};
  srvrun_state     st   = {g_srvrun_table, g_srvrun_state.conns};
  srvrun_cfg       cfg  = sr_wt_send_cfg();
  srvrun_step_ctx  ctx  = {&cfg, &peer, &st, 0, 0};
  srvrun_conn*     c    = &st.conns[0];
  sr_make_id(&id, seed, rnd);
  cfg.id = &id;
  sr_reset_global_table();
  for (int k = 0; k < 3; k++) { /* fresh, released, not released */
    CHECK(srvrun_open_slot(&ctx, wired_span_of(dcid, sizeof dcid), 1) == 0);
    CHECK(!c->wtx.resp_idle && !c->wtx.send_free && !c->wtx.rst_none);
    c->up = 1;
    idf_agree(c);
    CHECK(srvrun_has_outbound(c) == 0 && srvrun_rst_pending(c) == 0);
    idf_empty(c);
    idf_take_resp(c);
    CHECK(srvrun_wtsend_claim(c, 0) != 0);
    idf_take_rst(c);
    idf_agree(c);
    idf_empty(c); /* leave every flag set */
    if (k == 0) {
      srvrun_free_slot(&cfg, &st, 0);
    } else {
      conntable_remove(st.table, WIRED_CONNTABLE_CAP, 0);
    }
  }
  sr_reset_global_table();
}

static wired_wt_session* g_idf_to;

/* A relay's callback: what came in goes out on another session. */
static void idf_relay(void* app_ctx, wired_wt_session* s, wired_span data) {
  (void)app_ctx;
  (void)s;
  (void)data;
  CHECK(wired_server_wt_open_uni(g_idf_to, wired_span_of(wtf_body, 8)) > 0);
}

static void idf_session(srvrun_conn* c) {
  wired_wt_session_init(&c->wt, 4);
  wired_wt_session_establish(&c->wt);
  c->wt_active                           = 1;
  c->s.sdrv.peer_initial_max_streams_uni = 100;
  ackpolicy_on_ack_sent(&c->l.path[0].app_ack_policy);
  idf_empty(c);
}

/* A callback in the step of one connection queues a stream on another whose
 * walks have just found nothing: that one waits, so the loop does not sleep,
 * and its next tick sends the stream. */
static void test_srvrun_idle_callback_queues_on_other_conn(void) {
  static struct lp_fix f;
  static const u8      dg[] = {0x30, 0x01, 'x'}; /* RFC 9221 4, session 4 */
  u8                   obuf[1024];
  wired_obuf           ob    = obuf_of(obuf, sizeof obuf);
  srvrun_conn*         conns = g_srvrun_state.conns;
  srvrun_conn*         to    = &conns[1];
  u64                  pn;
  sr_reset_global_table();
  g_wtf_cfg = sr_wt_send_cfg();
  sr_make_confirmed_conn(to, &f, &ob);
  to->s.sdrv.peer_initial_max_stream_data_uni = 1u << 24;
  sr_sl_fixture_on(conns);
  idf_session(&conns[0]);
  idf_session(to);
  conns[0].l.we_advertised_max_datagram = 65535;
  g_idf_to                              = &to->wt;
  g_sl_cfg.wt_on_datagram               = idf_relay;
  CHECK(srvrun_slot_waiting(to) == 0);
  sr_sl_step(&conns[0], dg, sizeof dg);
  CHECK(srvrun_slot_waiting(to) == 1);
  CHECK(srvrun_may_block_unbounded(&g_sl_cfg, &g_sl_st) == 0);
  idf_agree(to);
  pn = to->l.path[0].tx_pn;
  srvrun_send_tick_slot(&g_sl_ctx, 1);
  CHECK(to->l.path[0].tx_pn > pn);
  sr_reset_global_table();
}

void test_srvrun_wtflow(void) {
  test_srvrun_idle_answer_reads_flags();
  test_srvrun_idle_flag_cleared_by_each_taker();
  test_srvrun_idle_flags_match_scan();
  test_srvrun_idle_flags_clear_on_slot_reuse();
  test_srvrun_idle_callback_queues_on_other_conn();
  test_srvrun_wt_reused_slot_waits_its_turn();
  test_srvrun_wt_turns_survive_counter_wrap();
  test_srvrun_wt_waiting_class_gets_share();
  test_srvrun_wt_waiting_classes_split_share();
  test_srvrun_wt_equal_class_takes_turns();
  test_srvrun_wt_share_keeps_flow_order();
  test_srvrun_wt_no_share_of_scarce_credit();
  test_srvrun_rst_none_tracks_kept();
  test_srvrun_resp_idle_tracks_claims();
  test_srvrun_wtsend_live_matches_in_use();
  test_srvrun_dgring_best_matches_full_walk();
  test_srvrun_ack_rides_max_stream_data();
  test_srvrun_slice_leaves_room_for_pending_ack();
  test_srvrun_ack_walk_reaches_live_sessions();
  test_srvrun_wt_replies_leave_relay_slots();
  test_srvrun_wt_fair_pass_equal_per_session();
  test_srvrun_wt_open_capped_per_session();
  test_srvrun_wt_shutdown_waits_for_connect_close();
  test_srvrun_wt_shutdown_wait_ends_on_reset_or_closing();
  g_wtf_cfg = sr_wt_send_cfg();
  test_srvrun_wt_reset_stream_at_covers_header();
  test_srvrun_wt_reset_stream_at_matches_peer_bytes();
  test_srvrun_wt_reset_stream_at_fallbacks();
  test_srvrun_wt_reset_before_header_defers();
  test_srvrun_wt_reset_after_short_fin();
  test_srvrun_wt_deferred_reset_copies_view_header();
  test_srvrun_wt_reset_waits_for_header_credit();
  test_srvrun_wt_session_close_keeps_deferred_reset();
  test_srvrun_wt_session_close_stops_deferred_bidi();
  test_srvrun_wt_session_close_stops_deferred_bidi_no_rx();
  test_srvrun_wt_deferred_reset_partial_header();
  test_srvrun_wt_deferred_reset_ignores_full_latch();
  test_srvrun_wt_deferred_resets_fill_send_slots();
  test_srvrun_conn_credit_keeps_released_wtsend();
  test_srvrun_conn_credit_keeps_reset_resp();
  test_srvrun_conn_credit_capsule_slot_counts_own_bytes();
  test_srvrun_connect_reset_final_size_is_sent_bytes();
  test_srvrun_wt_stop_before_header_defers();
  test_srvrun_wt_data_limited_send_emits_data_blocked_once();
  test_srvrun_wt_exporter_matches_tls_exporter();
  test_srvrun_wt_exporter_sha384_suite();
  test_srvrun_wt_exporter_refusals();
}
