#include "app/http3/core/h3conn/response.h"
#include "app/http3/request/h3reqdrive/request_drive.h"
#include "app/http3/server/srvboot/srvboot.h"
#include "app/http3/server/srvloop/srvloop.h"
#include "app/http3/server/srvwire/wire.h"
#include "ch_cookie.h"
#include "common/bytes/util/bytes.h"
#include "realchain_golden.h"
#include "test.h"
#include "tls/handshake/core/tls/clienthello.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/client/client.h"
#include "tls/handshake/roles/client/clientwire.h"
#include "tls/handshake/roles/server/server.h"
#include "tls/keys/schedule_drive/keyschedule.h"
#include "transport/conn/loop/crecv/collect.h"
#include "transport/conn/loop/crecv/message.h"
#include "transport/io/udp/udploop/rxloop.h"
#include "transport/packet/build/hspkt/hspkt_open.h"
#include "transport/packet/build/hspkt/onertt.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/header/lhdr/lhdr_parse.h"
#include "transport/version/version/version.h"

/* RFC 9001 4 / 5 / 5.1, RFC 9000 17.2, RFC 9114 4.1: real-AEAD-wire loopback.
 * A genuine server orchestrator (wired_server) is driven to FLIGHT_SENT, then a
 * client peer (sharing the server's key schedule, so seal-then-open across the
 * wire is identity per RFC 9001 5) seals its real Finished and GET into
 * AEAD-protected QUIC packets, ships them across a real 127.0.0.1 UDP socket,
 * and the server runs wired_srvloop_step on the bytes that came off the wire:
 *
 *   1. Initial datagram delivery: the client's real protected Initial reaches a
 *      bound server socket (RFC 9000 14.1 padding to 1200).
 *   2. real-wire confirmation: a srvwire-sealed client Finished crosses the
 *      socket and wired_srvloop_step opens it, confirms the server, and seals a
 *      1-RTT HANDSHAKE_DONE that the peer opens with SERVER_AP.
 *   3. real-wire GET -> 200: a 1-RTT GET crosses the socket and the step seals
 * a 200 the peer opens with SERVER_AP.
 *
 * Sockets may be forbidden in a sandbox; a failed open/bind is a benign skip,
 * matching udptransport_test. The buffer-path equivalent (no socket) is covered
 * by srvloop_test's full round trip. */

static const u8 g_scid[6] = {'C', 'L', 'I', 'S', 'C', 'I'};

struct lb_fix {
  wired_server  s;
  wired_srvloop l;
  u8            ch[512];
  usz           ch_len;
  u8            sh[256];
  usz           sh_len;
  u8            flight[2048];
  usz           flight_len;
  u8            srv_random[32];
  u8            cli_priv[32];
  u8            sh_pub[32];
  u8            cli_fin[64];
  usz           cli_fin_len;
};

static void lb_make_client_hello(struct lb_fix* f) {
  u8 cli_pub[32];
  for (usz i = 0; i < 32; i++) {
    f->cli_priv[i]   = (u8)(i + 1);
    f->srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, f->cli_priv);
  f->ch_len = tls_client_hello(
      &(clienthello_in){
          f->srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
      &(wired_obuf){f->ch, sizeof(f->ch), 0});
}

/* Bring the server to FLIGHT_SENT (Handshake keys derived) and init the loop.
 */
static void lb_drive_to_flight(struct lb_fix* f) {
  u8 srv_priv[32], srv_pub[32], cert_seed[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);

  wired_server_init_in sin   = {srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
  wired_obuf           sh_ob = obuf_of(f->sh, sizeof(f->sh));
  wired_obuf           fl_ob = obuf_of(f->flight, sizeof(f->flight));
  sdrv_flight_out      fo    = {&sh_ob, &fl_ob};
  wired_server_init(&f->s, &sin);
  CHECK(
      wired_server_set_cids(
          &f->s, wired_span_of(g_scid, 6), wired_span_of(g_scid, 6)) == 1);
  CHECK(wired_srvloop_init(&f->l, g_scid, 6) == 1);
  f->l.spare_cid_len   = 0; /* srvrun wipes the slot before init */
  f->l.spare_cid_in_tp = 0;
  CHECK(wired_server_recv_initial(&f->s, f->ch, f->ch_len) == 1);
  CHECK(wired_server_build_flight(&f->s, f->srv_random, &fo) == 1);
  f->sh_len     = sh_ob.len;
  f->flight_len = fl_ob.len;
  CHECK(f->s.phase == WIRED_SERVER_HS_FLIGHT_SENT);
}

/* RFC 9846 4.5.3: compute the genuine client Finished from the transcript. */
static void lb_make_client_finished(struct lb_fix* f) {
  serverhello_out sh;
  u8              hs[32], c_traffic[32], th[32];
  transcript      tr;
  usz             off;
  CHECK(
      tls_parse_server_hello(wired_span_of(f->sh, f->sh_len), f->sh_pub, &sh));
  {
    u8 shared[32];
    wired_x25519(shared, f->cli_priv, f->sh_pub);
    tls_handshake_secret(shared, hs);
  }
  transcript_init(&tr);
  transcript_add(&tr, f->ch, f->ch_len);
  transcript_add(&tr, f->sh, f->sh_len);
  transcript_hash(&tr, th);
  hkdf_label chl = {"c hs traffic", 12, {th, 32}};
  hkdf_expand_label(hs, &chl, wired_mspan_of(c_traffic, 32));
  transcript_add(&tr, f->flight, f->flight_len);
  transcript_hash(&tr, th);
  off = hs_begin(f->cli_fin, sizeof(f->cli_fin), HS_FINISHED);
  tls_finished_verify_data(c_traffic, th, f->cli_fin + off);
  f->cli_fin_len = off + TLS_VERIFY_DATA;
  hs_finish(f->cli_fin, f->cli_fin_len);
}

/* Client peer: seal a Handshake CRYPTO flight toward the server with the
 * peer-direction CLIENT_HS key (the server opens with it). */
static usz lb_seal_handshake(
    struct lb_fix* f, const u8* msg, usz mlen, u8* pkt, usz cap) {
  const initial_keys* k;
  aes128              hp;
  wired_obuf          ob = {pkt, cap, 0};
  CHECK(keysched_get(&f->s.sched, KS_CLIENT_HS, &k) == 1);
  aes128_init(&hp, k->hp);
  /* ack_pn 0: also acknowledge the server's Handshake PN 0, exercising the
   * server open path against a flight that carries a trailing ACK frame. */
  srvwire_seal_in in = {
      wired_span_of((const u8*)0, 0),
      wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
      wired_span_of(g_scid, 6),
      0,
      0,
      wired_span_of(msg, mlen),
      0,
      0,
      0,
      0,
      0};
  protect_keys pk = {k, &hp, 0};
  CHECK(srvwire_seal_handshake(&pk, &in, &ob));
  return ob.len;
}

/* Client peer: seal a 1-RTT STREAM payload toward the server with CLIENT_AP. */
static usz lb_seal_onertt(
    struct lb_fix* f, const u8* pl, usz pln, u8* pkt, usz cap) {
  const initial_keys* k;
  aes128              hp;
  usz                 total = 0;
  CHECK(keysched_get(&f->s.sched, KS_CLIENT_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  protect_keys      pk = {k, &hp, 0};
  hspkt_onertt_desc d  = {
      wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
      0,
      wired_span_of(pl, pln),
      0,
      0,
      0,
      0};
  wired_obuf o = obuf_of(pkt, cap);
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  total = o.len;
  return total;
}

/* Client peer: open a server 1-RTT packet with the peer SERVER_AP key. */
static int lb_open_onertt(
    struct lb_fix* f, u8* pkt, usz len, const u8** pl, usz* pll) {
  const initial_keys* k;
  aes128              hp;
  CHECK(keysched_get(&f->s.sched, KS_SERVER_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  protect_keys           pk = {k, &hp, 0};
  hspkt_onertt_open_desc d  = {wired_mspan_of(pkt, len), 6, 0, 0};
  wired_span             v;
  if (!hspkt_onertt_open(&pk, &d, &v)) {
    return 0;
  }
  *pl  = v.p;
  *pll = v.n;
  return 1;
}

/* A bound server socket and a client socket, both on 127.0.0.1. Returns 1 with
 * the fds, or 0 (benign skip) if the sandbox forbids sockets. */
static int lb_open_sockets(i64* sfd, i64* cfd, sockaddr* srv) {
  *sfd = wired_udp_socket();
  if (*sfd < 0) {
    return 0;
  }
  wired_udp_addr(srv, 4435, (const u8[4]){127, 0, 0, 1});
  if (wired_udp_bind(*sfd, srv) < 0) {
    wired_udp_close(*sfd);
    return 0;
  }
  *cfd = wired_udp_socket();
  if (*cfd < 0) {
    wired_udp_close(*sfd);
    return 0;
  }
  return 1;
}

/* Ship `pkt` from client to server and run one srvloop_step on what arrives.
 * Returns the step result; *out_len holds the sealed reply length. */
static int lb_wire_step(
    struct lb_fix*  f,
    i64             cfd,
    i64             sfd,
    const sockaddr* srv,
    const u8*       pkt,
    usz             n,
    wired_obuf*     out) {
  sockaddr from;
  u8       rx[1500];
  i64      r;
  CHECK(wired_udp_send(cfd, srv, wired_span_of(pkt, n)) == (i64)n);
  r = wired_udp_recvfrom(sfd, wired_mspan_of(rx, sizeof rx), &from);
  CHECK(r == (i64)n);
  return wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(rx, (usz)r), out);
}

/* (1) Loopback: the client's real protected Initial reaches a bound server
 * socket, padded to 1200 (RFC 9000 14.1). */
static void test_loopback_initial_datagram(void) {
  client   c;
  sockaddr srv, from;
  u8       priv[32], pub[32], pkt[1500], dg[1500];
  usz      total = 0;
  i64      sfd, n;

  sfd = wired_udp_socket();
  if (sfd < 0) {
    return; /* sandbox: no sockets */
  }
  wired_udp_addr(&srv, 4434, (const u8[4]){127, 0, 0, 1});
  if (wired_udp_bind(sfd, &srv) < 0) {
    wired_udp_close(sfd);
    return;
  }

  for (usz i = 0; i < 32; i++) {
    priv[i] = (u8)(7 + i);
  }
  wired_x25519_base(pub, priv);
  tlsdriver_init(&c.tls, priv, pub, 0);
  {
    clientwire_hdr_in hdr = {
        wired_span_of(g_scid, 6), wired_span_of(g_scid, 6), 0};
    wired_obuf ob = obuf_of(pkt, sizeof pkt);
    CHECK(client_build_initial_wire(&c, &hdr, &ob) == 1);
    total = ob.len;
  }
  CHECK(total == 1200); /* RFC 9000 14.1 padding */

  {
    i64 cfd = wired_udp_socket();
    if (cfd < 0) {
      wired_udp_close(sfd);
      return;
    }
    CHECK(wired_udp_send(cfd, &srv, wired_span_of(pkt, total)) == (i64)total);
    n = wired_udp_recvfrom(sfd, wired_mspan_of(dg, sizeof dg), &from);
    CHECK(n == 1200);
    CHECK((dg[0] & 0x80) != 0); /* long header (RFC 9000 17.2) */
    wired_udp_close(cfd);
  }
  wired_udp_close(sfd);
}

/* (2)+(3) Real-AEAD-wire: a srvwire-sealed Finished and a 1-RTT GET cross a
 * real UDP socket; wired_srvloop_step opens them off the wire, confirms, and
 * seals a HANDSHAKE_DONE and a 200 the peer opens with SERVER_AP. */
static void test_loopback_wire_confirm_and_get(void) {
  struct lb_fix f;
  sockaddr      srv;
  i64           sfd, cfd;
  u8            cpkt[1300], out[1300], get[512];
  usz           clen, glen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll;

  if (!lb_open_sockets(&sfd, &cfd, &srv)) {
    return; /* sandbox: benign skip */
  }

  lb_make_client_hello(&f);
  lb_drive_to_flight(&f);
  lb_make_client_finished(&f);

  /* Finished over the wire -> confirmed + a coalesced reply: a Handshake ACK
   * (RFC 9000 13.2.1) ahead of a 1-RTT packet carrying SETTINGS +
   * HANDSHAKE_DONE (RFC 9114 6.2.1 / RFC 9000 19.20). */
  clen = lb_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(lb_wire_step(&f, cfd, sfd, &srv, cpkt, clen, &ob) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  {
    const u8*    pkts[4];
    usz          offs[4], lens[4];
    pktlist      plist = {pkts, offs, lens, 4};
    stream_frame sf;
    usz          np = udploop_split(wired_span_of(out, ob.len), &plist);
    CHECK(np == 2);
    CHECK((out[offs[0]] & 0x80) != 0); /* long-header Handshake ACK */
    CHECK(lb_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
    CHECK(frame_get_stream(pl, pll, &sf) > 0 && sf.stream_id == 3);
    CHECK(pl[pll - 1] == 0x1e); /* trailing HANDSHAKE_DONE */
  }

  /* GET over the wire -> 200 sealed back, opened by the peer. */
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  clen = lb_seal_onertt(&f, get, glen, cpkt, sizeof cpkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(lb_wire_step(&f, cfd, sfd, &srv, cpkt, clen, &ob) == 1);
  CHECK(ob.len > 0);
  CHECK(lb_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
  {
    h3conn_resp resp_out = {0};
    CHECK(h3conn_recv_response(wired_span_of(pl, pll), &resp_out));
    CHECK(resp_out.status == 200); /* RFC 9114 4.1 */
  }
  wired_udp_close(cfd);
  wired_udp_close(sfd);
}

/* Fill a wired_srvboot_id with the same fixed identity lb_drive_to_flight uses,
 * into caller-owned key buffers. */
static void sb_make_id(wired_srvboot_id* id, u8 seed[32], u8 rnd[32]) {
  for (usz i = 0; i < 32; i++) {
    seed[i] = (u8)(0x80 + i);
    rnd[i]  = (u8)(0xa0 + i);
  }
  *id           = (wired_srvboot_id){0};
  id->cert_seed = seed;
  id->scid      = g_scid;
  id->scid_len  = 6;
  id->random    = rnd;
}

/* wired_srvboot_accept cold-starts a server from a real client Initial
 * datagram (built in-buffer, no socket) and seals two reply datagrams, each
 * fitting the same 1500-byte buffers production (srvrun) sends from. */
static void test_srvboot_accept(void) {
  client           c;
  wired_server     s;
  wired_srvloop    l;
  wired_srvboot_id id;
  u8               seed[32], rnd[32], cpriv[32], cpub[32];
  u8               dg[1500], ini[1500], hs[1500];
  usz              total = 0;
  wired_obuf       iob   = {ini, sizeof ini, 0};
  wired_obuf       hob   = {hs, sizeof hs, 0};

  for (usz i = 0; i < 32; i++) {
    cpriv[i] = (u8)(7 + i);
  }
  wired_x25519_base(cpub, cpriv);
  tlsdriver_init(&c.tls, cpriv, cpub, 0);
  {
    clientwire_hdr_in hdr = {
        wired_span_of(g_scid, 6), wired_span_of(g_scid, 6), 0};
    wired_obuf ob = obuf_of(dg, sizeof dg);
    CHECK(client_build_initial_wire(&c, &hdr, &ob) == 1);
    total = ob.len;
  }

  wired_srvboot_conn conn = {&s, &l};
  wired_srvboot_in   in;
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  sb_make_id(&id, seed, rnd);
  in = (wired_srvboot_in){&id, wired_mspan_of(dg, total)};
  CHECK(wired_srvboot_accept(&conn, &in, &out) == 1);
  CHECK(s.phase == WIRED_SERVER_HS_FLIGHT_SENT);
  /* RFC 9000 14.1: the ack-eliciting server Initial datagram is padded to at
   * least 1200 bytes; both datagrams fit a 1500-byte MTU. A small self-signed
   * flight still fits one Handshake datagram (no split). */
  CHECK(iob.len >= 1200);
  CHECK(iob.len <= 1500);
  CHECK(hob.len > 0);
  CHECK(hob.len <= 1500);
  CHECK(out.dgram_count == 1);
  CHECK(out.dgram_len[0] == hob.len);
  CHECK(l.hs_tx_pn == 1); /* next Handshake send continues after the flight */
  CHECK((ini[0] & 0x80) != 0);   /* long-header ServerHello Initial */
  CHECK((ini[0] & 0x30) == 0);   /* Initial type bits (RFC 9000 17.2) */
  CHECK((hs[0] & 0x80) != 0);    /* long-header Handshake packet */
  CHECK((hs[0] & 0x30) == 0x20); /* Handshake type bits (RFC 9000 17.2) */

  /* wired_srvboot_is_initial classifies the datagram; a short one is rejected.
   */
  CHECK(wired_srvboot_is_initial(dg, total) == 1);
}

/* wired_srvboot_accept of a client Initial after a Retry whose token
 * recovered odcid (odcid_len bytes); 1 on success. */
static int sb_accept_retried(
    wired_server* s, wired_srvloop* l, const u8* odcid, u8 odcid_len) {
  client            c;
  wired_srvboot_id  id;
  u8                seed[32], rnd[32], cpriv[32], cpub[32];
  u8                dg[1500], ini[1500], hs[1500];
  wired_obuf        iob = {ini, sizeof ini, 0}, hob = {hs, sizeof hs, 0};
  wired_obuf        ob  = obuf_of(dg, sizeof dg);
  clientwire_hdr_in hdr = {
      wired_span_of(g_scid, 6), wired_span_of(g_scid, 6), 0};
  wired_srvboot_conn conn = {s, l};
  wired_srvboot_out  out  = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_in   in;
  for (usz i = 0; i < 32; i++) {
    cpriv[i] = (u8)(7 + i);
  }
  wired_x25519_base(cpub, cpriv);
  tlsdriver_init(&c.tls, cpriv, cpub, 0);
  CHECK(client_build_initial_wire(&c, &hdr, &ob) == 1);
  sb_make_id(&id, seed, rnd);
  id.retry_odcid     = odcid;
  id.retry_odcid_len = odcid_len;
  in                 = (wired_srvboot_in){&id, wired_mspan_of(dg, ob.len)};
  return wired_srvboot_accept(&conn, &in, &out);
}

/* RFC 9000 7.3: after a Retry the token's true ODCID is advertised as
 * original_destination_connection_id and this Initial's DCID (the Retry's
 * SCID) as retry_source_connection_id; an ODCID over 20 bytes is refused. */
static void test_srvboot_accept_after_retry_binds_odcid(void) {
  static wired_server  s;
  static wired_srvloop l;
  u8                   odcid[WIRED_MAX_CID_LEN + 1] = {9, 8, 7, 6, 5, 4, 3, 2};
  CHECK(sb_accept_retried(&s, &l, odcid, 8) == 1);
  CHECK(s.sdrv.tp_odcid_len == 8 && ct_diffn(s.sdrv.tp_odcid, odcid, 8) == 0);
  CHECK(s.sdrv.rscid_len == 6 && ct_diffn(s.sdrv.rscid, g_scid, 6) == 0);
  CHECK(s.sdrv.odcid_len == 6 && ct_diffn(s.sdrv.odcid, g_scid, 6) == 0);
  CHECK(sb_accept_retried(&s, &l, odcid, sizeof odcid) == 0);
}

/* Run wired_srvboot_accept on a client Initial built with the given DCID and
 * SCID, filling out's reply datagrams. */
static void sb_accept_cids(
    wired_span         dcid,
    wired_span         scid,
    wired_srvboot_out* out,
    wired_server*      s,
    wired_srvloop*     l) {
  client           c;
  wired_srvboot_id id;
  u8               seed[32], rnd[32], cpriv[32], cpub[32];
  u8               dg[1500];
  usz              total = 0;
  for (usz i = 0; i < 32; i++) {
    cpriv[i] = (u8)(7 + i);
  }
  wired_x25519_base(cpub, cpriv);
  tlsdriver_init(&c.tls, cpriv, cpub, 0);
  {
    clientwire_hdr_in hdr = {dcid, scid, 0};
    wired_obuf        ob  = obuf_of(dg, sizeof dg);
    CHECK(client_build_initial_wire(&c, &hdr, &ob) == 1);
    total = ob.len;
  }
  wired_srvboot_conn conn = {s, l};
  wired_srvboot_in   in;
  sb_make_id(&id, seed, rnd);
  in = (wired_srvboot_in){&id, wired_mspan_of(dg, total)};
  CHECK(wired_srvboot_accept(&conn, &in, out) == 1);
}

/* The reply datagram's header DCID equals want (RFC 9000 7.2). */
static void sb_check_hdr_dcid(wired_span dg, wired_span want) {
  wired_header h;
  CHECK(wired_header_parse(dg.p, dg.n, &h) != 0);
  CHECK(h.dcid_len == want.n);
  for (usz i = 0; i < want.n; i++) {
    CHECK(h.dcid[i] == want.p[i]);
  }
}

/* RFC 9000 7.2 / 17.2: the server addresses every reply to the client's SCID.
 * The client's original DCID only seeds the Initial keys (RFC 9001 5.2), and
 * the server's own SCID goes in the reply's SCID field -- neither belongs in
 * the reply's DCID. A client whose DCID and SCID are distinct values catches
 * either mix-up; a same-value client (as the accept test above uses) cannot.
 * A real browser silently discards a reply addressed to a CID it does not
 * own, so this mix-up presents as a handshake that goes completely
 * unanswered. */
static void test_srvboot_reply_dcid_is_client_scid(void) {
  static const u8   cli_dcid[8] = {0x38, 0x6f, 0xd3, 0x6a,
                                   0x70, 0x8d, 0x3c, 0xab};
  static const u8   cli_scid[5] = {0xc1, 0x15, 0xc1, 0xd5, 0x01};
  wired_server      s;
  wired_srvloop     l;
  u8                ini[1500], hs[1500];
  wired_obuf        iob = {ini, sizeof ini, 0};
  wired_obuf        hob = {hs, sizeof hs, 0};
  wired_srvboot_out out = {&iob, &hob, {0}, 0, 0};
  sb_accept_cids(
      wired_span_of(cli_dcid, 8), wired_span_of(cli_scid, 5), &out, &s, &l);
  sb_check_hdr_dcid(wired_span_of(ini, iob.len), wired_span_of(cli_scid, 5));
  sb_check_hdr_dcid(wired_span_of(hs, hob.len), wired_span_of(cli_scid, 5));
}

/* Chrome sends a zero-length SCID (it routes replies by address); the reply
 * DCID must then be zero-length as well (RFC 9000 7.2). */
static void test_srvboot_reply_dcid_empty_client_scid(void) {
  static const u8   cli_dcid[8] = {0x11, 0x22, 0x33, 0x44,
                                   0x55, 0x66, 0x77, 0x88};
  wired_server      s;
  wired_srvloop     l;
  u8                ini[1500], hs[1500];
  wired_obuf        iob = {ini, sizeof ini, 0};
  wired_obuf        hob = {hs, sizeof hs, 0};
  wired_srvboot_out out = {&iob, &hob, {0}, 0, 0};
  sb_accept_cids(
      wired_span_of(cli_dcid, 8), wired_span_of((const u8*)0, 0), &out, &s, &l);
  sb_check_hdr_dcid(
      wired_span_of(ini, iob.len), wired_span_of((const u8*)0, 0));
  sb_check_hdr_dcid(wired_span_of(hs, hob.len), wired_span_of((const u8*)0, 0));
}

/* A datagram that is not a valid Initial is refused (no flight produced). */
static void test_srvboot_rejects_non_initial(void) {
  wired_server     s;
  wired_srvloop    l;
  wired_srvboot_id id;
  u8               seed[32], rnd[32];
  u8 garbage[8] = {0x40, 1, 2, 3, 4, 5, 6, 7}; /* short header, not Initial */
  u8 ini[1500], hs[1500];
  wired_obuf         iob  = {ini, sizeof ini, 0};
  wired_obuf         hob  = {hs, sizeof hs, 0};
  wired_srvboot_out  out  = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_conn conn = {&s, &l};
  wired_srvboot_in   in;
  sb_make_id(&id, seed, rnd);
  in = (wired_srvboot_in){&id, wired_mspan_of(garbage, sizeof garbage)};
  CHECK(wired_srvboot_is_initial(garbage, sizeof garbage) == 0);
  CHECK(wired_srvboot_accept(&conn, &in, &out) == 0);
}

/* The server Initial acknowledges the packet number the client Initial
 * actually carried (a retransmitted Initial arrives with pn > 0), not a
 * hardcoded 0 (RFC 9000 13.2.1). */
static void test_srvboot_acks_actual_initial_pn(void) {
  client             c;
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32], cpriv[32], cpub[32];
  u8                 dg[1500], ini[1500], hs[1500];
  wired_obuf         iob  = {ini, sizeof ini, 0};
  wired_obuf         hob  = {hs, sizeof hs, 0};
  wired_srvboot_out  out  = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_conn conn = {&s, &l};
  wired_srvboot_in   in;
  usz                total = 0;
  for (usz i = 0; i < 32; i++) {
    cpriv[i] = (u8)(7 + i);
  }
  wired_x25519_base(cpub, cpriv);
  tlsdriver_init(&c.tls, cpriv, cpub, 0);
  {
    clientwire_hdr_in hdr = {
        wired_span_of(g_scid, 6), wired_span_of(g_scid, 6), 2};
    wired_obuf ob = obuf_of(dg, sizeof dg);
    CHECK(client_build_initial_wire(&c, &hdr, &ob) == 1);
    total = ob.len;
  }
  sb_make_id(&id, seed, rnd);
  in = (wired_srvboot_in){&id, wired_mspan_of(dg, total)};
  CHECK(wired_srvboot_accept(&conn, &in, &out) == 1);
  CHECK(out.client_pn == 2);
}

/* v is one of p's listed supported versions. */
static int vneg_lists(const vneg_packet* p, u32 v) {
  for (usz i = 0; i < p->count; i++) {
    if (be_get_be32(p->versions + 4 * i) == v) {
      return 1;
    }
  }
  return 0;
}

/* An unknown-version long-header datagram of answerable size draws a Version
 * Negotiation packet with the connection ids swapped and this server's
 * supported versions -- v1 and v2 (RFC 9368 5) -- offered (RFC 9000 5.2.2 /
 * RFC 8999 6). */
static void test_srvboot_vneg_responds_to_alien_version(void) {
  u8          dg[1200] = {0};
  u8          vn[64];
  usz         n;
  vneg_packet p;
  dg[0] = 0xd3; /* long header, some alien version's type bits */
  dg[1] = 0x0a;
  dg[2] = 0x0a;
  dg[3] = 0x0a;
  dg[4] = 0x0a; /* GREASE-shaped version, never supported (RFC 8999 6) */
  dg[5] = 8;    /* DCID */
  for (usz i = 0; i < 8; i++) {
    dg[6 + i] = (u8)(0x11 * (i + 1));
  }
  dg[14] = 5; /* SCID */
  for (usz i = 0; i < 5; i++) {
    dg[15 + i] = (u8)(0xa0 + i);
  }
  n = wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn);
  CHECK(n > 0);
  CHECK(vneg_parse(vn, n, &p) == n);
  CHECK(p.dcid_len == 5); /* response DCID = received SCID */
  CHECK(p.dcid[0] == 0xa0 && p.dcid[4] == 0xa4);
  CHECK(p.scid_len == 8); /* response SCID = received DCID */
  CHECK(p.scid[0] == 0x11 && p.scid[7] == 0x88);
  CHECK(p.count == 2);
  CHECK(vneg_lists(&p, 1));
  CHECK(vneg_lists(&p, VERSION_2));
}

/* A QUIC v2 Initial (RFC 9369) is a version this server now speaks
 * directly -- it must NOT draw a Version Negotiation packet (RFC 9368 2: no
 * VN round trip for an already-supported compatible version). */
static void test_srvboot_vneg_not_owed_for_v2(void) {
  u8 dg[1200] = {0};
  dg[0]       = 0xd3; /* long header, v2 Initial type bits 01 */
  dg[1]       = 0x6b;
  dg[2]       = 0x33;
  dg[3]       = 0x43;
  dg[4]       = 0xcf; /* QUIC v2 version number */
  dg[5]       = 8;
  for (usz i = 0; i < 8; i++) {
    dg[6 + i] = (u8)(0x11 * (i + 1));
  }
  dg[14] = 5;
  for (usz i = 0; i < 5; i++) {
    dg[15 + i] = (u8)(0xa0 + i);
  }
  u8 vn[64];
  CHECK(
      wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn) == 0);
}

/* No Version Negotiation for: an under-1200 datagram (amplification guard),
 * version 0 (never answer VN with VN, RFC 9000 6.1), version 1 (supported),
 * a short header, or a header whose connection ID runs past the datagram. */
static void test_srvboot_vneg_guards(void) {
  u8 dg[1200] = {0};
  u8 vn[64];
  dg[0]  = 0xd3;
  dg[4]  = 0xcf; /* alien version 0x000000cf */
  dg[5]  = 4;
  dg[10] = 4;
  CHECK(wired_srvboot_vneg(wired_span_of(dg, 1199), 0, vn, sizeof vn) == 0);
  CHECK(wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn) > 0);
  dg[4] = 0; /* version 0: a VN packet itself */
  CHECK(
      wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn) == 0);
  dg[4] = 1; /* version 1: supported, normal path */
  CHECK(
      wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn) == 0);
  dg[4] = 0xcf;
  dg[0] = 0x53; /* short header */
  CHECK(
      wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn) == 0);
  dg[0] = 0xd3;
  dg[5] = 255; /* a 255-byte DCID that runs past a 200-byte datagram */
  CHECK(wired_srvboot_vneg(wired_span_of(dg, 200), 0, vn, sizeof vn) == 0);
}

/* RFC 8999 5.1 / RFC 9000 17.2: an unsupported version's long header may
 * carry connection IDs of up to 255 bytes; the server still answers with
 * Version Negotiation, echoing both IDs swapped and whole (the 20-byte cap
 * is QUIC v1's, not the invariants'). */
static void test_srvboot_vneg_echoes_255_byte_cids(void) {
  u8  dg[1200] = {0};
  u8  vn[WIRED_SRVBOOT_VN_MAX];
  usz n;
  dg[0] = 0xd3;
  dg[4] = 0xcf; /* alien version 0x000000cf */
  dg[5] = 255;  /* DCID: 255 bytes of 0x11.. */
  for (usz i = 0; i < 255; i++) {
    dg[6 + i] = (u8)(0x11 + i);
  }
  dg[261] = 200; /* SCID: 200 bytes of 0xa0.. */
  for (usz i = 0; i < 200; i++) {
    dg[262 + i] = (u8)(0xa0 + i);
  }
  n = wired_srvboot_vneg(wired_span_of(dg, sizeof dg), 0, vn, sizeof vn);
  CHECK(n == 5 + 1 + 200 + 1 + 255 + 2 * 4);
  CHECK(be_get_be32(vn + 1) == 0);
  CHECK((vn[0] & 0xc0) == 0xc0); /* RFC 9000 17.2.1: 0x40 set too */
  CHECK(vn[5] == 200);           /* response DCID = received SCID */
  CHECK(vn[6] == 0xa0 && vn[6 + 199] == (u8)(0xa0 + 199));
  CHECK(vn[206] == 255); /* response SCID = received DCID */
  CHECK(vn[207] == 0x11 && vn[207 + 254] == (u8)(0x11 + 254));
  CHECK(be_get_be32(vn + 462) == VERSION_2);
  CHECK(be_get_be32(vn + 466) == VERSION_1);
}

/* Build the fixed test client's raw ClientHello bytes (no CRYPTO framing). */
static usz sb_build_raw_ch(client* c, u8* ch, usz cap) {
  usz n;
  u8  cpriv[32], cpub[32];
  for (usz i = 0; i < 32; i++) {
    cpriv[i] = (u8)(7 + i);
  }
  wired_x25519_base(cpub, cpriv);
  tlsdriver_init(&c->tls, cpriv, cpub, 0);
  CHECK(tlsdriver_set_iscid(&c->tls, wired_span_of(g_scid, 6)) == 1);
  n = tlsdriver_raw_client_hello(&c->tls, ch, cap);
  CHECK(n > 100); /* both split chunks below must be non-empty */
  return n;
}

/* Seal one ClientHello chunk as its own protected Initial datagram at the
 * given CRYPTO offset and packet number — the shape each piece of an
 * oversized (split) ClientHello arrives in. */
static usz sb_seal_ch_chunk(
    u8* dg, usz cap, wired_span chunk, u64 off, u64 pn) {
  initpkt_desc d = {
      wired_span_of(g_scid, 6), wired_span_of(g_scid, 6), chunk, pn, off};
  wired_obuf o = obuf_of(dg, cap);
  CHECK(initpkt_build(&d, &o) == 1);
  return o.len;
}

/* Rewrite the ClientHello's x25519 key_share entry header (001d 0020) to an
 * unimplemented hybrid id (11ec 0020), leaving supported_groups' own x25519
 * offer intact -- exactly the shape RFC 9846 4.2.4 answers with a
 * HelloRetryRequest. Returns 1 on a rewrite, 0 if no entry matched. */
static usz sb_break_keyshare_group(u8* ch, usz n) {
  for (usz i = 0; i + 4 <= n; i++) {
    if (ch[i] == 0 && ch[i + 1] == 0x1d && ch[i + 2] == 0 &&
        ch[i + 3] == 0x20) {
      ch[i]     = 0x11;
      ch[i + 1] = 0xec;
      return 1;
    }
  }
  return 0;
}

/* Accept from the accumulator with the fixed identity; returns the result.
 * s/l are zeroed to match production's contract (srvrun_open_slot memsets a
 * slot before boot) -- a refused/unservable ClientHello still builds a
 * closing flight, which reads server state no accept flow wrote. */
static int sb_accept_acc(wired_srvboot_acc* a, wired_srvboot_out* out) {
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  return wired_srvboot_accept_acc(&conn, &id, a, out);
}

/* A ClientHello split across two Initial datagrams is incomplete after the
 * first (no flight may be sent yet) and accepted after the second, ACKing
 * the highest packet number received (RFC 9000 19.6 / 13.2.1). */
static void test_bootacc_split_two_datagrams(void) {
  client            c;
  u8                ch[2048], dg1[1400], dg2[1400], ini[1500], hs[1500];
  wired_obuf        iob = {ini, sizeof ini, 0};
  wired_obuf        hob = {hs, sizeof hs, 0};
  wired_srvboot_out out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc a   = {0};
  usz               n   = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  usz n2 =
      sb_seal_ch_chunk(dg2, sizeof dg2, wired_span_of(ch + 60, n - 60), 60, 1);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg2, n2)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  CHECK(sb_accept_acc(&a, &out) == 1);
  CHECK(out.client_pn == 1);
  CHECK(iob.len >= 1200);
}

/* RFC 9000 17.2.3: build a minimal 0-RTT long-header datagram's leading
 * bytes (byte0 | version | zero-length DCID | zero-length SCID | ...) -- the
 * accumulator only inspects byte0+version to route a datagram to the 0-RTT
 * buffer (wired_srvboot_acc_feed), so the rest of the bytes are an arbitrary
 * fingerprint the test checks comes back unchanged. */
static usz sb_build_zerortt_dg(u8* dg, usz cap, u8 fingerprint) {
  usz n = 0;
  CHECK(cap >= 10);
  dg[n++] = 0xd1; /* long | fixed | type 0-RTT (01) | pn_len-1 = 0 */
  dg[n++] = 0;
  dg[n++] = 0;
  dg[n++] = 0;
  dg[n++] = 1;    /* version 1 */
  dg[n++] = 0;    /* DCID len 0 */
  dg[n++] = 0;    /* SCID len 0 */
  dg[n++] = 0x02; /* Length varint: pn(1) + 1 payload byte -- well-formed
                   * so coalesce_next can bound it when this packet rides
                   * behind an Initial in one datagram (RFC 9000 12.2) */
  dg[n++] = 0;    /* packet number */
  dg[n++] = fingerprint;
  return n;
}

/* RFC 9001 4.6.1: a 0-RTT datagram arriving before this boot's Initial
 * keys/ClientHello even exist is buffered rather than refused, and comes
 * back out verbatim once the boot needs to replay it. */
static void test_bootacc_zerortt_buffered_verbatim(void) {
  u8                dg0[12], dg1[12];
  usz               n0, n1;
  wired_srvboot_acc a = {0};
  n0                  = sb_build_zerortt_dg(dg0, sizeof dg0, 0xaa);
  n1                  = sb_build_zerortt_dg(dg1, sizeof dg1, 0xbb);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_zerortt_count(&a) == 0);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg0, n0)) == 1);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(wired_srvboot_acc_zerortt_count(&a) == 2);
  {
    wired_span t0 = wired_srvboot_acc_zerortt_take(&a, 0);
    wired_span t1 = wired_srvboot_acc_zerortt_take(&a, 1);
    CHECK(t0.n == n0 && t0.p[9] == 0xaa);
    CHECK(t1.n == n1 && t1.p[9] == 0xbb);
  }
  /* An unreassembled 0-RTT-only accumulator never reports a complete
   * ClientHello -- 0-RTT datagrams do not feed the CRYPTO reassembly. */
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  /* Out of range yields an empty span rather than reading past zerortt_n. */
  CHECK(wired_srvboot_acc_zerortt_take(&a, 2).n == 0);
}

/* RFC 9000 12.2 / RFC 9001 4.6.1: picoquic coalesces its first 0-RTT packet
 * behind the ClientHello Initial in ONE datagram; the 0-RTT part must be
 * buffered for replay alongside the Initial's own open, not silently
 * dropped -- the peer counts it sent-but-never-acked and its early data
 * stalls to the idle timeout (the interop zerortt case's missing file). */
static void test_bootacc_zerortt_coalesced_with_initial_buffered(void) {
  client            c;
  u8                ch[512], dg[1400], z[12];
  usz               n, nd, nz;
  wired_srvboot_acc a = {0};
  n                   = sb_build_raw_ch(&c, ch, sizeof ch);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch, n), 0, 3);
  nz = sb_build_zerortt_dg(z, sizeof z, 0xcc);
  CHECK(nd + nz <= sizeof dg);
  for (usz i = 0; i < nz; i++) {
    dg[nd + i] = z[i];
  }
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd + nz)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);      /* the CH still lands */
  CHECK(wired_srvboot_acc_zerortt_count(&a) == 1); /* and the 0-RTT rides */
  CHECK(wired_srvboot_acc_zerortt_take(&a, 0).p[9] == 0xcc);
}

/* RFC 9000 5.2.2: a 0-RTT datagram that cannot be buffered (accumulator
 * already holding WIRED_SRVBOOT_ZERORTT_MAX datagrams) is silently dropped
 * rather than evicting an older one or growing past the fixed capacity. */
static void test_bootacc_zerortt_overflow_dropped(void) {
  u8                dg[12];
  usz               n;
  wired_srvboot_acc a = {0};
  wired_srvboot_acc_reset(&a);
  for (usz i = 0; i < WIRED_SRVBOOT_ZERORTT_MAX; i++) {
    n = sb_build_zerortt_dg(dg, sizeof dg, (u8)i);
    CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, n)) == 1);
  }
  CHECK(wired_srvboot_acc_zerortt_count(&a) == WIRED_SRVBOOT_ZERORTT_MAX);
  /* one more: still "fed" (not malformed) but silently dropped, not stored */
  n = sb_build_zerortt_dg(dg, sizeof dg, 0xff);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, n)) == 1);
  CHECK(wired_srvboot_acc_zerortt_count(&a) == WIRED_SRVBOOT_ZERORTT_MAX);
  /* the stored set is unchanged -- the last accepted one is still index
   * MAX-1's original fingerprint, not the overflowing 0xff */
  CHECK(
      wired_srvboot_acc_zerortt_take(&a, WIRED_SRVBOOT_ZERORTT_MAX - 1).p[9] ==
      (u8)(WIRED_SRVBOOT_ZERORTT_MAX - 1));
}

/* wired_srvboot_acc_reset (spent after a successful boot, or a fresh
 * connection attempt claiming a reused slot) empties the 0-RTT buffer too --
 * otherwise a stale datagram from a prior attempt on this slot would be
 * replayed into the new connection. */
static void test_bootacc_zerortt_cleared_on_reset(void) {
  u8                dg0[12];
  usz               n0 = sb_build_zerortt_dg(dg0, sizeof dg0, 0xcc);
  wired_srvboot_acc a  = {0};
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg0, n0)) == 1);
  CHECK(wired_srvboot_acc_zerortt_count(&a) == 1);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_zerortt_count(&a) == 0);
}

/* A 0-RTT datagram interleaved with the Initial datagrams a ClientHello is
 * reassembled from does not disturb that reassembly -- 0-RTT and Initial
 * absorption are independent (RFC 9000 12.2/RFC 9001 4.6.1: 0-RTT may
 * legitimately arrive ahead of, behind, or between Initial pieces). */
static void test_bootacc_zerortt_interleaved_with_initial(void) {
  client            c;
  u8                ch[2048], dg1[1400], dg2[1400], dgz[12];
  usz               nz;
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  usz n2 =
      sb_seal_ch_chunk(dg2, sizeof dg2, wired_span_of(ch + 60, n - 60), 60, 1);
  nz = sb_build_zerortt_dg(dgz, sizeof dgz, 0xee);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dgz, nz)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg2, n2)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  CHECK(wired_srvboot_acc_zerortt_count(&a) == 1);
  CHECK(wired_srvboot_acc_zerortt_take(&a, 0).p[9] == 0xee);
}

/* Chunks arriving in reverse order still complete the ClientHello: each is
 * buffered at its offset and only the contiguous prefix decides. */
static void test_bootacc_out_of_order(void) {
  client            c;
  u8                ch[2048], dg1[1400], dg2[1400];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  usz n2 =
      sb_seal_ch_chunk(dg2, sizeof dg2, wired_span_of(ch + 60, n - 60), 60, 1);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg2, n2)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
}

/* A datagram whose DCID differs from the one that claimed the accumulator
 * is refused outright: buffer, contiguity, and packet-number state stay
 * untouched (its Initial keys belong to another connection). */
static void test_bootacc_foreign_dcid_ignored(void) {
  client            c;
  u8                ch[2048], dg1[1400], alien[1400];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  usz na;
  {
    static const u8 other[6] = {9, 9, 9, 9, 9, 9};
    initpkt_desc    d        = {
        wired_span_of(other, 6), wired_span_of(g_scid, 6),
        wired_span_of(ch + 60, n - 60), 5, 60};
    wired_obuf o = obuf_of(alien, sizeof alien);
    CHECK(initpkt_build(&d, &o) == 1);
    na = o.len;
  }
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  {
    usz before = a.cr.received_to;
    u64 pn     = a.largest_pn;
    CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(alien, na)) == 0);
    CHECK(a.cr.received_to == before);
    CHECK(a.largest_pn == pn);
    CHECK(wired_srvboot_acc_complete(&a) == 0);
  }
}

/* Retransmitted (duplicate) chunks are idempotent: feeding the same
 * datagram twice leaves the buffer exactly as one feed did. */
static void test_bootacc_duplicate_idempotent(void) {
  client            c;
  u8                ch[2048], dg1[1400], dg2[1400];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  usz n2 =
      sb_seal_ch_chunk(dg2, sizeof dg2, wired_span_of(ch + 60, n - 60), 60, 1);
  u8 copy[1400];
  for (usz i = 0; i < n1; i++) {
    copy[i] = dg1[i];
  }
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(copy, n1)) == 1);
  CHECK(a.cr.received_to == 60);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg2, n2)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
}

/* The recorded largest packet number never regresses, and the accepted
 * flight ACKs that maximum — not whichever packet happened to arrive last
 * (RFC 9000 13.2.1). */
static void test_bootacc_pn_monotone_ack_max(void) {
  client            c;
  u8                ch[2048], dg1[1400], dg2[1400], ini[1500], hs[1500];
  wired_obuf        iob = {ini, sizeof ini, 0};
  wired_obuf        hob = {hs, sizeof hs, 0};
  wired_srvboot_out out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc a   = {0};
  usz               n   = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 1);
  usz n2 =
      sb_seal_ch_chunk(dg2, sizeof dg2, wired_span_of(ch + 60, n - 60), 60, 2);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg2, n2)) == 1);
  CHECK(a.largest_pn == 2);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(a.largest_pn == 2);
  CHECK(sb_accept_acc(&a, &out) == 1);
  CHECK(out.client_pn == 2);
}

/* A CRYPTO chunk falling outside the reassembly buffer is dropped without
 * disturbing what was already buffered. */
static void test_bootacc_overflow_chunk_ignored(void) {
  client            c;
  u8                ch[2048], dg1[1400], wild[1400];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz               n1, nw;
  (void)n;
  n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  nw = sb_seal_ch_chunk(wild, sizeof wild, wired_span_of(ch, 60), 2040, 3);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  wired_srvboot_acc_feed(&a, wired_mspan_of(wild, nw));
  CHECK(a.cr.received_to == 60);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
}

/* Two Initial packets coalesced into ONE datagram (RFC 9000 12.2) are both
 * opened and both chunks land — not just the first packet. */
static void test_bootacc_coalesced_initials(void) {
  client            c;
  u8                ch[2048], dg[2900];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch, 60), 0, 0);
  usz n2 = sb_seal_ch_chunk(
      dg + n1, sizeof dg - n1, wired_span_of(ch + 60, n - 60), 60, 1);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, n1 + n2)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  CHECK(a.largest_pn == 1);
}

/* PARTIAL-CLIENTHELLO ACK (RFC 9000 13.2.1): while the ClientHello is
 * still incomplete the server may not send its flight, but it must still
 * acknowledge the Initial packets it did open -- otherwise a client whose
 * missing half keeps getting dropped hears nothing at all and gives up on
 * its own 5s handshake idle timer (observed live under the interop
 * runner's 30% bursty loss). The ack's own pn starts at 2 and climbs, so
 * it never collides with the accept flight's server Initial pn 1. */
static void test_srvboot_partial_ack_builds_and_advances_pn(void) {
  client            c;
  u8                ch[2048], dg1[1400], out[1400];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 7);
  (void)n;
  usz an;
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  CHECK(a.ack_pn == 2);
  an = wired_srvboot_partial_ack(&a, wired_span_of(g_scid, 6), out, sizeof out);
  CHECK(an > 0);
  /* not ack-eliciting, so no 1200-byte floor (RFC 9000 14.1) -- and a
   * padded ack burned ~25x more RFC 9000 8.1 budget, starving the
   * amplificationlimit flight's withheld tail */
  CHECK(an < 200);
  CHECK(a.ack_pn == 3);
  CHECK(
      wired_srvboot_partial_ack(&a, wired_span_of(g_scid, 6), out, sizeof out) >
      0);
  CHECK(a.ack_pn == 4);
}

/* Nothing authenticated yet: no ack may be reflected (an unauthenticated
 * source address must not draw amplified traffic, RFC 9000 8.1). */
static void test_srvboot_partial_ack_needs_opened_packet(void) {
  wired_srvboot_acc a = {0};
  u8                out[1400];
  wired_srvboot_acc_reset(&a);
  CHECK(
      wired_srvboot_partial_ack(
          &a, wired_span_of(g_scid, 6), out, sizeof out) == 0);
}

/* RFC 9000 7.2: the client switches its DCID to the server's scid upon the
 * first server packet -- after a partial ack that is the very next
 * datagram. wired_srvboot_acc_allow admits that new DCID into the bound
 * accumulator (keys stay the ODCID's); before the allow it is rejected as
 * foreign. */
static void test_srvboot_acc_allows_switched_dcid(void) {
  client            c;
  u8                ch[2048], dg1[1400], dga[1400];
  u8                alt[6] = {9, 9, 9, 9, 9, 9};
  wired_srvboot_acc a      = {0};
  usz               n      = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  initpkt_desc d = {
      wired_span_of(alt, 6), wired_span_of(g_scid, 6),
      wired_span_of(ch + 60, n - 60), 1, 60};
  wired_obuf o = obuf_of(dga, sizeof dga);
  CHECK(initpkt_build(&d, &o) == 1);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(srvboot_acc_admit(&a, wired_mspan_of(dga, o.len)) == 0);
  wired_srvboot_acc_allow(&a, wired_span_of(alt, 6));
  CHECK(srvboot_acc_admit(&a, wired_mspan_of(dga, o.len)) == 1);
}

/* RFC 9000 7.2: "if subsequent Initial packets include a different Source
 * Connection ID, they MUST be discarded" -- the rest of the ClientHello
 * under another SCID does not feed the bound accumulator. */
static void test_srvboot_acc_rejects_other_scid(void) {
  client            c;
  u8                ch[2048], dg1[1400], dgb[1400];
  u8                other[6] = {7, 7, 7, 7, 7, 7};
  wired_srvboot_acc a        = {0};
  usz               n        = sb_build_raw_ch(&c, ch, sizeof ch);
  usz n1 = sb_seal_ch_chunk(dg1, sizeof dg1, wired_span_of(ch, 60), 0, 0);
  initpkt_desc d = {
      wired_span_of(g_scid, 6), wired_span_of(other, 6),
      wired_span_of(ch + 60, n - 60), 1, 60};
  wired_obuf o = obuf_of(dgb, sizeof dgb);
  CHECK(initpkt_build(&d, &o) == 1);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg1, n1)) == 1);
  CHECK(srvboot_acc_admit(&a, wired_mspan_of(dgb, o.len)) == 0);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
}

/* RFC 9000 17.2: the packet number of a long-header Initial whose header
 * protection is already removed -- the clear pn field, ~0 if unparseable. */
static u64 sb_clear_initial_pn(const u8* pkt, usz n) {
  lhdr h;
  u64  pn = 0;
  if (!lhdr_parse(wired_span_of(pkt, n), 1, &h)) {
    return ~(u64)0;
  }
  for (usz i = 0; i < lhdr_pn_len(pkt[0]); i++) {
    pn = pn << 8 | pkt[h.pn_off + i];
  }
  return pn;
}

/* The packet number of the server Initial pkt, sealed under g_scid's Initial
 * keys: unprotect it in place and read the pn. ~0 if it does not open. */
static u64 sb_server_initial_pn(u8* pkt, usz n) {
  initial_keys ck, sk;
  aes128       hp;
  wired_span   frames;
  protect_keys k;
  rx_desc      d = {wired_mspan_of(pkt, n), 1, 0};
  initpkt_derive(wired_span_of(g_scid, 6), &ck, &sk);
  aes128_init(&hp, sk.hp);
  k = (protect_keys){&sk, &hp, 0};
  if (!rx_packet(&k, &d, &frames)) {
    return ~(u64)0;
  }
  return sb_clear_initial_pn(pkt, n);
}

/* An authenticated ClientHello the server cannot serve (its key_share
 * carries only a hybrid group, no standalone x25519) draws an Initial
 * CONNECTION_CLOSE with the TLS handshake_failure code, acknowledging the
 * received packet, so the peer fails fast instead of retrying into a
 * timeout (RFC 9001 4.8 / RFC 9000 10.2). */
static void test_srvboot_refusal_closes_unservable(void) {
  client            c;
  u8                ch[512], dg[1400], ref[1500];
  u8                ini[1500], hs[1500];
  wired_obuf        iob = {ini, sizeof ini, 0};
  wired_obuf        hob = {hs, sizeof hs, 0};
  wired_srvboot_out out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc a   = {0};
  usz               n   = sb_build_raw_ch(&c, ch, sizeof ch);
  usz               nd, nr, hit = 0;
  /* rewrite the x25519 key_share entry's group to a hybrid id the server
   * does not implement (entry header 001d 0020 -> 11ec 0020) */
  hit = sb_break_keyshare_group(ch, n);
  CHECK(hit == 1);
  /* ... and the supported_groups list's x25519 too (list "0002 001d" ->
   * "0002 11ec"): with x25519 still offered there, the correct answer is a
   * HelloRetryRequest (RFC 9846 4.2.4), not a refusal -- unservable means
   * the client never offered any group this server implements. */
  hit = 0;
  for (usz i = 0; i + 4 <= n; i++) {
    if (ch[i] == 0 && ch[i + 1] == 0x02 && ch[i + 2] == 0 &&
        ch[i + 3] == 0x1d) {
      ch[i + 2] = 0x11;
      ch[i + 3] = 0xec;
      hit       = 1;
      break;
    }
  }
  CHECK(hit == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch, n), 0, 3);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  CHECK(sb_accept_acc(&a, &out) == 0); /* unservable key share */
  nr = wired_srvboot_refusal(&a, wired_span_of(g_scid, 6), 0, ref, sizeof ref);
  CHECK(nr >= 1200); /* a padded server Initial datagram */
  {
    initial_keys ck, sk;
    aes128       hp;
    wired_span   frames;
    protect_keys k;
    rx_desc      d = {wired_mspan_of(ref, nr), 1, 0};
    initpkt_derive(wired_span_of(g_scid, 6), &ck, &sk);
    aes128_init(&hp, sk.hp);
    k = (protect_keys){&sk, &hp, 0};
    CHECK(rx_packet(&k, &d, &frames) == 1);
    /* CONNECTION_CLOSE (transport): type 1c, code 0x128 (varint 41 28),
     * frame type 0, empty reason */
    CHECK(frames.p[0] == 0x1c);
    CHECK(frames.p[1] == 0x41 && frames.p[2] == 0x28);
    CHECK(frames.p[3] == 0x00 && frames.p[4] == 0x00);
  }
  /* RFC 9000 12.3: nothing went out before it, so the refusal is pn 1 and
   * the shared counter stays put (ref is unprotected in place above) */
  CHECK(sb_clear_initial_pn(ref, nr) == 1);
  CHECK(a.ack_pn == 2);
}

/* RFC 9846 4.2.4: a ClientHello whose key_share names an unimplemented
 * group while supported_groups still offers x25519 gets a HelloRetryRequest
 * sealed as one server Initial (WIRED_SRVBOOT_HRR, no Handshake flight),
 * and the retried ClientHello2 -- continuing the crypto stream right past
 * ClientHello1 -- completes the boot with a normal accept flight. */
static void test_srvboot_hrr_then_ch2_accepts(void) {
  client             c;
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  u8                 ch1[512], ch2[512], dg[1400];
  u8                 ini[1500], hs[16384];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  usz                n1, n2, nd;
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == WIRED_SRVBOOT_HRR);
  CHECK(iob.len > 0);                         /* the sealed HRR Initial */
  CHECK(out.dgram_count == 0);                /* no Handshake flight yet */
  CHECK(wired_srvboot_acc_complete(&a) == 0); /* now waiting for CH2 */

  /* ClientHello2: a normal x25519 ClientHello at the continued offset. */
  n2      = sb_build_raw_ch(&c, ch2, sizeof ch2);
  n2      = test_ch_add_cookie(ch2, n2, sizeof ch2, s.sdrv.hrr_cookie);
  nd      = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch2, n2), n1, 4);
  iob.len = 0;
  hob.len = 0;
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == 1);
  CHECK(iob.len > 0);         /* the accept flight's server Initial */
  CHECK(out.dgram_count > 0); /* and its Handshake flight */
}

/* RFC 9000 12.3: a packet number MUST NOT be reused within one space. The
 * HelloRetryRequest spent Initial pn 1, so a refusal that follows it (the
 * retried ClientHello2 turned out unservable) takes the next unused pn from
 * the shared counter and advances it. Sealing the CONNECTION_CLOSE at the
 * constant pn 1 made a quic-go peer discard it as a duplicate and idle out
 * instead of failing fast (observed server Initial pns: 2, 1, 3, 1). */
static void test_srvboot_refusal_after_hrr_takes_fresh_pn(void) {
  client             c;
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  u8                 ch1[512], dg[1400], ref[1500];
  u8                 ini[1500], hs[16384];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  usz                n1, nd, nr;
  u64                hrr_pn, next;
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == WIRED_SRVBOOT_HRR);
  hrr_pn = sb_server_initial_pn(ini, iob.len);
  CHECK(hrr_pn == 1);
  next = a.ack_pn;
  CHECK(next == 2);
  nr = wired_srvboot_refusal(&a, wired_span_of(g_scid, 6), 0, ref, sizeof ref);
  CHECK(nr >= 1200);
  CHECK(sb_server_initial_pn(ref, nr) == next); /* fresh, not the HRR's 1 */
  CHECK(a.ack_pn == next + 1);                  /* and the counter moved */
}

/* RFC 9000 12.3, no HelloRetryRequest: a partial-ClientHello ACK spent
 * Initial pn 2, so the refusal that follows takes pn 3 -- falling back to
 * pn 1 would send the space backwards. */
static void test_srvboot_refusal_after_partial_ack_takes_fresh_pn(void) {
  client            c;
  u8                ch[512], dg[1400], ack[1500], ref[1500];
  wired_srvboot_acc a = {0};
  usz               n = sb_build_raw_ch(&c, ch, sizeof ch);
  usz               nd, na, nr;
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch, 60), 0, 3);
  CHECK(n > 60);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 0);
  na = wired_srvboot_partial_ack(&a, wired_span_of(g_scid, 6), ack, sizeof ack);
  CHECK(na > 0);
  CHECK(sb_server_initial_pn(ack, na) == 2);
  nr = wired_srvboot_refusal(&a, wired_span_of(g_scid, 6), 0, ref, sizeof ref);
  CHECK(nr >= 1200);
  CHECK(sb_server_initial_pn(ref, nr) == 3);
  CHECK(a.ack_pn == 4);
}

/* RFC 9000 12.3: "Subsequent packets sent in the same packet number space
 * MUST increase the packet number by at least one." Pinned to the order a
 * quic-go dial with a split ClientHello1 draws: a partial-ClientHello ACK,
 * the HelloRetryRequest, the ACK sent in the same tick as the HRR
 * (srvrun_resend.c; modelled here by acking a further piece), then a
 * refusal. With the HRR sealed at the constant pn 1 the space ran 2, 1, 3,
 * 4; every server Initial must instead take the next unused number. */
static void test_srvboot_initial_pns_increase_ack_hrr_ack_refusal(void) {
  client             c;
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  u8                 ch1[512], ch2[512], dg[1400], pkt[1500];
  u8                 ini[1500], hs[16384];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  usz                n1, n2, nd, np;
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  wired_srvboot_acc_reset(&a);
  /* ClientHello1's first half: ACKed at pn 2 */
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, 60), 0, 3);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  np = wired_srvboot_partial_ack(&a, wired_span_of(g_scid, 6), pkt, sizeof pkt);
  CHECK(np > 0);
  CHECK(sb_server_initial_pn(pkt, np) == 2);
  /* the rest completes it: the HelloRetryRequest follows at pn 3 */
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1 + 60, n1 - 60), 60, 4);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == WIRED_SRVBOOT_HRR);
  CHECK(sb_server_initial_pn(ini, iob.len) == 3);
  /* ClientHello2's first half: ACKed at pn 4 */
  n2 = sb_build_raw_ch(&c, ch2, sizeof ch2);
  CHECK(n2 > 60);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch2, 60), n1, 5);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  np = wired_srvboot_partial_ack(&a, wired_span_of(g_scid, 6), pkt, sizeof pkt);
  CHECK(np > 0);
  CHECK(sb_server_initial_pn(pkt, np) == 4);
  /* and the refusal closes the space at pn 5 */
  np = wired_srvboot_refusal(&a, wired_span_of(g_scid, 6), 0, pkt, sizeof pkt);
  CHECK(np >= 1200);
  CHECK(sb_server_initial_pn(pkt, np) == 5);
}

/* RFC 9000 12.3 boundary: with no ACK before it the HelloRetryRequest is
 * still pn 1, and the accept flight that answers ClientHello2 takes the
 * next unused number (2), never 1 again. */
static void test_srvboot_fresh_hrr_is_pn1_then_flight_next(void) {
  client             c;
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  u8                 ch1[512], ch2[512], dg[1400];
  u8                 ini[1500], hs[16384];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  usz                n1, n2, nd;
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == WIRED_SRVBOOT_HRR);
  CHECK(sb_server_initial_pn(ini, iob.len) == 1);
  CHECK(a.ack_pn == 2); /* pn 1 is the reserved slot: counter untouched */
  n2      = sb_build_raw_ch(&c, ch2, sizeof ch2);
  n2      = test_ch_add_cookie(ch2, n2, sizeof ch2, s.sdrv.hrr_cookie);
  nd      = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch2, n2), n1, 4);
  iob.len = 0;
  hob.len = 0;
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == 1);
  CHECK(sb_server_initial_pn(ini, iob.len) == 2);
}

/* RFC 9368 2.3 x RFC 9846 4.2.2: after the server switches its flight to
 * the negotiated compatible version, the client's ClientHello2 arrives in
 * the NEW version but repeats ClientHello1's version_information verbatim
 * (TLS forbids changing extensions on retry beyond what the HRR directed)
 * -- its Chosen Version still names the version the FIRST flight used.
 * Validating Chosen against the current wire version rejected every such
 * ClientHello2 with VERSION_NEGOTIATION_ERROR (observed live: picoquic
 * -U 6b3343cf hit 'boot refused' right after the HRR and idled out). */
static void test_srvboot_hrr_v2_switch_accepts_ch2_with_v1_chosen(void) {
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  u8                 tp[64], cli_priv[32], cli_pub[32], cli_rnd[32];
  u8                 ch1[512], ch2[512], dg[1400];
  u8                 ini[1500], hs[16384];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  version_info       vi  = {VERSION_1, 2, {VERSION_2, VERSION_1}};
  usz                tp_len, n1, n2, nd;
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  id.prefer_versions = WIRED_VERSIONS_V2; /* RFC 9368 2.3: upgrade opt-in */
  tp_len             = version_info_encode(tp, sizeof tp, &vi);
  CHECK(tp_len != 0);
  {
    wired_obuf tob = obuf_of(tp + tp_len, sizeof tp - tp_len);
    tp_len += tparam_put_blob(
        &tob, TP_INITIAL_SOURCE_CONNECTION_ID, wired_span_of(g_scid, 6));
  }
  for (usz i = 0; i < 32; i++) {
    cli_priv[i] = (u8)(i + 1);
    cli_rnd[i]  = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  {
    wired_obuf ob = obuf_of(ch1, sizeof ch1);
    n1            = tls_client_hello(
        &(clienthello_in){
            cli_rnd, cli_pub, wired_span_of(0, 0), wired_span_of(tp, tp_len)},
        &ob);
  }
  CHECK(n1 != 0);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == WIRED_SRVBOOT_HRR);
  /* the HRR already goes out in the negotiated version (RFC 9368 2.3) */
  CHECK(be_get_be32(ini + 1) == VERSION_2);

  /* ClientHello2: x25519 key_share restored, the SAME version_information
   * (Chosen still v1), arriving as a v2-sealed Initial at the continued
   * crypto offset. */
  {
    wired_obuf ob = obuf_of(ch2, sizeof ch2);
    n2            = tls_client_hello(
        &(clienthello_in){
            cli_rnd, cli_pub, wired_span_of(0, 0), wired_span_of(tp, tp_len)},
        &ob);
  }
  CHECK(n2 != 0);
  n2 = test_ch_add_cookie(ch2, n2, sizeof ch2, s.sdrv.hrr_cookie);
  {
    initpkt_desc d = {
        wired_span_of(g_scid, 6), wired_span_of(g_scid, 6),
        wired_span_of(ch2, n2), 4, n1};
    wired_obuf o = obuf_of(dg, sizeof dg);
    CHECK(initpkt_build_ver(VERSION_2, &d, &o) == 1);
    nd = o.len;
  }
  iob.len = 0;
  hob.len = 0;
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == 1);
  CHECK(be_get_be32(ini + 1) == VERSION_2); /* accept flight stays v2 */
  CHECK(out.dgram_count > 0);
}

/* Open the server Initial pkt in place as a client holding `version`'s
 * Initial keys for the ODCID g_scid would (production derivation, RFC 9001
 * 5.2 / RFC 9369 3.3.1). Returns 1 and the frames when it authenticates. */
static int sb_open_server_initial_ver(
    u32 version, u8* pkt, usz n, wired_span* frames) {
  initial_keys ck, sk;
  aes128       hp;
  protect_keys k;
  rx_desc      d = {wired_mspan_of(pkt, n), 1, 0};
  initpkt_derive_ver(wired_span_of(g_scid, 6), version, &ck, &sk);
  aes128_init(&hp, sk.hp);
  k = (protect_keys){&sk, &hp, 0};
  return rx_packet(&k, &d, frames);
}

/* One acceptor fed a v1 Initial whose ClientHello1 has no usable key_share
 * (so it owes a HelloRetryRequest) and offers version_information. The
 * identity and reply buffers stay here so a test can go on to ClientHello2. */
typedef struct {
  wired_server      s;
  wired_srvloop     l;
  wired_srvboot_acc a;
  wired_srvboot_id  id;
  u8                seed[32], rnd[32], ch1[512], ini[1500], hs[16384];
  wired_obuf        iob, hob;
  wired_srvboot_out out;
  usz               n1;
} sb_vsw;

static sb_vsw g_sb_vsw; /* too big for the stack */

/* The fixture client's ClientHello with Chosen v1 and Available Versions
 * {v2, v1} (offer_v2) or {v1} alone. */
static usz sb_vsw_ch(u8* ch, usz cap, int offer_v2) {
  u8           tp[64], cli_priv[32], cli_pub[32], cli_rnd[32];
  version_info vi   = {VERSION_1, 2, {VERSION_2, VERSION_1}};
  version_info vi1  = {VERSION_1, 1, {VERSION_1}};
  usz        tp_len = version_info_encode(tp, sizeof tp, offer_v2 ? &vi : &vi1);
  wired_obuf tob    = obuf_of(tp + tp_len, sizeof tp - tp_len);
  wired_obuf cob    = obuf_of(ch, cap);
  CHECK(tp_len != 0);
  tp_len += tparam_put_blob(
      &tob, TP_INITIAL_SOURCE_CONNECTION_ID, wired_span_of(g_scid, 6));
  for (usz i = 0; i < 32; i++) {
    cli_priv[i] = (u8)(i + 1);
    cli_rnd[i]  = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  return tls_client_hello(
      &(clienthello_in){
          cli_rnd, cli_pub, wired_span_of(0, 0), wired_span_of(tp, tp_len)},
      &cob);
}

/* wired_srvboot_accept_acc on the fixture's accumulator. */
static int sb_vsw_accept(void) {
  sb_vsw*            f    = &g_sb_vsw;
  wired_srvboot_conn conn = {&f->s, &f->l};
  return wired_srvboot_accept_acc(&conn, &f->id, &f->a, &f->out);
}

/* Reset the fixture for a server preferring `prefer`, feed ClientHello1 and
 * return the accept verdict; the server Initial may use ini_cap bytes. */
static int sb_vsw_ch1(u32 prefer, int offer_v2, usz ini_cap) {
  sb_vsw* f = &g_sb_vsw;
  u8      dg[1400];
  usz     nd;
  bytes_memset(f, 0, sizeof *f);
  sb_make_id(&f->id, f->seed, f->rnd);
  f->id.prefer_versions = prefer;
  f->iob                = (wired_obuf){f->ini, ini_cap, 0};
  f->hob                = (wired_obuf){f->hs, sizeof f->hs, 0};
  f->out                = (wired_srvboot_out){&f->iob, &f->hob, {0}, 0, 0};
  f->n1                 = sb_vsw_ch(f->ch1, sizeof f->ch1, offer_v2);
  CHECK(f->n1 > 60);
  CHECK(sb_break_keyshare_group(f->ch1, f->n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(f->ch1, f->n1), 0, 3);
  wired_srvboot_acc_reset(&f->a);
  CHECK(wired_srvboot_acc_feed(&f->a, wired_mspan_of(dg, nd)) == 1);
  return sb_vsw_accept();
}

/* ClientHello1 offering {v2, v1} up to the HelloRetryRequest: with `prefer`
 * = WIRED_VERSIONS_V2 the HRR performs the compatible switch (RFC 9368
 * 2.3), with 0 the connection stays v1. */
static void sb_vsw_drive_hrr(u32 prefer, u32 want) {
  CHECK(sb_vsw_ch1(prefer, 1, sizeof g_sb_vsw.ini) == WIRED_SRVBOOT_HRR);
  CHECK(be_get_be32(g_sb_vsw.ini + 1) == want);
}

/* The refusal the fixture's acceptor sends now -- its code chosen as
 * production does (srvrun_refuse: sdrv_last_error, 0 = the default) -- is a
 * `want` Initial that opens under `want`'s Initial keys and carries the
 * CONNECTION_CLOSE error code `code` (a 2-byte varint, RFC 9000 16). */
static void sb_vsw_check_refusal(u32 want, u64 code) {
  u8         ref[1500];
  wired_span frames = wired_span_of(g_scid, 1); /* if it never opens */
  usz        nr     = wired_srvboot_refusal(
      &g_sb_vsw.a, wired_span_of(g_scid, 6), sdrv_last_error(&g_sb_vsw.s.sdrv),
      ref, sizeof ref);
  CHECK(nr >= 1200);
  CHECK(be_get_be32(ref + 1) == want);
  CHECK(packet_long_type(ref[0], want) == PT_INITIAL);
  CHECK(sb_open_server_initial_ver(want, ref, nr, &frames) == 1);
  CHECK(frames.p[0] == 0x1c); /* CONNECTION_CLOSE (transport) */
  CHECK((be_get_be16(frames.p + 1) ^ 0x4000) == code);
}

/* RFC 9846 4.1.2: ClientHello2 must repeat ClientHello1 apart from the
 * listed extensions, and quic_transport_parameters is not one of them. A
 * ClientHello2 that newly lists v2 after a v1 HelloRetryRequest makes the
 * driver pick v2; the acceptor must refuse (in the version the client was
 * shown, v1) instead of following a v1 HRR with a v2 flight. */
static void test_srvboot_ch2_changing_version_is_refused(void) {
  sb_vsw*      f = &g_sb_vsw;
  u8           ch2[512], dg[1400];
  usz          n2;
  wired_obuf   o = obuf_of(dg, sizeof dg);
  initpkt_desc d;
  CHECK(sb_vsw_ch1(WIRED_VERSIONS_V2, 0, sizeof f->ini) == WIRED_SRVBOOT_HRR);
  CHECK(be_get_be32(f->ini + 1) == VERSION_1); /* nothing to switch to */
  n2 = sb_vsw_ch(ch2, sizeof ch2, 1);          /* now lists v2 */
  n2 = test_ch_add_cookie(ch2, n2, sizeof ch2, f->s.sdrv.hrr_cookie);
  d  = (initpkt_desc){
      wired_span_of(g_scid, 6), wired_span_of(g_scid, 6),
      wired_span_of(ch2, n2), 4, f->n1};
  CHECK(initpkt_build(&d, &o) == 1);
  f->iob.len = 0;
  CHECK(wired_srvboot_acc_feed(&f->a, wired_mspan_of(dg, o.len)) == 1);
  CHECK(wired_srvboot_acc_complete(&f->a) == 1);
  CHECK(sb_vsw_accept() == 0);
  /* RFC 9846 6.2 illegal_parameter (47): "inconsistent with other fields" */
  sb_vsw_check_refusal(VERSION_1, 0x12f);
}

/* A HelloRetryRequest that failed to seal (reply buffer too small) showed
 * the client nothing in v2, so the refusal that follows stays in the
 * original version (RFC 9369 4.1). */
static void test_srvboot_failed_hrr_seal_keeps_original_version(void) {
  CHECK(sb_vsw_ch1(WIRED_VERSIONS_V2, 1, 64) == 0);
  sb_vsw_check_refusal(VERSION_1, 0x128);
}

/* {server preference, the version every server Initial after the
 * HelloRetryRequest must carry and be keyed in}. */
static const u32 g_sb_vsw_rows[2][2] = {
    {WIRED_VERSIONS_V2, VERSION_2}, /* compatible switch at the HRR */
    {0, VERSION_1}};                /* no switch: v1 throughout */

/* RFC 9368 2.3 ("the handshake completes in the Negotiated Version") / RFC
 * 9369 4.1 (the client learns the negotiated version from the first long
 * header that differs, then sends its Initials in it): once the
 * HelloRetryRequest went out in v2, the refusal CONNECTION_CLOSE that
 * follows is a v2 Initial under v2 Initial keys -- a client that moved to
 * v2 need not keep its v1 Initial keys (RFC 9369 4.1 puts the keep-keys
 * duty on the server only). Without a switch it stays v1. */
static void test_srvboot_refusal_after_hrr_uses_switched_version(void) {
  for (usz i = 0; i < 2; i++) {
    sb_vsw_drive_hrr(g_sb_vsw_rows[i][0], g_sb_vsw_rows[i][1]);
    sb_vsw_check_refusal(g_sb_vsw_rows[i][1], 0x128);
  }
}

/* Same rule for the ACK-only Initial answering the first piece of a split
 * ClientHello2, which the switched client already sends in v2. */
static void test_srvboot_partial_ack_after_hrr_uses_switched_version(void) {
  for (usz i = 0; i < 2; i++) {
    u8           dg[1400], ack[288];
    wired_span   frames = wired_span_of(g_scid, 1);
    u32          want   = g_sb_vsw_rows[i][1];
    usz          na;
    wired_obuf   o = obuf_of(dg, sizeof dg);
    initpkt_desc d;
    sb_vsw_drive_hrr(g_sb_vsw_rows[i][0], want);
    d = (initpkt_desc){
        wired_span_of(g_scid, 6), wired_span_of(g_scid, 6),
        wired_span_of(g_sb_vsw.ch1, 60), 4, g_sb_vsw.n1};
    CHECK(initpkt_build_ver(want, &d, &o) == 1);
    CHECK(wired_srvboot_acc_feed(&g_sb_vsw.a, wired_mspan_of(dg, o.len)) == 1);
    CHECK(wired_srvboot_acc_complete(&g_sb_vsw.a) == 0);
    na = wired_srvboot_partial_ack(
        &g_sb_vsw.a, wired_span_of(g_scid, 6), ack, sizeof ack);
    CHECK(na > 0);
    CHECK(be_get_be32(ack + 1) == want);
    CHECK(packet_long_type(ack[0], want) == PT_INITIAL);
    CHECK(sb_open_server_initial_ver(want, ack, na, &frames) == 1);
    CHECK(frames.p[0] == 0x02); /* ACK */
  }
}

/* RFC 9846 4.2.4 x RFC 9000 13.3: a retransmitted ClientHello1 arriving on
 * a slot whose HelloRetryRequest already went out means the HRR was lost --
 * the server resends that same HRR from the same slot. Without this, the
 * live picoquic handshakeloss run showed the server answering every
 * ClientHello1 retransmit with an ACK-only Initial while the client sat on
 * its handshake timer for minutes. */
static void test_srvrun_hrr_lost_ch1_retransmit_resends_hrr(void) {
  client           c;
  wired_srvboot_id id;
  u8               seed[32], rnd[32];
  u8               ch1[512], dg[1400], dup[1400];
  conntable        table[WIRED_CONNTABLE_CAP];
  sockaddr         peer = {0};
  srvrun_state     st   = {table, sr_test_conns()};
  usz              n1, nd;
  sb_make_id(&id, seed, rnd);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  bytes_memcpy(
      dup, dg, nd); /* rx unprotects in place -- replay a pristine copy */
  {
    srvrun_cfg cfg = {
        -1, &id, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &g_srvrun_env, 0, 0, 0,
        0,  0,   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    srvrun_step_ctx ctx = {&cfg, &peer, &st, 0, 0};
    conntable_init(table, WIRED_CONNTABLE_CAP);
    srvrun_test_reset_send_count();
    srvrun_serve(&ctx, wired_mspan_of(dg, nd));
    CHECK(srvrun_test_send_count() == 2); /* the HRR Initial + partial ack */
    CHECK(st.conns[0].up == 0);
    CHECK(st.conns[0].boot_ini_len != 0);
    /* the partial ack's side effect must have run: the client's post-HRR
     * DCID (this slot's own scid) is admitted into the accumulator, or the
     * ClientHello2 that continues this handshake is rejected on arrival
     * and the server loops HRR resends forever (observed live). */
    CHECK(st.conns[0].boot.alt_dcid_len != 0);
    /* the client retransmits the exact same ClientHello1 datagram */
    srvrun_test_reset_send_count();
    srvrun_serve(&ctx, wired_mspan_of(dup, nd));
    CHECK(srvrun_test_send_count() == 1); /* the HRR again, verbatim */
    /* ...from the SAME slot: the ODCID still routes to slot 0 and no
     * second connection was opened for the duplicate */
    CHECK(conntable_find(table, WIRED_CONNTABLE_CAP, g_scid, 6).slot == 0);
    CHECK(st.conns[1].boot.any == 0);
  }
}

/* RFC 9001 4.1.3 x RFC 9846 4.2.4: after an HRR the accepted Initial
 * stream spans ClientHello1 + ClientHello2, so a retransmitted ClientHello2
 * reaching the late-Initial path (srvrun_boot_on_client_initial) lies
 * inside it -- answered with the flight, never closed. */
static void test_srvrun_hrr_ch2_retransmit_not_closed(void) {
  client           c;
  wired_srvboot_id id;
  u8               seed[32], rnd[32];
  u8               ch1[512], ch2[512], dg[1400], dup[1400];
  conntable        table[WIRED_CONNTABLE_CAP];
  sockaddr         peer = {0};
  srvrun_state     st   = {table, sr_test_conns()};
  usz              n1, n2, nd;
  srvrun_cfg       cfg = {
      -1, &id, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &g_srvrun_env, 0, 0, 0,
      0,  0,   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  srvrun_step_ctx ctx = {&cfg, &peer, &st, 0, 0};
  sb_make_id(&id, seed, rnd);
  conntable_init(table, WIRED_CONNTABLE_CAP);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  srvrun_serve(&ctx, wired_mspan_of(dg, nd)); /* the HRR */
  n2 = sb_build_raw_ch(&c, ch2, sizeof ch2);
  n2 = test_ch_add_cookie(ch2, n2, sizeof ch2, st.conns[0].s.sdrv.hrr_cookie);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch2, n2), n1, 4);
  bytes_memcpy(dup, dg, nd); /* rx unprotects in place */
  srvrun_serve(&ctx, wired_mspan_of(dg, nd));
  CHECK(st.conns[0].up == 1);
  CHECK(st.conns[0].s.ini_rx_end == n1 + n2);
  st.conns[0].boot_rx_bytes = 100000; /* the antiamp budget is not under test */
  srvrun_test_reset_send_count();
  srvrun_serve(&ctx, wired_mspan_of(dup, nd));
  CHECK(st.conns[0].closing == 0);
  CHECK(srvrun_test_send_count() != 0); /* the flight again */
}

/* The next server Initial waiting on fd, opened in place under g_scid's v1
 * Initial keys: its packet number (~0 when none waits or it does not
 * open) and its frames. */
static u64 sb_recv_server_initial(i64 fd, u8* pkt, wired_span* frames) {
  usz n = rfcpin_recv(fd, pkt);
  if (!n || !sb_open_server_initial_ver(VERSION_1, pkt, n, frames)) {
    return ~(u64)0;
  }
  return sb_clear_initial_pn(pkt, n);
}

/* RFC 9000 13.2.1 x RFC 9846 4.2.4 (L-7): ClientHello2 split over two
 * Initial packets, the two halves arriving in order (rev 0) or swapped
 * (rev 1). The half that arrives first carries new ClientHello2 bytes, so
 * it is acknowledged with an ACK-only Initial at the next packet number --
 * it is NOT a retransmitted ClientHello1 and must not draw the cached
 * HelloRetryRequest again. The other half then completes the handshake.
 * A retransmitted ClientHello1 before any of that still gets the cached
 * HRR byte for byte. Packet numbers: HRR 1, the ACK sent with it 2, the
 * fragment's ACK 3, the accept flight 4 (RFC 9000 12.3).
 * With stray set, an Initial whose CRYPTO lies past the end of ClientHello1
 * (junk at the offsets ClientHello2's second half will take) arrives before
 * ClientHello1 does and is acknowledged at pn 2, moving the rest up by 2.
 * Nothing placed before the HelloRetryRequest is ClientHello2: the
 * retransmitted ClientHello1 still draws the HRR, and the junk neither
 * completes nor corrupts the real ClientHello2. */
static void sb_hrr_split_ch2(int rev, int stray) {
  static const u8  lo[4] = {127, 0, 0, 1};
  client           c;
  wired_srvboot_id id;
  u8               seed[32], rnd[32], ch1[512], ch2[512];
  u8           dg[1400], dup[1400], hrr[PMTU_MAX], pkt[PMTU_MAX], part[2][1400];
  u8           junk[900];
  u64          base = stray ? 2 : 0; /* server pns the stray's ACK moved */
  conntable    table[WIRED_CONNTABLE_CAP];
  sockaddr     srv, peer;
  srvrun_state st  = {table, sr_test_conns()};
  i64          sfd = wired_udp_socket(), cfd = wired_udp_socket();
  srvrun_cfg   cfg       = {.fd = sfd, .id = &id, .env = &g_srvrun_env};
  srvrun_step_ctx ctx    = {&cfg, &peer, &st, 0, 0};
  wired_span      frames = wired_span_of(g_scid, 1);
  usz             n1, n2, nd, nh, h, np[2];
  wired_udp_addr(&srv, 4497, lo);
  wired_udp_addr(&peer, 4498, lo);
  CHECK(wired_udp_bind(sfd, &srv) >= 0);
  CHECK(wired_udp_bind(cfd, &peer) >= 0);
  sb_make_id(&id, seed, rnd);
  conntable_init(table, WIRED_CONNTABLE_CAP);
  n1 = sb_build_raw_ch(&c, ch1, sizeof ch1);
  CHECK(sb_break_keyshare_group(ch1, n1) == 1);
  if (stray) {
    bytes_memset(junk, 0xaa, sizeof junk);
    nd = sb_seal_ch_chunk(
        dg, sizeof dg, wired_span_of(junk, sizeof junk), n1 + 100, 2);
    srvrun_serve(&ctx, wired_mspan_of(dg, nd));
    CHECK(sb_recv_server_initial(cfd, pkt, &frames) == 2);
  }
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch1, n1), 0, 3);
  bytes_memcpy(dup, dg, nd); /* rx unprotects in place */
  srvrun_serve(&ctx, wired_mspan_of(dg, nd));
  nh = rfcpin_recv(cfd, hrr); /* the HelloRetryRequest, kept sealed */
  CHECK(nh > 0);
  CHECK(sb_recv_server_initial(cfd, pkt, &frames) == 2 + base);
  /* a retransmitted ClientHello1: the cached HRR again, byte-identical */
  srvrun_serve(&ctx, wired_mspan_of(dup, nd));
  CHECK(rfcpin_recv(cfd, pkt) == nh);
  CHECK(ct_diffn(pkt, hrr, nh) == 0);
  CHECK(rfcpin_recv(cfd, pkt) == 0);
  /* ClientHello2 continues the crypto stream at n1, in two packets */
  n2 = sb_build_raw_ch(&c, ch2, sizeof ch2);
  n2 = test_ch_add_cookie(ch2, n2, sizeof ch2, st.conns[0].s.sdrv.hrr_cookie);
  h  = stray ? 100 : n2 / 2;
  np[0] =
      sb_seal_ch_chunk(part[0], sizeof part[0], wired_span_of(ch2, h), n1, 4);
  np[1] = sb_seal_ch_chunk(
      part[1], sizeof part[1], wired_span_of(ch2 + h, n2 - h), n1 + h, 5);
  srvrun_test_reset_send_count();
  srvrun_serve(&ctx, wired_mspan_of(part[rev], np[rev]));
  CHECK(st.conns[0].up == 0);
  CHECK(srvrun_test_send_count() == 1);
  CHECK(sb_recv_server_initial(cfd, pkt, &frames) == 3 + base);
  CHECK(frames.p[0] == 0x02);          /* ACK (RFC 9000 19.3) */
  CHECK(frames.p[1] == (u8)(4 + rev)); /* Largest Acknowledged */
  CHECK(!framewalk_kinds_ack_eliciting(framewalk_kinds(frames)));
  /* the other half completes ClientHello2: the accept flight follows */
  srvrun_serve(&ctx, wired_mspan_of(part[!rev], np[!rev]));
  CHECK(st.conns[0].up == 1);
  CHECK(st.conns[0].s.ini_rx_end == n1 + n2);
  CHECK(sb_recv_server_initial(cfd, pkt, &frames) == 4 + base);
  CHECK(framewalk_kinds_ack_eliciting(framewalk_kinds(frames))); /* CRYPTO */
  wired_udp_close(sfd);
  wired_udp_close(cfd);
}

static void test_srvrun_hrr_split_ch2_fragment_acked(void) {
  sb_hrr_split_ch2(0, 0);
  sb_hrr_split_ch2(1, 0);
}

static void test_srvrun_hrr_ignores_crypto_placed_before_it(void) {
  sb_hrr_split_ch2(0, 1);
}

/* RFC 9000 13.4.1: ECN codepoints counted into the boot accumulator surface
 * on the accept flight's Initial ACK as a type-0x03 ACK with the cumulative
 * counts -- the peer (ngtcp2) validates ECN against the FIRST
 * acknowledgment of a packet it ECT-marked, so a plain ACK here makes it
 * declare the path not capable and stop marking for good. */
static void test_srvboot_initial_ack_carries_ecn_counts(void) {
  client             c;
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  u8                 ch[512], dg[1400];
  u8                 ini[1500], hs[16384];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  usz                n;
  bytes_memset(&s, 0, sizeof s);
  bytes_memset(&l, 0, sizeof l);
  sb_make_id(&id, seed, rnd);
  n = sb_build_raw_ch(&c, ch, sizeof ch);
  wired_srvboot_acc_reset(&a);
  wired_srvboot_acc_ecn_note(&a, 2); /* ECT(0), the ClientHello datagram */
  wired_srvboot_acc_ecn_note(&a, 2); /* ECT(0), a coalesced/second one */
  wired_srvboot_acc_ecn_note(&a, 3); /* CE */
  n = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch, n), 0, 3);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, n)) == 1);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == 1);
  {
    initial_keys   ck, sk;
    aes128         hp;
    wired_span     frames;
    protect_keys   k;
    rx_desc        d = {wired_mspan_of(ini, iob.len), 1, 0};
    framewalk      it;
    framewalk_item fr;
    int            seen = 0;
    initpkt_derive(wired_span_of(g_scid, 6), &ck, &sk);
    aes128_init(&hp, sk.hp);
    k = (protect_keys){&sk, &hp, 0};
    CHECK(rx_packet(&k, &d, &frames) == 1);
    /* walk the frames in order to the ACK: the CRYPTO frame ahead of it
     * carries the ServerHello, whose legacy_version 0x0303 and random bytes
     * once passed for an ACK when the bytes were scanned for 03 03. */
    framewalk_init(&it, frames.p, frames.n);
    while (!seen && framewalk_next(&it, &fr)) {
      ack_frame f = {0};
      if (fr.type != 0x03) {
        continue;
      }
      CHECK(ack_decode(fr.start, fr.remaining, &f) != 0);
      CHECK(f.has_ecn == 1);
      CHECK(f.ect0 == 2 && f.ect1 == 0 && f.ce == 1);
      seen = 1;
    }
    CHECK(seen == 1);
  }
}

/* Offset of the ClientHello's 2-byte extensions-block length field: 4-byte
 * handshake header + 41-byte legacy_version/random/session_id/cipher_suites/
 * compression prefix (put_prefix in clienthello.c), matching sdrv_test.c's
 * own SDRV_TEST_EXTS_LEN_OFF -- sb_build_raw_ch's ClientHello has the same
 * fixed-size prefix and no SNI. */
#define SDRV_H3_EXTS_LEN_OFF 45

/* Strip the trailing quic_transport_parameters extension (RFC 9001 8.2, type
 * 0x0039) off a ClientHello built by sb_build_raw_ch: tlsdriver_raw_
 * client_hello offers only initial_source_connection_id (0x0f, 6, g_scid:
 * 8 bytes, tlsdriver.c), and append_exts (clienthello.c) always appends it
 * last, so its whole TLV (header(4)+8 = 12 bytes) is always the final bytes
 * of ch -- same shape as
 * sdrv_test.c's sdrv_test_strip_tp_ext, ported here since that helper is
 * file-static to sdrv_test.c. */
#define SDRV_H3_TP_BODY_LEN 8
static usz sb_strip_tp_ext(u8* ch, usz ch_len) {
  usz cut      = 4 + SDRV_H3_TP_BODY_LEN;
  usz nlen     = ch_len - cut;
  usz type_off = nlen;
  u16 exts_len;
  CHECK(ch[type_off] == 0 && ch[type_off + 1] == 0x39);
  exts_len                     = (u16)(((usz)ch[SDRV_H3_EXTS_LEN_OFF] << 8 |
                                        ch[SDRV_H3_EXTS_LEN_OFF + 1]) -
                                       cut);
  ch[SDRV_H3_EXTS_LEN_OFF]     = (u8)(exts_len >> 8);
  ch[SDRV_H3_EXTS_LEN_OFF + 1] = (u8)exts_len;
  hs_finish(ch, nlen);
  return nlen;
}

/* RFC 9001 8.2: a ClientHello missing quic_transport_parameters is rejected
 * by sdrv_recv_client_hello with the missing_extension CRYPTO_ERROR
 * (0x016d) recorded in sdrv.last_error -- wired_srvboot_refusal must carry
 * that exact code into the wire CONNECTION_CLOSE instead of the generic
 * handshake_failure fallback, so the peer sees the real cause. */
static void test_srvboot_refusal_reports_missing_tp_ext(void) {
  client             c;
  u8                 ch[512], dg[1400], ref[1500];
  u8                 ini[1500], hs[1500];
  wired_obuf         iob = {ini, sizeof ini, 0};
  wired_obuf         hob = {hs, sizeof hs, 0};
  wired_srvboot_out  out = {&iob, &hob, {0}, 0, 0};
  wired_srvboot_acc  a   = {0};
  wired_server       s;
  wired_srvloop      l;
  wired_srvboot_id   id;
  u8                 seed[32], rnd[32];
  wired_srvboot_conn conn = {&s, &l};
  usz                n    = sb_build_raw_ch(&c, ch, sizeof ch);
  usz                nd, nr;
  n  = sb_strip_tp_ext(ch, n);
  nd = sb_seal_ch_chunk(dg, sizeof dg, wired_span_of(ch, n), 0, 5);
  wired_srvboot_acc_reset(&a);
  CHECK(wired_srvboot_acc_feed(&a, wired_mspan_of(dg, nd)) == 1);
  CHECK(wired_srvboot_acc_complete(&a) == 1);
  sb_make_id(&id, seed, rnd);
  CHECK(wired_srvboot_accept_acc(&conn, &id, &a, &out) == 0);
  CHECK(sdrv_last_error(&s.sdrv) == 0x016d);
  nr = wired_srvboot_refusal(
      &a, wired_span_of(g_scid, 6), sdrv_last_error(&s.sdrv), ref, sizeof ref);
  CHECK(nr >= 1200);
  {
    initial_keys ck, sk;
    aes128       hp;
    wired_span   frames;
    protect_keys k;
    rx_desc      d = {wired_mspan_of(ref, nr), 1, 0};
    initpkt_derive(wired_span_of(g_scid, 6), &ck, &sk);
    aes128_init(&hp, sk.hp);
    k = (protect_keys){&sk, &hp, 0};
    CHECK(rx_packet(&k, &d, &frames) == 1);
    /* CONNECTION_CLOSE (transport): type 1c, code 0x016d (varint 41 6d) */
    CHECK(frames.p[0] == 0x1c);
    CHECK(frames.p[1] == 0x41 && frames.p[2] == 0x6d);
    CHECK(frames.p[3] == 0x00 && frames.p[4] == 0x00);
  }
}

/* Identity whose Certificate carries the external realchain, leaf first, root
 * included (RFC 9846 4.5.1 allows it) so the flight outgrows one MTU datagram,
 * signing the CertificateVerify with the leaf's P-256 key. File-scope: sdrv
 * holds the chain as views for the connection's lifetime. */
static wired_span sb_chain[3];

static void sb_make_chain_id(wired_srvboot_id* id, u8 rnd[32]) {
  for (usz i = 0; i < 32; i++) {
    rnd[i] = (u8)(0xa0 + i);
  }
  sb_chain[0]   = wired_span_of(realchain_leaf_der, sizeof realchain_leaf_der);
  sb_chain[1]   = wired_span_of(realchain_int_der, sizeof realchain_int_der);
  sb_chain[2]   = wired_span_of(realchain_root_der, sizeof realchain_root_der);
  *id           = (wired_srvboot_id){0};
  id->cert_seed = realchain_leaf_priv;
  id->scid      = g_scid;
  id->scid_len  = 6;
  id->random    = rnd;
  id->chain     = sb_chain;
  id->chain_count = 3;
}

/* A bootstrapped server with the realchain identity plus everything the
 * client side needs to finish the handshake from the sealed reply datagrams:
 * the client's ECDHE private, its raw ClientHello, and the reply buffers. */
struct sb_split_fix {
  client            c;
  wired_server      s;
  wired_srvloop     l;
  u8                rnd[32];
  u8                cpriv[32];
  u8                ch[512];
  usz               ch_len;
  u8                ini[1500];
  u8                hs[4096];
  wired_obuf        iob, hob;
  wired_srvboot_out out;
};

/* Cold-start a server from a fresh protected client Initial, with the
 * realchain identity. The raw ClientHello is captured first: the wire builder
 * emits the identical bytes (zero random, same key_share), so the client can
 * reconstruct the transcript the server folded. */
static void sb_split_boot(struct sb_split_fix* f) {
  wired_srvboot_id   id;
  u8                 cpub[32], dg[1500];
  usz                total = 0;
  wired_srvboot_conn conn  = {&f->s, &f->l};
  wired_srvboot_in   in;
  f->iob = obuf_of(f->ini, sizeof f->ini);
  f->hob = obuf_of(f->hs, sizeof f->hs);
  f->out = (wired_srvboot_out){&f->iob, &f->hob, {0}, 0, 0};
  for (usz i = 0; i < 32; i++) {
    f->cpriv[i] = (u8)(7 + i);
  }
  wired_x25519_base(cpub, f->cpriv);
  tlsdriver_init(&f->c.tls, f->cpriv, cpub, 0);
  CHECK(tlsdriver_set_iscid(&f->c.tls, wired_span_of(g_scid, 6)) == 1);
  f->ch_len = tlsdriver_raw_client_hello(&f->c.tls, f->ch, sizeof f->ch);
  CHECK(f->ch_len > 0);
  {
    clientwire_hdr_in hdr = {
        wired_span_of(g_scid, 6), wired_span_of(g_scid, 6), 0};
    wired_obuf ob = obuf_of(dg, sizeof dg);
    CHECK(client_build_initial_wire(&f->c, &hdr, &ob) == 1);
    total = ob.len;
  }
  sb_make_chain_id(&id, f->rnd);
  in = (wired_srvboot_in){&id, wired_mspan_of(dg, total)};
  CHECK(wired_srvboot_accept(&conn, &in, &f->out) == 1);
}

/* RFC 9000 19.6 / 14.1: a TLS flight too large for one MTU datagram is split
 * into multiple Handshake packet datagrams, each within 1500 bytes, whose
 * lengths partition the flight buffer; later Handshake sends continue after
 * the flight's packet numbers 0..dgram_count-1. */
static void test_srvboot_split_flight_datagrams(void) {
  static struct sb_split_fix f;
  usz                        sum = 0;
  sb_split_boot(&f);
  CHECK(f.out.dgram_count >= 2);
  CHECK(f.out.dgram_count <= WIRED_SRVBOOT_FLIGHT_MAX);
  for (usz i = 0; i < f.out.dgram_count; i++) {
    CHECK(f.out.dgram_len[i] > 0);
    CHECK(f.out.dgram_len[i] <= 1500);
    sum += f.out.dgram_len[i];
  }
  CHECK(sum == f.hob.len);
  CHECK(f.l.hs_tx_pn == f.out.dgram_count);
}

/* Open each flight datagram with SERVER_HS and collect its CRYPTO frames into
 * the reassembler, in forward or reverse datagram order. */
static u8 g_sb_split_crecv_mem[2 * CRECV_BUF];

static void sb_split_collect(struct sb_split_fix* f, int reverse, crecv* cr) {
  const initial_keys* shs;
  aes128              hp;
  usz                 offs[WIRED_SRVBOOT_FLIGHT_MAX], off = 0;
  CHECK(keysched_get(&f->s.sched, KS_SERVER_HS, &shs) == 1);
  aes128_init(&hp, shs->hp);
  protect_keys pk = {shs, &hp, 0};
  for (usz i = 0; i < f->out.dgram_count; i++) {
    offs[i] = off;
    off += f->out.dgram_len[i];
  }
  crecv_init(cr, g_sb_split_crecv_mem, CRECV_BUF);
  for (usz k = 0; k < f->out.dgram_count; k++) {
    usz        i = reverse ? f->out.dgram_count - 1 - k : k;
    wired_span frames;
    CHECK(
        hspkt_open(
            &pk, wired_mspan_of(f->hs + offs[i], f->out.dgram_len[i]), 0,
            &frames) == 1);
    CHECK(crecv_collect(cr, g_sb_split_crecv_mem, frames.p, frames.n) == 1);
  }
}

/* Walk the reassembled EncryptedExtensions..CertificateVerify into the
 * transcript, then check the trailing server Finished against it
 * (RFC 9846 4.5.3). */
static void sb_split_check_finished(
    const crecv* cr, transcript* tr, const u8 s_traffic[32]) {
  const u8* fl;
  usz       fln, p = 0;
  u8        th[32];
  crecv_message(cr, g_sb_split_crecv_mem, &fl, &fln);
  CHECK(fln > 0);
  while (p + 4 <= fln && fl[p] != HS_FINISHED) {
    usz mlen = 4 + (((usz)fl[p + 1] << 16) | ((usz)fl[p + 2] << 8) | fl[p + 3]);
    CHECK(p + mlen <= fln);
    if (p + mlen > fln) {
      return; /* garbled reassembly: already FAILed above */
    }
    transcript_add(tr, fl + p, mlen);
    p += mlen;
  }
  CHECK(p + 4 <= fln);
  if (p + 4 > fln) {
    return; /* no Finished found: already FAILed above */
  }
  transcript_hash(tr, th);
  CHECK(tls_finished_check(s_traffic, th, fl + p + 4) == 1);
}

/* Client side of a split flight: open the server Initial (ServerHello), open
 * each Handshake datagram in the given order, reassemble the CRYPTO stream by
 * offset (RFC 9000 19.6), and verify the server Finished over the reassembled
 * transcript with independently derived client-side secrets — the handshake
 * completes only if every chunk landed at its correct stream offset. */
static void sb_split_client_handshake(int reverse) {
  static struct sb_split_fix f;
  serverhello_out            sho;
  wired_span                 shv;
  u8         sh_pub[32], shared[32], hsec[32], th[32], s_traffic[32];
  transcript tr;
  crecv      cr;
  sb_split_boot(&f);
  CHECK(f.out.dgram_count >= 2);
  {
    clientwire_open_in oin = {
        wired_span_of(g_scid, 6), wired_mspan_of(f.ini, f.iob.len), 0};
    CHECK(client_open_initial_wire(&oin, &shv) == 1);
  }
  CHECK(tls_parse_server_hello(shv, sh_pub, &sho) == 1);
  wired_x25519(shared, f.cpriv, sh_pub);
  tls_handshake_secret(shared, hsec);
  transcript_init(&tr);
  transcript_add(&tr, f.ch, f.ch_len);
  transcript_add(&tr, shv.p, shv.n);
  transcript_hash(&tr, th);
  {
    hkdf_label shl = {"s hs traffic", 12, {th, 32}};
    hkdf_expand_label(hsec, &shl, wired_mspan_of(s_traffic, 32));
  }
  sb_split_collect(&f, reverse, &cr);
  sb_split_check_finished(&cr, &tr, s_traffic);
}

/* In-order delivery reassembles and completes. */
static void test_srvboot_split_flight_reassembled(void) {
  sb_split_client_handshake(0);
}

/* Reversed delivery still reassembles by CRYPTO offset and completes. */
static void test_srvboot_split_flight_out_of_order(void) {
  sb_split_client_handshake(1);
}

/* RFC 9000 18.2 / 9.6: a preferred_address is offered only with a non-zero
 * connection ID inside it -- the connection's spare, issued at the same
 * non-zero length as its own SCID -- never with an empty one. */
static void test_srvboot_pref_addr_needs_nonzero_cid(void) {
  static wired_server  s;
  static wired_srvloop l;
  wired_srvboot_id     id;
  u8                   seed[32], rnd[32];
  u8                   v4[4] = {10, 0, 0, 1}, v6[16] = {0};
  wired_srvboot_conn   conn = {&s, &l};
  sb_make_id(&id, seed, rnd);
  id.pref_v4          = v4;
  id.pref_v6          = v6;
  s.sdrv.pref_cid_len = 0;
  l.spare_cid_len     = 0; /* no spare drawn: nothing to put in the TP */
  srvboot_arm_pref_addr(&conn, &id);
  CHECK(s.sdrv.pref_cid_len == 0);
  l.spare_cid_len = id.scid_len;
  srvboot_arm_pref_addr(&conn, &id);
  CHECK(id.scid_len != 0);
  CHECK(s.sdrv.pref_cid_len == id.scid_len);
  s.sdrv.pref_cid_len = 0;
}

void test_h3_loopback(void) {
  test_loopback_initial_datagram();
  test_loopback_wire_confirm_and_get();
  test_srvboot_accept();
  test_srvboot_accept_after_retry_binds_odcid();
  test_srvboot_reply_dcid_is_client_scid();
  test_srvboot_reply_dcid_empty_client_scid();
  test_srvboot_rejects_non_initial();
  test_srvboot_acks_actual_initial_pn();
  test_srvboot_vneg_responds_to_alien_version();
  test_srvboot_vneg_not_owed_for_v2();
  test_srvboot_vneg_guards();
  test_srvboot_vneg_echoes_255_byte_cids();
  test_srvboot_pref_addr_needs_nonzero_cid();
  test_srvboot_acc_rejects_other_scid();
  test_bootacc_split_two_datagrams();
  test_bootacc_zerortt_buffered_verbatim();
  test_bootacc_zerortt_coalesced_with_initial_buffered();
  test_bootacc_zerortt_overflow_dropped();
  test_bootacc_zerortt_cleared_on_reset();
  test_bootacc_zerortt_interleaved_with_initial();
  test_bootacc_out_of_order();
  test_bootacc_foreign_dcid_ignored();
  test_bootacc_duplicate_idempotent();
  test_bootacc_pn_monotone_ack_max();
  test_bootacc_overflow_chunk_ignored();
  test_bootacc_coalesced_initials();
  test_srvboot_partial_ack_builds_and_advances_pn();
  test_srvboot_partial_ack_needs_opened_packet();
  test_srvboot_acc_allows_switched_dcid();
  test_srvboot_refusal_closes_unservable();
  test_srvboot_hrr_then_ch2_accepts();
  test_srvboot_refusal_after_hrr_takes_fresh_pn();
  test_srvboot_refusal_after_partial_ack_takes_fresh_pn();
  test_srvboot_initial_pns_increase_ack_hrr_ack_refusal();
  test_srvboot_fresh_hrr_is_pn1_then_flight_next();
  test_srvboot_hrr_v2_switch_accepts_ch2_with_v1_chosen();
  test_srvboot_refusal_after_hrr_uses_switched_version();
  test_srvboot_partial_ack_after_hrr_uses_switched_version();
  test_srvboot_ch2_changing_version_is_refused();
  test_srvboot_failed_hrr_seal_keeps_original_version();
  test_srvrun_hrr_lost_ch1_retransmit_resends_hrr();
  test_srvrun_hrr_ch2_retransmit_not_closed();
  test_srvrun_hrr_split_ch2_fragment_acked();
  test_srvrun_hrr_ignores_crypto_placed_before_it();
  test_srvboot_initial_ack_carries_ecn_counts();
  test_srvboot_refusal_reports_missing_tp_ext();
  test_srvboot_split_flight_datagrams();
  test_srvboot_split_flight_reassembled();
  test_srvboot_split_flight_out_of_order();
}
