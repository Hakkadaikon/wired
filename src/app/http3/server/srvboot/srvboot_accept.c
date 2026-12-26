#include "app/http3/server/srvboot/srvboot_impl.h"

static void srvboot_arm_pref_addr(
    const wired_srvboot_conn* conn, const wired_srvboot_id* id);
static int srvboot_acc_start(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a);
static usz  srvboot_ch1_total(const wired_srvboot_acc* a);
static void srvboot_hrr_arm(wired_srvboot_acc* a);
static int  srvboot_hrr(
    const wired_srvboot_conn* conn,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out);
static int srvboot_flight_adopted(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out);
static int srvboot_accept_reply(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out);
static u64 srvboot_refusal_error(u64 error_code);

/* RFC 9000 9.6: arm the preferred_address transport parameter when the
 * operator configured one AND this connection drew a spare CID to migrate
 * with -- the parameter's CID slot carries the spare (sequence 1), so the
 * confirmation flight's NEW_CONNECTION_ID frame stands down for it
 * (spare_cid_in_tp; see respond.c's append_ncid_frame). */
static void srvboot_arm_pref_addr(
    const wired_srvboot_conn* conn, const wired_srvboot_id* id) {
  sdrv_pref_addr p;
  if (!id->pref_v4 || !conn->l->spare_cid_len) {
    return;
  }
  p = (sdrv_pref_addr){
      id->pref_v4,
      id->pref_v4_port,
      id->pref_v6,
      id->pref_v6_port,
      conn->l->spare_cid,
      conn->l->spare_cid_len,
      conn->l->spare_cid_token};
  sdrv_set_preferred_address(&conn->s->sdrv, &p);
  conn->l->spare_cid_in_tp = 1;
}

/* Init the server/loop from the bound header and fold the reassembled
 * ClientHello. After a HelloRetryRequest the server/loop are already
 * initialized (re-running wired_server_init would erase the driver's
 * hrr_sent state) and the message to fold is ClientHello2 at hrr_off. */
static int srvboot_acc_start(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a) {
  wired_span ch;
  crecv_message_at(&a->cr, a->cr_mem, a->hrr_off, &ch.p, &ch.n);
  if (a->hrr_off == 0 && !srvboot_init(conn, id, &a->hdr)) {
    return 0;
  }
  /* RFC 9368 2.2: the version the client's first Initial arrived in --
   * the baseline sdrv validates its version_information's Chosen against
   * and replies in when nothing better is negotiated. */
  sdrv_set_client_version(&conn->s->sdrv, a->hdr.version);
  srvboot_arm_pref_addr(conn, id);
  return wired_server_recv_initial(conn->s, ch.p, ch.n);
}

/* RFC 9846 4: the full length (header included) of the leading handshake
 * message in the accumulator -- ClientHello1's size, which is where the
 * retried ClientHello2 starts on the crypto stream. */
static usz srvboot_ch1_total(const wired_srvboot_acc* a) {
  const u8* ch;
  usz       n;
  crecv_message(&a->cr, a->cr_mem, &ch, &n);
  return 4 + ((usz)ch[1] << 16 | (usz)ch[2] << 8 | ch[3]);
}

/* The HelloRetryRequest is out: ClientHello2 starts where ClientHello1
 * ended. RFC 9846 4.2.2: ClientHello2 exists only in answer to the HRR, so
 * CRYPTO already placed past ClientHello1 is not part of it -- dropped, or
 * it would pass for (and be reassembled into) ClientHello2. */
static void srvboot_hrr_arm(wired_srvboot_acc* a) {
  a->hrr_off = srvboot_ch1_total(a);
  crecv_truncate(&a->cr, a->cr_mem, a->hrr_off);
}

/* RFC 9846 4.2.4: seal the HelloRetryRequest the just-folded ClientHello1
 * owes as one server Initial, acking ClientHello1's packet number, and arm
 * the accumulator for ClientHello2. Its pn follows the accept flight's rule
 * (wired_srvboot_flight_pn): 1, the slot that flight would have used, or
 * the next unused pn once a partial-ClientHello ACK went out first -- RFC
 * 9000 12.3: packet numbers in a space only increase. The post-retry flight
 * takes a fresh pn after it. The caller caches the sealed datagram and
 * resends those bytes as they are; it is never sealed a second time. */
static int srvboot_hrr(
    const wired_srvboot_conn* conn,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out) {
  u8                    hrr[SRVBOOT_SH_MAX];
  wired_obuf            hob = obuf_of(hrr, sizeof hrr);
  wired_srvloop_send_in in0;
  u32                   ver = sdrv_wire_version(&conn->s->sdrv);
  if (!wired_server_build_hrr(conn->s, &hob)) {
    return 0;
  }
  in0 = (wired_srvloop_send_in){
      wired_span_of(conn->l->cli_scid, conn->l->cli_scid_len),
      wired_srvboot_flight_pn(a), /* before hrr_off is armed below */
      (i64)a->largest_pn,
      wired_span_of(hrr, hob.len),
      0,
      a->ecn_ect0,
      a->ecn_ect1,
      a->ecn_ce};
  /* RFC 9368 2.3: the HelloRetryRequest is part of the server's first
   * flight, so it already goes out in the negotiated compatible version --
   * and, once it sealed, so does every other Initial of this boot. A
   * failed seal showed the client nothing: the version stays unswitched. */
  if (!wired_srvloop_send_initial_ver(ver, conn->s, &in0, out->initial)) {
    return 0;
  }
  a->switched_version = ver;
  srvboot_hrr_arm(a);
  a->ini_tx_off    = hob.len; /* the ServerHello continues past the HRR */
  out->dgram_count = 0;       /* no Handshake flight yet -- Initial only */
  return WIRED_SRVBOOT_HRR;
}

/* Seal the accept flight in the version the driver negotiated, through the
 * acceptor's one Initial-version rule (srvboot_acc_ini_version). The driver
 * does not compare ClientHello2's version_information with ClientHello1's
 * (RFC 9846 4.1.2 requires them equal), so its pick can move after a
 * HelloRetryRequest: srvboot_acc_adopt then refuses rather than sending a
 * flight in another version than the HRR's. A flight that failed to seal
 * showed the client nothing, so the adoption is undone for the refusal. */
static int srvboot_flight_adopted(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out) {
  u32 was = a->switched_version;
  if (!srvboot_acc_adopt(a, sdrv_wire_version(&conn->s->sdrv))) {
    /* RFC 9846 6.2 illegal_parameter: ClientHello2's version_information is
     * inconsistent with ClientHello1's -- the code the refusal reports. */
    conn->s->sdrv.last_error = err_crypto(47);
    return 0;
  }
  if (srvboot_flight(conn, id, a, out)) {
    return 1;
  }
  a->switched_version = was;
  return 0;
}

/* RFC 10069 4: both sides offer the extension, and one of the Initials up to
 * the complete ClientHello held one of its frames: PROTOCOL_VIOLATION (RFC
 * 9000 12.4), known only now that the ClientHello is read. */
static int srvboot_mp_misplaced(sdrv* d, const wired_srvboot_acc* a) {
  if (!d->mp_on || !a->mp_cut) {
    return 0;
  }
  d->last_error = ERR_PROTOCOL_VIOLATION;
  return 1;
}

/* The accumulator is complete and folded -- seal what the driver decided:
 * a HelloRetryRequest (no usable key_share offered) or the accept flight. */
static int srvboot_accept_reply(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out) {
  if (srvboot_mp_misplaced(&conn->s->sdrv, a)) {
    return 0;
  }
  out->client_pn = a->largest_pn;
  if (sdrv_hrr_pending(&conn->s->sdrv)) {
    return srvboot_hrr(conn, a, out);
  }
  return srvboot_flight_adopted(conn, id, a, out);
}

int wired_srvboot_accept_acc(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out) {
  if (!wired_srvboot_acc_complete(a)) {
    return 0;
  }
  if (!srvboot_acc_start(conn, id, a)) {
    return 0;
  }
  return srvboot_accept_reply(conn, id, a, out);
}

/* error_code, or the generic fallback when the caller had no specific
 * cause (0). */
static u64 srvboot_refusal_error(u64 error_code) {
  if (error_code) {
    return error_code;
  }
  return SRVBOOT_REFUSAL_DEFAULT_ERROR;
}

usz wired_srvboot_refusal(
    wired_srvboot_acc* a, wired_span scid, u64 error_code, u8* out, usz cap) {
  u8               fr[8];
  conn_close_frame f  = {0, srvboot_refusal_error(error_code), 0, 0, 0};
  usz              fn = frame_put_conn_close(fr, sizeof fr, &f);
  wired_obuf       ob = obuf_of(out, cap);
  srvwire_seal_in  wi = {
      wired_span_of(a->hdr.dcid, a->hdr.dcid_len),
      wired_span_of(a->hdr.scid, a->hdr.scid_len),
      scid,
      wired_srvboot_flight_pn(a), /* RFC 9000 12.3: never a reused pn */
      (i64)a->largest_pn,
      wired_span_of(fr, fn),
      0,
      0,
      0,
      0,
      srvboot_acc_ini_version(a)};
  if (fn == 0) {
    return 0;
  }
  if (!srvwire_seal_initial_frames(&wi, &ob)) {
    return 0;
  }
  return ob.len;
}
