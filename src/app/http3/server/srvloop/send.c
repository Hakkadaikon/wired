#include "app/http3/server/srvloop/send.h"

#include "app/http3/server/srvloop/keys.h"
#include "app/http3/server/srvloop/recv.h"
#include "app/http3/server/srvwire/wire.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "common/diag/error/error.h"
#include "crypto/kdf/keys/keyset.h"
#include "tls/ext/grease/bitset.h"
#include "tls/handshake/core/tls/aead_params.h"
#include "tls/keys/keyupdate/aeadlimit.h"
#include "tls/keys/keyupdate/keyphase.h"
#include "transport/conn/cid/spin/spin.h"
#include "transport/packet/build/hspkt/onertt.h"

/* RFC 9001 5.2: the server Initial is protected with the keys derived from
 * the client's original DCID (odcid), the same value the client opens with --
 * but it is ADDRESSED to in->cli_scid, the client's own SCID (RFC 9000 7.2;
 * possibly zero-length). Writing the odcid into the header instead makes the
 * client discard the reply unread (RFC 9000 5.1) and PTO-retransmit its
 * Initial until it idles out. */
int wired_srvloop_send_initial_ver(
    u32                          version,
    const wired_server*          s,
    const wired_srvloop_send_in* in,
    wired_obuf*                  out) {
  srvwire_seal_in wi = {
      wired_span_of(s->sdrv.odcid, s->sdrv.odcid_len),
      in->cli_scid,
      wired_span_of(s->sdrv.iscid, s->sdrv.iscid_len),
      in->pn,
      in->ack_pn,
      in->payload,
      in->crypto_off,
      in->ect0,
      in->ect1,
      in->ce,
      version};
  return srvwire_seal_initial_ver(version, &wi, out);
}

int wired_srvloop_send_initial(
    const wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out) {
  return wired_srvloop_send_initial_ver(
      sdrv_wire_version(&s->sdrv), s, in, out);
}

/* RFC 9001 5 / 5.1: Handshake flight sealed with the own-direction SERVER_HS,
 * addressed to the client's SCID (RFC 9000 7.2). The key-derivation dcid slot
 * is unused at this level (keys come from the schedule). */
int wired_srvloop_send_handshake(
    const wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out) {
  wired_srvloop_dirkeys dk;
  srvwire_seal_in       wi = {
      wired_span_of((const u8*)0, 0),
      in->cli_scid,
      wired_span_of(s->sdrv.iscid, s->sdrv.iscid_len),
      in->pn,
      in->ack_pn,
      in->payload,
      in->crypto_off,
      in->ect0,
      in->ect1,
      in->ce,
      sdrv_wire_version(&s->sdrv)};
  protect_keys k;
  if (!wired_srvloop_seal_keys(s, LEVEL_HANDSHAKE, &dk)) {
    return 0;
  }
  k = (protect_keys){dk.keys, &dk.hp, 0};
  return srvwire_seal_handshake_suite(s->sdrv.cipher_suite, &k, &wi, out);
}

/* RFC 9001 6.2: this endpoint's send-side generation (s->ku_send.cur,
 * advanced by onertt_rotate_send once a peer Key Update is confirmed --
 * RFC 9001 "MUST update its send keys to the corresponding key phase in
 * response"). Falls back to the schedule's fixed generation-0 SERVER_AP only
 * if seeding kuswitch itself failed (should not happen once confirmed; a
 * missing key still fails closed). dk's storage is owned by the caller
 * (wired_srvloop_send_onertt's own stack frame) so the initial_keys*
 * this writes into *out stays valid past this call -- writing dk here
 * instead of taking it as a local would leave *out pointing at a returned
 * stack frame. */
static int send_onertt_keys(
    const wired_server* s, wired_srvloop_dirkeys* dk, protect_keys* out) {
  if (s->ku_seeded) {
    /* the suite build reads the raw header-protection key or kx_send,
     * never an aes128 schedule */
    *out = (protect_keys){&s->ku_send.cur, 0, xkeys_usable(&s->kx_send)};
    return 1;
  }
  if (!wired_srvloop_seal_keys(s, LEVEL_ONERTT, dk)) {
    return 0;
  }
  *out = (protect_keys){dk->keys, &dk->hp, 0};
  return 1;
}

/* RFC 9001 6.3: the Key Phase bit the wire carries is this endpoint's
 * current send-side generation; 0 (generation 0's phase) before kuswitch is
 * seeded, matching send_onertt_keys's own fallback. */
static int send_onertt_phase(const wired_server* s) {
  return s->ku_seeded ? keyphase_bit(s->ku_send.generation) : 0;
}

/* RFC 9001 6.1/6.2/6.5: a self-initiated update needs real generation-0
 * keys seeded (the handshake confirmed), the peer caught up to the previous
 * one (its recv generation equal to the send generation), and the run loop's
 * "SHOULD wait three times the PTO" after the ACK confirming it (ku_wait). */
static int ku_can_initiate(const wired_server* s) {
  return s->ku_seeded && s->ku_send.generation == s->ku.generation &&
         !s->ku_wait;
}

/* RFC 9001 6.6: "RECOMMENDED that endpoints immediately close the
 * connection with ... AEAD_LIMIT_REACHED before reaching a state where key
 * updates are not possible" -- the limit is near and the peer has not yet
 * followed the previous update, so latch the close while the remaining
 * margin can still seal it. */
static int ku_limit_near_stuck(const wired_server* s, int chacha) {
  return aead_needs_update(
             s->ku_send_count + SRVLOOP_KU_CLOSE_MARGIN, chacha) &&
         !ku_can_initiate(s);
}

static void ku_note_limit_near(wired_server* s, int chacha) {
  if (ku_limit_near_stuck(s, chacha) && !s->ku_error) {
    s->ku_error = ERR_AEAD_LIMIT_REACHED;
  }
}

/* RFC 9001 6.6: once the confidentiality limit for the negotiated AEAD is
 * reached, the current keys MUST NOT seal another packet -- initiate a Key
 * Update (6.1) if allowed, else refuse. Returns 1 if sealing may proceed. */
static int ku_limit_gate(wired_server* s) {
  int chacha = aead_is_chacha(s->sdrv.cipher_suite);
  ku_note_limit_near(s, chacha);
  if (!aead_needs_update(s->ku_send_count, chacha)) {
    return 1;
  }
  if (!ku_can_initiate(s)) {
    return 0;
  }
  srvloop_ku_rotate_send(s);
  return 1;
}

/* RFC 9000 10.3: the shortest payload that makes the packet 22 bytes longer
 * than the connection ID the server asks the peer to use (its own iscid),
 * so it cannot be told apart from a Stateless Reset. The short header
 * always carries a 4-byte packet number. */
#define SEND_PAD_MAX 40

static usz send_onertt_min_payload(
    const wired_server* s, const wired_srvloop_send_in* in) {
  usz fixed = 5u + in->cli_scid.n + aead_tag_len(s->sdrv.cipher_suite);
  usz want  = 22u + s->sdrv.iscid_len;
  return want > fixed ? want - fixed : 0;
}

/* pl, or a copy into buf led by enough PADDING frames (0x00) to reach min:
 * leading, so a trailing STREAM frame without a Length still ends the
 * packet. */
static wired_span send_onertt_padded(wired_span pl, usz min, u8* buf) {
  usz pad;
  if (pl.n >= min) {
    return pl;
  }
  pad = min - pl.n;
  bytes_memset(buf, 0, pad);
  bytes_memcpy(buf + pad, pl.p, pl.n);
  return wired_span_of(buf, min);
}

/* RFC 9001 5 / 5.1 / 6: 1-RTT payload sealed with the own-direction
 * SERVER_AP, its Key Phase bit set to this endpoint's current send-side
 * generation (hspkt_onertt_build's byte0 has no way to infer the
 * phase from the keys alone -- the wire bit is the only signal a peer
 * uses to detect an update, RFC 9001 6.3). */
/* RFC 9287 3.1: toward a client that advertised grease_quic_bit, clear the
 * QUIC Bit on about half the 1-RTT packets, the choice keyed by this
 * connection's secret seed so an observer cannot predict it. shortcut: a
 * multiply-mix of seed^pn, not a PRF; swap in a keyed hash if the bit must
 * resist analysis. */
static int send_onertt_clear_bit(const wired_server* s, u64 pn) {
  u64 x = (s->grease_seed ^ pn) * 0x9e3779b97f4a7c15ull;
  return greasebit_may_clear(s->sdrv.peer_grease_quic_bit) && (x >> 63);
}

/* RFC 9000 17.4: the server reflects the spin bit it last saw, unless the
 * current path / peer ID drew spin disablement (then its random value). */
static int send_onertt_spin(const wired_server* s) {
  int i = s->tx_slot;
  return spin_outgoing_ex(1, s->spin_rx[i], s->spin_off[i], s->spin_rand[i]);
}

static int send_onertt_seal(
    const wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out) {
  wired_srvloop_dirkeys dk;
  protect_keys          pk;
  u8                    buf[SEND_PAD_MAX];
  hspkt_onertt_desc     d = {
      in->cli_scid,
      in->pn,
      send_onertt_padded(in->payload, send_onertt_min_payload(s, in), buf),
      send_onertt_phase(s),
      send_onertt_spin(s),
      send_onertt_clear_bit(s, in->pn),
      s->tx_path_id};
  if (!send_onertt_keys(s, &dk, &pk)) {
    return 0;
  }
  return hspkt_onertt_build_suite(s->sdrv.cipher_suite, &pk, &d, out);
}

/* After ku_limit_gate (which may have rotated the send keys): kx_send
 * follows ku_send.cur. Before the keys are seeded it stays off. */
static void send_onertt_sync_keys(wired_server* s) {
  if (s->ku_seeded) {
    xkeys_sync(&s->kx_send, s->sdrv.cipher_suite, &s->ku_send.cur);
  }
}

int wired_srvloop_send_onertt(
    wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out) {
  if (!ku_limit_gate(s)) {
    return 0;
  }
  send_onertt_sync_keys(s);
  if (!send_onertt_seal(s, in, out)) {
    return 0;
  }
  s->ku_send_count++; /* RFC 9001 6.6: one more packet under these keys */
  /* RFC 9001 6.1 */
  s->ku_send_lo_pn[s->tx_slot] = u64_min(s->ku_send_lo_pn[s->tx_slot], in->pn);
  return 1;
}
