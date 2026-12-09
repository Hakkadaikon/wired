#include "tls/handshake/core/sdrv/sdrv_impl.h"

static u16  sdrv_ch_wanted_group(const sdrv* s, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_may_retry(const sdrv* s, const u8* ch_msg, usz ch_len);
static void sdrv_ch_keyshare_reject(sdrv* s);
static int  sdrv_p256_keypair(sdrv* s);
static int  sdrv_p256_ephemeral(sdrv* s);
static int  sdrv_p256_share_ok(const u8* pub);
static int  sdrv_ch_take_p256(sdrv* s, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_take_x25519(sdrv* s, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_offers(const u8* ch_msg, usz ch_len, u16 g);
static int  sdrv_ch_take_listed(sdrv* s, u16 g, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_group_share(sdrv* s, u16 g, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_share_listed(sdrv* s, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_share_taken(sdrv* s, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_share_bad(sdrv* s, const u8* ch_msg, usz ch_len);
static int  sdrv_ch_share_absent(sdrv* s, const u8* ch_msg, usz ch_len);

/* RFC 9846 4.3.8: the group this ClientHello must use -- after our HRR the
 * one it selected (4.2.2), else the first group of supported_groups this
 * driver implements, in the client's order. 0: none in common, or no
 * supported_groups. */
static u16 sdrv_ch_wanted_group(const sdrv* s, const u8* ch_msg, usz ch_len) {
  wired_span ext;
  if (s->hrr_sent) {
    return s->group;
  }
  if (!sdrv_find_client_ext(ch_msg, ch_len, EXT_SUPPORTED_GROUPS, &ext)) {
    return 0;
  }
  return tls_ext_groups_pick(ext.p, ext.n);
}

/* RFC 9846 4.2.4: an HRR may only steer the client to a group it itself
 * offered, and only once -- a retry is possible when no HRR was sent yet
 * and supported_groups names a group this driver implements. */
static int sdrv_ch_may_retry(const sdrv* s, const u8* ch_msg, usz ch_len) {
  return !s->hrr_sent && sdrv_ch_wanted_group(s, ch_msg, ch_len) != 0;
}

/* No usable key_share and no retry possible: illegal_parameter (alert 47)
 * when the client ignored the HRR it was already sent (RFC 9846 4.2.4
 * forbids a second one), handshake_failure (alert 40) when it offered no
 * group this driver implements. */
static void sdrv_ch_keyshare_reject(sdrv* s) {
  s->last_error = err_crypto(s->hrr_sent ? 47 : 40);
}

/* Fresh P-256 ephemeral pair into server_priv/server_pub. */
static int sdrv_p256_keypair(sdrv* s) {
  return p256_keygen(s->server_priv) &&
         p256_pubkey_encode(s->server_pub, s->server_priv);
}

/* The ephemeral pair drawn; switches the connection's ECDHE group on
 * success. A local failure (RNG) is internal_error (alert 80), not the
 * client's fault. */
static int sdrv_p256_ephemeral(sdrv* s) {
  if (!sdrv_p256_keypair(s)) {
    s->last_error = err_crypto(80);
    return 0;
  }
  s->group = GROUP_SECP256R1;
  return 1;
}

/* The taken share must be a real SEC1 uncompressed on-curve point -- a
 * wrong-length or off-curve secp256r1 share is illegal_parameter
 * (sdrv_ch_share_bad), never an HRR. */
static int sdrv_p256_share_ok(const u8* pub) {
  ec_point p;
  return p256_pubkey_decode(pub, &p);
}

/* RFC 9846 4.3.8.2: take the client's secp256r1 share (kwik offers ONLY
 * P-256) and switch this connection's ECDHE to P-256 with a fresh
 * ephemeral pair; 0 if the share is not a valid SEC1 uncompressed point,
 * or (last_error internal_error) the server's pair cannot be drawn. */
static int sdrv_ch_take_p256(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (!sdrv_take_client_keyshare(
          ch_msg, ch_len, GROUP_SECP256R1, s->client_pub)) {
    return 0;
  }
  return sdrv_p256_share_ok(s->client_pub) && sdrv_p256_ephemeral(s);
}

/* Take the client's x25519 share (32 bytes, RFC 7748); the server's x25519
 * pair is the one sdrv_init installed. */
static int sdrv_ch_take_x25519(sdrv* s, const u8* ch_msg, usz ch_len) {
  return sdrv_take_client_keyshare(ch_msg, ch_len, GROUP_X25519, s->client_pub);
}

/* The client's share for the selected group: BAD (listed but not a valid
 * key), ABSENT (no group in common, or no share for it), TAKEN. */
enum { SDRV_SHARE_BAD = 0, SDRV_SHARE_ABSENT = 1, SDRV_SHARE_TAKEN = 2 };

/* Share takers, indexed by g == GROUP_SECP256R1 (the only two groups
 * tls_ext_groups_pick returns). */
static const sdrv_ch_gate SDRV_SHARE_TAKE[2] = {
    sdrv_ch_take_x25519, sdrv_ch_take_p256};

/* The ClientHello's key_share lists an entry for g, at any key length. */
static int sdrv_ch_offers(const u8* ch_msg, usz ch_len, u16 g) {
  wired_span ks;
  return sdrv_find_client_ext(ch_msg, ch_len, EXT_KEY_SHARE, &ks) &&
         tls_ext_key_share_offers(ks.p + 4, ks.n - 4, g);
}

/* g's listed share taken: TAKEN, or BAD when it is not a valid key for g
 * (RFC 9846 4.3.8.2: wrong length or not on the curve). */
static int sdrv_ch_take_listed(sdrv* s, u16 g, const u8* ch_msg, usz ch_len) {
  return SDRV_SHARE_TAKE[g == GROUP_SECP256R1](s, ch_msg, ch_len)
             ? SDRV_SHARE_TAKEN
             : SDRV_SHARE_BAD;
}

/* RFC 9846 4.3.8: with group g selected from supported_groups first, a
 * ServerHello if the client sent g's share, else a HelloRetryRequest for g
 * (s->group records it). That HRR costs one round trip whenever the
 * client's first implemented group has no share, and the HRR'd connection
 * then refuses early data (RFC 9846 4.3.10). */
static int sdrv_ch_group_share(sdrv* s, u16 g, const u8* ch_msg, usz ch_len) {
  if (g == 0) {
    return SDRV_SHARE_ABSENT;
  }
  if (!sdrv_ch_offers(ch_msg, ch_len, g)) {
    s->group = g;
    return SDRV_SHARE_ABSENT;
  }
  return sdrv_ch_take_listed(s, g, ch_msg, ch_len);
}

/* RFC 9846 4.3.8: "Clients MUST NOT offer any KeyShareEntry values for
 * groups not listed in the client's supported_groups extension"; servers
 * MAY abort with illegal_parameter, and this one does (8446-109): a usable
 * share for an unlisted group is refused rather than ignored. A ClientHello
 * without key_share passes (PSK-only; the ks/groups pairing is its own
 * gate). */
static int sdrv_ch_share_listed(sdrv* s, const u8* ch_msg, usz ch_len) {
  wired_span ks, grp = wired_span_of(0, 0);
  sdrv_find_client_ext(ch_msg, ch_len, EXT_SUPPORTED_GROUPS, &grp);
  if (!sdrv_find_client_ext(ch_msg, ch_len, EXT_KEY_SHARE, &ks) ||
      tls_ext_key_share_listed(ks.p + 4, ks.n - 4, grp)) {
    return 1;
  }
  s->last_error = err_crypto(47);
  return 0;
}

/* The selected group's share is taken: keep processing. */
static int sdrv_ch_share_taken(sdrv* s, const u8* ch_msg, usz ch_len) {
  (void)s;
  (void)ch_msg;
  (void)ch_len;
  return 1;
}

/* RFC 9846 4.3.8.2: the selected group's share is listed but invalid --
 * illegal_parameter, never an HRR -- unless the take already recorded a
 * local failure (internal_error from sdrv_p256_ephemeral). */
static int sdrv_ch_share_bad(sdrv* s, const u8* ch_msg, usz ch_len) {
  (void)ch_msg;
  (void)ch_len;
  if (s->last_error == 0) {
    s->last_error = err_crypto(47);
  }
  return 0;
}

/* No share for the selected group: arm the HRR, or reject when no retry is
 * possible. Always 0 (the caller reads hrr_needed). */
static int sdrv_ch_share_absent(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (!sdrv_ch_may_retry(s, ch_msg, ch_len)) {
    sdrv_ch_keyshare_reject(s);
    return 0;
  }
  sdrv_ch_arm_hrr(s, ch_msg, ch_len);
  return 0;
}

/* What follows each SDRV_SHARE_* outcome. */
static const sdrv_ch_gate SDRV_SHARE_NEXT[3] = {
    [SDRV_SHARE_BAD]    = sdrv_ch_share_bad,
    [SDRV_SHARE_ABSENT] = sdrv_ch_share_absent,
    [SDRV_SHARE_TAKEN]  = sdrv_ch_share_taken,
};

/* The client's key_share for the selected group taken, or (its absence)
 * recorded as "HRR needed" instead of an outright rejection. Returns 1 if
 * the caller should keep processing this ClientHello as a normal (non-HRR)
 * one, 0 if HRR was armed instead (sdrv_hrr_pending is now 1, not an
 * error) or the ClientHello was rejected (last_error set, sdrv_hrr_pending
 * stays 0). */
int sdrv_ch_keyshare_or_arm_hrr(sdrv* s, const u8* ch_msg, usz ch_len) {
  u16 g = sdrv_ch_wanted_group(s, ch_msg, ch_len);
  if (!sdrv_ch_share_listed(s, ch_msg, ch_len)) {
    return 0;
  }
  return SDRV_SHARE_NEXT[sdrv_ch_group_share(s, g, ch_msg, ch_len)](
      s, ch_msg, ch_len);
}
