#include "app/http3/server/srvrun/srvrun_impl.h"

/* RFC 9000 8.1.3: NEW_TOKEN address validation tokens, as this server
 * issues and accepts them: TOKEN_TAG_NEWTOKEN (8.1.1: told apart from a
 * Retry token by its first byte) || the newtoken wire token (unique nonce,
 * issue time, HMAC). */

static void srvrun_newtok_bind(
    const sockaddr* a, u32 version, u8 out[SRVRUN_NEWTOK_BIND]);
static int srvrun_newtok_tagged(wired_span token);
static int srvrun_newtok_confirmed_now(
    const srvrun_conn* c, const srvrun_newtok_mark* m);
static int srvrun_newtok_moved(srvrun_conn* c, const srvrun_newtok_mark* m);
static int srvrun_newtok_due(const srvrun_cfg* cfg, const srvrun_conn* c);

/* RFC 9000 8.1.4: bound to the client's IP address only (a later
 * connection arrives from a fresh ephemeral port, so the port is left out),
 * and RFC 9369 5 to the QUIC version it was issued on. */
static void srvrun_newtok_bind(
    const sockaddr* a, u32 version, u8 out[SRVRUN_NEWTOK_BIND]) {
  bytes_memcpy(out, a->addr, sizeof a->addr);
  be_put_be32(out + sizeof a->addr, version);
}

usz srvrun_newtok_make(
    const sockaddr* peer, u32 version, u64 now, u8 out[SRVRUN_NEWTOK_LEN]) {
  u8 b[SRVRUN_NEWTOK_BIND];
  srvrun_newtok_bind(peer, version, b);
  out[0] = TOKEN_TAG_NEWTOKEN;
  if (!newtoken_wire_make(
          srvkeys_newtoken(), wired_span_of(b, sizeof b), now, out + 1)) {
    return 0;
  }
  return SRVRUN_NEWTOK_LEN;
}

/* The entry of tok_addr that a takes: the one with its IP address, a free one
 * or the oldest. */
static int srvrun_newtok_entry(const srvrun_conn* c, const sockaddr* a) {
  int i = 0;
  while (i < c->tok_addrs &&
         ct_diffn(c->tok_addr[i].addr, a->addr, sizeof a->addr) != 0) {
    i++;
  }
  return (int)u64_min((u64)i, WIRED_PATH_SLOTS - 1);
}

void srvrun_newtok_note(srvrun_conn* c, const sockaddr* a) {
  int i        = srvrun_newtok_entry(c, a);
  c->tok_addrs = (u8)u64_max(c->tok_addrs, (u64)i + 1);
  for (; i > 0; i--) {
    c->tok_addr[i] = c->tok_addr[i - 1];
  }
  c->tok_addr[0] = *a;
  if (!c->l.mp_on) {
    c->tok_addrs = 1;
  }
}

usz srvrun_newtok_make_all(
    const srvrun_conn* c, u64 now, u8 out[SRVRUN_NEWTOK_MAX]) {
  u8  b[SRVRUN_NEWTOK_BIND];
  u32 version = sdrv_wire_version(&c->s.sdrv);
  usz n       = srvrun_newtok_make(&c->tok_addr[0], version, now, out);
  for (int i = 1; n && i < c->tok_addrs; i++) {
    srvrun_newtok_bind(&c->tok_addr[i], version, b);
    n = 1 + newtoken_wire_add(
                srvkeys_newtoken(), wired_span_of(b, sizeof b), out + 1, n - 1);
  }
  return n;
}

static int srvrun_newtok_tagged(wired_span token) {
  return token.n != 0 && token.p[0] == TOKEN_TAG_NEWTOKEN;
}

/* RFC 9000 8.1.3/8.1.4, RFC 9369 5: token is one of ours, unexpired,
 * presented from the address and in the version it was issued for, and on
 * its first use. Anything else leaves the address unvalidated. */
int srvrun_newtok_ok(
    const sockaddr* peer, u32 version, wired_span token, u64 now) {
  u8         b[SRVRUN_NEWTOK_BIND];
  u64        issued_at;
  wired_span nonce;
  if (!srvrun_newtok_tagged(token)) {
    return 0;
  }
  srvrun_newtok_bind(peer, version, b);
  if (!newtoken_wire_verify(
          srvkeys_newtoken(), wired_span_of(b, sizeof b),
          wired_span_of(token.p + 1, token.n - 1), now, &issued_at, &nonce)) {
    return 0;
  }
  /* RFC 9000 8.1.4: single use per token nonce, across srvworkers too. An
   * entry is recorded at use (>= issue) and kept the token lifetime, so it
   * outlives the token; a ring full of live ones refuses (unvalidated).
   * +1: the token passes while now - issued_at <= MAX_AGE but an entry may
   * be evicted at now >= at + life, so with life = MAX_AGE a token used in
   * its issue second could be accepted again in its last valid second. */
  return zerortt_seen_check_live(
      srvkeys_newtoken_seen(), nonce, now, NEWTOKEN_MAX_AGE_SECS + 1);
}

/* One 1-RTT packet carrying a NEW_TOKEN frame (RFC 9000 19.7) for c's send-path
 * peer and the addresses before it, or 0. RFC 9000 13.3: kept and resent until
 * its packet is acknowledged (srvrun_seal_kept), like the other control frames.
 */
usz srvrun_newtok_seal(srvrun_conn* c, u64 now, u8* out, usz cap) {
  u8              tok[SRVRUN_NEWTOK_MAX], pl[SRVRUN_NEWTOK_MAX + 4];
  new_token_frame f  = {0, tok};
  wired_obuf      ob = obuf_of(out, cap);
  srvrun_newtok_note(c, &c->pth[c->l.txp].peer);
  f.length = srvrun_newtok_make_all(c, now, tok);
  if (!f.length) {
    return 0;
  }
  return srvrun_seal_kept(c, pl, new_token_encode(pl, sizeof pl, &f), &ob)
             ? ob.len
             : 0;
}

srvrun_newtok_mark srvrun_newtok_mark_of(const srvrun_conn* c) {
  return (srvrun_newtok_mark){
      c->pth[c->l.rxp].path.last_valid, (u8)c->l.hs_done_sent,
      c->pth[c->l.rxp].path.seeded};
}

/* RFC 9000 8.1.3: this step confirmed the handshake (HANDSHAKE_DONE went
 * out). */
static int srvrun_newtok_confirmed_now(
    const srvrun_conn* c, const srvrun_newtok_mark* m) {
  return !m->confirmed && c->l.hs_done_sent;
}

/* RFC 9000 9.3: this step validated another path than the one before (a
 * new client address). It is noted here: the token may leave to another one. */
static int srvrun_newtok_moved(srvrun_conn* c, const srvrun_newtok_mark* m) {
  const pathsel_key* k = &c->pth[c->l.rxp].path.last_valid;
  if (!m->seeded || pathsel_key_eq(&m->valid, k)) {
    return 0;
  }
  srvrun_newtok_note(c, &k->peer);
  return 1;
}

/* Owed, and the path it would go out on is the validated one (the token is
 * bound to the address it is sent to). */
static int srvrun_newtok_due(const srvrun_cfg* cfg, const srvrun_conn* c) {
  pathsel_key k = srvrun_send_key(cfg, c);
  return c->newtok_owed && srvrun_path_is_valid(c, &k);
}

/* RFC 9000 8.1.3 / 9.3: one NEW_TOKEN per confirmation or newly validated
 * address; srvrun_newtok_seal keeps it for resending until acknowledged. */
void srvrun_send_new_token(
    const srvrun_step_ctx* ctx, srvrun_conn* c, const srvrun_newtok_mark* m) {
  u8  out[SRVRUN_RST_PL + 64]; /* + short header and tag */
  int moved = srvrun_newtok_moved(c, m);
  usz n;
  c->newtok_owed |= (u8)(srvrun_newtok_confirmed_now(c, m) | moved);
  if (!srvrun_newtok_due(ctx->cfg, c)) {
    return;
  }
  c->newtok_owed = 0;
  n = srvrun_newtok_seal(c, wired_clock_epoch_secs(), out, sizeof out);
  if (n != 0) {
    srvrun_send(ctx->cfg, c, wired_span_of(out, n), "new token sent\n");
  }
}
