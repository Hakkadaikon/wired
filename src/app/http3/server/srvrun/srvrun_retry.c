#include "app/http3/server/srvrun/srvrun_gen.h"
#include "app/http3/server/srvrun/srvrun_impl.h"

static void srvrun_resp_rows_clear(srvrun_conn* c);
static void srvrun_conn_fresh(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot);
static void srvrun_conn_wipe(srvrun_conn* c);

/* Mark every resp[] slot as holding no wired_srvbigbuf row (-1; 0 is a real
 * row index -- see the caller's note). */
static void srvrun_resp_rows_clear(srvrun_conn* c) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    c->resp[i].bigbuf_row = -1;
  }
}

/* Start path p, toward peer through socket fd, with nothing kept from an
 * earlier use of its slot (RFC 10069 5: every path has congestion control,
 * RTT and path MTU of its own). */
void srvrun_pth_init(
    const srvrun_cfg* cfg, srvrun_pth* p, const sockaddr* peer, i64 fd) {
  bytes_memset(p, 0, sizeof *p);
  p->peer  = *peer;
  p->tx_fd = fd;
  cc_init_algo(&p->cc, srvrun_cc_algo(cfg));
  ecn_track_init(&p->ecn);
  hystart_init(&p->hs);
  rtt_init(&p->rtt);
  srvrun_pmtu_start(p, cfg->env->no_df);
}

/* The tables srvrun_release_tables zeroes, in member order. */
static const struct {
  usz off;
  usz len;
} srvrun_tables[] = {
    {__builtin_offsetof(srvrun_conn, l.streams),
     sizeof(((srvrun_conn*)0)->l.streams)},
    {__builtin_offsetof(srvrun_conn, l.wt_streams),
     sizeof(((srvrun_conn*)0)->l.wt_streams)},
    {__builtin_offsetof(srvrun_conn, l.wt_uni_streams),
     sizeof(((srvrun_conn*)0)->l.wt_uni_streams)},
    {__builtin_offsetof(srvrun_conn, l.rx_datagrams),
     sizeof(((srvrun_conn*)0)->l.rx_datagrams)},
    {__builtin_offsetof(srvrun_conn, wtsend),
     sizeof(((srvrun_conn*)0)->wtsend)},
};

_Static_assert(
    __builtin_offsetof(srvrun_conn, l.streams) <
            __builtin_offsetof(srvrun_conn, l.wt_streams) &&
        __builtin_offsetof(srvrun_conn, l.wt_streams) <
            __builtin_offsetof(srvrun_conn, l.wt_uni_streams) &&
        __builtin_offsetof(srvrun_conn, l.wt_uni_streams) <
            __builtin_offsetof(srvrun_conn, l.rx_datagrams) &&
        __builtin_offsetof(srvrun_conn, l.rx_datagrams) <
            __builtin_offsetof(srvrun_conn, wtsend),
    "srvrun_tables[] must list the tables in member order");

/* Apply fn to each of c's big tables (srvrun_tables[]): the one list both
 * the release and the claim-time skip walk. */
void srvrun_tables_each(srvrun_conn* c, void (*fn)(void* p, usz n)) {
  for (usz i = 0; i < sizeof srvrun_tables / sizeof srvrun_tables[0]; i++) {
    fn((u8*)c + srvrun_tables[i].off, srvrun_tables[i].len);
  }
}

/* Zero c for a claim. Tables still zero since their release are skipped:
 * rewriting them would fault megabytes of released pages back in. */
static void srvrun_conn_wipe(srvrun_conn* c) {
  u8* b  = (u8*)c;
  usz at = 0;
  if (c->tables_dirty) {
    *c = (srvrun_conn){0};
    return;
  }
  for (usz i = 0; i < sizeof srvrun_tables / sizeof srvrun_tables[0]; i++) {
    bytes_memset(b + at, 0, srvrun_tables[i].off - at);
    at = srvrun_tables[i].off + srvrun_tables[i].len;
  }
  bytes_memset(b + at, 0, sizeof *c - at);
}

/* Wipe the just-claimed slot c (index slot) for a new connection from
 * ctx->peer, bumping its generation. */
static void srvrun_conn_fresh(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  u32 gen = srvrun_conn_gen_next(c->gen);
  srvrun_conn_wipe(c);
  c->tables_dirty  = 1;
  c->gen           = gen;
  c->boot_claim_ms = ctx->now_ms;
  c->qlog_slot     = (u64)slot;
  c->l.qlog_path   = ctx->cfg->qlog_path;
  c->l.qlog_group  = (u64)slot;
  mpath_init(&c->mp, 1, 0);
  c->l.mp = &c->mp;
  srvrun_pth_init(ctx->cfg, &c->pth[0], ctx->peer, srvrun_rx_fd(ctx->cfg));
  /* the {0} slot wipe above left every resp[].bigbuf_row at 0 -- a VALID
   * pool row index. The teardown sweep (srvrun_free_bigbuf_rows) would then
   * release row 0 on behalf of responses that never claimed anything,
   * freeing it out from under another connection mid-delivery. -1 = "holds
   * no row", matching srvrun_resp_claim's own reset. */
  srvrun_resp_rows_clear(c);
  c->aux = (u8)srvrun_rx_aux(ctx->cfg);
}

/* Claim and initialize a fresh slot for dcid: record the peer, and generate
 * this slot's own scid (never cfg->id's fixed one — every slot sharing it
 * would collapse conntable's routing back to a single slot). Returns the slot
 * index, or -1 if claiming fails or scid generation fails (in which case the
 * claimed slot is freed again rather than run with an all-zero scid). */
int srvrun_open_slot(
    const srvrun_step_ctx* ctx, wired_span dcid, int is_initial) {
  int          slot = srvrun_claim_slot(ctx, dcid, is_initial);
  srvrun_conn* c;
  if (slot < 0) {
    return -1;
  }
  c = &ctx->st->conns[slot];
  srvrun_conn_fresh(ctx, c, slot);
  if (srvrun_issue_cid(
          ctx->cfg, ctx->st->table, c->scid, ctx->cfg->id->scid_len)) {
    srvrun_issue_spare_cid(ctx->cfg, ctx->st->table, c);
    return slot;
  }
  conntable_remove(ctx->st->table, WIRED_CONNTABLE_CAP, slot);
  return -1;
}

/* Drive one received datagram: resolve it to a connection slot by DCID (a
 * fresh slot only for an unrecognized DCID on a new Initial, RFC 9000 5.1/7)
 * and serve it there. Silently drops a datagram that matches no slot and
 * cannot claim or initialize a new one. */
/* RFC 9000 8.1.2 forced address validation (the interop retry testcase):
 * Retry-token HMAC keys derive from srvkeys_retry, a per-process CSPRNG
 * seed unless the app set one (wired_srvkeys_set_token_key); the key
 * rotates every KEYRING_PERIOD_SECS and the previous one still verifies
 * (keyring.h). */

/* Seal DCID=h->scid/SCID=scid/token into pkt with a garbage tag; the caller
 * patches the real RFC 9001 5.8 tag in afterward. RFC 9369 4.1: the Retry
 * uses the original version -- the client Initial's own (`version`).
 * Returns bytes written, or 0 on overflow. */
usz srvrun_retry_pkt_build(
    const lhdr* h,
    u32         version,
    const u8    scid[8],
    wired_span  token,
    u8*         pkt,
    usz         cap) {
  retry_desc d = {version, h->scid, wired_span_of(scid, 8), token, pkt};
  return retry_build(pkt, cap, &d);
}

/* RFC 9000 17.2.5.1: the Retry's Source Connection ID "MUST NOT be equal
 * to the Destination Connection ID field of the packet sent by the client"
 * -- a random draw equal to it (2^-64) is flipped to differ. */
void srvrun_retry_scid_distinct(u8 scid[8], wired_span dcid) {
  if (dcid.n == 8 && ct_diffn(scid, dcid.p, 8) == 0) {
    scid[0] ^= 0xff;
  }
}

/* scid + tagged wire token for the Retry answering h, or 0 tn on
 * RNG/overflow failure. RFC 9000 8.1.1: the TOKEN_TAG_RETRY first byte
 * tells it apart from a NEW_TOKEN token when it comes back. */
void srvrun_retry_prep(
    const srvrun_step_ctx* ctx,
    const lhdr*            h,
    u8                     scid[8],
    u8                     token[SRVRUN_RETRY_TOKEN_MAX],
    usz*                   tn) {
  usz n;
  *tn = 0;
  if (!cid_generate(scid, 8)) {
    return;
  }
  srvrun_retry_scid_distinct(scid, h->dcid);
  u8  key[KEYRING_KEY];
  u64 now = wired_clock_epoch_secs();
  keyring_key(srvkeys_retry(), now, 0, key);
  token[0] = TOKEN_TAG_RETRY;
  n        = retrytoken_wire_make(
      key, wired_span_of((const u8*)ctx->peer, sizeof(*ctx->peer)), h->dcid,
      (u32)now, token + 1);
  *tn = n ? 1 + n : 0;
}

/* Assemble the Retry with its real integrity tag and send it: pkt already
 * carries a garbage tag (srvrun_retry_pkt_build); patch in the RFC 9001 5.8
 * tag computed over everything before it, keyed for `version` (RFC 9369
 * 3.3.3). */
void srvrun_retry_finish(
    const srvrun_step_ctx* ctx, const lhdr* h, u32 version, u8* pkt, usz n) {
  retry_tag_ver(
      version, h->dcid, wired_span_of(pkt, n - RETRY_TAG_LEN),
      pkt + n - RETRY_TAG_LEN);
  srvrun_tx(ctx->cfg, srvrun_rx_fd(ctx->cfg), ctx->peer, wired_span_of(pkt, n));
}
