/* What a data stream or datagram of the hub holds (rtc/chatrtc_rx.c feeds
 * it): its header, its Objects, and whose they are. A take returns
 * MOQDATA_OK, MOQDATA_INSUFFICIENT, or less than 0 for a malformed stream. */
#include "app/moqt/dgram/moqdg.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

typedef void (*chatrtc_obj_fn)(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o);
static const chatrtc_obj_fn chatrtc_obj_to[CHATRTC_KINDS] = {
    [CHATRTC_CHAT]   = chatrtc_msg_obj,
    [CHATRTC_AUDIO]  = chatrtc_dn_obj,
    [CHATRTC_CAMERA] = chatrtc_vdn_obj,
    [CHATRTC_SCREEN] = chatrtc_vdn_obj,
};

/* --- whose Object --- */

static int chatrtc_sub_on(const chatrtc_sub* b) {
  return !b->stale && (b->st == CHATRTC_SUB_SENT || b->st == CHATRTC_SUB_LIVE);
}

/* alias: key is a Track Alias, else the Request ID of a history fill. */
static int chatrtc_sub_match(const chatrtc_sub* b, u64 key, int alias) {
  return chatrtc_sub_on(b) && (alias ? b->alias : b->rid) == key;
}

static void chatrtc_route(
    chatrtc* c, chatrtc_sess* s, u64 key, int alias, const chatrtc_obj* o) {
  for (usz i = 0; i < (usz)CHATRTC_MATES * CHATRTC_KINDS; i++) {
    usz j = i / CHATRTC_KINDS, k = i % CHATRTC_KINDS;
    if (chatrtc_sub_match(&s->mate[j].sub[k], key, alias)) {
      chatrtc_obj_to[k](c, s, j, k, o);
      return;
    }
  }
}

void chatrtc_rx_dgram(chatrtc* c, chatrtc_sess* s, wired_span d) {
  moqdg_obj   g;
  chatrtc_obj o;
  usz         off = 0;
  if (moqdg_take(d, &off, &g) != MOQDATA_OK) {
    return;
  }
  o = (chatrtc_obj){g.group_id, g.props, g.payload};
  chatrtc_route(c, s, g.track_alias, 1, &o);
}

/* --- headers --- */

static int chatrtc_rx_subg_hdr(chatrtc_rx* r, wired_span b, usz* off) {
  moqdata_subhdr h;
  int            ok = moqdata_subhdr_take(b, off, &h);
  if (ok == MOQDATA_OK) {
    r->kind  = CHATRTC_RX_SUBG;
    r->key   = h.track_alias;
    r->group = h.group_id;
    r->seq   = moqdata_objseq_of(h.type);
  }
  return ok;
}

static int chatrtc_rx_fetch_hdr(chatrtc_rx* r, wired_span b, usz* off) {
  int ok = moqfetch_hdr_take(b, off, &r->key);
  if (ok == MOQDATA_OK) {
    r->kind = CHATRTC_RX_FETCH;
    bytes_memset(&r->fseq, 0, sizeof r->fseq);
    r->fseq.d23           = 1;
    r->fseq.eor_timed_out = 1;
  }
  return ok;
}

static int chatrtc_rx_cut_hdr(chatrtc_rx* r, wired_span b, usz* off) {
  (void)r;
  (void)b;
  (void)off;
  return MOQDATA_INSUFFICIENT;
}

/* By MOQDATA_STREAM_*; the others are not for a client. */
static int (*const chatrtc_rx_hdrs[])(chatrtc_rx* r, wired_span b, usz* off) = {
    [MOQDATA_STREAM_INSUFFICIENT] = chatrtc_rx_cut_hdr,
    [MOQDATA_STREAM_FETCH]        = chatrtc_rx_fetch_hdr,
    [MOQDATA_STREAM_SUBGROUP]     = chatrtc_rx_subg_hdr,
    [MOQDATA_STREAM_UNKNOWN]      = 0};

static int chatrtc_rx_hdr(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off) {
  usz at   = *off;
  int type = moqdata_classify(b, &at);
  (void)c;
  (void)s;
  return chatrtc_rx_hdrs[type] ? chatrtc_rx_hdrs[type](r, b, off) : -1;
}

/* --- Objects --- */

static int chatrtc_rx_subg(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off) {
  moqdata_obj m;
  int         ok = moqdata_obj_take(b, off, &r->seq, &m);
  if (ok == MOQDATA_OK) {
    chatrtc_obj o = {r->group, m.props, m.payload};
    chatrtc_route(c, s, r->key, 1, &o);
  }
  return ok;
}

/* An Object longer than the buffer is skipped by its length: the history
 * goes on behind an attachment. */
static int chatrtc_rx_long(chatrtc_rx* r, wired_span b, usz* off) {
  moqfetch_obj m;
  if (b.n - *off < CHATRTC_RX_BUF) {
    return MOQDATA_INSUFFICIENT;
  }
  if (moqfetch_obj_take_head(b, off, &r->fseq, &m) != MOQDATA_OK) {
    return -1;
  }
  r->skip = m.payload.n - (b.n - *off);
  *off    = b.n;
  return MOQDATA_OK;
}

static int chatrtc_rx_fetch(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off) {
  moqfetch_obj m;
  int          ok = moqfetch_obj_take(b, off, &r->fseq, &m);
  if (ok == MOQDATA_INSUFFICIENT) {
    return chatrtc_rx_long(r, b, off);
  }
  if (ok == MOQDATA_OK) {
    chatrtc_obj o = {m.group, m.props, m.payload};
    chatrtc_route(c, s, r->key, 0, &o);
  }
  return ok;
}

static int chatrtc_rx_dead(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off) {
  (void)c;
  (void)s;
  (void)r;
  *off = b.n;
  return MOQDATA_INSUFFICIENT;
}

typedef int (*chatrtc_rx_fn)(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off);
static const chatrtc_rx_fn chatrtc_rx_by_kind[] = {
    [CHATRTC_RX_NEW]   = chatrtc_rx_hdr,
    [CHATRTC_RX_SUBG]  = chatrtc_rx_subg,
    [CHATRTC_RX_FETCH] = chatrtc_rx_fetch,
    [CHATRTC_RX_DEAD]  = chatrtc_rx_dead,
};

int chatrtc_rx_next(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off) {
  return chatrtc_rx_by_kind[r->kind](c, s, r, b, off);
}
