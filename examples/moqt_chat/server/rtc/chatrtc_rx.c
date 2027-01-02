/* The hub's data streams (rtc/chatrtc.h). A lossy relay passes bytes on as
 * they come, so an Object may arrive in pieces: a stream keeps its undecoded
 * tail. A stream that turns out malformed, overlong or not subscribed to is
 * read and dropped. */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

static int chatrtc_rx_is(const chatrtc_rx* r, u64 sid) {
  return (r->tick != 0) & (r->sid == sid);
}

static chatrtc_rx* chatrtc_rx_find(chatrtc_sess* s, u64 sid) {
  for (usz i = 0; i < CHATRTC_RXS; i++) {
    if (chatrtc_rx_is(&s->rx[i], sid)) {
      return &s->rx[i];
    }
  }
  return 0;
}

/* A free slot (tick 0) or the one idle the longest; what comes later on the
 * stream it held is dropped. */
void chatrtc_rx_begin(chatrtc_sess* s, u64 sid) {
  chatrtc_rx* r = &s->rx[0];
  for (usz i = 1; i < CHATRTC_RXS; i++) {
    r = s->rx[i].tick < r->tick ? &s->rx[i] : r;
  }
  r->sid  = sid;
  r->kind = CHATRTC_RX_NEW;
  r->skip = 0;
  r->n    = 0;
  r->tick = ++s->rx_tick;
}

void chatrtc_rx_end(chatrtc_sess* s, u64 sid) {
  chatrtc_rx* r = chatrtc_rx_find(s, sid);
  if (r) {
    r->tick = 0;
  }
}

/* Every whole item in r's buffer, *off past them; less than 0 when the rest
 * cannot be read. */
static int chatrtc_rx_items(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, usz* off) {
  wired_span b  = wired_span_of(r->buf, r->n);
  int        ok = MOQDATA_OK;
  while (ok == MOQDATA_OK && *off < b.n) {
    ok = chatrtc_rx_next(c, s, r, b, off);
  }
  return ok;
}

/* The items go out, the rest moves to the buffer's front. A buffer that
 * stays full holds an item that never gets whole. */
static void chatrtc_rx_parse(chatrtc* c, chatrtc_sess* s, chatrtc_rx* r) {
  usz off = 0;
  int ok  = chatrtc_rx_items(c, s, r, &off);
  if (ok < 0 || r->n - off == sizeof r->buf) {
    r->kind = CHATRTC_RX_DEAD;
    off     = r->n;
  }
  r->n -= off;
  bytes_move_down(r->buf, r->buf + off, r->n);
}

/* Drops what is left of an overlong Object from d. */
static void chatrtc_rx_skip(chatrtc_rx* r, wired_span* d) {
  usz n = (usz)u64_min(r->skip, d->n);
  r->skip -= n;
  *d = bytes_sub(*d, n, d->n);
}

static void chatrtc_rx_fill(chatrtc_rx* r, wired_span* d) {
  usz n = (usz)u64_min(sizeof r->buf - r->n, d->n);
  bytes_memcpy(r->buf + r->n, d->p, n);
  r->n += n;
  *d = bytes_sub(*d, n, d->n);
}

void chatrtc_rx_data(chatrtc* c, chatrtc_sess* s, u64 sid, wired_span d) {
  chatrtc_rx* r = chatrtc_rx_find(s, sid);
  if (!r) {
    return;
  }
  r->tick = ++s->rx_tick;
  while (d.n) { /* each round takes a byte of d at least */
    chatrtc_rx_skip(r, &d);
    chatrtc_rx_fill(r, &d);
    chatrtc_rx_parse(c, s, r);
  }
}
