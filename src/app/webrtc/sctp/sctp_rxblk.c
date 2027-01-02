#include "app/webrtc/sctp/sctp_impl.h"

/* Bytes in chained blocks of one size: both stores, and the receive one. */

u16 sctp_chain_blocks(const sctp_chain* h, usz len) {
  return (u16)((len + h->size - 1) / h->size);
}

void sctp_chain_init(const sctp_chain* h, usz n) {
  *h->nfree = (u16)n;
  *h->free  = 0;
  for (usz i = 0; i < n; i++) {
    h->next[i] = (u16)(i + 1);
  }
}

/* Copy data into free blocks, of which there are enough; the chain stays
 * linked through next. */
u16 sctp_chain_put(const sctp_chain* h, wired_span data) {
  u16 first = *h->free;
  for (usz off = 0; off < data.n; off += h->size) {
    usz n = u64_min(data.n - off, h->size);
    bytes_memcpy(h->blk + *h->free * h->size, data.p + off, n);
    *h->free = h->next[*h->free];
  }
  *h->nfree = (u16)(*h->nfree - sctp_chain_blocks(h, data.n));
  return first;
}

void sctp_chain_free(const sctp_chain* h, u16 first, usz len) {
  u16 n    = sctp_chain_blocks(h, len);
  u16 last = first;
  for (u16 i = 1; i < n; i++) {
    last = h->next[last];
  }
  h->next[last] = *h->free;
  *h->free      = first;
  *h->nfree     = (u16)(*h->nfree + n);
}

void sctp_chain_get(const sctp_chain* h, u16 first, usz len, u8* out) {
  for (usz off = 0; off < len; off += h->size) {
    bytes_memcpy(
        out + off, h->blk + first * h->size, u64_min(len - off, h->size));
    first = h->next[first];
  }
}

static sctp_chain sctp_rx_chain(sctp* s) {
  return (sctp_chain){
      s->rx_blk[0], s->rx_next, &s->rx_free, &s->rx_nfree, SCTP_RX_BLOCK};
}

u16 sctp_blocks(usz len) {
  return (u16)((len + SCTP_RX_BLOCK - 1) / SCTP_RX_BLOCK);
}

void sctp_blk_reset(sctp* s) {
  const sctp_chain h = sctp_rx_chain(s);
  sctp_chain_init(&h, SCTP_RX_BLOCKS);
}

u16 sctp_blk_put(sctp* s, wired_span data) {
  const sctp_chain h = sctp_rx_chain(s);
  return sctp_chain_put(&h, data);
}

void sctp_blk_free(sctp* s, const sctp_rxent* e) {
  const sctp_chain h = sctp_rx_chain(s);
  sctp_chain_free(&h, e->blk, e->len);
}

void sctp_blk_get(const sctp* s, const sctp_rxent* e, u8* out) {
  const sctp_chain h = sctp_rx_chain((sctp*)s);
  sctp_chain_get(&h, e->blk, e->len, out);
}
