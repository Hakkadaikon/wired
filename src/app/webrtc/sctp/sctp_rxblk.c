#include "app/webrtc/sctp/sctp_impl.h"

/* The receive store: chunks in chained blocks. */

u16 sctp_blocks(usz len) {
  return (u16)((len + SCTP_RX_BLOCK - 1) / SCTP_RX_BLOCK);
}

/* Copy data into free blocks; the chain stays linked through rx_next. */
u16 sctp_blk_put(sctp* s, wired_span data) {
  u16 first = s->rx_free;
  for (usz off = 0; off < data.n; off += SCTP_RX_BLOCK) {
    usz n = u64_min(data.n - off, SCTP_RX_BLOCK);
    bytes_memcpy(s->rx_blk[s->rx_free], data.p + off, n);
    s->rx_free = s->rx_next[s->rx_free];
  }
  s->rx_nfree = (u16)(s->rx_nfree - sctp_blocks(data.n));
  return first;
}

void sctp_blk_free(sctp* s, const sctp_rxent* e) {
  u16 n    = sctp_blocks(e->len);
  u16 last = e->blk;
  for (u16 i = 1; i < n; i++) {
    last = s->rx_next[last];
  }
  s->rx_next[last] = s->rx_free;
  s->rx_free       = e->blk;
  s->rx_nfree      = (u16)(s->rx_nfree + n);
}

void sctp_blk_get(const sctp* s, const sctp_rxent* e, u8* out) {
  u16 b = e->blk;
  for (usz off = 0; off < e->len; off += SCTP_RX_BLOCK) {
    bytes_memcpy(out + off, s->rx_blk[b], u64_min(e->len - off, SCTP_RX_BLOCK));
    b = s->rx_next[b];
  }
}
