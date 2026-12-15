#include "app/http3/core/h3/critical.h"
#include "app/http3/core/h3/stream_type.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "app/qpack/qpackdyn/enc_stream.h"

/* HTTP/3 over QMux: the peer's uni streams -- classification by each
 * sid's first data (RFC 9114 6.2), the QPACK encoder stream applied in
 * arrival order (RFC 9204 4.2; draft-kazuho-httpbis-http3-over-qmux-00
 * 3.1: never blocked), the decoder stream, and the critical-stream close
 * rule (RFC 9114 6.2.1). */

/* RFC 9204 4.2: encoder instructions, applied in arrival order. */
static void h3qx_enc_data(h3qx* h, qxconn* c, wired_span d, wired_obuf* out) {
  u16 err = 0;
  int ok  = qdyn_encrx_feed(
      &h->h3.qenc_rx, h->enc_off, d, &h->h3.qdyn,
      h->h3.qpack_max_table_capacity, &err);
  h->enc_off += d.n;
  if (!ok) {
    qxconn_close(c, err, h3qx_none(), out);
    return;
  }
  h3qx_dec_flush(h, c, out);
}

/* RFC 9114 6.2.1 / RFC 9204 4.2: ending a critical stream is a
 * connection error (h3_critical_close_error: H3_CLOSED_CRITICAL_STREAM
 * for the control and QPACK streams, 0 for the rest). */
static void h3qx_fin_critical(qxconn* c, int fin, u64 type, wired_obuf* out) {
  u64 e = h3_critical_close_error(type);
  if (fin && e) {
    qxconn_close(c, e, h3qx_none(), out);
  }
}

/* RFC 9204 4.4: the peer's decoder stream. Our encoder never inserts,
 * so a Section Acknowledgment or Insert Count Increment acknowledges
 * nothing we sent and qpackenc_decrx_feed rejects it; Stream
 * Cancellations (4.4.2) are accepted. */
static void h3qx_pdec_data(h3qx* h, qxconn* c, wired_span d, wired_obuf* out) {
  int ok = qpackenc_decrx_feed(&h->h3.qdec_rx, &h->h3.qenc, h->pdec_off, d);
  h->pdec_off += d.n;
  if (!ok) {
    qxconn_close(c, QPACK_DECODER_STREAM_ERROR, h3qx_none(), out);
  }
}

/* RFC 9204 4.2: the QPACK streams' first data. The encoder stream's
 * bytes (type varint included) feed qenc_rx; the decoder stream is read
 * past its one-byte type. */
static void h3qx_qpack_take(
    h3qx* h, qxconn* c, u64 sid, u64 type, wired_span d, wired_obuf* out) {
  if (type == H3_STREAM_QPACK_ENCODER) {
    qdyn_encrx_take(&h->h3.qenc_rx, sid);
    h->enc_off = 0;
    h3qx_enc_data(h, c, d, out);
  }
  if (type == H3_STREAM_QPACK_DECODER) {
    qpackenc_decrx_take(&h->h3.qdec_rx, sid, 1);
    h->pdec_off = 0;
    h3qx_pdec_data(h, c, d, out);
  }
}

/* RFC 9204 4.2: at most one QPACK stream of each kind
 * (wired_h3srv_on_peer_qpack); other unknown uni types are ignored
 * (RFC 9114 9). */
static void h3qx_qpack_new(
    h3qx*       h,
    qxconn*     c,
    u64         sid,
    u64         type,
    wired_span  d,
    int         fin,
    wired_obuf* out) {
  u16 err = 0;
  if (!wired_h3srv_on_peer_qpack(&h->h3, type, &err)) {
    qxconn_close(c, err, h3qx_none(), out);
    return;
  }
  h3qx_qpack_take(h, c, sid, type, d, out);
  h3qx_fin_critical(c, fin, type, out);
}

/* RFC 9114 6.2.2: a client must not open a push stream. */
static void h3qx_uni_typed(
    h3qx*       h,
    qxconn*     c,
    u64         sid,
    u64         type,
    wired_span  d,
    int         fin,
    wired_obuf* out) {
  if (h3_stream_type_is_push(type)) {
    qxconn_close(c, H3_STREAM_CREATION_ERROR, h3qx_none(), out);
    return;
  }
  h3qx_qpack_new(h, c, sid, type, d, fin, out);
}

static void h3qx_uni_new(
    h3qx*          h,
    qxconn*        c,
    h3qx_uni_slot* s,
    wired_span     d,
    int            fin,
    wired_obuf*    out) {
  u64 type;
  usz used;
  if (!h3_stream_type_parse(d, &type, &used)) {
    /* shortcut: a type varint split across records is ignored (only a
     * multi-byte, so unknown, type can split); classify it if a real
     * peer sends one */
    return;
  }
  s->kept = (u8)h3_stream_is_critical(type);
  if (type == H3_STREAM_CONTROL) {
    h3qx_ctrl_new(h, c, s->sid, d, fin, out);
    return;
  }
  h3qx_uni_typed(h, c, s->sid, type, d, fin, out);
}

static int h3qx_is_ctrl(const h3qx* h, u64 sid) {
  return h->ctrl_known && sid == h->ctrl_sid;
}

static void h3qx_pdec_more(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  if (sid != h->h3.qdec_rx.stream_id) {
    return; /* unknown uni types: dropped (RFC 9114 9) */
  }
  h3qx_pdec_data(h, c, d, out);
  h3qx_fin_critical(c, fin, H3_STREAM_QPACK_DECODER, out);
}

static void h3qx_uni_more(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  if (h3qx_is_ctrl(h, sid)) {
    h3qx_ctrl_data(h, c, d, fin, out);
    return;
  }
  if (sid == h->h3.qenc_rx.stream_id) {
    h3qx_enc_data(h, c, d, out);
    h3qx_fin_critical(c, fin, H3_STREAM_QPACK_ENCODER, out);
    return;
  }
  h3qx_pdec_more(h, c, sid, d, fin, out);
}

#define H3QX_UNI_SLOTS (H3QX_UNIS + H3QX_UNIS_EXTRA)

static int h3qx_uni_is(const h3qx_uni_slot* s, u64 sid) {
  return s->used && s->sid == sid;
}

h3qx_uni_slot* h3qx_uni_find(h3qx* h, u64 sid) {
  for (usz i = 0; i < H3QX_UNI_SLOTS; i++) {
    if (h3qx_uni_is(&h->unis[i], sid)) {
      return &h->unis[i];
    }
  }
  return 0;
}

static h3qx_uni_slot* h3qx_uni_claim(h3qx* h, u64 sid) {
  for (usz i = 0; i < H3QX_UNI_SLOTS; i++) {
    if (!h->unis[i].used) {
      h->unis[i] = (h3qx_uni_slot){.sid = sid, .used = 1};
      return &h->unis[i];
    }
  }
  return 0;
}

/* An ignorable stream's slot recycles once the stream ends; a critical
 * one is kept (its end already closed the connection). */
static void h3qx_uni_done(h3qx_uni_slot* s, int fin) {
  if (fin && !s->kept) {
    s->used = 0;
  }
}

/* The peer reset uni stream sid: recycle an ignorable slot; resetting a
 * critical stream is H3_CLOSED_CRITICAL_STREAM (RFC 9114 6.2.1). */
void h3qx_uni_reset(h3qx* h, qxconn* c, u64 sid, wired_obuf* out) {
  h3qx_uni_slot* s = h3qx_uni_find(h, sid);
  if (!s) {
    return;
  }
  if (s->kept) {
    qxconn_close(c, H3_CLOSED_CRITICAL_STREAM, h3qx_none(), out);
    return;
  }
  s->used = 0;
}

/* A slot is claimed by the delivery that carries the type: an empty one
 * (data 0 bytes) leaves the stream unclassified for the next. */
static void h3qx_uni_first(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  h3qx_uni_slot* s;
  if (!d.n) {
    return;
  }
  s = h3qx_uni_claim(h, sid);
  if (s) {
    h3qx_uni_new(h, c, s, d, fin, out);
    h3qx_uni_done(s, fin);
  }
}

/* Uni streams' first bytes may surface in any sid order: classification
 * keys each sid's first data, tracked per sid. Slots match the
 * advertised uni credit (H3QX_UNI_SLOTS): the transport replenishes
 * credit when a peer uni stream closes, and h3qx_uni_done recycles the
 * slot with it. WebTransport uni streams never take a slot (h3qx_wt.c).
 * shortcut: with WebTransport the uni credit passes these slots, so a
 * peer holding more than H3QX_UNIS_EXTRA grease streams open has the
 * rest dropped unclassified; track them if a real client does that. */
void h3qx_uni(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  h3qx_uni_slot* s = h3qx_uni_find(h, sid);
  if (s) {
    h3qx_uni_more(h, c, sid, d, fin, out);
    h3qx_uni_done(s, fin);
    return;
  }
  h3qx_uni_first(h, c, sid, d, fin, out);
}
