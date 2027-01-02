#ifndef WEBRTC_SCTP_SCTP_RX_IMPL_H
#define WEBRTC_SCTP_SCTP_RX_IMPL_H

/* Internal to sctp: the receiving half, and the block chains of both. */

#include "app/webrtc/sctp/sctp_call_impl.h"

/* sctp_rx.c: DATA in, SACK out. */
int sctp_on_data(sctp_call* c, const sctp_chunk* k);
int sctp_on_idata(sctp_call* c, const sctp_chunk* k);
/* ABORT with Protocol Violation; returns 0. */
int  sctp_violation(sctp_call* c);
void sctp_sack_due(sctp_call* c); /* 6.2: once per packet */
void sctp_add_sack(sctp_call* c);
int  sctp_rx_gap(const sctp* s);
u32  sctp_rx_window(const sctp* s);
/* sctp_rxmap.c: which TSNs were received. */
int  sctp_rx_has(const sctp* s, u32 tsn);
void sctp_rx_mark(sctp* s, u32 tsn);
void sctp_rx_revoke(sctp* s, u32 tsn);
void sctp_rx_skip_to(sctp* s, u32 tsn);
/* sctp_rxblk.c: bytes in chains of blocks of one size. */
typedef struct {
  u8*  blk; /* the blocks */
  u16* next;
  u16* free;
  u16* nfree;
  usz  size;
} sctp_chain;
u16  sctp_chain_blocks(const sctp_chain* h, usz len);
void sctp_chain_init(const sctp_chain* h, usz n);
u16  sctp_chain_put(const sctp_chain* h, wired_span data);
void sctp_chain_free(const sctp_chain* h, u16 first, usz len);
void sctp_chain_get(const sctp_chain* h, u16 first, usz len, u8* out);
/* The receive store. */
u16  sctp_blocks(usz len);
void sctp_blk_reset(sctp* s);
u16  sctp_blk_put(sctp* s, wired_span data);
void sctp_blk_free(sctp* s, const sctp_rxent* e);
void sctp_blk_get(const sctp* s, const sctp_rxent* e, u8* out);
/* sctp_rxorder.c: the order of what is held. */
/* Index of the first entry not before k. */
usz sctp_rxq_at(const sctp* s, const sctp_rxent* k);
/* Entry i is there and is k. */
int sctp_rxq_is(const sctp* s, usz i, const sctp_rxent* k);
/* The run [*a, *b) around entry i; 1 = it is a whole message. */
int sctp_rxq_run(const sctp* s, usz i, usz* a, usz* b);
/* sctp_rxq.c: what is held; sctp_rxmsg.c: messages out of it;
 * sctp_rxpurge.c: what will never be one. */
usz sctp_rxq_size(const sctp* s, usz a, usz b);
/* RFC 8841 6.1: [a, b), after the had bytes given before, is more than we
 * announced: the association has ended. */
int sctp_rxq_too_big(sctp_call* c, usz had, usz a, usz b);
/* Copy [a, b) to rx_msg, remove it, and return the bytes. Only what is not
 * too big. */
usz sctp_rxq_take(sctp* s, usz a, usz b);
/* Remove entries [a, b). */
void sctp_rxq_cut(sctp* s, usz a, usz b);
int  sctp_rxq_put(sctp_call* c, const sctp_rxent* e, wired_span data);
void sctp_rxq_deliver(sctp_call* c, const sctp_rxent* e);
void sctp_rxq_drain(sctp_call* c, u16 sid);
void sctp_rxq_drain_to(sctp_call* c, u16 sid, u32 mid);
/* RFC 6525 5.2.2 E2: data past the reset point waits for the reset. */
int  sctp_deferred(const sctp* s, const sctp_stream* t, const sctp_rxent* e);
void sctp_rxq_purge(sctp* s, u32 tsn);
/* Messages of sid up to mid, all ordered or all not (RFC 8260 2.3.1). */
void sctp_rxq_purge_mid(sctp* s, u16 sid, u8 un, u32 mid);
void sctp_rxq_purge_stream(sctp* s, u16 sid, u32 tsn);
void sctp_rxq_reset(sctp* s);
/* After each packet: end an association that holds a message too long. */
void sctp_rxq_check_age(sctp_call* c);

/* sctp_rxpart.c: partial delivery, 6.9. */
/* What now follows the pieces of sid. */
void sctp_part_more(sctp_call* c, u16 sid);
int  sctp_parted(const sctp_stream* t);
/* I-DATA: e has the numbers of a chunk handed over in a piece. */
int sctp_part_past(const sctp_stream* t, const sctp_rxent* e);
/* [a, b) goes on where the pieces so far end. */
void sctp_part_take(sctp_call* c, sctp_stream* t, usz a, usz b);
/* sctp_relieve.c: after each packet: make room when the store is full. */
void sctp_part_relieve(sctp_call* c);
/* The rest of t's message will not come. */
void sctp_part_gone(sctp_call* c, sctp_stream* t);
/* FORWARD TSN to tsn: DATA messages under way that miss one up to it. */
void sctp_part_skip(sctp_call* c, u32 tsn);

#endif
