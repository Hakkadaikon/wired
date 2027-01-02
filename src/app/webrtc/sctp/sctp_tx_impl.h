#ifndef WEBRTC_SCTP_SCTP_TX_IMPL_H
#define WEBRTC_SCTP_SCTP_TX_IMPL_H

/* Internal to sctp: the sending half. */

#include "app/webrtc/sctp/sctp_rx_impl.h"

/* sctp_txadd.c: 0 = it does not fit, or not now. */
int sctp_tx_push(sctp_call* c, const sctp_sendopt* o, wired_span msg);
/* sctp_txsent.c: what was sent. */
void sctp_tx_state(sctp* s, sctp_txent* e, u8 st);
void sctp_tx_mark_rtx(sctp* s, sctp_txent* e);
void sctp_tx_free_to(sctp* s, u32 cum);
/* sctp_txq.c: the send store. */
sctp_chain sctp_tx_chain(sctp* s);
void       sctp_tx_release(sctp* s, u16 at);
/* The first chunk of t's queue gets its numbers and becomes the last sent
 * one. */
sctp_txent* sctp_tx_number(sctp* s, sctp_stream* t);
/* The first chunk of t's queue is forgotten. */
void sctp_tx_forget(sctp* s, sctp_stream* t);
void sctp_tx_reset(sctp* s);
void sctp_tx_get(const sctp* s, const sctp_txent* e, u8* out);
/* sctp_drop.c: the whole message of sent chunk i, or of the first chunk of
 * t's queue. */
void sctp_tx_abandon(sctp* s, u32 i);
void sctp_tx_abandon_new(sctp* s, sctp_stream* t);
int  sctp_tx_expired(const sctp_call* c, const sctp_txent* e);
void sctp_tx_sweep(sctp_call* c);
/* sctp_sched.c: weighted fair queueing, RFC 8260 3.6. */
/* t gets its first chunk to send. */
void sctp_sched_join(sctp* s, sctp_stream* t);
/* The stream whose turn it is, 0 = nothing queued. */
sctp_stream* sctp_sched_pick(const sctp_call* c);
/* A chunk of t with these flags and wire length went out. */
void sctp_sched_sent(sctp* s, sctp_stream* t, u8 fl, u32 wire);
/* sctp_pmtu.c: RFC 8899. */
void sctp_pm_reset(sctp* s);
void sctp_pm_start(sctp_call* c);
void sctp_tpmtu(sctp_call* c);
int  sctp_pm_ack(sctp_call* c, wired_span info); /* 1 = a probe's answer */
void sctp_pm_look(sctp* s); /* black hole detection, after losses */
/* sctp_tx.c: output. */
void sctp_output(sctp_call* c);
/* sctp_t3.c */
void sctp_t3_update(sctp_call* c);
void sctp_t3(sctp_call* c);

/* sctp_ack.c: SACK in; sctp_lost.c: what it reports missing. */
typedef struct {
  const u8* gap;
  usz       ngap;
  usz       at; /* first block that may still cover */
  u32       cum;
  u32       rwnd;
  u32       bytes;    /* newly acknowledged */
  u32       htna;     /* highest TSN newly acknowledged */
  int       fresh;    /* some of it for the first time */
  int       advanced; /* the cumulative point moved */
} sctp_ack;
u32 sctp_gap_lo(const sctp_ack* a, usz i);
u32 sctp_gap_hi(const sctp_ack* a, usz i);
u32 sctp_ack_highest(const sctp_ack* a);
/* Chunk i was sent, with a TSN up to tsn. */
int sctp_sent_to(sctp* s, u32 i, u32 tsn);
/* sctp_acked.c */
void sctp_ack_progress(sctp* s, const sctp_ack* a, u32 before);
int  sctp_ack_forged(sctp_call* c, const sctp_ack* a);
void sctp_take_window(sctp* s, const sctp_ack* a);
void sctp_fwd_again(sctp_call* c);
void sctp_recover(sctp_call* c, const sctp_ack* a);
int  sctp_on_sack(sctp_call* c, const sctp_chunk* k);
int  sctp_ack_cum(sctp_call* c, u32 cum); /* SHUTDOWN carries one */
/* sctp_rtt.c */
void sctp_rtt_sample(sctp* s, u64 ms);
/* sctp_cc.c: congestion control, 7.2. */
void sctp_cc_init(sctp* s);
void sctp_cc_acked(sctp* s, u32 bytes, u32 flight_before);
void sctp_cc_loss(sctp* s);
void sctp_cc_timeout(sctp* s);
void sctp_cc_idle(sctp_call* c);
void sctp_cc_path(sctp* s); /* another path: start over */

/* sctp_fwd.c: RFC 3758. */
int  sctp_on_fwd(sctp_call* c, const sctp_chunk* k);
int  sctp_on_ifwd(sctp_call* c, const sctp_chunk* k);
void sctp_fwd_advance(sctp_call* c);
void sctp_add_fwd(sctp_call* c);

#endif
