#ifndef WEBRTC_SCTP_SCTP_IMPL_H
#define WEBRTC_SCTP_SCTP_IMPL_H

/* Internal to sctp: what the pieces call across files. */

#include "app/webrtc/sctp/sctp_call_impl.h"
#include "app/webrtc/sctp/sctp_tx_impl.h"

/* sctp_in.c: a received packet. */
void sctp_receive(sctp_call* c, wired_span pkt);

/* sctp_pkt.c: packets and chunks. */
int sctp_next_chunk(wired_span pkt, usz* off, sctp_chunk* k);
/* A parameter or error cause at *off of v: *tlv views it whole. */
int sctp_next_tlv(wired_span v, usz* off, wired_span* tlv);
int sctp_sum_ok(const sctp* s, wired_span pkt);
/* Append a chunk of len body bytes, zeroed; 0 = no room. */
u8* sctp_add(sctp_call* c, u8 type, u8 flags, usz len);
/* The same, leaving room for a SACK. */
u8*  sctp_add_ctl(sctp_call* c, u8 type, u8 flags, usz len);
void sctp_put_tlv(u8* p, u16 type, usz len);
/* ERROR (or ABORT, see SCTP_E_ON_ABORT) with one cause. */
void sctp_add_error(sctp_call* c, u32 cause, wired_span info);
void sctp_flush(sctp_call* c);
/* Drop what is under construction. */
void sctp_drop(sctp_call* c);

/* sctp.c: the frame of an API call, and the association's end. */
void sctp_begin(sctp_call* c, sctp* s, u64 now, const sctp_io* io);
void sctp_end(sctp_call* c);
/* ABORT with cause and close. */
void sctp_fail(sctp_call* c, u32 cause, wired_span info, int why);
void sctp_die(sctp_call* c, int why);

/* sctp_param.c: INIT and INIT ACK bodies. */
typedef struct {
  u32        tag, rwnd, tsn;
  u16        os, mis;
  int        fwd, rst, zero, host;
  wired_span cookie;
  u16        nunk;
  u8         unk[128]; /* unrecognized parameters to report */
} sctp_peerinit;
int sctp_parse_init(wired_span body, sctp_peerinit* p);
/* Fixed fields and our parameters; returns the bytes written (at most
 * SCTP_INIT_LEN). */
#define SCTP_INIT_LEN 36
usz sctp_write_init(const sctp* s, u8* p, u32 tag, u32 tsn, u16 os);

/* sctp_cookie.c */
int sctp_cookie_seal(sctp_call* c, u32* w, u8* out);
int sctp_cookie_open(const sctp* s, wired_span ck, u32* w);

/* sctp_setup.c: the handshake. */
int  sctp_rand32(u32* v); /* never 0 */
int  sctp_rand_ties(sctp* s);
void sctp_on_init(sctp_call* c, const sctp_chunk* k);
/* The cause an INIT (ACK) must be refused with, or 0. */
u32 sctp_init_bad(const sctp_peerinit* p);
/* ABORT to tag; the association, if any, is not touched. */
void sctp_refuse(sctp_call* c, u32 tag, u32 cause);
void sctp_send_cookie(sctp_call* c);
u32  sctp_ext_bits(const sctp_peerinit* p);
int  sctp_on_init_ack(sctp_call* c, const sctp_chunk* k);
int  sctp_on_cookie(sctp_call* c, const sctp_chunk* k, u32 tag);
int  sctp_on_cookie_ack(sctp_call* c, const sctp_chunk* k);
int  sctp_on_error(sctp_call* c, const sctp_chunk* k);
int  sctp_stale_cookie(wired_span body);
void sctp_send_init(sctp_call* c);
void sctp_t1(sctp_call* c);

/* sctp_tcb.c: association variables. */
/* Our half: tags, queues, timers and congestion control start over. */
void sctp_tcb_ours(sctp* s, u32 tag, u32 tsn);
typedef struct {
  u32 tag, tsn, rwnd;
  u16 out, in;
  u32 ext; /* SCTP_X_* */
} sctp_peer;
void sctp_tcb_peer(sctp* s, const sctp_peer* p);

/* sctp_stream.c */
/* The entry of sid, made when new; 0 = table full. */
sctp_stream* sctp_stream_get(sctp* s, u16 sid);
sctp_stream* sctp_stream_find(const sctp* s, u16 sid);

/* sctp_rx.c: DATA in, SACK out. */
int  sctp_on_data(sctp_call* c, const sctp_chunk* k);
void sctp_sack_due(sctp_call* c); /* 6.2: once per packet */
void sctp_add_sack(sctp_call* c);
int  sctp_rx_gap(const sctp* s);
u32  sctp_rx_window(const sctp* s);
/* sctp_rxmap.c: which TSNs were received. */
int  sctp_rx_has(const sctp* s, u32 tsn);
void sctp_rx_mark(sctp* s, u32 tsn);
void sctp_rx_revoke(sctp* s, u32 tsn);
void sctp_rx_skip_to(sctp* s, u32 tsn);
/* sctp_rxblk.c: the blocks of a chunk. */
u16  sctp_blocks(usz len);
u16  sctp_blk_put(sctp* s, wired_span data);
void sctp_blk_free(sctp* s, const sctp_rxent* e);
void sctp_blk_get(const sctp* s, const sctp_rxent* e, u8* out);
/* sctp_rxq.c: what is held, by TSN; sctp_rxmsg.c: messages out of it. */
/* Index of the first entry at or after tsn. */
usz sctp_rxq_at(const sctp* s, u32 tsn);
/* Remove entries [a, b). */
void sctp_rxq_cut(sctp* s, usz a, usz b);
/* The run [*a, *b) around entry i; 1 = it is a whole message. */
int  sctp_rxq_run(const sctp* s, usz i, usz* a, usz* b);
int  sctp_rxq_put(sctp* s, const sctp_rxent* e, wired_span data);
void sctp_rxq_deliver(sctp_call* c, u32 tsn);
void sctp_rxq_drain(sctp_call* c, u16 sid);
void sctp_rxq_drain_to(sctp_call* c, u16 sid, u16 ssn);
void sctp_rxq_purge(sctp* s, u32 tsn);
void sctp_rxq_purge_stream(sctp* s, u16 sid, u32 tsn);
void sctp_rxq_reset(sctp* s);
/* After each packet: end an association that holds a message too long. */
void sctp_rxq_check_age(sctp_call* c);

/* sctp_rst.c (requests and answers in) and sctp_rstout.c: RFC 6525. */
void sctp_rst_done(sctp_call* c, u32 result);
void sctp_rst_perform(sctp_call* c);

/* seq is the request we have in flight. */
int sctp_rst_named(const sctp* s, u32 seq);
u32 sctp_req_out(sctp_call* c, wired_span p);
u32 sctp_req_in(sctp_call* c, wired_span p);
/* The answer to a request that is not the next one. */
u32  sctp_req_other(const sctp* s, u32 seq);
u32  sctp_req_denied(sctp_call* c, wired_span p);
int  sctp_on_reconfig(sctp_call* c, const sctp_chunk* k);
void sctp_rst_step(sctp_call* c);
void sctp_trst(sctp_call* c);

/* sctp_hb.c and sctp_down.c */
int  sctp_on_hb(sctp_call* c, const sctp_chunk* k);
int  sctp_on_hb_ack(sctp_call* c, const sctp_chunk* k);
void sctp_hb_arm(sctp_call* c);
void sctp_thb(sctp_call* c);
void sctp_thback(sctp_call* c);
/* Count one unanswered transmission (8.1); 1 = the association died. */
int  sctp_strike(sctp_call* c, u32 max);
void sctp_backoff(sctp* s);
int  sctp_on_shutdown(sctp_call* c, const sctp_chunk* k);
int  sctp_on_shut_ack(sctp_call* c, const sctp_chunk* k);
int  sctp_on_shut_done(sctp_call* c, const sctp_chunk* k);
void sctp_add_shut_ack(sctp_call* c);
void sctp_down_step(sctp_call* c);
void sctp_t2(sctp_call* c);

#endif
