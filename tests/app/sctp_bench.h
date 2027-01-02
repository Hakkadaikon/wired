#ifndef SCTP_BENCH_H
#define SCTP_BENCH_H

#include "app/webrtc/sctp/sctp.h"

/* The sctp tests' bench: one association whose peer is played by the test
 * with hand-built packets, or two joined by a lossy link. */

#define SCTPB_OUT 256
#define SCTPB_MSGS 1024
#define SCTPB_PEER_TAG 0x11111111u
#define SCTPB_PEER_TSN 1000u

typedef struct {
  u16 sid;
  u32 ppid;
  usz n;
  u32 sum; /* of its bytes */
  u8  head[16];
} sctpb_msg;

typedef struct {
  sctp      s;
  u64       now;
  u8        out[SCTPB_OUT][SCTP_MTU];
  usz       outn[SCTPB_OUT];
  usz       nout; /* packets sent since sctpb_clear */
  sctpb_msg msg[SCTPB_MSGS];
  usz       nmsg;
  u16       reset[16];
  usz       nreset;
  int       ups;
  int       downs;
  int       why;
  u32       my_tag; /* as read from our INIT */
  u32       my_tsn;
  void (*hook)(void); /* run inside on_msg */
} sctpb_end;

extern sctpb_end     sctpb_a, sctpb_b;
extern const sctp_io sctpb_ioa, sctpb_iob;

void sctpb_init(sctpb_end* e, int zero);
void sctpb_clear(sctpb_end* e);
u32  sctpb_sum(wired_span d);
u32  sctpb_crc(wired_span pkt);

/* Packet to A, under construction. */
void sctpb_pkt(u32 tag);
/* Append a chunk; its body may be added to with the sctpb_u* below. */
void sctpb_chunk(u8 type, u8 flags);
void sctpb_u8(u32 v);
void sctpb_u16(u32 v);
void sctpb_u32(u32 v);
void sctpb_bytes(const void* p, usz n);
void sctpb_fill(u8 v, usz n);
/* Overwrite the length of the chunk last begun. */
void sctpb_len(u16 len);
/* The packet, sealed with its CRC. */
wired_span sctpb_done(void);
void       sctpb_feed(void); /* sctpb_done to A */
void       sctpb_data(u32 tsn, u16 sid, u16 ssn, u8 fl, usz n);
void       sctpb_sack(u32 cum, u32 rwnd);
void       sctpb_init_body(u32 tag, u32 rwnd, u16 os, u16 mis, u32 tsn);
void       sctpb_exts(void); /* FORWARD TSN and RE-CONFIG supported */

/* Drive A. */
void sctpb_tick(u64 ms); /* clock forward by ms, in steps of 10 */
int  sctpb_send(u16 sid, usz n);
int  sctpb_send_opt(const sctp_sendopt* o, usz n);
/* A established against the scripted peer. */
void sctpb_up(int zero);
void sctpb_up_ext(int zero, int exts, u32 rwnd, u32 tsn);

/* The body of the first chunk of this type A sent since sctpb_clear, or an
 * empty span with p = 0. */
wired_span sctpb_sent(u8 type);
usz        sctpb_count(u8 type);
/* Chunk k of packet i: its type in *type. */
wired_span sctpb_at(usz i, usz k, u8* type);
u32        sctpb_word(wired_span d, usz at);
int        sctpb_same(const sctpb_end* e, const sctpb_end* before);

/* A and B over a link: lose and swap per mille. */
void sctpb_join(int zero);
void sctpb_link(u32 lose, u32 swap, u32 seed);
void sctpb_run(u64 ms);

#endif
