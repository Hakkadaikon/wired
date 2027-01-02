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

/* A piece of a message. */
typedef struct {
  u16 sid;
  u32 ppid;
  u32 off;
  usz n;
  int state;
} sctpb_piece;

typedef struct {
  sctp        s;
  u64         now;
  u8          out[SCTPB_OUT][SCTP_PKT_MAX];
  usz         outn[SCTPB_OUT];
  usz         nout; /* packets sent since sctpb_clear */
  sctpb_msg   msg[SCTPB_MSGS];
  usz         nmsg;
  u16         reset[16];
  usz         nreset;
  sctpb_piece part[64];
  usz         nparts;
  u32         part_sum; /* of the bytes of all pieces since sctpb_clear */
  u16         ask[16];  /* resets the peer asked for */
  usz         nask;
  int         ups;
  int         downs;
  int         why;
  u32         my_tag; /* as read from our INIT */
  u32         my_tsn;
  u64         hb_at;  /* sctpb_steady */
  void (*hook)(void); /* run inside on_msg, on_part and both on_reset* */
} sctpb_end;

extern sctpb_end     sctpb_a, sctpb_b;
extern const sctp_io sctpb_ioa, sctpb_iob;

/* sctp_cfg.max_pkt and interleave of the ends initialized from now on;
 * sctpb_plain at the end of the test. */
void sctpb_offer(u16 max_pkt, int interleave);
void sctpb_plain(void);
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
/* I-DATA; word is the PPID or the FSN. */
void sctpb_idata(u32 tsn, u16 sid, u32 mid, u32 word, u8 fl, usz n);
void sctpb_sack(u32 cum, u32 rwnd);
void sctpb_init_body(u32 tag, u32 rwnd, u16 os, u16 mis, u32 tsn);
void sctpb_exts(void);       /* FORWARD TSN and RE-CONFIG supported */
void sctpb_exts_idata(void); /* and I-DATA and I-FORWARD-TSN */

/* Drive A. */
void sctpb_tick(u64 ms); /* clock forward by ms, in steps of 10 */
int  sctpb_send(u16 sid, usz n);
int  sctpb_send_opt(const sctp_sendopt* o, usz n);
/* A established against the scripted peer. */
void sctpb_up(int zero);
/* exts: 1 = sctpb_exts, 2 = sctpb_exts_idata. */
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
/* The same with these tags and initial TSNs: tag and tsn for A, ~tag and
 * tsn - 7 for B. */
void sctpb_join_at(u32 tag, u32 tsn);
void sctpb_link(u32 lose, u32 swap, u32 seed);
void sctpb_path(usz max); /* larger packets are lost, until sctpb_join */
void sctpb_run(u64 ms);
/* When which end was sent packets of which size, since sctpb_link. */
u64 sctpb_flow_sum(void);

#endif
