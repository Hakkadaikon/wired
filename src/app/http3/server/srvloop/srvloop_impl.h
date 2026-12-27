#ifndef APP_HTTP3_SERVER_SRVLOOP_SRVLOOP_IMPL_H
#define APP_HTTP3_SERVER_SRVLOOP_SRVLOOP_IMPL_H

/* Internal to the srvloop*.c pieces of this directory: shared types, macros
 * and the functions and tables more than one piece uses. Not public API. */

#include "app/http3/core/h3/frame.h"
#include "app/http3/core/h3settings/control_settings.h"
#include "app/http3/server/srvloop/dispatch.h"
#include "app/http3/server/srvloop/recv.h"
#include "app/http3/server/srvloop/respond.h"
#include "app/http3/server/srvloop/srvloop.h"
#include "app/http3/server/srvloop/srvloop_sent.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "common/bytes/varint/varint.h"
#include "transport/conn/cid/spin/spin.h"
#include "transport/conn/loop/connrunner/level.h"
#include "transport/io/udp/udploop/rxloop.h"
#include "transport/packet/frame/frame/ack.h"
#include "transport/packet/frame/frame/dispatch.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/frame/pipeline/framewalk.h"
#include "transport/packet/header/lhdr/lhdr_parse.h"
#include "transport/packet/header/packet/pnum.h"

#define WIRED_SRVLOOP_MAXPKTS \
  8 /* coalesced packets per datagram (RFC 9000 12.2) */

/* RFC 3168 ECN codepoints (matching mmsg_buf.ecn): 0 Not-ECT, 1 ECT(1),
 * 2 ECT(0), 3 CE. Indexes srvloop_ecn_counter_for below. */
#define WIRED_ECN_ECT1 1
#define WIRED_ECN_ECT0 2
#define WIRED_ECN_CE 3

/* The opened packet's level and its (still-mutable) bytes, as
 * srvloop_note_app_rx / srvloop_note_hs_rx need both together. */
typedef struct {
  int         level;
  wired_mspan pkt;
  /* framewalk_kinds of the packet's payload: a walk that reacts to kinds
   * the payload does not carry is skipped */
  u32 kinds;
} srvloop_opened;

void srvloop_body_reset(wired_srvloop_stream_slot* slot);
void srvloop_body_rearm(wired_srvloop_stream_slot* slot);
void srvloop_streams_reset(wired_srvloop* l);
void srvloop_wt_window_reset(wired_srvloop_wt_window* w);
void srvloop_wt_streams_reset(wired_srvloop* l);
void srvloop_wt_uni_streams_reset(wired_srvloop* l);
void srvloop_pending_priority_reset(wired_srvloop* l);
void srvloop_paths_init(wired_srvloop* l);
void srvloop_init_pn(wired_srvloop* l);
void srvloop_init_req(wired_srvloop* l);
void srvloop_init_ecn(wired_srvloop* l);
void srvloop_init_seen(wired_srvloop* l);
u64* srvloop_ecn_counter_for(wired_srvloop* l, u8 ecn);
u64  srvloop_app_largest_pn(const wired_srvloop* l);
int  srvloop_app_pkt_is_long(u8 byte0);
void srvloop_rxacct_reset(wired_srvloop* l);
u64  srvloop_rxacct_payload(wired_srvloop* l, wired_span pl);
u64  srvloop_rxacct_kinds(wired_srvloop* l, wired_span pl, u32 kinds);
wired_srvloop_rxacct* srvloop_rxacct_entry(wired_srvloop* l, u64 id);
/* 1 if stream id was reset and its first n bytes are all it still owed. */
int srvloop_reset_reliable_in(const wired_srvloop* l, u64 id, u64 n);
/* 1 if every byte of stream id up to its final size is in, or it was reset. */
int srvloop_rxacct_all_in(const wired_srvloop* l, u64 id);
int srvloop_rxacct_find(const wired_srvloop* l, u64 id);
u64 srvloop_payload_error(
    const wired_srvloop* l, int level, u8 byte0, wired_span pl, int mp);
void srvloop_note_app_rx(
    wired_srvloop* l, wired_server* s, const srvloop_opened* o);
u64  srvloop_hs_largest_pn(const wired_srvloop* l);
void srvloop_note_hs_rx(wired_srvloop* l, const srvloop_opened* o);
int  srvloop_stream_slot_find(const wired_srvloop* l, u64 stream_id);
/* RFC 9000 4.6: 1 if id is a client stream at or past l->peer_stream_limit
 * for its type (bidi or uni); a 0 limit leaves the type unchecked. */
int  srvloop_id_past_limit(const wired_srvloop* l, u64 id);
int  srvloop_pending_priority_find(const wired_srvloop* l, u64 stream_id);
void srvloop_pending_priority_consume(wired_srvloop* l, usz i);
void srvloop_priority_from_header(wired_srvloop* l, int i);
void srvloop_closed_shift64(wired_srvloop_closed* w, u64 k);
void srvloop_closed_advance(wired_srvloop_closed* w);
void srvloop_req_closed_mark(wired_srvloop* l, u64 stream_id);
int  srvloop_req_closed_has(const wired_srvloop* l, u64 stream_id);
int  srvloop_stream_slot_claim(wired_srvloop* l, u64 stream_id);
int  srvloop_wt_slot_claim_at(wired_srvloop* l, usz i, u64 stream_id);
void srvloop_wt_closed_mark(wired_srvloop* l, u64 stream_id);
void srvloop_wt_refuse_full(wired_srvloop* l, u64 stream_id, u64 sid, usz hdr);
void srvloop_collect_acks(wired_srvloop* l, wired_span pl);
/* dispatch_mp.c: decode the ACK or PATH_ACK frame fr of a 1-RTT packet into f.
 * Returns the slot of the path it is for, or MPATH_GONE (nothing to apply) or
 * MPATH_OVER. */
int srvloop_mp_ack_read(
    const wired_srvloop* l, const framewalk_item* fr, ack_frame* f);
/* 1 if k acknowledges packets. */
static inline int srvloop_ack_kind(frame_kind k) {
  return k == FK_ACK || k == FK_PATH_ACK;
}
void srvloop_note_ack_owed(
    pnspaces_recv* recv,
    int            space,
    ackpolicy*     policy,
    int            eliciting,
    u64            pn,
    u64            now_ms,
    int            urgent);
int  srvloop_app_ack_urgent(const wired_srvloop* l);
void srvloop_step_dispatch(
    const wired_srvloop_conn* conn, wired_span payload, u32 kinds);
void srvloop_step_note_ack_owed(wired_srvloop* l, int eliciting, int level);
void srvloop_step_acks(
    wired_srvloop* l, const srvloop_opened* o, wired_span pl);
void srvloop_step_note_mp(const wired_srvloop_conn* conn, int level);
/* dispatch_stray.c: keep sf until srvloop_stray_next hands it out, or mark
 * its packet not to be acknowledged. */
void srvloop_stray_keep(wired_srvloop* l, const stream_frame* sf);
/* dispatch_stray_adopt.c: take out one kept frame of stream_id that starts
 * at or before offset end; 0 if there is none. *sf views the freed entry. */
int srvloop_stray_next(
    wired_srvloop* l, u64 stream_id, u64 end, stream_frame* sf);
/* dispatch_wt.c: the header bytes of sf (a header of sig_len bytes leads the
 * stream), and the offset behind the header its other bytes start at. */
usz srvloop_wt_frame_skip(const stream_frame* sf, usz sig_len);
u64 srvloop_wt_frame_abs(const stream_frame* sf, usz sig_len, usz skip);
/* priority_ctrl_ctrl.c: take sf if it is control stream traffic (1). */
int srvloop_ctrl_feed(wired_srvloop* l, const stream_frame* sf);
/* dispatch_head_tab.c: let go of stream_id's cut header, if any is kept. */
void srvloop_head_forget(wired_srvloop* l, u64 stream_id);
/* dispatch_stray.c: 1 if the packet just dispatched may be acknowledged. */
int  srvloop_stray_ackable(wired_srvloop* l);
int  srvloop_step_dup(const wired_srvloop* l, int level);
void srvloop_step_opened(
    const wired_srvloop_conn*     conn,
    const wired_srvloop_recv_out* ro,
    wired_mspan                   pkt);
void srvloop_step_one(const wired_srvloop_conn* conn, wired_mspan pkt);
void srvloop_rearm_reqacc(wired_srvloop* l);
void srvloop_rearm_incomplete(wired_srvloop* l);
void srvloop_rearm_frame_unexpected(wired_srvloop* l);

#endif
