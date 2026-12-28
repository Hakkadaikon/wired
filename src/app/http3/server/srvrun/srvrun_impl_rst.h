#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_RST_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_RST_H

/* Internal to srvrun: the control packets a connection keeps for resending
 * until ACKed (srvrun_rst.c). Not public API. */

#include "common/platform/sys/syscall.h"
#include "transport/conn/cid/peercid/peercid.h"
#include "transport/conn/cid/retrytoken/newtoken.h"
#include "transport/packet/header/packet/header.h"

/** Kept resend entries the ID bookkeeping can hold at once: the owed
 * RETIRE_CONNECTION_IDs and the two NEW_CONNECTION_IDs replacing retired
 * IDs (RFC 9000 13.3); for every further path its two IDs and two more
 * frames (RFC 10069 4.2 to 4.6). */
#define SRVRUN_CID_RETX (PEERCID_RETIRE + 2 + 4 * (WIRED_PATH_SLOTS - 1))

/* RFC 9000 13.3: one-shot control packets (stream aborts, GOAWAY) one
 * connection keeps until ACKed. Sized so every stream this connection can
 * track -- request slots, WT bidi/uni receive slots, WT send slots, both
 * CONNECT streams -- can be aborted at once, plus the GOAWAY, the owed
 * RETIRE_CONNECTION_IDs (PEERCID_RETIRE), the two NEW_CONNECTION_IDs
 * replacing retired IDs and a NEW_TOKEN (RFC 9000 13.3). One NEW_TOKEN goes
 * out per confirmation or validated migration, so more than one may be kept
 * after a migration; with no entry free a token is skipped, as a client can do
 * without one. An entry lives about one RTT (until ACKed). Once kept, every
 * frame counts alike, a token too: when SRVRUN_PTO_MAX resends are spent its
 * path is given up, and with the last path the connection. */
#define SRVRUN_RST_RETX                                       \
  (WIRED_SRVLOOP_MAX_STREAMS + WIRED_SRVLOOP_MAX_WT_STREAMS + \
   WIRED_SRVLOOP_MAX_WT_UNI_STREAMS + SRVRUN_WT_SEND_SLOTS +  \
   SRVRUN_MAX_WT_SESSIONS + 1 + SRVRUN_CID_RETX + 1)

/* Bytes one kept control packet's frames may take: the largest is a WT
 * stream abort carrying a STREAM frame with the WT header (type 1, id 8,
 * offset 1, length 1, header 2 + 8 = 21), RESET_STREAM_AT (1 + four
 * varints, the last one byte: 26) and STOP_SENDING (1 + 8 + 8 = 17): 64
 * (srvrun_wt_reset_frames); a GOAWAY STREAM frame is smaller, a NEW_TOKEN
 * frame for one address (1 + 1 + SRVRUN_NEWTOK_LEN 57 = 59) fits too. For
 * several (RFC 10069 3.1.3) it is 1 + 2 + the token: 156 for four. */
#define SRVRUN_RST_PL (WIRED_PATH_SLOTS > 1 ? 4 + NEWTOKEN_WIRE_MAX : 64)

/* Room for a packet with kept frames: they, the short header (1 byte, the
 * connection ID and at most 4 of packet number, RFC 9000 17.3.1) and the AEAD
 * tag (RFC 9001 5.3). Sealing into less fails, and an entry that cannot be sent
 * spends its resends all the same. */
#define SRVRUN_RST_PKT (SRVRUN_RST_PL + 64)
_Static_assert(
    SRVRUN_RST_PKT >= SRVRUN_RST_PL + 1 + WIRED_MAX_CID_LEN + 4 + 16,
    "a kept control packet fits its buffer");
_Static_assert(SRVRUN_RST_PL <= 255, "srvrun_rst.pln is one byte");

/* One control packet awaiting its ACK: the exact frames sent, resent
 * verbatim so a final size or stream offset never changes (RFC 9000
 * 4.5/2.2). pln 0 marks a free entry; tries is the resends left. */
typedef struct {
  u8  pl[SRVRUN_RST_PL];
  u8  pln;
  u8  tries;
  u64 pn;
  u64 due_ms;
} srvrun_rst;

#endif
