#include "transport/packet/frame/frame/permit.h"

/* Bit per packet type (Initial=1, Handshake=2, 0-RTT=4, 1-RTT=8). */
#define I 0x1
#define H 0x2
#define Z 0x4
#define O 0x8
#define ALL (I | H | Z | O)

/* Allowed packet types per frame kind, indexed by frame_kind. Per RFC
 * 9000 12.4 Table 3: PADDING/PING are IH01; ACK and CRYPTO are IH_1 (not
 * 0-RTT); CONNECTION_CLOSE(transport) is IH01; the rest are application
 * data, 0-RTT and 1-RTT only. */
static const u8 allowed[] = {
    [FK_UNKNOWN]              = 0,
    [FK_PADDING]              = ALL,
    [FK_PING]                 = ALL,
    [FK_ACK]                  = I | H | O,
    [FK_RESET_STREAM]         = Z | O,
    [FK_STOP_SENDING]         = Z | O,
    [FK_CRYPTO]               = I | H | O,
    [FK_NEW_TOKEN]            = O,
    [FK_STREAM]               = Z | O,
    [FK_MAX_DATA]             = Z | O,
    [FK_MAX_STREAM_DATA]      = Z | O,
    [FK_MAX_STREAMS]          = Z | O,
    [FK_DATA_BLOCKED]         = Z | O,
    [FK_STREAM_DATA_BLOCKED]  = Z | O,
    [FK_STREAMS_BLOCKED]      = Z | O,
    [FK_NEW_CONNECTION_ID]    = Z | O,
    [FK_RETIRE_CONNECTION_ID] = Z | O,
    [FK_PATH_CHALLENGE]       = Z | O,
    [FK_PATH_RESPONSE]        = O,
    [FK_CONNECTION_CLOSE]     = I | H | Z | O,
    [FK_HANDSHAKE_DONE]       = O,
    [FK_DATAGRAM]             = Z | O,
    [FK_RESET_STREAM_AT]      = Z | O,
    /* RFC 10069 4 */
    [FK_PATH_ACK]                  = O,
    [FK_PATH_ABANDON]              = O,
    [FK_PATH_STATUS_BACKUP]        = O,
    [FK_PATH_STATUS_AVAILABLE]     = O,
    [FK_PATH_NEW_CONNECTION_ID]    = O,
    [FK_PATH_RETIRE_CONNECTION_ID] = O,
    [FK_MAX_PATH_ID]               = O,
    [FK_PATHS_BLOCKED]             = O,
    [FK_PATH_CIDS_BLOCKED]         = O,
};

int frame_permitted(frame_kind kind, packet_type pkt) {
  return (allowed[kind] >> pkt) & 1;
}

/* RFC 9000 19.7/19.20: these two kinds are defined as server-send-only. */
int frame_server_recv_forbidden(frame_kind kind) {
  return kind == FK_NEW_TOKEN || kind == FK_HANDSHAKE_DONE;
}

int frame_is_grease(u64 type) {
  if (type < 0x21) {
    return 0;
  }
  return (type - 0x21) % 0x1f == 0; /* 0x1f*N + 0x21 reserved points */
}
