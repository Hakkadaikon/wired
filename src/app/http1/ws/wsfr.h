#ifndef APP_HTTP1_WS_WSFR_H
#define APP_HTTP1_WS_WSFR_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RFC 6455 5.2: the WebSocket base framing protocol -- reading one frame
 * header, (un)masking a payload, and writing the server's unmasked
 * frames. No extensions are negotiated, so every RSV bit must be 0. */

/** RFC 6455 5.2 opcodes this SDK uses. */
#define WSFR_OP_CONT 0x0
#define WSFR_OP_TEXT 0x1
#define WSFR_OP_BINARY 0x2
#define WSFR_OP_CLOSE 0x8
#define WSFR_OP_PING 0x9
#define WSFR_OP_PONG 0xa

/** Longest frame header: 2 bytes, an 8-byte length and a 4-byte key. */
#define WSFR_HDR_MAX 14
/** RFC 6455 5.5: the payload cap of a control frame. */
#define WSFR_CTL_MAX 125

/** One parsed frame header. */
typedef struct {
  u8  fin;    /**< 1 on the last frame of a message */
  u8  opcode; /**< WSFR_OP_* */
  u8  masked; /**< 1 when a masking key follows the length */
  u8  key[4]; /**< the masking key, when masked */
  u64 len;    /**< payload length */
  usz hdr;    /**< header bytes, the payload starts there */
} wsfr_hdr;

/** Outcome of wsfr_parse. */
typedef enum {
  WSFR_NEED = 0, /**< the header is not complete yet */
  WSFR_OK,       /**< h holds the header */
  WSFR_BAD,      /**< a protocol error: Close 1002 (RFC 6455 7.4.1) */
  WSFR_TOOBIG    /**< len over max_payload: Close 1009 */
} wsfr_res;

/** Read the frame header at the start of in (RFC 6455 5.2). BAD for a
 * set RSV bit, a reserved opcode, a control frame that is fragmented or
 * longer than 125 bytes, a length not in its minimal form, or a 64-bit
 * length with its top bit set.
 *
 * @param in          bytes received (borrowed)
 * @param h           receives the header on WSFR_OK
 * @param max_payload the largest len accepted
 * @return a wsfr_res */
wsfr_res wsfr_parse(wired_span in, wsfr_hdr* h, u64 max_payload);

/** XOR p with the masking key (RFC 6455 5.3); off is the payload offset
 * of p[0], so a payload may be unmasked piece by piece. */
void wsfr_unmask(u8* p, usz n, const u8 key[4], u64 off);

/** Append one unmasked frame with FIN set and the minimal length form
 * (RFC 6455 5.1, 5.2).
 *
 * @return bytes appended, or 0 (out untouched) when it does not fit */
usz wsfr_put(wired_obuf* out, u8 opcode, wired_span payload);

/** Append a Close frame carrying code and no reason; code 0 sends an
 * empty body (RFC 6455 5.5.1).
 *
 * @return bytes appended, or 0 when it does not fit */
usz wsfr_put_close(wired_obuf* out, u16 code);

/** 1 for a status code a Close frame may carry (RFC 6455 7.4.1, 7.4.2):
 * 1000-1003, 1007-1014 (the registered ones) and 3000-4999. */
int wsfr_close_code_ok(u16 code);

#endif
