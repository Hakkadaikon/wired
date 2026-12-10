#ifndef WIRED_H3REQDRIVE_REQUEST_DRIVE_H
#define WIRED_H3REQDRIVE_REQUEST_DRIVE_H

#include "app/http3/core/h3/priority.h"
#include "app/http3/core/h3settings/control_settings.h"
#include "app/qpack/qpack/dyntable.h"
#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RFC 9114 4.1 / 4.3.1, RFC 9204 4.5: drive HTTP/3 requests end to end:
 * QPACK-encode and frame outgoing GET or arbitrary-method requests, and
 * recover the pseudo-headers of received ones. */

/** The :path and :authority values for a GET request. */
typedef struct {
  wired_span path;      /**< the :path pseudo-header value */
  wired_span authority; /**< the :authority pseudo-header value */
} wired_h3reqdrive_get_in;

/** RFC 9114 4.1 / 4.3.1, RFC 9204 4.5: drive an HTTP/3 GET request end to
 * end: QPACK-encode the request pseudo-headers (h3reqenc), wrap them in a
 * HEADERS frame and a QUIC STREAM frame (h3conn).
 * @param stream_id the request stream id to write in the STREAM frame
 * @param in the :path and :authority values
 * @param out receives the encoded STREAM frame
 * @return 1 with out->len set, 0 on overflow. */
int wired_h3reqdrive_send_get(
    u64 stream_id, const wired_h3reqdrive_get_in* in, wired_obuf* out);

/** Remaining arguments of wired_h3reqdrive_send_method beyond stream_id/out:
 * the request line (method/path/authority) and the optional body. */
typedef struct {
  wired_span method;    /**< the :method pseudo-header value */
  wired_span path;      /**< the :path pseudo-header value */
  wired_span authority; /**< the :authority pseudo-header value */
  wired_span body;      /**< optional request body; empty for none */
} wired_h3reqdrive_send_in;

/** RFC 9114 4.1 / 4.3.1, RFC 9204 4.5: drive an arbitrary-method HTTP/3
 * request end to end: QPACK-encode the request pseudo-headers with the given
 * :method, append a DATA frame when in->body is non-empty, and wrap in a
 * STREAM frame.
 * @param stream_id the request stream id to write in the STREAM frame
 * @param in the request line (method/path/authority) and the optional body
 * @param out receives the encoded STREAM frame
 * @return 1 with out->len set, 0 on overflow. */
int wired_h3reqdrive_send_method(
    u64 stream_id, const wired_h3reqdrive_send_in* in, wired_obuf* out);

/** RFC 9114 4.2.2: regular request headers kept per request (see
 * wired_h3reqdrive_req's hdrs). Each field line accounts its name, its value
 * and 32 octets, and a regular name is at least one octet (RFC 9110 5.1),
 * so a section within the advertised WIRED_H3_MAX_FIELD_SECTION (10240)
 * carries at most 10240 / 33 = 310 of them. One more is past that size and
 * fails the request with 431. */
#define WIRED_H3REQDRIVE_MAX_HDRS (WIRED_H3_MAX_FIELD_SECTION / 33)

/** One regular request header: name and value as octet positions inside the
 * request's hdr_base (its decode scratch), so a copy of the request only has
 * to move the bytes and re-point hdr_base. u16 positions suffice: the
 * decode scratch is bounded by the advertised SETTINGS_MAX_FIELD_SECTION_SIZE
 * (RFC 9114 4.2.2, WIRED_H3_MAX_FIELD_SECTION), far below 64 KiB. */
typedef struct {
  u16 name_off;  /**< name position in hdr_base */
  u16 name_len;  /**< name length in octets */
  u16 value_off; /**< value position in hdr_base */
  u16 value_len; /**< value length in octets */
} wired_h3reqdrive_hdr;

/** RFC 9114 4.1 / 4.3.1, RFC 9204 4.5: recovered request pseudo-headers.
 * Each value is either a static-table view or a copy in the caller-supplied
 * scratch buffer, depending on how the peer encoded the field line.
 * views: method=slot|static, scheme=slot|static, authority=slot|static,
 * path=slot|static, protocol=slot|static, origin=slot|static, body=slot,
 * hdr_base=slot */
typedef struct {
  const u8* method;     /**< :method value (static-table view or scratch) */
  usz       method_len; /**< method length in octets */
  const u8* scheme;     /**< :scheme value (static-table view or scratch) */
  usz       scheme_len; /**< scheme length in octets */
  const u8* authority;  /**< :authority value (static-table view or
                           scratch) */
  usz         authority_len; /**< authority length in octets */
  const u8*   path;          /**< :path value (static-table view or scratch) */
  usz         path_len;      /**< path length in octets */
  const u8*   protocol;      /**< RFC 9220 3: :protocol value, 0 if absent */
  usz         protocol_len;  /**< protocol length in octets, 0 if absent */
  const u8*   body;     /**< request body view into stream_data, 0 if none */
  usz         body_len; /**< 0 for GET and other bodyless requests */
  h3_priority priority; /**< RFC 9218 5 priority header (defaults) */
  const u8*   origin;   /**< regular `origin` header value (static-table view or
                           scratch), 0 if absent (RFC 9220 3 / WebTransport draft
                           SS3.6 origin check applies only when present) */
  usz origin_len;       /**< origin length in octets, 0 if absent */
  /** WebTransport subprotocol negotiation: the raw `wt-available-protocols`
   * header value (an RFC 9651 sf-list of sf-strings, the client's offer in
   * preference order), copied verbatim -- not a scratch view like origin,
   * so the offer survives past the decode's scratch lifetime. A value that
   * does not fit fails the request with 431 (too_large_status). */
  u8  wt_avail[256];
  usz wt_avail_len; /**< wt-available-protocols length in octets, 0 if absent */
  /** RFC 9114 4.2.1: multiple `cookie` field lines, reassembled with the
   * "; " delimiter into a single value (as if the peer had sent one
   * HTTP/1.1-style Cookie header) before the application ever sees it. A
   * reassembled value that does not fit fails the request with 431
   * (too_large_status). */
  u8  cookie[512];
  usz cookie_len; /**< cookie length in octets, 0 if absent */
  /** RFC 9110 10.1.1: 1 if a regular `expect` field carried exactly
   * "100-continue" (case-sensitive; every real sender spells it lowercase,
   * matching RFC 9114 4.2's field-name-lowercase requirement's spirit), 0
   * otherwise -- the condition the server's 100 (Continue) interim response
   * path gates on. */
  int expect_continue;
  /** RFC 9114 7.2.5/7.2.8 (9114-067/9114-073): 1 if the request stream carried
   * a frame this endpoint must reject outright before HEADERS was reached --
   * PUSH_PROMISE (a server-to-client frame this server-only SDK never sends,
   * so any received instance is unexpected) or an HTTP/2-only reserved type
   * (0x02/0x06/0x08/0x09). Set by find_headers (request_parse.c) via
   * h3_frame_recv_ok; the caller aborts the stream with
   * H3_FRAME_UNEXPECTED instead of the H3_REQUEST_INCOMPLETE an ordinary
   * decode failure gets. 2 instead of 1 for a WT_STREAM (0x41) frame type
   * past the stream's first bytes (draft-ietf-webtrans-http3-17 4.3), which
   * closes the connection with the selected draft's code. */
  int frame_unexpected;
  /** RFC 9110 15.5.14 / RFC 6585 5 / RFC 9114 4.2.2: 413 (body) or 431
   * (header section) for a request too large for this server. The decoder
   * sets 431 itself when the decoded field section overflows its scratch
   * though each line fits alone, or a field does not fit hdrs, cookie or
   * wt_avail, and then clears every other field (views included) and
   * returns 0 -- a request is never handed on with a field missing. The
   * server sets 413/431 when the request
   * stream overflows its per-request buffer. Either way the server answers
   * with this status instead of calling the application. 0 otherwise. */
  u16 too_large_status;
  /** RFC 9114 4.2: every regular (non-pseudo) header field line in
   * received order, except cookie, origin and wt-available-protocols,
   * which wired_http_req_header serves from their dedicated fields above.
   * Bytes are copied into scratch at decode time (a dynamic-table entry can
   * change afterwards, RFC 9204 2.1.1/3.2); a line that does not fit the
   * scratch or hdrs fails the request with 431 (RFC 9114 4.2.2). hdr_base
   * is the scratch the positions index. */
  const u8* hdr_base;
  /** the kept headers, in received order (see hdr_base) */
  wired_h3reqdrive_hdr hdrs[WIRED_H3REQDRIVE_MAX_HDRS];
  usz                  hdr_count; /**< entries used in hdrs */
  /** RFC 9204 4.5.1.1: the field section's Required Insert Count -- non-zero
   * means the decoder owes a Section Acknowledgment (4.4.1). */
  u64 qpack_ric;
  /** RFC 9204 2.2.2.1: the trailer section's Required Insert Count (0 with
   * no trailer); a non-zero one owes its own Section Acknowledgment. */
  u64 qpack_trailer_ric;
  /** RFC 9204 4.5.1 / 2.1.2: 1 if the section prefix could not be decoded
   * (an invalid Required Insert Count or Base, or one past the inserts
   * received while no stream may block): a connection error of type
   * QPACK_DECOMPRESSION_FAILED rather than a malformed request. */
  int qpack_failed;
  /** RFC 9204 7.4 / 6: the stream error a rejected request is reset with
   * when it is not H3_MESSAGE_ERROR -- QPACK_DECOMPRESSION_FAILED for a
   * field line this decoder could not interpret (one larger than the whole
   * scratch, or not a valid encoding), in the leading or the trailer
   * section; 0 otherwise, including a 431 (too_large_status). */
  u16 reject_code;
  /** RFC 9110 8.6 / RFC 9114 4.1.2: the received Content-Length value, valid
   * when has_content_length is 1. */
  u64 content_length;
  u8  has_content_length; /**< 1 if a Content-Length field was received */
  /** RFC 9114 4.1.2: DATA payload octets seen so far -- every DATA frame of
   * a buffered request, or the chunks streamed to on_body. */
  u64 data_len;
} wired_h3reqdrive_req;

/**
 * The request's :path as one view (path, path_len).
 * @param r decoded request
 * @return view of the path; valid as long as r is
 */
static inline wired_span wired_h3req_path(const wired_h3reqdrive_req* r) {
  return wired_span_of(r->path, r->path_len);
}

/** RFC 9114 4.2: find a regular request header by name. Field names are
 * lowercase on the wire, so the match is exact (case-sensitive). cookie
 * returns the crumbs joined with "; " (RFC 9114 4.2.1); other duplicates
 * return the first.
 * @param req the decoded request
 * @param name the lowercase field name
 * @param out receives a view of the value, valid as long as req's views
 * @return 1 if found, 0 if not. */
int wired_http_req_header(
    const wired_h3reqdrive_req* req, wired_span name, wired_span* out);

/** RFC 9114 4.1, RFC 9204 4.5: decode a STREAM frame carrying a request:
 * recover :method, :scheme, :authority and :path from the leading HEADERS
 * frame's QPACK field section. Literal values are copied into scratch.
 * A trailing DATA frame (POST/PUT/PATCH body) is viewed in place via
 * r->body / r->body_len; bodyless requests leave body_len 0.
 * @param stream_data the STREAM frame payload carrying the request
 * @param scratch caller-supplied buffer backing r's literal values; the
 *   caller keeps it alive while r is in use
 * @param r receives the recovered pseudo-headers and body view
 * @return 1 on success; 0 on a malformed frame or field section
 *   (reject_code / qpack_failed say how to abort it) or on a field section
 *   too large for scratch (too_large_status 431, every other field
 *   cleared). */
int wired_h3reqdrive_recv_get(
    wired_span stream_data, wired_mspan scratch, wired_h3reqdrive_req* r);

/** Same as wired_h3reqdrive_recv_get, but also resolves dynamic-table
 * references (RFC 9204 4.5.2/4.5.3 Indexed Field Line / Indexed Field Line
 * with Post-Base Index) against dyn -- the connection's QPACK dynamic table
 * (0 behaves exactly like wired_h3reqdrive_recv_get: every dynamic reference
 * then simply fails to resolve).
 * @param stream_data the STREAM frame payload carrying the request
 * @param scratch caller-supplied buffer backing r's literal values; the
 *   caller keeps it alive while r is in use
 * @param dyn the connection's dynamic table, or 0 if none is tracked
 * @param r receives the recovered pseudo-headers and body view
 * @return 1 on success; 0 as wired_h3reqdrive_recv_get, or on an
 *   unresolvable/invalid dynamic-table reference (RFC 9204 4.5.1.2). */
int wired_h3reqdrive_recv_get_dyn(
    wired_span            stream_data,
    wired_mspan           scratch,
    const qpack_dyn*      dyn,
    wired_h3reqdrive_req* r);

/** The raw request-stream bytes to decode (no STREAM framing) and what the
 * decode needs beside them. */
typedef struct {
  wired_span       h3;      /**< request-stream bytes from stream offset 0 */
  int              fin;     /**< 1 if h3 reaches the stream's final size */
  wired_mspan      scratch; /**< backs r's literal values, as in recv_get */
  const qpack_dyn* dyn;     /**< the connection's dynamic table, or 0 */
} wired_h3reqdrive_h3_in;

/** wired_h3reqdrive_recv_get_dyn over the stream's bytes themselves, so a
 * caller holding them in its own receive buffer decodes in place with no
 * re-wrapped copy. r->body then views into in->h3, which the caller keeps
 * unchanged while r is in use.
 * @param in the bytes, their end-of-stream flag, scratch and dynamic table
 * @param r receives the recovered pseudo-headers and body view
 * @return 1 on success, 0 as wired_h3reqdrive_recv_get_dyn. */
int wired_h3reqdrive_recv_h3(
    const wired_h3reqdrive_h3_in* in, wired_h3reqdrive_req* r);

#endif
