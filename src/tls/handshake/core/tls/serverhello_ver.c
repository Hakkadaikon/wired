#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/serverhello_impl.h"

/* RFC 9846 4.3.1: the version a ServerHello selects, settled before the
 * rest of the message is processed. */

/* RFC 9846 4.2.3: ServerHello.legacy_version MUST be 0x0303. */
static int sh_legacy_version_ok(wired_span b) {
  return b.p[0] == 0x03 && b.p[1] == 0x03;
}

/* RFC 9846 4.2.3: the last 8 bytes of random equal "DOWNGRD" || 0x01 (a
 * TLS 1.2 server's downgrade sentinel) or "DOWNGRD" || 0x00 (TLS 1.1 and
 * below). b is the body: random spans [2, 34), its tail starts at 26. */
static int sh_downgrade_sentinel(wired_span b) {
  static const u8 downgrd[7] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44};
  const u8*       r          = b.p + 26;
  for (usz i = 0; i < 7; i++) {
    if (r[i] != downgrd[i]) {
      return 0;
    }
  }
  return r[7] <= 1;
}

/* Keep the first supported_versions; a second one is the walk's to refuse. */
static void sh_ver_note(unsigned t, wired_span d, wired_span* sv) {
  if (t == EXT_SUPPORTED_VERSIONS && sv->p == 0) {
    *sv = d;
  }
}

/* Check the framing of every extension in block and point *sv at the data
 * of supported_versions (sv->p stays 0 when absent). Returns 0 when a
 * header or its data overruns the block. */
static int sh_ver_scan(wired_span block, wired_span* sv) {
  usz q = 0;
  while (q < block.n) {
    unsigned t;
    usz      dlen;
    if (!serverhello_ext_hdr(block, q, &t, &dlen)) {
      return 0;
    }
    sh_ver_note(t, wired_span_of(block.p + q + 4, dlen), sv);
    q += 4 + dlen;
  }
  return 1;
}

/* RFC 9846 4.3.1: selected_version is one u16 (else decode_error, 50) and
 * MUST be 0x0304 (else illegal_parameter, 47). Returns 0 when it is. */
static u8 sh_selected_alert(wired_span sv, serverhello_out* out) {
  if (sv.n != 2) {
    return 50;
  }
  out->version = be_get_be16(sv.p);
  return out->version == 0x0304 ? 0 : 47;
}

/* RFC 9846 4.2.3: with TLS 1.3 selected, a legacy_version other than
 * 0x0303 is protocol_version (70) and a downgrade sentinel in random is
 * illegal_parameter (47). Returns 0 when neither. */
static u8 sh_legacy_alert(wired_span body) {
  if (!sh_legacy_version_ok(body)) {
    return 70;
  }
  return sh_downgrade_sentinel(body) ? 47 : 0;
}

/* The checks once supported_versions (sv) is present: the selected version
 * first, then the legacy fields. */
static u8 sh_tls13_alert(wired_span body, wired_span sv, serverhello_out* out) {
  u8 a = sh_selected_alert(sv, out);
  return a ? a : sh_legacy_alert(body);
}

/* RFC 9846 4.3.1 / E.1: no supported_versions means TLS 1.2 or below,
 * which this client does not support: protocol_version (70). 4.2.3: when
 * that ServerHello also carries the downgrade sentinel, illegal_parameter
 * (47). */
static u8 sh_ver_alert(wired_span body, wired_span sv, serverhello_out* out) {
  if (sv.p == 0) {
    return sh_downgrade_sentinel(body) ? 47 : 70;
  }
  return sh_tls13_alert(body, sv, out);
}

int serverhello_version(
    wired_span body, wired_span block, serverhello_out* out) {
  wired_span sv = {0};
  out->alert    = 50; /* an extension overrunning the block: decode_error */
  if (!sh_ver_scan(block, &sv)) {
    return 0;
  }
  out->alert = sh_ver_alert(body, sv, out);
  return out->alert == 0;
}
