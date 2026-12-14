#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "crypto/pki/encoding/pem/pem.h"
#include "crypto/symmetric/hash/hash/sha1.h"

/* RFC 6455 4.2.2: Sec-WebSocket-Accept and the server's responses. */

static usz wshs_sum(const wired_span* s, usz k) {
  usz total = 0;
  for (usz i = 0; i < k; i++) {
    total += s[i].n;
  }
  return total;
}

/* All k parts after out->len, or nothing at all (returns 0). */
usz wshs_put_all(wired_obuf* out, const wired_span* s, usz k) {
  usz total = wshs_sum(s, k);
  if (!obuf_fits(out, total)) {
    return 0;
  }
  for (usz i = 0; i < k; i++) {
    wired_obuf_put(out, s[i]);
  }
  return total;
}

int wshs_accept_key(wired_span key, u8 out[28]) {
  static const u8 guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  u8              buf[24 + 36], d[SHA1_DIGEST];
  wired_obuf      o = obuf_of(out, 28);
  if (key.n != 24) {
    return 0;
  }
  bytes_memcpy(buf, key.p, 24);
  bytes_memcpy(buf + 24, guid, 36);
  sha1_digest(buf, sizeof buf, d);
  return pem_b64_encode(wired_span_of(d, SHA1_DIGEST), &o);
}

usz wshs_put_101(wired_obuf* out, const u8 accept[28], wired_span token) {
  wired_span part[5] = {
      wired_span_cstr(
          "HTTP/1.1 101 Switching Protocols\r\n"
          "Upgrade: websocket\r\n"
          "Connection: Upgrade\r\n"
          "Sec-WebSocket-Accept: "),
      wired_span_of(accept, 28),
      wired_span_cstr("\r\nSec-WebSocket-Protocol: "),
      token,
      wired_span_cstr("\r\n\r\n"),
  };
  return wshs_put_all(out, part, 5);
}

/* Each error closes the connection (RFC 9112 9.6). 426 names the version
 * (RFC 6455 4.4) and the protocol to upgrade to (RFC 9110 15.5.22, 7.8). */
static const char* const wshs_status_text[] = {
    [WSHS_400] =
        "HTTP/1.1 400 Bad Request\r\n"
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
    [WSHS_403] =
        "HTTP/1.1 403 Forbidden\r\n"
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
    [WSHS_404] =
        "HTTP/1.1 404 Not Found\r\n"
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
    [WSHS_408] =
        "HTTP/1.1 408 Request Timeout\r\n"
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
    [WSHS_426] =
        "HTTP/1.1 426 Upgrade Required\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade, close\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Content-Length: 0\r\n\r\n",
    [WSHS_431] =
        "HTTP/1.1 431 Request Header Fields Too Large\r\n"
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
};

usz wshs_put_status(wired_obuf* out, wshs_verdict v) {
  usz i = (usz)v;
  if (i >= sizeof wshs_status_text / sizeof wshs_status_text[0] ||
      !wshs_status_text[i]) {
    return 0;
  }
  wired_span s = wired_span_cstr(wshs_status_text[i]);
  return wshs_put_all(out, &s, 1);
}
