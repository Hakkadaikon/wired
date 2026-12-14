#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"

/* "qmux-02" itself, which only says which application when there is one. */
static int wshs_bare(wired_span t, wired_span ver, usz n) {
  return bytes_span_eq(t, ver) && n == 1;
}

/* "qmux-02." followed by a non-empty ALPN. */
static int wshs_dotted(wired_span t, wired_span ver) {
  return t.n > ver.n + 1 && bytes_span_eq(bytes_sub(t, 0, ver.n), ver) &&
         t.p[ver.n] == '.';
}

static int wshs_find_alpn(
    wired_span a, const wired_span* alpns, usz n, wired_span* alpn) {
  for (usz i = 0; i < n; i++) {
    if (bytes_span_eq(a, alpns[i])) {
      *alpn = alpns[i];
      return 1;
    }
  }
  return 0;
}

static int wshs_match(
    wired_span t, const wired_span* alpns, usz n, wired_span* alpn) {
  wired_span ver = wired_span_cstr(WSHS_QMUX_VERSION);
  if (wshs_bare(t, ver, n)) {
    *alpn = alpns[0];
    return 1;
  }
  return wshs_dotted(t, ver) &&
         wshs_find_alpn(bytes_sub(t, ver.n + 1, t.n), alpns, n, alpn);
}

/* draft-lcurley-qmux-websocket-01 3.1: the client lists tokens in
 * decreasing preference; the first supported one wins. */
int wshs_pick(
    const wshs_req*   r,
    const wired_span* alpns,
    usz               n,
    wired_span*       token,
    wired_span*       alpn) {
  for (usz i = 0; i < r->nprotos; i++) {
    if (wshs_match(r->protos[i], alpns, n, alpn)) {
      *token = r->protos[i];
      return 1;
    }
  }
  return 0;
}
