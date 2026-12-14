/* libFuzzer harness for the WebSocket frame codec and message engine
 * (RFC 6455 5.2, 5.4, 5.5, 7): the input is client bytes. wsfr_parse on it
 * must report a header inside the input; wsconn_feed whole and one byte at
 * a time must deliver the same messages (each at most the message cap)
 * and end in the same state, writing at most WSCONN_OUT_MAX bytes per
 * call; else abort. Hosted build only -- mirrors tests/run.c's
 * unity-include style, but this file itself may use the standard library
 * since it lives outside src/. Seeds: fuzz/corpus/fuzz_wsframe/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/http1/ws/wsconn.c"
#include "app/http1/ws/wsconn_ctl.c"
#include "app/http1/ws/wsfr.c"
#include "common/bytes/text/text.c"
#include "common/bytes/text/utf8.c"
#include "transport/qmux/mon/qxmon.c"

/* Small, so the 1009 path is reachable from short inputs. */
#define FZ_MAX_MSG 64

typedef struct {
  usz msgs;
  usz bytes;
  u64 sum;
} fz_log;

static wsconn fz_a;
static wsconn fz_b;

static int fz_on_msg(void* ctx, wired_span m) {
  fz_log* l = ctx;
  if (m.n > FZ_MAX_MSG) {
    abort();
  }
  l->msgs++;
  l->bytes += m.n;
  for (usz i = 0; i < m.n; i++) {
    l->sum = l->sum * 31 + m.p[i];
  }
  return 1;
}

static void fz_feed(wsconn* w, const u8* p, size_t n, fz_log* l) {
  u8         out[WSCONN_OUT_MAX];
  wired_obuf o = obuf_of(out, sizeof out);
  (void)wsconn_feed(w, wired_span_of(p, n), &o, fz_on_msg, l, 0);
  if (o.len > WSCONN_OUT_MAX) {
    abort();
  }
}

static void fz_header(const u8* p, size_t n) {
  wsfr_hdr h;
  if (wsfr_parse(wired_span_of(p, n), &h, (u64)-1) == WSFR_OK &&
      (h.hdr > n || h.hdr > WSFR_HDR_MAX)) {
    abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8*    p = malloc(size ? size : 1);
  fz_log a = {0, 0, 0}, b = {0, 0, 0};
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  fz_header(p, size);
  wsconn_init(&fz_a, FZ_MAX_MSG);
  wsconn_init(&fz_b, FZ_MAX_MSG);
  fz_feed(&fz_a, p, size, &a);
  for (size_t i = 0; i < size; i++) {
    fz_feed(&fz_b, p + i, 1, &b);
  }
  if (a.msgs != b.msgs || a.bytes != b.bytes || a.sum != b.sum ||
      fz_a.closed != fz_b.closed || fz_a.fail != fz_b.fail) {
    abort();
  }
  free(p);
  return 0;
}
