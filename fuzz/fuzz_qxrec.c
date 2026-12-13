/* libFuzzer harness for the QMux record codec and frame-type classifier
 * (draft-ietf-quic-qmux-02 3.2, 4): the input after its first byte is a
 * record stream fed to qxrec_feed in pieces of 1..7 bytes (xorshift walk
 * seeded by the first byte, 0 = one piece); the first byte's low bits also
 * pick the negotiated extensions. Each record's first frame type goes
 * through qxfr_type, whose type_len must stay inside the record, and every
 * delivered record must be no larger than the own limit, else abort.
 * Only each record's first frame type is classified: walking to later
 * frames needs a per-type frame-length walker (Tasks 9/10). Hosted build
 * only -- mirrors tests/run.c's unity-include style. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "common/bytes/varint/varint.c"
#include "transport/packet/frame/frame/dispatch.c"
#include "transport/qmux/frame/qxfr.c"
#include "transport/qmux/rec/qxrec.c"

static qxrec_rx fz_rx;
static qxfr_ext fz_ext;

static int fz_on_rec(void* ctx, wired_span frames) {
  u64 t   = 0;
  usz len = 0;
  (void)ctx;
  if (frames.n > QXREC_MAX) {
    abort();
  }
  if (qxfr_type(frames, 0, &fz_ext, &t, &len) != QXFR_TRUNC && len > frames.n) {
    abort();
  }
  return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u32    x   = 0;
  size_t off = 1;
  if (size == 0) {
    return 0;
  }
  x                      = data[0] | 1u;
  fz_ext.datagram        = data[0] & 1;
  fz_ext.reset_stream_at = (data[0] >> 1) & 1;
  qxrec_rx_init(&fz_rx, QXREC_MAX);
  while (off < size) {
    size_t k = data[0] ? 1 + (x % 7) : size - off;
    if (k > size - off) {
      k = size - off;
    }
    if (!qxrec_feed(&fz_rx, wired_span_of(data + off, k), fz_on_rec, 0)) {
      break;
    }
    off += k;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
  }
  return 0;
}
