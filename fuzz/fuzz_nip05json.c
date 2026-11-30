/* libFuzzer harness for the NIP-05 nostr.json names lookup (nip05json):
 * the first input byte (mod 16) is the length of the name that follows,
 * the rest is the body. The body sits in a heap block of its exact size
 * and decodes into another one of the same size (enough by the header's
 * contract), so ASan sees any over-read or over-write; a found value must
 * lie inside that buffer. Hosted build only -- mirrors tests/run.c's
 * unity-include style, but this file itself may use the standard library
 * since it lives outside src/. Seeds: fuzz/corpus/fuzz_nip05json/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "app/nostr/event/nostrev_esc.c"
#include "app/nostr/event/nostrev_lex.c"
#include "app/nostr/event/nostrev_list.c"
#include "app/nostr/event/nostrev_utf8.c"
#include "app/nostr/nip05/nip05json.c"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  wired_span v = {0, 0};
  usz        k, n;
  u8 *       body, *buf;
  if (size == 0) {
    return 0;
  }
  k = (usz)(data[0] & 15);
  if (size - 1 <= k) {
    return 0; /* an empty body is malformed; skip the malloc(0) case */
  }
  n    = size - 1 - k;
  body = malloc(n);
  buf  = malloc(n);
  if (body == NULL || buf == NULL) {
    abort();
  }
  bytes_memcpy(body, data + 1 + k, n);
  if (nip05json_lookup(
          wired_span_of(body, n), wired_span_of(data + 1, k), buf, n, &v) ==
          1 &&
      (v.p < buf || v.p + v.n > buf + n)) {
    abort();
  }
  free(buf);
  free(body);
  return 0;
}
