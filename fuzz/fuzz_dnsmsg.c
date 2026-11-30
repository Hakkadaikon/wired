/* libFuzzer harness for the DNS message codec: the input is a response
 * checked against a fixed query for example.com (the first input byte
 * picks A or AAAA, the response's first two bytes are forced to the
 * query's TXID so the header checks pass often), and the same bytes are
 * also tried as a host name for the query builder. The response sits in
 * a heap block of its exact size so ASan sees any over-read. Hosted build
 * only -- mirrors tests/run.c's unity-include style, but this file itself
 * may use the standard library since it lives outside src/. Seeds:
 * fuzz/corpus/fuzz_dnsmsg/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "app/dns/dnsmsg/dnsmsg.c"
#include "app/dns/dnsmsg/dnsmsg_parse.c"
#include "app/dns/dnsmsg/dnsmsg_rr.c"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8  q[DNSMSG_QUERY_MAX];
  u8  addr[16];
  u16 qtype;
  usz qn;
  usz n;
  u8* resp;
  if (size == 0) {
    return 0;
  }
  qtype = (data[0] & 1) ? DNSMSG_TYPE_AAAA : DNSMSG_TYPE_A;
  qn    = dnsmsg_build_query(
      q, 0x1234, wired_span_of((const u8*)"example.com", 11), qtype);
  n    = size - 1;
  resp = malloc(n); /* exact size; NULL with n == 0 is never read */
  if (resp == NULL && n != 0) {
    return 0;
  }
  bytes_memcpy(resp, data + 1, n);
  if (n >= 2) {
    resp[0] = 0x12;
    resp[1] = 0x34;
  }
  (void)dnsmsg_for_query(wired_span_of(resp, n), wired_span_of(q, qn));
  (void)dnsmsg_parse_answer(wired_span_of(resp, n), wired_span_of(q, qn), addr);
  free(resp);
  (void)dnsmsg_build_query(q, 1, wired_span_of(data + 1, size - 1), qtype);
  return 0;
}
