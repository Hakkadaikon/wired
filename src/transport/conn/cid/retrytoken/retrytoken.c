#include "transport/conn/cid/retrytoken/retrytoken.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/symmetric/hash/hash/hmac.h"

#define RETRYTOKEN_MSG 64 /* addr + odcid + issued, all bounded small */

/* Concatenate addr, odcid and issued (BE) into msg; returns the combined
 * length, or 0 if they do not fit. */
static usz build_msg(u8* msg, const retrytoken_in* in) {
  usz n = in->addr.n + in->odcid.n;
  if (n + RETRYTOKEN_TIME > RETRYTOKEN_MSG) {
    return 0;
  }
  bytes_memcpy(msg, in->addr.p, in->addr.n);
  bytes_memcpy(msg + in->addr.n, in->odcid.p, in->odcid.n);
  be_put_be32(msg + n, in->issued);
  return n + RETRYTOKEN_TIME;
}

void retrytoken_make(
    const u8             key[RETRYTOKEN_KEY],
    const retrytoken_in* in,
    u8                   token[RETRYTOKEN_LEN]) {
  u8  msg[RETRYTOKEN_MSG];
  usz n = build_msg(msg, in);
  hmac_sha256(wired_span_of(key, RETRYTOKEN_KEY), wired_span_of(msg, n), token);
}

int retrytoken_verify(
    const u8             key[RETRYTOKEN_KEY],
    const retrytoken_in* in,
    const u8             token[RETRYTOKEN_LEN]) {
  u8 want[RETRYTOKEN_LEN];
  retrytoken_make(key, in, want);
  return ct_diff32(want, token) == 0;
}

usz retrytoken_wire_make(
    const u8   key[RETRYTOKEN_KEY],
    wired_span addr,
    wired_span odcid,
    u32        now_secs,
    u8         token[RETRYTOKEN_WIRE_MAX]) {
  retrytoken_in in = {addr, odcid, now_secs};
  if (odcid.n > 20) {
    return 0;
  }
  token[0] = (u8)odcid.n;
  bytes_memcpy(token + 1, odcid.p, odcid.n);
  be_put_be32(token + 1 + odcid.n, now_secs);
  retrytoken_make(key, &in, token + 1 + odcid.n + RETRYTOKEN_TIME);
  return 1 + odcid.n + RETRYTOKEN_TIME + RETRYTOKEN_LEN;
}

/* 1 if the framing holds: odcid_len within the CID cap and the token long
 * enough to carry it plus the issue time and the HMAC. */
static int retrytoken_wire_framed(wired_span token) {
  if (token.n < 1 + RETRYTOKEN_TIME + RETRYTOKEN_LEN) {
    return 0;
  }
  if (token.p[0] > 20) {
    return 0;
  }
  return token.n == (usz)1 + token.p[0] + RETRYTOKEN_TIME + RETRYTOKEN_LEN;
}

/* RFC 9000 8.1.3: issued no later than now and at most
 * RETRYTOKEN_MAX_AGE_SECS before it (u32 wrap keeps a future time out). */
static int retrytoken_fresh(u32 issued, u32 now_secs) {
  return (u32)(now_secs - issued) <= RETRYTOKEN_MAX_AGE_SECS;
}

int retrytoken_wire_verify(
    const u8    key[RETRYTOKEN_KEY],
    wired_span  addr,
    wired_span  token,
    u32         now_secs,
    wired_span* odcid) {
  const u8*     at;
  retrytoken_in in;
  if (!retrytoken_wire_framed(token)) {
    return 0;
  }
  at     = token.p + 1 + token.p[0];
  *odcid = wired_span_of(token.p + 1, token.p[0]);
  in     = (retrytoken_in){addr, *odcid, be_get_be32(at)};
  return retrytoken_fresh(in.issued, now_secs) &&
         retrytoken_verify(key, &in, at + RETRYTOKEN_TIME);
}
