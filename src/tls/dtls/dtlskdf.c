#include "tls/dtls/dtlskdf.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "crypto/symmetric/hash/hash/hmac.h"

/* length(2) | label length(1) | "dtls13" + label | context length(1) +
 * context */
#define DTLSKDF_INFO (2 + 1 + 6 + 32 + 1 + 32)

/* A(i) (32) | label | seed */
#define DTLSKDF_SEED (32 + 32 + 64)

void dtlskdf_label(
    const u8 secret[32], const char* label, wired_span ctx, wired_mspan okm) {
  u8          info[DTLSKDF_INFO];
  wired_mspan b  = wired_mspan_of(info, sizeof info);
  usz         ln = wired_cstr_len(label);
  usz         n  = 3;
  be_put_be16(info, (u16)okm.n);
  info[2] = (u8)(6 + ln);
  bytes_put(b, &n, wired_span_of((const u8*)"dtls13", 6));
  bytes_put(b, &n, wired_span_of((const u8*)label, ln));
  info[n++] = (u8)ctx.n;
  bytes_put(b, &n, ctx);
  hkdf_expand(secret, wired_span_of(info, n), okm);
}

void dtlskdf_derive(
    const u8 secret[32], const char* label, const u8* th, u8 out[32]) {
  u8 empty[32];
  if (!th) {
    wired_sha256(0, 0, empty);
    th = empty;
  }
  dtlskdf_label(secret, label, wired_span_of(th, 32), wired_mspan_of(out, 32));
}

void dtlskdf_next(const u8* prev, const u8 ikm[32], u8 next[32]) {
  u8 salt[32] = {0};
  if (prev) {
    dtlskdf_derive(prev, "derived", 0, salt);
  }
  hkdf_extract(wired_span_of(salt, 32), wired_span_of(ikm, 32), next);
  bytes_wipe(salt, sizeof salt);
}

void dtlskdf_finished13(const u8 secret[32], const u8 th[32], u8 out[32]) {
  u8 key[32];
  dtlskdf_label(
      secret, "finished", wired_span_of(0, 0), wired_mspan_of(key, 32));
  hmac_sha256(wired_span_of(key, 32), wired_span_of(th, 32), out);
  bytes_wipe(key, sizeof key);
}

void dtlskdf_export13(
    const u8 exp_secret[32], const char* label, wired_mspan okm) {
  u8 s[32], empty[32];
  wired_sha256(0, 0, empty);
  dtlskdf_derive(exp_secret, label, 0, s);
  dtlskdf_label(s, "exporter", wired_span_of(empty, 32), okm);
  bytes_wipe(s, sizeof s);
}

void dtlskdf_prf12(
    wired_span secret, const char* label, wired_span seed, wired_mspan out) {
  u8          b[DTLSKDF_SEED], t[32];
  wired_mspan bs = wired_mspan_of(b, sizeof b);
  usz         n  = 32;
  bytes_put(bs, &n, wired_span_of((const u8*)label, wired_cstr_len(label)));
  bytes_put(bs, &n, seed);
  hmac_sha256(secret, wired_span_of(b + 32, n - 32), b); /* A(1) */
  for (usz at = 0; at < out.n; at += 32) {
    hmac_sha256(secret, wired_span_of(b, n), t);
    bytes_memcpy(out.p + at, t, (usz)u64_min(32, out.n - at));
    hmac_sha256(secret, wired_span_of(b, 32), t); /* A(i + 1) */
    bytes_memcpy(b, t, 32);
  }
  bytes_wipe(b, sizeof b);
  bytes_wipe(t, sizeof t);
}
