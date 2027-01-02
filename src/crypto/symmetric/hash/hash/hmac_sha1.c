#include "crypto/symmetric/hash/hash/hmac_sha1.h"

#include "common/bytes/util/bytes.h"

/* RFC 2104 2 steps 1-3: the key zero-padded to one block, hashed first when
 * it is longer than that. */
static void hmac_sha1_block(wired_span key, u8 kb[SHA1_BLOCK]) {
  bytes_memset(kb, 0, SHA1_BLOCK);
  if (key.n > SHA1_BLOCK) {
    sha1_digest(key.p, key.n, kb);
  } else {
    bytes_memcpy(kb, key.p, key.n);
  }
}

/* Start s with key XOR pad; kb is changed to that block in place. */
static void hmac_sha1_pad(sha1_ctx* s, u8 kb[SHA1_BLOCK], u8 pad) {
  for (usz i = 0; i < SHA1_BLOCK; i++) {
    kb[i] ^= pad;
  }
  sha1_init(s);
  sha1_update(s, kb, SHA1_BLOCK);
}

void hmac_sha1_key_init(hmac_sha1_key* k, wired_span key) {
  u8 kb[SHA1_BLOCK];
  hmac_sha1_block(key, kb);
  hmac_sha1_pad(&k->in, kb, 0x36);
  hmac_sha1_pad(&k->out, kb, 0x36 ^ 0x5c); /* undoes ipad, applies opad */
  bytes_wipe(kb, sizeof kb);
}

void hmac_sha1_mac2(
    const hmac_sha1_key* k, wired_span a, wired_span b, u8 out[SHA1_DIGEST]) {
  sha1_ctx s = k->in;
  u8       inner[SHA1_DIGEST];
  sha1_update(&s, a.p, a.n);
  sha1_update(&s, b.p, b.n);
  sha1_final(&s, inner);
  s = k->out;
  sha1_update(&s, inner, sizeof inner);
  sha1_final(&s, out);
  bytes_wipe(&s, sizeof s);
}

void hmac_sha1(wired_span key, wired_span msg, u8 out[SHA1_DIGEST]) {
  hmac_sha1_key k;
  hmac_sha1_key_init(&k, key);
  hmac_sha1_mac2(&k, msg, wired_span_of(0, 0), out);
  bytes_wipe(&k, sizeof k);
}
