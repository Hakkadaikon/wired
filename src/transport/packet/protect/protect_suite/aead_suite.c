#include "transport/packet/protect/protect_suite/aead_suite.h"

#include "common/bytes/util/bytes.h"
#include "crypto/symmetric/aead/chacha/aead.h"
#include "crypto/symmetric/aead/gcm/gcm.h"
#include "crypto/symmetric/aead/gcm/gcm256.h"
#include "tls/handshake/core/tls/cipher.h"

/* RFC 9001 5.3 / RFC 10069 2.4 nonce: iv with the path ID XORed into the high
 * 4 bytes and pn into the low 8. */
static void suite_nonce(const u8* iv, u32 path_id, u64 pn, u8 nonce[12]) {
  bytes_memcpy(nonce, iv, 12);
  for (usz i = 0; i < 4; i++) {
    nonce[3 - i] ^= (u8)(path_id >> (8 * i));
  }
  for (usz i = 0; i < 8; i++) {
    nonce[11 - i] ^= (u8)(pn >> (8 * i));
  }
}

/* One resolved seal/open after nonce derivation: key, nonce, AAD, the
 * input bytes (pt on seal, ct on open) and the destination. */
typedef struct {
  const u8*  key;
  const u8*  nonce;
  wired_span aad;
  wired_span in;
  u8*        out;
} aead_suite_io;

static usz aead_gcm_seal(const aead_suite_io* io) {
  aes128 a;
  aes128_init(&a, io->key);
  gcm_ctx g = {&a, io->nonce, io->aad};
  return gcm_seal(&g, io->in, io->out);
}

static usz aead_gcm256_seal(const aead_suite_io* io) {
  aes256 a;
  aes256_init(&a, io->key);
  gcm256_ctx g = {&a, io->nonce, io->aad};
  return gcm256_seal(&g, io->in, io->out);
}

static usz cha_seal(const aead_suite_io* io) {
  chapoly_ctx c = {io->key, io->nonce, io->aad};
  return chapoly_seal(&c, io->in, io->out);
}

/* io->in spans the ciphertext only; the 16-byte tag follows it in memory. */
static usz aead_gcm_open(const aead_suite_io* io) {
  aes128 a;
  aes128_init(&a, io->key);
  gcm_ctx g = {&a, io->nonce, io->aad};
  if (!gcm_open(&g, wired_span_of(io->in.p, io->in.n + GCM_TAG), io->out)) {
    return 0;
  }
  return io->in.n;
}

static usz aead_gcm256_open(const aead_suite_io* io) {
  aes256 a;
  aes256_init(&a, io->key);
  gcm256_ctx g = {&a, io->nonce, io->aad};
  if (!gcm256_open(&g, wired_span_of(io->in.p, io->in.n + GCM_TAG), io->out)) {
    return 0;
  }
  return io->in.n;
}

static usz cha_open(const aead_suite_io* io) {
  chapoly_ctx c = {io->key, io->nonce, io->aad};
  if (!chapoly_open(
          &c, wired_span_of(io->in.p, io->in.n + CHAPOLY_TAG), io->out)) {
    return 0;
  }
  return io->in.n;
}

/* RFC 9846 B.4 / RFC 9001 5.3: each suite's AEAD seal/open. */
static const struct {
  u16 suite;
  usz (*seal)(const aead_suite_io* io);
  usz (*open)(const aead_suite_io* io);
} aead_suite_tab[] = {
    {TLS_AES_128_GCM_SHA256, aead_gcm_seal, aead_gcm_open},
    {TLS_AES_256_GCM_SHA384, aead_gcm256_seal, aead_gcm256_open},
    {TLS_CHACHA20_POLY1305_SHA256, cha_seal, cha_open},
};

#define AEAD_SUITE_ROWS (sizeof aead_suite_tab / sizeof *aead_suite_tab)

/* The table row for suite, or AEAD_SUITE_ROWS when unknown. */
static usz aead_suite_row(u16 suite) {
  usz i = 0;
  while (i < AEAD_SUITE_ROWS && aead_suite_tab[i].suite != suite) {
    i++;
  }
  return i;
}

usz aead_suite_seal(const aead_suite_op* op, wired_span pt, u8* out) {
  u8  nonce[12];
  usz r = aead_suite_row(op->suite);
  if (r == AEAD_SUITE_ROWS) {
    return 0;
  }
  suite_nonce(op->iv, op->path_id, op->pn, nonce);
  if (op->x) {
    return gcmx86_seal(op->x, nonce, op->aad, pt, out);
  }
  aead_suite_io io = {op->key, nonce, op->aad, pt, out};
  return aead_suite_tab[r].seal(&io);
}

/* The expanded-key open applies: gcmx86_open returns the plaintext length,
 * which cannot tell an authentic empty plaintext from a failed tag, so an
 * empty one keeps the raw-key path (gcm_open settles it). */
static int aead_suite_x_opens(const aead_suite_op* op, wired_span ct) {
  return op->x && ct.n;
}

usz aead_suite_open(const aead_suite_op* op, wired_span ct, u8* pt) {
  u8  nonce[12];
  usz r = aead_suite_row(op->suite);
  if (r == AEAD_SUITE_ROWS) {
    return 0;
  }
  suite_nonce(op->iv, op->path_id, op->pn, nonce);
  if (aead_suite_x_opens(op, ct)) {
    return gcmx86_open(
        op->x, nonce, op->aad, wired_span_of(ct.p, ct.n + GCMX86_TAG), pt);
  }
  aead_suite_io io = {op->key, nonce, op->aad, ct, pt};
  return aead_suite_tab[r].open(&io);
}
