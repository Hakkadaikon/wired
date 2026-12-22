#include "common/bytes/util/bytes.h"
#include "crypto/symmetric/aead/gcm/gcm.h"

/* AES-128-GCM under a key expanded once (gcm_key): the AES-NI context with
 * H^1..H^8 when the CPU has it, else the scalar gcm_seal/gcm_open. */

void gcm_key_init(gcm_key* k, const u8 key[16]) {
  bytes_wipe(k, sizeof(*k)); /* no previous key's H powers stay behind */
  aes128_init(&k->aes, key);
  k->hw = gcmx86_supported();
  if (k->hw) {
    gcmx86_init_rk(&k->x, k->aes.rk, AES_ROUNDS);
    gcmx86_powers8(&k->x);
  }
}

/* The x86 context when it was built and the CPU path is still on (tests
 * force the software path through gcmx86_cached). */
static int gcm_key_hw(const gcm_key* k) { return k->hw && gcmx86_supported(); }

usz gcm_key_seal(
    const gcm_key* k,
    const u8       nonce[GCM_NONCE],
    wired_span     aad,
    wired_span     pt,
    u8*            out) {
  if (gcm_key_hw(k)) {
    return gcmx86_seal(&k->x, nonce, aad, pt, out);
  }
  return gcm_seal(&(gcm_ctx){&k->aes, nonce, aad}, pt, out);
}

/* gcmx86_open's 0 is ambiguous for an empty plaintext, so ct.n <= 16 goes
 * through gcm_open (see gcm_open_x86_empty). */
static int gcm_key_hw_open(const gcm_key* k, wired_span ct) {
  return ct.n > GCM_TAG && gcm_key_hw(k);
}

int gcm_key_open(
    const gcm_key* k,
    const u8       nonce[GCM_NONCE],
    wired_span     aad,
    wired_span     ct,
    u8*            pt) {
  if (gcm_key_hw_open(k, ct)) {
    return gcmx86_open(&k->x, nonce, aad, ct, pt) != 0;
  }
  return gcm_open(&(gcm_ctx){&k->aes, nonce, aad}, ct, pt);
}
