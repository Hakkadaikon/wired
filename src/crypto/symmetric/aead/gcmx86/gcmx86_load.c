#include "crypto/symmetric/aead/gcmx86/gcmx86_impl.h"

void gcmx86_ecb(const gcmx86* x, const u8 in[16], u8 out[16]) {
  gcmx86_store(out, gcmx86_aes(x, gcmx86_load(in)));
}
