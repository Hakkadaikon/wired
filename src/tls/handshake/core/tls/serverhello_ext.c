#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/ext_keyshare.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/serverhello_impl.h"

/* RFC 9846 4.3: the extensions block of a ServerHello. */

/* The frozen x25519-only contract: reject anything but x25519/32 bytes. */
static int sh_is_x25519(u16 group, usz pub_len) {
  return group == GROUP_X25519 && pub_len == 32;
}

/* Dispatch one extension (type t, data d) into fields. */
static int sh_ext_keyshare_ok(wired_span d, sh_fields* f) {
  usz pub_len;
  if (!tls_ext_key_share_parse(
          d.p, d.n, &f->group, f->pub, &pub_len, f->pub_cap)) {
    return 0;
  }
  /* ext_keyshare_parse already checked pub_len against the group */
  return !f->x25519_only || sh_is_x25519(f->group, pub_len);
}

static int sh_take_ks(wired_span d, sh_fields* f) {
  f->have_ks = sh_ext_keyshare_ok(d, f);
  return f->have_ks;
}

/* supported_versions in a ServerHello is selected_version (2 bytes). */
static int sh_take_version(wired_span d, sh_fields* f) {
  if (d.n != 2) {
    return 0;
  }
  *f->version = be_get_be16(d.p);
  return 1;
}

/* pre_shared_key in a ServerHello is selected_identity (2 bytes, RFC 9846
 * 4.3.11); recorded for the caller, which decides whether it offered one. */
static int sh_take_psk(wired_span d, sh_fields* f) {
  *f->psk_selected = d.n == 2;
  return *f->psk_selected;
}

/* The only extensions a ServerHello may carry. */
static const struct {
  unsigned type;
  int (*take)(wired_span d, sh_fields* f);
} sh_ext_tab[3] = {
    {EXT_KEY_SHARE, sh_take_ks},
    {EXT_SUPPORTED_VERSIONS, sh_take_version},
    {0x0029 /* pre_shared_key */, sh_take_psk},
};

/* Take one extension (type t, data d) into f. An extension the client
 * never offered is refused (unsupported_extension, RFC 9846 4.3 / 6.2), and
 * so is trailing data in a known one (decode_error, RFC 9846 4.3). */
static int sh_ext(unsigned t, wired_span d, sh_fields* f) {
  for (usz i = 0; i < 3; i++) {
    if (sh_ext_tab[i].type == t) {
      return sh_ext_tab[i].take(d, f);
    }
  }
  return 0;
}

/* The extension header at q fits block and so does its data. */
static int sh_hdr(wired_span block, usz q, unsigned* t, usz* dlen) {
  if (q + 4 > block.n) {
    return 0;
  }
  *t    = be_get_be16(block.p + q);
  *dlen = be_get_be16(block.p + q + 2);
  return q + 4 + *dlen <= block.n;
}

/* Take the extension at q; returns the next offset, or 0 if it is
 * malformed or refused. */
static usz sh_step(wired_span block, usz q, sh_fields* f) {
  unsigned t;
  usz      dlen;
  if (!sh_hdr(block, q, &t, &dlen) ||
      !sh_ext(t, wired_span_of(block.p + q + 4, dlen), f)) {
    return 0;
  }
  return q + 4 + dlen;
}

int serverhello_walk(wired_span block, sh_fields* f) {
  usz q      = 0;
  f->have_ks = 0;
  while (q < block.n) {
    q = sh_step(block, q, f);
    if (q == 0) {
      return 0;
    }
  }
  return f->have_ks;
}
