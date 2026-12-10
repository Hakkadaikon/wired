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

/* A key_share whose one KeyShareEntry does not span d exactly is
 * decode_error (50, RFC 9846 4.3); a well-framed refused one (group, key
 * length) is illegal_parameter (47). */
static u8 sh_ks_alert(wired_span d) {
  return d.n < 4 || 4u + be_get_be16(d.p + 2) != d.n ? 50 : 47;
}

static int sh_take_ks(wired_span d, sh_fields* f) {
  f->have_ks = sh_ext_keyshare_ok(d, f);
  if (!f->have_ks) {
    f->out->alert = sh_ks_alert(d);
  }
  return f->have_ks;
}

/* d is exactly one u16; any other length is decode_error (50). */
static int sh_two(wired_span d, sh_fields* f) {
  if (d.n == 2) {
    return 1;
  }
  f->out->alert = 50;
  return 0;
}

/* supported_versions in a ServerHello is selected_version (2 bytes). */
static int sh_take_version(wired_span d, sh_fields* f) {
  if (!sh_two(d, f)) {
    return 0;
  }
  f->out->version = be_get_be16(d.p);
  return 1;
}

/* pre_shared_key in a ServerHello is selected_identity (2 bytes, RFC 9846
 * 4.3.11); recorded for the caller, which decides whether it offered one. */
static int sh_take_psk(wired_span d, sh_fields* f) {
  f->out->psk_selected = (u8)sh_two(d, f);
  return f->out->psk_selected;
}

/* The only extensions a ServerHello may carry. */
static const struct {
  unsigned type;
  int (*take)(wired_span d, sh_fields* f);
} sh_ext_tab[] = {
    {EXT_KEY_SHARE, sh_take_ks},
    {EXT_SUPPORTED_VERSIONS, sh_take_version},
    {EXT_PRE_SHARED_KEY, sh_take_psk},
};

/* Take one extension (type t, data d) into f; trailing data in a known one
 * is decode_error (RFC 9846 4.3). Every other type is refused as an
 * extension the client never offered (unsupported_extension, RFC 9846 4.3 /
 * 6.2). shortcut: an extension the client did offer but that is not allowed
 * in a ServerHello (e.g. ALPN) also gets 110, where 4.3 asks for
 * illegal_parameter; the parser does not know what each client offered. */
static int sh_ext(unsigned t, wired_span d, sh_fields* f) {
  for (usz i = 0; i < sizeof sh_ext_tab / sizeof *sh_ext_tab; i++) {
    if (sh_ext_tab[i].type == t) {
      return sh_ext_tab[i].take(d, f);
    }
  }
  f->out->alert = 110;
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
  if (!sh_hdr(block, q, &t, &dlen)) {
    f->out->alert = 50; /* overrun or a 1-3 byte tail: decode_error */
    return 0;
  }
  if (!sh_ext(t, wired_span_of(block.p + q + 4, dlen), f)) {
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
