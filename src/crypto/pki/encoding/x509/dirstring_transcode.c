#include "common/bytes/text/utf8.h"
#include "common/bytes/util/be.h"
#include "crypto/pki/encoding/x509/dirstring_impl.h"

/* RFC 4518 2.1 Transcode: a DirectoryString value's content octets to
 * code points, by its universal tag. */

/* X.680 universal tags of the string types. */
#define X509_SP_TAG_UTF8 0x0c
#define X509_SP_TAG_NUMERIC 0x12
#define X509_SP_TAG_PRINTABLE 0x13
#define X509_SP_TAG_TELETEX 0x14
#define X509_SP_TAG_IA5 0x16
#define X509_SP_TAG_VISIBLE 0x1a
#define X509_SP_TAG_UNIVERSAL 0x1c
#define X509_SP_TAG_BMP 0x1e
#define X509_SP_UCS_MAX 0x10ffff

static u32 x509_sp_utf8(wired_span s, usz* i);
static u32 x509_sp_bmp(wired_span s, usz* i);
static u32 x509_sp_byte(wired_span s, usz* i);
static int x509_sp_even(wired_span s);
static u32 x509_sp_ucs4(wired_span s, usz* i);
static int x509_sp_ucs4_ok(wired_span s);
static int x509_sp_never(wired_span s);
static int x509_sp_high(u8 c);
static int x509_sp_ascii(wired_span s);

static const u8 x509_sp_utf8_mask[5] = {0, 0x7f, 0x1f, 0x0f, 0x07};

/* The ASCII-based string types: ASCII content only, 8-bit content is not
 * decoded (RFC 4518 leaves TeletexString a local matter). The last entry
 * matches any other tag, no DirectoryString type: not prepared, compared
 * exactly (RFC 5280 7.1). */
static const x509_sp_kind x509_sp_kinds[] = {
    {utf8_valid, x509_sp_utf8, X509_SP_FAIL, X509_SP_TAG_UTF8},
    {x509_sp_even, x509_sp_bmp, X509_SP_FAIL, X509_SP_TAG_BMP},
    {x509_sp_ucs4_ok, x509_sp_ucs4, X509_SP_FAIL, X509_SP_TAG_UNIVERSAL},
    {x509_sp_ascii, x509_sp_byte, X509_SP_OPAQUE, X509_SP_TAG_PRINTABLE},
    {x509_sp_ascii, x509_sp_byte, X509_SP_OPAQUE, X509_SP_TAG_TELETEX},
    {x509_sp_ascii, x509_sp_byte, X509_SP_OPAQUE, X509_SP_TAG_IA5},
    {x509_sp_ascii, x509_sp_byte, X509_SP_OPAQUE, X509_SP_TAG_VISIBLE},
    {x509_sp_ascii, x509_sp_byte, X509_SP_OPAQUE, X509_SP_TAG_NUMERIC},
    {x509_sp_never, x509_sp_byte, X509_SP_OPAQUE, 0},
};
#define X509_SP_NKINDS (sizeof(x509_sp_kinds) / sizeof(x509_sp_kinds[0]) - 1)

/* s is valid UTF-8 (utf8_valid), so the sequence at *i is whole. */
static u32 x509_sp_utf8(wired_span s, usz* i) {
  u8  b = s.p[*i];
  usz n = 1 + (usz)(b >= 0xc0) + (usz)(b >= 0xe0) + (usz)(b >= 0xf0);
  u32 c = b & x509_sp_utf8_mask[n];
  for (usz k = 1; k < n; k++) {
    c = (c << 6) | (s.p[*i + k] & 0x3f);
  }
  *i += n;
  return c;
}

/* BMPString: UCS-2, big-endian (X.680). */
static u32 x509_sp_bmp(wired_span s, usz* i) {
  u32 c = be_get_be16(s.p + *i);
  *i += 2;
  return c;
}

static u32 x509_sp_byte(wired_span s, usz* i) { return s.p[(*i)++]; }

static int x509_sp_even(wired_span s) { return (s.n & 1) == 0; }

/* UniversalString: UCS-4, big-endian (X.680). */
static u32 x509_sp_ucs4(wired_span s, usz* i) {
  u32 c = be_get_be32(s.p + *i);
  *i += 4;
  return c;
}

/* Whole 4-octet units, each a code point (<= U+10FFFF). */
static int x509_sp_ucs4_ok(wired_span s) {
  usz i = 0;
  while (i + 4 <= s.n && be_get_be32(s.p + i) <= X509_SP_UCS_MAX) {
    i += 4;
  }
  return i == s.n;
}

static int x509_sp_never(wired_span s) {
  (void)s;
  return 0;
}

static int x509_sp_high(u8 c) { return c >= 0x80; }

static int x509_sp_ascii(wired_span s) {
  return !dirstring_any_byte(s, x509_sp_high);
}

const x509_sp_kind* x509_sp_kind_of(u8 tag) {
  usz i = 0;
  while (i < X509_SP_NKINDS && x509_sp_kinds[i].tag != tag) {
    i++;
  }
  return &x509_sp_kinds[i];
}
