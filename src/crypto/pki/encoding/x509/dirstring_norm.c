#include "crypto/pki/encoding/x509/dirstring_impl.h"

/* RFC 4518 2.3 canonical ordering and 2.6.1 insignificant space handling
 * of a mapped value. */

#define X509_SP_SPACE 0x20
#define X509_SP_CLASS_MARK 4

/* A mark of class c must move before prev (canonical ordering). */
static int x509_sp_after(u32 prev, u8 c) {
  return c != 0 && x509_sp_ccc(prev) > c;
}

static void x509_sp_sink(u32* p, usz i) {
  u8 c = x509_sp_ccc(p[i]);
  while (i > 0 && x509_sp_after(p[i - 1], c)) {
    u32 t    = p[i - 1];
    p[i - 1] = p[i];
    p[i]     = t;
    i--;
  }
}

/* Stable insertion sort of every run of marks by combining class. */
void x509_sp_reorder(x509_sp_buf* b) {
  for (usz i = 1; i < b->n; i++) {
    x509_sp_sink(b->p, i);
  }
}

static int x509_sp_mark_at(const x509_sp_buf* b, usz i) {
  return i < b->n && x509_sp_class(b->p[i]) == X509_SP_CLASS_MARK;
}

/* 2.6.1: a space is SPACE followed by no combining mark. */
static int x509_sp_is_space(const x509_sp_buf* b, usz i) {
  return b->p[i] == X509_SP_SPACE && !x509_sp_mark_at(b, i + 1);
}

static usz x509_sp_emit(u32* p, usz w, int pend, u32 c) {
  if (pend) {
    p[w++] = X509_SP_SPACE;
  }
  p[w] = c;
  return w + 1;
}

/* 2.6.1 for caseIgnoreMatch, in the form equality needs: drop leading and
 * trailing spaces, one space for each inner run (RFC 4518's one/two-space
 * padding gives the same equality). */
void x509_sp_spaces(x509_sp_buf* b) {
  usz w    = 0;
  int pend = 0;
  for (usz i = 0; i < b->n; i++) {
    if (x509_sp_is_space(b, i)) {
      pend = w > 0;
      continue;
    }
    w    = x509_sp_emit(b->p, w, pend, b->p[i]);
    pend = 0;
  }
  b->n = w;
}
