#ifndef DTLS_CLIENT_H
#define DTLS_CLIENT_H

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/asymmetric/ecc/cvecdsa/signed.h"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.h"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.h"
#include "crypto/asymmetric/ecc/p256sign/sign.h"
#include "dtls_fixtures.h"
#include "test.h"
#include "tls/dtls/dtls.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlskdf.h"
#include "tls/handshake/core/tls/x25519.h"

/* A DTLS client of both versions for tests of the server, one step at a
 * time so that a test can leave out, repeat or spoil any of them. It shares
 * the record layer, KDF and reassembly with the server; those are pinned by
 * their own vectors, and the messages by the browser captures of
 * dtls_capture_test.c. */

/* What the server sent, and the application data it delivered. */
typedef struct {
  u8  dg[40][DTLS_DGRAM_MAX];
  usz len[40];
  usz n;
  u64 bytes;
  u8  app[DTLS_APP_MAX + 64];
  usz app_n;
  int apps;
} dtlst_wire;

typedef struct {
  dtlsrec    rec;
  dtlsmsg    in;
  sha256_ctx th;
  int        v13;
  u32        seq; /* next message_seq */
  u64        tx, rx;
  u8         priv[32], random[32], srandom[32], sshare[32];
  u8         hs[32], c_hs[32], s_hs[32], c_ap[32], s_ap[32];
  u8         master[48], spub[64];
  u8         srtp_km[60];
  /* seen */
  u8  types[16]; /* handshake messages, in order */
  usz types_n;
  int fin_ok, cv_ok, cert_ok, ccs;
  u16 profile;
  int alert; /* last description, -1 none */
  u8  alert_level;
  int acks; /* ACK records */
  u64 ack_epoch;
  u8  ack[DTLSACK_LEN];
  usz ack_n;
  u8  sh[256], ee[256]; /* ServerHello, EncryptedExtensions body */
  usz sh_n, ee_n;
  u8  app[DTLS_APP_MAX + 64];
  usz app_n;
  u8  cookie[255]; /* of the last request for one, and how many came */
  usz cookie_n;
  int asked;
  u64 sent; /* bytes of all its datagrams */
} dtlst_cli;

static dtlst_wire dtlst_w;
static dtlst_cli  dtlst_c;
static dtls       dtlst_s;
static u64        dtlst_now;

/* Only application data may make a datagram longer than DTLS_MTU. */
static int dtlst_up(void) { return dtls_state(&dtlst_s) == DTLS_UP; }

static void dtlst_on_send(void* ctx, wired_span dg) {
  dtlst_wire* w = ctx;
  CHECK(dg.n > 0 && dg.n <= DTLS_DGRAM_MAX);
  CHECK(dg.n <= DTLS_MTU || dtlst_up());
  w->bytes += dg.n;
  if (w->n < 40) {
    bytes_memcpy(w->dg[w->n], dg.p, dg.n);
    w->len[w->n++] = dg.n;
  }
}

static void dtlst_on_data(void* ctx, wired_span app) {
  dtlst_wire* w = ctx;
  bytes_memcpy(w->app, app.p, app.n);
  w->app_n = app.n;
  w->apps++;
}

static const dtls_io dtlst_io = {&dtlst_w, dtlst_on_send, dtlst_on_data};

/* Where the cookie exchange is not the subject: as after ICE. */
static dtls_cfg dtlst_cfg = {
    .priv        = dtlsfx_srv_priv,
    .cert        = {dtlsfx_srv_cert, sizeof dtlsfx_srv_cert},
    .peer_fp     = dtlsfx_cli_fp,
    .skip_cookie = 1};

static void dtlst_start(int v13) {
  bytes_memset(&dtlst_w, 0, sizeof dtlst_w);
  bytes_memset(&dtlst_c, 0, sizeof dtlst_c);
  dtls_init(&dtlst_s, &dtlst_cfg);
  dtlst_now     = 1000;
  dtlst_c.v13   = v13;
  dtlst_c.alert = -1;
  sha256_init(&dtlst_c.th);
  for (usz i = 0; i < 32; i++) {
    dtlst_c.priv[i]   = (u8)(i + 1);
    dtlst_c.random[i] = (u8)(0xc0 + i);
  }
}

/* Where the client's datagrams go instead of dtlst_s, 0: there. The tests of
 * a peer share this client and may leave theirs set, so every test entry of
 * the DTLS server sets it to 0 first. */
static void (*dtlst_to)(const u8* p, usz n);

/* One datagram into the server; the caller's bytes stay as they are. */
static void dtlst_put_dg(const u8* p, usz n) {
  static u8 b[4096];
  dtlst_c.sent += n;
  if (dtlst_to) {
    dtlst_to(p, n);
    return;
  }
  CHECK(n <= sizeof b);
  bytes_memcpy(b, p, n);
  dtls_on_dgram(&dtlst_s, dtlst_now, wired_mspan_of(b, n), &dtlst_io);
}

/* One record of the client, its own datagram. */
static void dtlst_put_rec(u8 type, u64 epoch, wired_span body) {
  static u8 b[4096];
  u64       seq;
  dtlst_put_dg(b, dtlsrec_write(&dtlst_c.rec, epoch, type, body, b, &seq));
}

/* ---- messages ---- */

/* Write fragment off..off+n of the message into out. */
static usz dtlst_frag(
    u8* out, u8 type, u32 seq, wired_span body, usz off, usz n) {
  out[0] = type;
  dtls_set24(out + 1, (u32)body.n);
  be_put_be16(out + 4, (u16)seq);
  dtls_set24(out + 6, (u32)off);
  dtls_set24(out + 9, (u32)n);
  bytes_memcpy(out + 12, body.p + off, n);
  return 12 + n;
}

/* Hash the whole message in the form of the version. */
static void dtlst_hash(u8 type, u32 seq, wired_span body) {
  static u8 b[4096];
  usz       n = dtlst_frag(b, type, seq, body, 0, body.n);
  sha256_update(&dtlst_c.th, b, dtlst_c.v13 ? 4 : 12);
  sha256_update(&dtlst_c.th, b + 12, n - 12);
}

/* Hash and send a message in one record. */
static void dtlst_msg(u8 type, u64 epoch, wired_span body) {
  static u8 b[4096];
  u32       seq = dtlst_c.seq++;
  dtlst_hash(type, seq, body);
  dtlst_put_rec(
      22, epoch, wired_span_of(b, dtlst_frag(b, type, seq, body, 0, body.n)));
}

/* ---- ClientHello ---- */

/* The ClientHello body: the parts a test may change. An extension is its
 * type, length and data. */
typedef struct {
  const char* suites; /* NUL-terminated pairs are not possible: see n */
  usz         suites_n;
  int         drop[2]; /* extension types to leave out, 0: none */
  wired_span  add;     /* raw extensions to append */
  u16         legacy;
  u8          cookie_n, sid_n;
  const char* comp;
  usz         comp_n;
  wired_span  cookie; /* 1.2: the field, instead of cookie_n; 1.3: 44 */
} dtlst_hello_opt;

static dtlst_hello_opt dtlst_opt(void) {
  return (dtlst_hello_opt){
      .suites   = "\x13\x01\xc0\x2b",
      .suites_n = 4,
      .legacy   = 0xfefd,
      .comp     = "\0\0",
      .comp_n   = 1};
}

static void dtlst_ext(
    wired_obuf*            o,
    const dtlst_hello_opt* opt,
    u16                    type,
    const char*            data,
    usz                    n) {
  if (opt->drop[0] == type || opt->drop[1] == type) {
    return;
  }
  dtls_put16(o, type);
  dtls_put16(o, (u16)n);
  dtls_put(o, (const u8*)data, n);
}

static void dtlst_exts(wired_obuf* o, const dtlst_hello_opt* opt) {
  u8 share[38] = {0, 36, 0, 29, 0, 32};
  wired_x25519_base(share + 6, dtlst_c.priv);
  if (dtlst_c.v13) {
    dtlst_ext(o, opt, 43, "\x04\xfe\xfc\xfe\xfd", 5);
    dtlst_ext(o, opt, 51, (const char*)share, 38);
  }
  dtlst_ext(o, opt, 10, "\x00\x04\x00\x1d\x00\x17", 6);
  dtlst_ext(o, opt, 11, "\x01\x00", 2);
  dtlst_ext(o, opt, 13, "\x00\x04\x04\x03\x08\x04", 6);
  dtlst_ext(o, opt, 14, "\x00\x04\x00\x07\x00\x01\x00", 7);
  dtlst_ext(o, opt, 23, "", 0);
  if (dtlst_c.v13 && opt->cookie.n) {
    dtls_put16(o, 44);
    dtls_put16(o, (u16)(opt->cookie.n + 2));
    dtls_put16(o, (u16)opt->cookie.n);
    dtls_put(o, opt->cookie.p, opt->cookie.n);
  }
  dtls_put(o, opt->add.p, opt->add.n);
}

static wired_span dtlst_hello_body(const dtlst_hello_opt* opt) {
  static u8  b[2048];
  wired_obuf o = obuf_of(b, sizeof b);
  usz        at;
  bytes_memset(b, 0, sizeof b);
  dtls_put16(&o, opt->legacy);
  dtls_put(&o, dtlst_c.random, 32);
  dtls_put8(&o, opt->sid_n);
  o.len += opt->sid_n;
  if (!dtlst_c.v13 && opt->cookie.n) {
    dtls_put8(&o, (u8)opt->cookie.n);
    dtls_put(&o, opt->cookie.p, opt->cookie.n);
  } else {
    dtls_put8(&o, opt->cookie_n);
    o.len += opt->cookie_n;
  }
  dtls_put16(&o, (u16)opt->suites_n);
  dtls_put(&o, (const u8*)opt->suites, opt->suites_n);
  dtls_put8(&o, (u8)opt->comp_n);
  dtls_put(&o, (const u8*)opt->comp, opt->comp_n);
  at = o.len;
  o.len += 2;
  dtlst_exts(&o, opt);
  be_put_be16(b + at, (u16)(o.len - at - 2));
  return wired_span_of(b, o.len);
}

/* Send it. Credit for the whole answer as a real 1.4 KB ClientHello gives:
 * the padding is an unknown, ignored extension (RFC 9846 4.3). */
static void dtlst_hello_with(dtlst_hello_opt opt) {
  static u8 pad[1000];
  if (!opt.add.n) {
    bytes_memset(pad, 0, sizeof pad);
    be_put_be16(pad, 0xfafa);
    be_put_be16(pad + 2, sizeof pad - 4);
    opt.add = wired_span_of(pad, sizeof pad);
  }
  dtlst_msg(1, 0, dtlst_hello_body(&opt));
}

static void dtlst_hello(void) { dtlst_hello_with(dtlst_opt()); }

/* ---- the server's messages ---- */

static void dtlst_th(u8 out[32]) {
  sha256_ctx c = dtlst_c.th;
  sha256_final(&c, out);
}

/* The extension in the block of ServerHello or EncryptedExtensions. */
static int dtlst_find(const u8* p, usz n, u16 type, wired_span* out) {
  for (usz at = 0; at + 4 <= n; at += 4 + be_get_be16(p + at + 2)) {
    if (be_get_be16(p + at) == type) {
      *out = wired_span_of(p + at + 4, be_get_be16(p + at + 2));
      return 1;
    }
  }
  return 0;
}

static void dtlst_keys13(void) {
  dtlst_cli* c        = &dtlst_c;
  u8         zero[32] = {0}, early[32], h[32], pms[32];
  wired_span e;
  CHECK(dtlst_find(c->sh + 40, c->sh_n - 40, 51, &e) && e.n == 36);
  bytes_memcpy(c->sshare, e.p + 4, 32);
  CHECK(wired_x25519(pms, c->priv, c->sshare));
  dtlst_th(h);
  dtlskdf_next(0, zero, early);
  dtlskdf_next(early, pms, c->hs);
  dtlskdf_derive(c->hs, "c hs traffic", h, c->c_hs);
  dtlskdf_derive(c->hs, "s hs traffic", h, c->s_hs);
  dtlsrec_key13(c->rec.tx, c->c_hs, 2);
  dtlsrec_key13(c->rec.rx, c->s_hs, 2);
  c->rec.mode = DTLSREC_MODE_13;
}

static void dtlst_srtp_pick(const u8* p, usz n) {
  wired_span e;
  if (dtlst_find(p, n, 14, &e)) {
    CHECK(e.n == 5 && be_get_be16(e.p) == 2 && e.p[4] == 0);
    dtlst_c.profile = be_get_be16(e.p + 2);
  }
}

static void dtlst_on_sh(wired_span b) {
  dtlst_cli* c = &dtlst_c;
  bytes_memcpy(c->sh, b.p, b.n);
  c->sh_n = b.n;
  bytes_memcpy(c->srandom, b.p + 2, 32);
  CHECK(be_get_be16(b.p) == 0xfefd && b.p[34] == 0);
  CHECK(be_get_be16(b.p + 38) == b.n - 40);
  if (c->v13) {
    CHECK(be_get_be16(b.p + 35) == 0x1301);
    dtlst_keys13();
  } else {
    CHECK(be_get_be16(b.p + 35) == 0xc02b);
    dtlst_srtp_pick(b.p + 40, b.n - 40);
    c->rec.mode = DTLSREC_MODE_12;
  }
}

/* Both certificate messages end in the DER, 1.3's with two more bytes. The
 * public key of a P-256 certificate follows 03 42 00 04. */
static void dtlst_on_cert(wired_span b) {
  static const u8 mark[4] = {3, 0x42, 0, 4};
  usz             n       = sizeof dtlsfx_srv_cert;
  const u8*       der     = b.p + b.n - n - (dtlst_c.v13 ? 2 : 0);
  dtlst_c.cert_ok =
      bytes_span_eq(wired_span_of(der, n), wired_span_of(dtlsfx_srv_cert, n));
  for (usz i = 0; i + 68 < n; i++) {
    if (bytes_span_eq(wired_span_of(der + i, 4), wired_span_of(mark, 4))) {
      bytes_memcpy(dtlst_c.spub, der + i + 4, 64);
    }
  }
}

static int dtlst_sig_ok(wired_span body, const u8 h[32]) {
  u8 r[32], s[32];
  return be_get_be16(body.p) == 0x0403 &&
         be_get_be16(body.p + 2) == body.n - 4 &&
         ecdsasig_decode(bytes_sub(body, 4, body.n), r, s, 32) &&
         ecdsa_p256_verify(dtlst_c.spub, dtlst_c.spub + 32, r, s, h);
}

static void dtlst_on_cv(wired_span b) {
  u8  h[32], content[CVECDSA_CONTENT_MAX];
  usz n;
  dtlst_th(h);
  n = cvecdsa_signed_content(wired_span_of(h, 32), content);
  wired_sha256(content, n, h);
  dtlst_c.cv_ok = dtlst_sig_ok(b, h);
}

static void dtlst_on_ske(wired_span b) {
  sha256_ctx c;
  u8         h[32];
  CHECK(b.p[0] == 3 && be_get_be16(b.p + 1) == 29 && b.p[3] == 32);
  bytes_memcpy(dtlst_c.sshare, b.p + 4, 32);
  sha256_init(&c);
  sha256_update(&c, dtlst_c.random, 32);
  sha256_update(&c, dtlst_c.srandom, 32);
  sha256_update(&c, b.p, 36);
  sha256_final(&c, h);
  dtlst_c.cv_ok = dtlst_sig_ok(bytes_sub(b, 36, b.n), h);
}

static void dtlst_on_fin13(wired_span b) {
  u8 h[32], v[32];
  dtlst_th(h);
  dtlskdf_finished13(dtlst_c.s_hs, h, v);
  dtlst_c.fin_ok = b.n == 32 && !ct_diff32(v, b.p);
}

/* RFC 9846 7.1, 7.5 after the server's Finished. */
static void dtlst_app_secrets(void) {
  dtlst_cli* c        = &dtlst_c;
  u8         zero[32] = {0}, master[32], exp[32], h[32];
  dtlst_th(h);
  dtlskdf_next(c->hs, zero, master);
  dtlskdf_derive(master, "c ap traffic", h, c->c_ap);
  dtlskdf_derive(master, "s ap traffic", h, c->s_ap);
  dtlskdf_derive(master, "exp master", h, exp);
  dtlskdf_export13(
      exp, "EXTRACTOR-dtls_srtp",
      wired_mspan_of(c->srtp_km, c->profile == 7 ? 56 : 60));
  dtlsrec_key13(c->rec.rx, c->s_ap, 3);
}

static void dtlst_on_fin12(wired_span b) {
  u8 h[32], v[12];
  dtlst_th(h);
  dtlskdf_prf12(
      wired_span_of(dtlst_c.master, 48), "server finished",
      wired_span_of(h, 32), wired_mspan_of(v, 12));
  dtlst_c.fin_ok = bytes_span_eq(b, wired_span_of(v, 12)) && dtlst_c.ccs > 0;
}

/* SHA-256("HelloRetryRequest"), the first bytes (RFC 9846 4.2.3). */
static int dtlst_is_hrr(const dtlsmsg_whole* m) {
  static const u8 mark[8] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11};
  return m->type == 2 &&
         bytes_span_eq(bytes_sub(m->raw, 14, 22), wired_span_of(mark, 8));
}

static void dtlst_keep_cookie(wired_span c) {
  CHECK(c.n > 0 && c.n <= sizeof dtlst_c.cookie);
  bytes_memcpy(dtlst_c.cookie, c.p, c.n);
  dtlst_c.cookie_n = c.n;
  dtlst_c.asked++;
}

/* RFC 6347 4.2.1: neither message counts for the Finished. */
static void dtlst_on_hvr(wired_span b) {
  CHECK(be_get_be16(b.p) == 0xfeff && b.p[2] == b.n - 3);
  dtlst_keep_cookie(bytes_sub(b, 3, b.n));
  sha256_init(&dtlst_c.th);
}

/* RFC 9846 4.1, 4.2.4. */
static void dtlst_on_hrr(const dtlsmsg_whole* m) {
  static const u8 head[4] = {254, 0, 0, 32};
  wired_span      b       = bytes_sub(m->raw, 12, m->raw.n);
  wired_span      e;
  u8              h[32];
  CHECK(be_get_be16(b.p) == 0xfefd && be_get_be16(b.p + 35) == 0x1301);
  CHECK(be_get_be16(b.p + 38) == b.n - 40);
  CHECK(dtlst_find(b.p + 40, b.n - 40, 43, &e) && be_get_be16(e.p) == 0xfefc);
  CHECK(dtlst_find(b.p + 40, b.n - 40, 44, &e) && be_get_be16(e.p) == e.n - 2);
  dtlst_keep_cookie(bytes_sub(e, 2, e.n));
  dtlst_th(h);
  sha256_init(&dtlst_c.th);
  sha256_update(&dtlst_c.th, head, 4);
  sha256_update(&dtlst_c.th, h, 32);
  sha256_update(&dtlst_c.th, m->raw.p, 4);
  sha256_update(&dtlst_c.th, b.p, b.n);
}

/* 1 when m only asks for the ClientHello with a cookie. */
static int dtlst_on_ask(const dtlsmsg_whole* m) {
  if (m->type == 3) {
    dtlst_on_hvr(bytes_sub(m->raw, 12, m->raw.n));
  } else if (dtlst_is_hrr(m)) {
    dtlst_on_hrr(m);
  } else {
    return 0;
  }
  return 1;
}

static void dtlst_on_msg(const dtlsmsg_whole* m) {
  dtlst_cli* c = &dtlst_c;
  wired_span b = bytes_sub(m->raw, 12, m->raw.n);
  if (c->types_n < sizeof c->types) {
    c->types[c->types_n++] = m->type;
  }
  if (dtlst_on_ask(m)) {
    return;
  }
  if (m->type == 15) {
    dtlst_on_cv(b);
  } else if (m->type == 20 && c->v13) {
    dtlst_on_fin13(b);
  } else if (m->type == 20) {
    dtlst_on_fin12(b);
  }
  sha256_update(&c->th, m->raw.p, c->v13 ? 4 : 12);
  sha256_update(&c->th, b.p, b.n);
  if (m->type == 2) {
    dtlst_on_sh(b);
  } else if (m->type == 8) {
    bytes_memcpy(c->ee, b.p, b.n);
    c->ee_n = b.n;
    dtlst_srtp_pick(b.p + 2, b.n - 2);
  } else if (m->type == 11) {
    dtlst_on_cert(b);
  } else if (m->type == 12) {
    dtlst_on_ske(b);
  } else if (m->type == 20 && c->v13) {
    dtlst_app_secrets();
  }
}

static void dtlst_on_hs(const dtlsrec_rec* rec) {
  dtlsmsg_frag  f  = {.epoch = rec->epoch};
  usz           at = 0;
  dtlsmsg_whole m;
  while (dtlsmsg_take(rec->body, &at, &f)) {
    dtlsmsg_add(&dtlst_c.in, &f);
  }
  while (dtlsmsg_ready(&dtlst_c.in, &m)) {
    dtlst_on_msg(&m);
    dtlsmsg_pop(&dtlst_c.in, 1);
  }
}

static void dtlst_on_rec(const dtlsrec_rec* rec) {
  dtlst_cli* c = &dtlst_c;
  if (rec->type == 22) {
    dtlst_on_hs(rec);
  } else if (rec->type == 21) {
    c->alert_level = rec->body.p[0];
    c->alert       = rec->body.p[1];
  } else if (rec->type == 20) {
    c->ccs++;
  } else if (rec->type == 26) {
    c->acks++;
    c->ack_epoch = rec->epoch;
    c->ack_n     = rec->body.n;
    bytes_memcpy(c->ack, rec->body.p, rec->body.n);
  } else if (rec->type == 23) {
    bytes_memcpy(c->app, rec->body.p, rec->body.n);
    c->app_n = rec->body.n;
  }
}

/* An alert in the clear is not in the record layer's list before the
 * version is known, so peek. */
static void dtlst_peek_alert(const u8* p, usz n) {
  if (n == 15 && p[0] == 21 && p[3] == 0 && p[4] == 0) {
    dtlst_c.alert_level = p[13];
    dtlst_c.alert       = p[14];
  }
}

/* Read everything the server sent, and forget the datagrams. */
static void dtlst_read(void) {
  for (usz i = 0; i < dtlst_w.n; i++) {
    wired_mspan dg = {dtlst_w.dg[i], dtlst_w.len[i]};
    dtlsrec_rec rec;
    usz         at = 0;
    int         rc;
    dtlst_peek_alert(dg.p, dg.n);
    while ((rc = dtlsrec_read(&dtlst_c.rec, dg, &at, &rec)) != DTLSREC_STOP) {
      if (rc == DTLSREC_GOT) {
        dtlst_on_rec(&rec);
      }
    }
  }
  dtlst_w.n = 0;
}

/* ---- the client's second flight ---- */

static u64 dtlst_hs_epoch(void) { return dtlst_c.v13 ? 2 : 0; }

/* der.n 0: an empty certificate_list. */
static void dtlst_cert(wired_span der) {
  static u8  b[2048];
  wired_obuf o    = obuf_of(b, sizeof b);
  u32        tail = dtlst_c.v13 ? 2 : 0;
  u32        n    = der.n ? (u32)der.n + 3 + tail : 0;
  if (dtlst_c.v13) {
    dtls_put8(&o, 0);
  }
  dtls_put24(&o, n);
  if (der.n) {
    dtls_put24(&o, (u32)der.n);
    dtls_put(&o, der.p, der.n);
    dtls_put(&o, (const u8*)"\0\0", tail); /* no entry extensions */
  }
  dtlst_msg(11, dtlst_hs_epoch(), wired_span_of(b, o.len));
}

static void dtlst_cert_cli(void) {
  dtlst_cert(wired_span_of(dtlsfx_cli_cert, sizeof dtlsfx_cli_cert));
}

/* ClientKeyExchange and the 1.2 keys. */
static void dtlst_kex(void) {
  dtlst_cli* c = &dtlst_c;
  u8         b[33], pms[32], h[32], seed[64], kb[40];
  b[0] = 32;
  wired_x25519_base(b + 1, c->priv);
  CHECK(wired_x25519(pms, c->priv, c->sshare));
  dtlst_msg(16, 0, wired_span_of(b, 33));
  dtlst_th(h);
  dtlskdf_prf12(
      wired_span_of(pms, 32), "extended master secret", wired_span_of(h, 32),
      wired_mspan_of(c->master, 48));
  bytes_memcpy(seed, c->srandom, 32);
  bytes_memcpy(seed + 32, c->random, 32);
  dtlskdf_prf12(
      wired_span_of(c->master, 48), "key expansion", wired_span_of(seed, 64),
      wired_mspan_of(kb, 40));
  dtlsrec_key12(c->rec.tx, kb, kb + 32);
  dtlsrec_key12(c->rec.rx, kb + 16, kb + 36);
  bytes_memcpy(seed, c->random, 32);
  bytes_memcpy(seed + 32, c->srandom, 32);
  dtlskdf_prf12(
      wired_span_of(c->master, 48), "EXTRACTOR-dtls_srtp",
      wired_span_of(seed, 64),
      wired_mspan_of(c->srtp_km, c->profile == 7 ? 56 : 60));
}

static void dtlst_signed_hash(u8 h[32]) {
  u8 content[CVECDSA_CONTENT_MAX];
  if (dtlst_c.v13) {
    dtlst_th(h);
    cvecdsa_signed_content(wired_span_of(h, 32), content);
    bytes_memcpy(content + 73, "client", 6);
    wired_sha256(content, 130, h);
  } else {
    dtlst_th(h);
  }
}

static void dtlst_verify(const u8 priv[32], u16 scheme) {
  u8  h[32], r[32], s[32], b[4 + 72];
  usz n = 0;
  dtlst_signed_hash(h);
  CHECK(p256sign_sign(priv, h, r, s) && ecdsasig_encode(r, s, b + 4, 72, &n));
  be_put_be16(b, scheme);
  be_put_be16(b + 2, (u16)n);
  dtlst_msg(15, dtlst_hs_epoch(), wired_span_of(b, 4 + n));
}

static void dtlst_ccs(void) {
  if (!dtlst_c.v13) {
    dtlst_put_rec(20, 0, wired_span_of((const u8*)"\x01", 1));
  }
}

/* verify_data, with flip XORed into its first byte. */
static usz dtlst_fin_data(u8 v[32], u8 flip) {
  u8 h[32];
  dtlst_th(h);
  if (dtlst_c.v13) {
    dtlskdf_finished13(dtlst_c.c_hs, h, v);
  } else {
    dtlskdf_prf12(
        wired_span_of(dtlst_c.master, 48), "client finished",
        wired_span_of(h, 32), wired_mspan_of(v, 12));
  }
  v[0] ^= flip;
  return dtlst_c.v13 ? 32 : 12;
}

static void dtlst_fin(u8 flip) {
  u8  v[32];
  usz n = dtlst_fin_data(v, flip);
  dtlst_msg(20, dtlst_c.v13 ? 2 : 1, wired_span_of(v, n));
  if (dtlst_c.v13) {
    dtlsrec_key13(dtlst_c.rec.tx, dtlst_c.c_ap, 3);
  }
  dtlst_c.tx = dtlst_c.rx = dtlst_c.v13 ? 3 : 1;
}

/* Through the server's first flight. */
static void dtlst_to_flight(int v13) {
  dtlst_start(v13);
  dtlst_hello();
  dtlst_read();
}

/* Everything before the client's CertificateVerify. */
static void dtlst_to_verify(int v13) {
  dtlst_to_flight(v13);
  dtlst_cert_cli();
  if (!v13) {
    dtlst_kex();
  }
}

static void dtlst_to_finished(int v13) {
  dtlst_to_verify(v13);
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_ccs();
}

static inline void dtlst_connect(int v13) {
  dtlst_to_finished(v13);
  dtlst_fin(0);
  dtlst_read();
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
}

/* An application record arrives: 1 when the server delivered just it. */
static inline int dtlst_app_arrives(const char* s) {
  wired_span m = wired_span_of((const u8*)s, wired_cstr_len(s));
  int        n = dtlst_w.apps;
  dtlst_put_rec(23, dtlst_c.tx, m);
  return dtlst_w.apps == n + 1 &&
         bytes_span_eq(wired_span_of(dtlst_w.app, dtlst_w.app_n), m);
}

/* The server's state is st and the client got alert a (-1: none). */
static inline int dtlst_ended(int st, int a) {
  dtlst_read();
  if (dtls_state(&dtlst_s) != st || dtlst_c.alert != a) {
    printf("state %d alert %d\n", dtls_state(&dtlst_s), dtlst_c.alert);
  }
  return dtls_state(&dtlst_s) == st && dtlst_c.alert == a;
}

#endif
