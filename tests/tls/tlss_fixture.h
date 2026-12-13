#ifndef TESTS_TLS_TLSS_FIXTURE_H
#define TESTS_TLS_TLSS_FIXTURE_H

#include "common/bytes/span/span.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "crypto/pki/trust/castore/castore.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"
#include "tls/handshake/roles/tcpserver/tlss.h"

/* PKI/trust fixture shared by tlsc_test.c and tlss_test.c, so both drive
 * the same trust anchor: one root. */
static castore       tlss_fixture_cs;
static castore_entry tlss_fixture_ent[1];

/* Trust only root. */
static inline void tlss_fixture_trust(wired_span root) {
  castore_init(&tlss_fixture_cs, tlss_fixture_ent, 1);
  castore_add(&tlss_fixture_cs, root);
}

/* An in-memory tlsc<->tlss link: the bytes in flight each way and the
 * application data each side received. */
typedef struct {
  tlsc*      c;
  tlss*      s;
  wired_obuf c2s;   /* client -> server, not yet taken */
  wired_obuf s2c;   /* server -> client, not yet taken */
  wired_obuf capp;  /* data the client received */
  wired_obuf sapp;  /* data the server received */
  usz        chunk; /* bytes per take; 0 = as many as the room offers */
} tlss_fixture_link;

static inline usz tlss_fixture_step(
    const tlss_fixture_link* l, usz room, usz left) {
  usz k = (usz)u64_min(room, left);
  return l->chunk ? (usz)u64_min(k, l->chunk) : k;
}

/* Feed all of c2s to the server (its output goes to s2c); returns its
 * state. */
static inline int tlss_fixture_to_srv(tlss_fixture_link* l) {
  usz off = 0;
  while (off < l->c2s.len) {
    wired_mspan r = tlss_room(l->s);
    usz         k = tlss_fixture_step(l, r.n, l->c2s.len - off);
    if (k == 0) {
      break;
    }
    bytes_memcpy(r.p, l->c2s.p + off, k);
    off += k;
    tlss_take(l->s, k, &l->s2c, &l->sapp);
  }
  l->c2s.len = 0;
  return l->s->state;
}

/* Feed all of s2c to the client (its output goes to c2s); returns its
 * state. */
static inline int tlss_fixture_to_cli(tlss_fixture_link* l) {
  usz off = 0;
  while (off < l->s2c.len) {
    wired_mspan r = tlsc_room(l->c);
    usz         k = tlss_fixture_step(l, r.n, l->s2c.len - off);
    if (k == 0) {
      break;
    }
    bytes_memcpy(r.p, l->s2c.p + off, k);
    off += k;
    tlsc_take(l->c, k, &l->c2s, &l->capp);
  }
  l->s2c.len = 0;
  return l->c->state;
}

/* Move bytes both ways until neither side has anything left to send. */
static inline void tlss_fixture_pump(tlss_fixture_link* l) {
  for (int i = 0; i < 16 && (l->c2s.len || l->s2c.len); i++) {
    tlss_fixture_to_srv(l);
    tlss_fixture_to_cli(l);
  }
}

/* tlsc_on_sh without its empty-session-id check (tlsc never sends a
 * session id; the hand-built ClientHellos do): the caller has already put
 * the messages before sh in c->tr. Returns 1 when the keys are set. */
static inline int tlss_fixture_client_sh(tlsc* c, wired_span sh) {
  u8              spub[32], shared[32];
  serverhello_out o;
  if (!tls_parse_server_hello(sh, spub, &o)) {
    return 0;
  }
  if (!wired_x25519(shared, c->priv, spub)) {
    return 0;
  }
  transcript_add(&c->tr, sh.p, sh.n);
  tls_handshake_secret(shared, c->hs);
  tlsc_derive(c, c->hs, "c hs traffic", c->c_hs);
  tlsc_derive(c, c->hs, "s hs traffic", c->s_hs);
  tlsrec_keys(&c->rd, c->s_hs);
  tlsrec_keys(&c->wr, c->c_hs);
  c->stage = TLSC_WAIT_EE;
  return 1;
}

#endif
