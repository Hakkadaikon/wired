#ifndef TESTS_TLS_TLSS_FIXTURE_H
#define TESTS_TLS_TLSS_FIXTURE_H

#include "common/bytes/span/span.h"
#include "crypto/pki/trust/castore/castore.h"

/* PKI/trust fixture shared by tlsc_test.c and the future tlss_test.c
 * (Task 5), so both drive the same trust anchor: one root. */
static castore       tlss_fixture_cs;
static castore_entry tlss_fixture_ent[1];

/* Trust only root. */
static inline void tlss_fixture_trust(wired_span root) {
  castore_init(&tlss_fixture_cs, tlss_fixture_ent, 1);
  castore_add(&tlss_fixture_cs, root);
}

/* In-memory tlsc<->tlss pump: Task 5 fills this in to drive a client and
 * a server handshake against each other without a socket. Declared now,
 * empty, so tlsc_test.c and tlss_test.c can share one signature. */
static inline void tlss_fixture_pump(void) {}

#endif
