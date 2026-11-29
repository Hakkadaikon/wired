#ifndef CASTORE_CASTORE_H
#define CASTORE_CASTORE_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 5280 6.1. A trust anchor store over a caller-supplied entry array (a
 * real trust store holds ~150 roots; the caller sizes it). Entries view the
 * caller's DER buffers; nothing is copied — the array and every registered
 * DER must outlive the store. */

/** One root certificate DER view. */
typedef wired_span castore_entry;

/** A trust store: caller-owned root array, its capacity, and the count
 * currently registered. */
typedef struct {
  /** Caller-owned array of cap entries. */
  castore_entry* roots;
  /** Entries roots can hold. */
  usz cap;
  /** Entries registered so far. */
  usz count;
} castore;

/** Bind the store to the caller's entry array and empty it.
 * @param s the store
 * @param roots caller-owned array of cap entries
 * @param cap entries roots can hold */
void castore_init(castore* s, castore_entry* roots, usz cap);

/** RFC 5280 6.1. Register one root CA certificate (DER).
 * @param s the store
 * @param cert_der the root certificate DER, kept alive by the caller
 * @return 1 on success, 0 if the store is full or the input is malformed. */
int castore_add(castore* s, wired_span cert_der);

/** Application-facing name of castore_init (wired_srvboot_id.client_ca).
 * @param s the store
 * @param roots caller-owned array of cap entries
 * @param cap entries roots can hold */
static inline void wired_castore_init(
    castore* s, castore_entry* roots, usz cap) {
  castore_init(s, roots, cap);
}

/** Application-facing name of castore_add.
 * @param s the store
 * @param cert_der the root certificate DER, kept alive by the caller
 * @return 1 on success, 0 if the store is full or the input is malformed. */
static inline int wired_castore_add(castore* s, wired_span cert_der) {
  return castore_add(s, cert_der);
}

/** RFC 5280 4.2.1.2. Find the first registered root whose
 * subjectKeyIdentifier equals kid (an authorityKeyIdentifier keyIdentifier).
 * Only a ranking hint for issuer selection (RFC 4158 3.5.12): the caller
 * still checks the name binding and the signature.
 * @param s the store
 * @param kid the key identifier octets; empty never matches
 * @param root receives the matching root DER view
 * @return 1 on a match, 0 if none matches. */
int castore_find_by_ski(const castore* s, wired_span kid, wired_span* root);

#endif
