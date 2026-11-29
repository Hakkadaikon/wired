#ifndef CLIENT_CLIENT_H
#define CLIENT_CLIENT_H

#include "common/platform/sys/syscall.h"
#include "tls/handshake/core/tlsdriver/tlsdriver.h"

/* RFC 9000 5/7: client-side handshake state the in-tree loopback tests drive
 * against the server (clientwire.h seals/opens its packets): tlsdriver
 * agrees the ECDHE secret over ClientHello/ServerHello. */
typedef struct {
  tlsdriver tls;
} client;

#endif
