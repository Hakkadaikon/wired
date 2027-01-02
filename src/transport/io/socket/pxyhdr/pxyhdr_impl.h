#ifndef TRANSPORT_IO_SOCKET_PXYHDR_PXYHDR_IMPL_H
#define TRANSPORT_IO_SOCKET_PXYHDR_PXYHDR_IMPL_H

/* Between the files of pxyhdr. */
#include "common/bytes/util/bytes.h"
#include "transport/io/socket/pxyhdr/pxyhdr.h"

/** pxyhdr_client for the line of version 1 (2.1), CRLF included. */
int pxyhdr_v1(wired_span b, pxyhdr_addr* out);

/** out->ip from the 4 octets at ip. */
static inline void pxyhdr_map4(pxyhdr_addr* out, const u8* ip) {
  bytes_memset(out->ip, 0, 10);
  bytes_memset(out->ip + 10, 0xff, 2);
  bytes_memcpy(out->ip + 12, ip, 4);
}

#endif
