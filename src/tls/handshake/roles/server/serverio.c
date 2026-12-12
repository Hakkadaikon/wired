#include "common/bytes/util/bytes.h"
#include "tls/handshake/roles/server/server.h"

/* RFC 9846 F.1.4: tearing the connection down erases the retained secrets
 * (exporter_secret among them) along with the socket. */
void wired_server_close(wired_server* s) {
  if (s->fd >= 0) {
    wired_arch_close(s->fd);
  }
  s->fd = -1;
  keysched_wipe(&s->sched);
  bytes_wipe(s->res_secret, sizeof s->res_secret);
}
