/* moqt_chat's session open/close: counted for the relay-stats line,
 * registered with the hub and the rooms. ctx is the chatsrv. */

#include "moqt_chat/server/live/chatlive.h"
#include "moqt_chat/server/srv/chatsrv_impl.h"

/* wired_wt_on_session-shaped: counts the session live for the stats line,
 * then registers it with the hub and the rooms. */
void chatsrv_on_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol) {
  chatsrv* v = ctx;
  v->sessions_live++;
  wired_moqt_on_session(&v->hub, s, path, protocol);
  chatpend_opened(&v->gate, s, path, wired_server_wt_aux(s));
}

/* wired_rawq_on_session-shaped: the same for a raw-QUIC session, which
 * has no CONNECT -- its room comes in the SETUP's PATH. */
void chatsrv_on_session_raw(void* ctx, wired_wt_session* s, wired_span alpn) {
  chatsrv* v = ctx;
  v->sessions_live++;
  wired_moqt_on_session_raw(&v->hub, s, alpn);
  chatpend_opened_raw(&v->gate, s, wired_server_wt_aux(s));
}

/* wired_wt_on_session_close-shaped: frees the session's staging ring (its
 * views are dead with the connection) before the hub forgets the peer. */
void chatsrv_on_session_close(void* ctx, wired_wt_session* s) {
  chatsrv* v = ctx;
  if (v->sessions_live) {
    v->sessions_live--;
  }
  v->sessions_closed++;
  chatlive_release(s);
  chatpend_closed(&v->gate, s);
  wired_moqt_on_session_close(&v->hub, s);
}
