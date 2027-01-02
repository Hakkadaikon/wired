/* moqt_chat's access policy: the allowed Origins (rooms:
 * srv/chatsrv_rooms.c). */

#include "moqt_chat/server/srv/chatsrv_impl.h"

/* draft-ietf-webtrans-http3-15 3.1 / RFC 6454: WIRED_ALLOWED_ORIGINS is a
 * comma-separated list of exact Origins (e.g. "https://a.example,https://
 * b.example"); a CONNECT whose Origin is not on it gets 403. Unset leaves
 * the check off (every Origin accepted). */
static int chatsrv_origin_allowed(
    void* ctx, wired_span origin, wired_span authority) {
  wired_span list  = wired_span_cstr((const char*)ctx);
  ssz        comma = wired_span_find(list, ',');
  (void)authority;
  while (comma >= 0) {
    if (wired_span_eq(wired_span_of(list.p, (usz)comma), origin)) {
      return 1;
    }
    list  = wired_span_of(list.p + comma + 1, list.n - (usz)comma - 1);
    comma = wired_span_find(list, ',');
  }
  return wired_span_eq(list, origin);
}

int chatsrv_origin_ok(const chatsrv* v, wired_span origin) {
  return !v->allowed_origins ||
         chatsrv_origin_allowed(
             (void*)v->allowed_origins, origin, wired_span_of(0, 0));
}

/* origins (cli's WIRED_ALLOWED_ORIGINS) set: CONNECTs are checked by
 * chatsrv_origin_allowed. */
void chatsrv_origin_setup(wired_srvrun_opt* run, const char* origins) {
  run->wt_origin_ctx = (void*)origins;
  if (run->wt_origin_ctx) {
    run->wt_origin_check = chatsrv_origin_allowed;
  }
}
