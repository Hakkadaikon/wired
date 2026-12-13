#include "app/http3/server/srvrun/srvrun_gen.h"
#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_wt_owned(const void* s, u32* cur_gen);

/* Issue #185: give s, just opened, the env's next non-zero generation. */
void srvrun_wt_stamp(wired_srvrun_env* env, wired_wt_session* s) {
  s->gen = srvrun_wt_gen_next(&env->wt_gen_last);
}

wired_wt_ref wired_wt_ref_of(wired_wt_session* s) {
  return (wired_wt_ref){s, s->gen};
}

/* An established QMux session of the TCP side the caller's env runs
 * (qxsrv is process-wide; env->qx says whether this env owns it). */
static int srvrun_wt_qx_owned(wired_wt_session* s) {
  return srvrun_caller_env()->qx && qxsrv_wt_owns(s);
}

/* s is open on a live connection of the caller's own env, or is an
 * established QMux session of its TCP side; *cur_gen is its
 * generation then (srvrun_wt_ref_resolves reads it only when owned). */
static int srvrun_wt_owned(const void* s, u32* cur_gen) {
  wired_wt_session* session = (wired_wt_session*)s;
  if (!srvrun_wt_qx_owned(session) && !srvrun_session_conn(session)) {
    return 0;
  }
  *cur_gen = session->gen;
  return 1;
}

wired_wt_session* wired_wt_ref_get(wired_wt_ref r) {
  return srvrun_wt_ref_resolves(r.s, r.gen, srvrun_wt_owned) ? r.s : 0;
}
