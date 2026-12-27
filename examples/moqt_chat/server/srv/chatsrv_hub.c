/* moqt_chat's composition root: the hub configured, the room hooks on
 * it, and the run's callbacks -- everything ctx'd to the one chatsrv. */

#include "app/moqt/qraw/moqrawio.h"
#include "moqt_chat/server/live/chatlive.h"
#include "moqt_chat/server/srv/chatsrv_impl.h"

/* Track aliases below this limit get the reliable relay; the rest stay
 * lossy. The chat tracks use aliases 0..3 -- one per entry of the
 * frontend's CANDIDATE_PARTICIPANT_IDS (4 ids, moqtClient.ts) -- while
 * voice/screen tracks (<id>/audio, <id>/screen) use higher aliases and
 * must remain lossy. */
#define CHATSRV_ALIAS_LIMIT 4

/* The hub: io with the staged send_uni2, the chat relay policy, the
 * history cache (room checks: chatsrv_hooks). */
static void chatsrv_hub_setup(chatsrv* v) {
  /* Experimental moqtail-compatible track switching (draft-22 only):
   * SWITCH_FROM for the screen-quality selector, and SSTS so the hub
   * forwards one screen variant (hi or lo) per group. Backpressure first,
   * the default allocation as the fallback. */
  static const u64 chatsrv_ssts_algs[] = {
      MOQCTL_SSTS_ALG_BACKPRESSURE, MOQCTL_SSTS_ALG_DEFAULT};
  wired_moqt_io io = wired_moqraw_io();
  io.send_uni2     = chatlive_send_uni2;
  wired_moqt_init(&v->hub, io);
  v->hub.reliable_alias_limit = CHATSRV_ALIAS_LIMIT;
  /* Live voice/video: a newer Group outranks the rest of an older one. */
  v->hub.newest_group_only = 1;
  wired_moqt_cache_attach(&v->hub, v->cache_arena, sizeof v->cache_arena);
  v->hub.switch_track = 1;
  v->hub.ssts_algs    = chatsrv_ssts_algs;
  v->hub.ssts_alg_n   = sizeof chatsrv_ssts_algs / sizeof chatsrv_ssts_algs[0];
}

/* Admission, the three authorizers, and the tap on wired/moqt_chat for
 * the host's 30313 (an event fits the table's parse buffer). */
static void chatsrv_hooks(chatsrv* v) {
  wired_moqt_hub* hub = &v->hub;
  moqctl_ns       ns  = {0};
  usz             off = 0;
  ns.fields[0]        = wired_span_cstr("wired");
  ns.fields[1]        = wired_span_cstr("moqt_chat");
  ns.n                = 2;
  moqctl_ns_put(wired_mspan_of(v->tap_prefix, sizeof v->tap_prefix), &off, &ns);
  hub->admit               = chatadmit_session;
  hub->admit_ctx           = &v->gate;
  hub->authorize_namespace = chatauth_authorize_ns;
  hub->authorize_ns_ctx    = &v->gate;
  hub->authorize_publish   = chatauth_authorize_pub;
  hub->authorize_pub_ctx   = &v->gate;
  hub->authorize_subscribe = chatauth_authorize_sub;
  hub->authorize_ctx       = &v->gate;
  hub->tap                 = chattap_tap;
  hub->tap_ctx             = &v->gate;
  hub->tap_prefix          = wired_span_of(v->tap_prefix, off);
  hub->tap_max             = sizeof v->gate.buf;
}

/* A raw-QUIC SETUP must name this server (cfg's --public-url host:port);
 * its PATH is left to the admission hook, which knows the rooms. */
static void chatsrv_hub_raw(chatsrv* v, const chatcfg* cfg) {
  v->raw_authority                   = cfg->raw_authority;
  v->hub.raw_policy.accept_authority = wired_moquri_accept_authority;
  v->hub.raw_policy.ctx              = &v->raw_authority;
}

void chatsrv_init(chatsrv* v, const chatcfg* cfg) {
  chatsrv_goaway_init(v, cfg->goaway_uri);
  chatsrv_hub_setup(v);
  chatsrv_rooms_setup(v, cfg);
  chatsrv_hooks(v);
  chatsrv_hub_raw(v, cfg);
  v->lobby_port      = cfg->lobby_port;
  v->allowed_origins = cfg->allowed_origins;
}

const char* chatsrv_raw_alpns(const chatsrv* v) { return v->wt_protocols; }

/* Routes the WebTransport and raw-QUIC session callbacks to the hub (via
 * srv/chatsrv_session.c's counting wrappers for open/close). */
static void chatsrv_hub_callbacks(chatsrv* v, wired_srvrun_opt* run) {
  run->wt_on_session      = chatsrv_on_session;
  run->wt_session_ctx     = v;
  run->raw_on_session     = chatsrv_on_session_raw;
  run->raw_session_ctx    = v;
  run->wt_on_stream_data  = wired_moqt_on_stream_data;
  run->wt_stream_data_ctx = &v->hub;
  run->wt_on_datagram     = wired_moqt_on_datagram;
  run->wt_datagram_ctx    = &v->hub;
  /* A reset request stream cancels its request (subscription/track). */
  run->wt_on_stream_reset  = wired_moqt_on_stream_reset;
  run->wt_stream_reset_ctx = &v->hub;
  /* Without this, a session ended server-side (idle timeout after a network
   * drop, CONNECT stream close, ...) leaks its hub peer slot forever, and a
   * reconnecting client whose new session reuses the same slot memory is
   * mistaken for the dead peer -- it never receives SETUP again. */
  run->wt_on_session_close  = chatsrv_on_session_close;
  run->wt_session_close_ctx = v;
  /* A peer's WT_DRAIN_SESSION drains its MOQT session (GOAWAY). */
  run->wt_on_session_draining  = wired_moqt_on_session_draining;
  run->wt_session_draining_ctx = &v->hub;
  run->on_step                 = chatsrv_on_step;
  run->on_step_ctx             = v;
}

/* The offered subprotocols, the callbacks, the lobby listener and the
 * Origin check, written into run in place (the large opt is never
 * copied). */
void chatsrv_callbacks(chatsrv* v, wired_srvrun_opt* run) {
  /* draft-23 6.2.1: the WebTransport subprotocols offered ("moqt-23
   * moqt-22 moqt-19 moqt-18", 31 bytes; room for later drafts); none
   * negotiated = the draft-19 legacy session. */
  if (!wired_moqt_wt_protocols(v->wt_protocols, sizeof v->wt_protocols)) {
    wired_die("wt_protocols buffer too small\n");
  }
  run->wt_protocols = v->wt_protocols;
  run->incoming_cpu = -1;
  /* Voice before video: the pacer's wake-ups let video fill a small
   * congestion window (long RTT, loss), and behind it voice waited for
   * hundreds of ms and then left in one burst. */
  run->datagram_first = 1;
  chatsrv_hub_callbacks(v, run);
  chatsrv_lobby_setup(run, v->lobby_port);
  chatsrv_origin_setup(run, v->allowed_origins);
}
