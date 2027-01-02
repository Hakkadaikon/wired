/* moqt_chat over QMux (draft-ietf-quic-qmux-02): cfg's --qmux-port as the
 * SDK's TCP side, offering the MoQT-over-QMux ALPNs (moqt-NNqx, 8.1) and
 * QMux over WebSocket at --qmux-ws-path (draft-lcurley-qmux-websocket-01)
 * for browsers. The sessions reach the same callbacks as raw QUIC. */

#include "moqt_chat/server/srv/chatsrv_impl.h"

/* Says so at startup: every client that is not behind one of them is turned
 * away. */
static void chatsrv_qmux_proxy(wired_srvrun_opt* run, const chatcfg* cfg) {
  char line[480];
  run->qmux_proxy = cfg->qmux_proxy;
  if (cfg->qmux_proxy) {
    wired_snprintf(
        line, sizeof line,
        "moqt qmux: only from proxies %s, with a PROXY protocol header\n",
        cfg->qmux_proxy);
    wired_log_str(line);
  }
}

void chatsrv_qmux_setup(chatsrv* v, wired_srvrun_opt* run, const chatcfg* cfg) {
  char line[96];
  if (!cfg->qmux_port) {
    return;
  }
  if (!wired_moqt_qx_alpns(v->qmux_alpns, sizeof v->qmux_alpns)) {
    wired_die("qmux_alpns buffer too small\n");
  }
  run->qmux_port    = cfg->qmux_port;
  run->qmux_alpns   = v->qmux_alpns;
  run->qmux_ws_path = cfg->qmux_ws_path;
  run->qmux_h3      = cfg->qmux_h3;
  wired_snprintf(
      line, sizeof line, "moqt qmux: tcp port %u, ws path %s\n",
      (u32)cfg->qmux_port, cfg->qmux_ws_path);
  wired_log_str(line);
  chatsrv_qmux_proxy(run, cfg);
}
