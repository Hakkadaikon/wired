/* moqt_chat's raw-QUIC authority (cli/chatcfg.h): the host:port a
 * moqt:// client must name in its SETUP, derived from --public-url. */

#include "moqt_chat/server/cli/chatcfg_impl.h"

/* The raw-QUIC authority of the normalized origin url: its scheme
 * replaced by moqt (so an absent port is 443); 0 when refused. */
static int chatcfg_raw_authority(const char* url, wired_moquri_authority* a) {
  char uri[WIRED_MOQURI_CAP + 8];
  usz  colon = bytes_find(wired_span_cstr(url), 0, ':');
  wired_snprintf(uri, sizeof uri, "moqt%s", url + colon);
  return wired_moquri_authority_set(a, wired_span_cstr(uri));
}

/* Logged once: a --public-url port that is not the port clients dial
 * refuses every raw-QUIC client, and this line shows why. */
void chatcfg_raw_parse(chatcfg* cfg) {
  const wired_moquri_authority* a = &cfg->raw_authority;
  char                          host[WIRED_MOQURI_AUTHORITY_CAP + 1];
  char                          line[WIRED_MOQURI_AUTHORITY_CAP + 32];
  if (!chatcfg_raw_authority(cfg->public_url, &cfg->raw_authority)) {
    wired_die(
        "--public-url: scheme://host[:port] only: no userinfo, path, query "
        "or fragment\n");
  }
  wired_span_to_cstr(host, sizeof host, wired_span_of(a->canon, a->n));
  wired_snprintf(line, sizeof line, "raw QUIC authority: %s\n", host);
  wired_log_str(line);
}
