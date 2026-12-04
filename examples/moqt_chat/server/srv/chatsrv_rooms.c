/* moqt_chat's rooms in the server (room/chatroom.h): the flags, the hub hooks
 * and the per-step work. --public-url is required: the NIP-98 "u" needs the
 * scheme and authority the hub never sees.
 *
 *   --public-url https://host:4433   the URL clients connect to (env
 *                                    WIRED_PUBLIC_URL when absent)
 *   --nip05-ca / --nip05-resolver / --nip05-e2e-pin  cli/chatcfg_nip05.c
 *   --room-lifetime / --room-alone-timeout / --room-empty-grace <seconds>
 *   --room-allow <domain|pubkey-hex>[,...]  only these may create
 *   --lobby-port <port>   cli/chatcfg_lobby.c */

#include "moqt_chat/server/gate/chatlobby.h"
#include "moqt_chat/server/srv/chatsrv.h"

static chatroom_table  chat_rooms_tab;
static chatroom_nip05  chat_rooms_nip05;
static wired_moqt_hub* chat_rooms_hub;

static void chat_room_close(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  wired_moqt_close((wired_moqt_hub*)ctx, s, code, reason);
}

/* A duration flag in seconds (> 0), as milliseconds. */
static u64 chat_room_secs(int argc, char** argv, const char* flag, u64 def_ms) {
  i64 v = wired_cliargs_int(argc, argv, flag, (i64)(def_ms / 1000));
  if (v <= 0) {
    wired_die("--room-*: expected a positive number of seconds\n");
  }
  return (u64)v * 1000;
}

static void chat_room_flags(int argc, char** argv) {
  chat_rooms_tab.lifetime_ms =
      chat_room_secs(argc, argv, "--room-lifetime", chat_rooms_tab.lifetime_ms);
  chat_rooms_tab.alone_ms = chat_room_secs(
      argc, argv, "--room-alone-timeout", chat_rooms_tab.alone_ms);
  chat_rooms_tab.empty_ms =
      chat_room_secs(argc, argv, "--room-empty-grace", chat_rooms_tab.empty_ms);
  chat_rooms_tab.allow = wired_cliargs_str(argc, argv, "--room-allow", 0);
  chatroom_nip05_flags(&chat_rooms_nip05, argc, argv);
}

/* Admission, the three authorizers, and the tap on wired/moqt_chat for
 * the host's 30313 (an event fits the table's parse buffer). */
static void chat_room_hooks(wired_moqt_hub* hub) {
  static u8 prefix[32];
  moqctl_ns ns  = {0};
  usz       off = 0;
  ns.fields[0]  = wired_span_cstr("wired");
  ns.fields[1]  = wired_span_cstr("moqt_chat");
  ns.n          = 2;
  moqctl_ns_put(wired_mspan_of(prefix, sizeof prefix), &off, &ns);
  hub->admit               = chatroom_admit;
  hub->admit_ctx           = &chat_rooms_tab;
  hub->authorize_namespace = chatroom_authorize_ns;
  hub->authorize_ns_ctx    = &chat_rooms_tab;
  hub->authorize_publish   = chatroom_authorize_pub;
  hub->authorize_pub_ctx   = &chat_rooms_tab;
  hub->authorize_subscribe = chatroom_authorize_sub;
  hub->authorize_ctx       = &chat_rooms_tab;
  hub->tap                 = chatroom_tap;
  hub->tap_ctx             = &chat_rooms_tab;
  hub->tap_prefix          = wired_span_of(prefix, off);
  hub->tap_max             = sizeof chat_rooms_tab.buf;
}

void chat_rooms_setup(wired_moqt_hub* hub, int argc, char** argv) {
  /* --public-url, else WIRED_PUBLIC_URL. Both point into the writable
   * initial stack (argv/environ, C11 5.1.2.2.1p2): chatroom_public_url trims
   * its trailing '/' in place. */
  char* url = (char*)wired_cliargs_str(
      argc, argv, "--public-url",
      wired_envp_get(argc, argv, "WIRED_PUBLIC_URL"));
  if (!url) {
    wired_die(
        "--public-url (or WIRED_PUBLIC_URL) https://host:port is required "
        "(NIP-98 u)\n");
  }
  if (!chatroom_public_url(url)) {
    wired_die("--public-url: scheme://host[:port] only, no path\n");
  }
  chatroom_init(&chat_rooms_tab);
  chat_rooms_tab.public_url = url;
  chat_rooms_tab.log        = 1;
  chat_rooms_tab.close      = chat_room_close;
  chat_rooms_tab.close_ctx  = hub;
  chat_rooms_tab.ask        = chatroom_nip05_ask;
  chat_rooms_tab.ask_ctx    = &chat_rooms_nip05;
  chat_room_flags(argc, argv);
  chat_room_hooks(hub);
  chat_rooms_hub = hub;
  wired_log_str("moqt rooms: on\n");
}

void chat_rooms_opened(wired_wt_session* s, wired_span path) {
  chatroom_opened(&chat_rooms_tab, s, path, wired_server_wt_aux(s));
}

void chat_rooms_closed(wired_wt_session* s) {
  chatroom_closed(&chat_rooms_tab, s);
}

/* Re-publishes the lobby status event when the counts changed (the first
 * step always publishes). One wire: the send path copies it. */
static void chat_lobby_publish(u64 now_s) {
  static u8 wire[MOQDATA_BLOB_WIRE_CAP(CHATROOM_LOBBY_EVENT_MAX)];
  char      ev[CHATROOM_LOBBY_EVENT_MAX];
  u32       open, people;
  usz       n;
  chatroom_stats(&chat_rooms_tab, &open, &people);
  if (!chatroom_lobby_changed(&chat_rooms_tab, open, people)) {
    return;
  }
  n = chatroom_lobby_event(ev, sizeof ev, open, people, now_s);
  wired_moqt_publish_blob(
      chat_rooms_hub, wired_span_cstr(CHATROOM_LOBBY_TRACK),
      CHATROOM_LOBBY_ALIAS, wired_span_of((const u8*)ev, n),
      wired_mspan_of(wire, sizeof wire));
}

void chat_rooms_step(u64 now_ms) {
  u64 now_s = wired_clock_epoch_secs();
  chatroom_tick(&chat_rooms_tab, now_ms, now_s);
  chat_lobby_publish(now_s);
  chatroom_nip05_poll(&chat_rooms_nip05, &chat_rooms_tab, now_ms);
}

static void chat_room_goaway(const chatroom* r, const char* uri, u64 timeout) {
  static char out[WIRED_MOQTRUN_GOAWAY_URI_MAX + 1];
  for (usz k = 0; k < r->n; k++) {
    usz n =
        chatroom_goaway_uri(&chat_rooms_tab, r->m[k].s, uri, out, sizeof out);
    wired_moqt_goaway_session(
        chat_rooms_hub, r->m[k].s, wired_span_of((const u8*)out, n), timeout);
  }
}

/* --goaway-uri keeps each member's ?room=&host= (the frontend reconnects
 * to the URI as given); an empty URI already means "the same URL". */
void chat_rooms_goaway(const char* uri, u64 timeout_ms) {
  if (!*uri) {
    return;
  }
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    chat_room_goaway(&chat_rooms_tab.room[i], uri, timeout_ms);
  }
}

/* " <token>=<count>" for reason r ("setup-timeout" has no token). */
static usz chat_room_count(char* line, usz cap, usz n, chatroom_reason r) {
  char       num[24];
  wired_span tok = chatroom_reason_token(r);
  n              = wired_cstr_append(line, cap, n, wired_span_cstr(" "));
  n              = wired_cstr_append(
      line, cap, n, tok.n ? tok : wired_span_cstr("setup-timeout"));
  wired_snprintf(num, sizeof num, "=%llu", (u64)chat_rooms_tab.refused[r]);
  return wired_cstr_append(line, cap, n, wired_span_cstr(num));
}

/* The admission counters: admitted, then refusals per reason token. */
void chat_rooms_log(void) {
  char                  line[512];
  usz                   n;
  wired_srvrun_wt_usage use;
  wired_snprintf(
      line, sizeof line, "moqt rooms: admitted=%llu refused",
      (u64)chat_rooms_tab.refused[CHATROOM_R_NONE]);
  n = wired_cstr_len(line);
  for (usz r = 1; r < CHATROOM_R_N; r++) {
    n = chat_room_count(line, sizeof line, n, (chatroom_reason)r);
  }
  wired_server_wt_usage(&use);
  n = chatroom_lobby_log(
      line, sizeof line, n, chat_rooms_tab.lobby_opened, use.aux_refused);
  wired_cstr_append(line, sizeof line, n, wired_span_cstr("\n"));
  wired_log_str(line);
}
