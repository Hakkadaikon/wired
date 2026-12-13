#include "moqgo_golden.h"
#include "moqtail_golden.h"

/* Raw-QUIC MoQT hub pinned to a REAL peer's bytes (a wire
 * feature is not done on self-loopback alone).
 *
 * Source: xquic-moq-interop-client v0.7.0-draft18, image
 * ghcr.io/englishm/moq-interop-runner-xquic-moq-client-draft-18@sha256:
 * 485c0895162b9cec1150b97554e3e98bede8c36172196e730e385935667a196e,
 * run as `RELAY_URL=moqt://relay:4443` against the wired relay on 2026-10-05
 * (6/6 testcases ok); tcpdump on the docker bridge, decrypted with tshark
 * and the relay's --keylog. Every client array below is the stream data of
 * that capture, byte for byte; every want array is what the wired relay
 * sent back and the xquic client accepted.
 *
 * Client ClientHello ALPN extension: protocol list = "moqt-18" only.
 * Client uni stream 2: SETUP 0x2F00 (varint AF 00), Length 0x000E, options
 *   01 00              PATH, empty (-18 10.3.1.1)
 *   04 0A "relay:4443" AUTHORITY (type 5, delta 4)
 * Relay uni stream 3: SETUP, no options: AF 00 00 00.
 * Client bidi 0: PUBLISH_NAMESPACE (0x06) / SUBSCRIBE (0x03). */

static const u8 mtrp_client_alpn[]  = {0x00, 0x08, 0x07, 'm', 'o',
                                       'q',  't',  '-',  '1', '8'};
static const u8 mtrp_client_setup[] = {0xAF, 0x00, 0x00, 0x0E, 0x01, 0x00,
                                       0x04, 0x0A, 'r',  'e',  'l',  'a',
                                       'y',  ':',  '4',  '4',  '4',  '3'};
static const u8 mtrp_want_setup[]   = {0xAF, 0x00, 0x00, 0x00};
/* PUBLISH_NAMESPACE id 0, ns tuple ["moq-test/interop"], no params. */
static const u8 mtrp_client_pubns[] = {
    0x06, 0x00, 0x14, 0x00, 0x01, 0x10, 'm', 'o', 'q', '-', 't', 'e',
    's',  't',  '/',  'i',  'n',  't',  'e', 'r', 'o', 'p', 0x00};
static const u8 mtrp_want_ok[] = {0x07, 0x00, 0x01, 0x00};
/* SUBSCRIBE id 0, ns ["nonexistent/namespace"], track "test-track". */
static const u8 mtrp_client_sub[] = {
    0x03, 0x00, 0x24, 0x00, 0x01, 0x15, 'n', 'o', 'n', 'e', 'x', 'i', 's',
    't',  'e',  'n',  't',  '/',  'n',  'a', 'm', 'e', 's', 'p', 'a', 'c',
    'e',  0x0A, 't',  'e',  's',  't',  '-', 't', 'r', 'a', 'c', 'k', 0x00};
/* REQUEST_ERROR: code 0x10 DOES_NOT_EXIST, retry interval 0, empty reason. */
static const u8 mtrp_want_err[] = {0x05, 0x00, 0x03, 0x10, 0x00, 0x00};

static int mtrp_sent_is(const moqtrun_test_call* c, const u8* w, usz n) {
  return c && c->payload_len == n && ct_diffn(c->payload, w, n) == 0;
}

/* The captured SETUP on uni stream 2 of a fresh moqt-18 raw session. */
static void mtrp_session(void) {
  /* The capture predates the hub's MOQT_IMPLEMENTATION option: off, so
   * the hub's SETUP stays the captured bytes. */
  moqtrun_test_reset();
  wired_moqt_init(&mtraw_hub, moqtrun_test_io());
  mtraw_hub.no_implementation = 1;
  wired_moqt_on_session_raw(&mtraw_hub, SESS_A, moqtrun_test_proto("moqt-18"));
  mt_feed(
      &mtraw_hub, SESS_A, 2,
      wired_span_of(mtrp_client_setup, sizeof mtrp_client_setup), 0);
}

/* A captured request on bidi stream 0. */
static void mtrp_request(const u8* b, usz n) {
  mt_feed(&mtraw_hub, SESS_A, 0, wired_span_of(b, n), 0);
}

/* RFC 7301 3.1 over the captured ALPN extension: the server picks the raw
 * id it was configured with. */
static void test_moqtrun_rawpeer_alpn(void) {
  wired_span tok = {0, 0};
  CHECK(
      salpn_raw_pick(
          mtrp_client_alpn, sizeof mtrp_client_alpn, "moqt-22 moqt-19 moqt-18",
          &tok) == SALPN_RAW);
  CHECK(tok.n == 7 && ct_diffn(tok.p, (const u8*)"moqt-18", 7) == 0);
}

/* The client's SETUP (empty PATH + AUTHORITY) establishes the raw session,
 * no close; the hub's SETUP left on a uni stream as AF 00 00 00. */
static void test_moqtrun_rawpeer_setup(void) {
  mtrp_session();
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(moqsess_established(&mtraw_hub.peers[0].sess));
  CHECK(mtrp_sent_is(moqtrun_test_last_kind(5), mtrp_want_setup, 4));
}

/* PUBLISH_NAMESPACE answered with REQUEST_OK on the request's stream. */
static void test_moqtrun_rawpeer_publish_namespace(void) {
  mtrp_session();
  mtrp_request(mtrp_client_pubns, sizeof mtrp_client_pubns);
  const moqtrun_test_call* c = moqtrun_test_last_kind(12);
  CHECK(mtrp_sent_is(c, mtrp_want_ok, sizeof mtrp_want_ok));
  CHECK(c && c->stream_id == 0);
}

/* SUBSCRIBE to an unannounced namespace answered REQUEST_ERROR
 * DOES_NOT_EXIST. */
static void test_moqtrun_rawpeer_subscribe_error(void) {
  mtrp_session();
  mtrp_request(mtrp_client_sub, sizeof mtrp_client_sub);
  const moqtrun_test_call* c = moqtrun_test_last_kind(12);
  CHECK(mtrp_sent_is(c, mtrp_want_err, sizeof mtrp_want_err));
  CHECK(c && c->stream_id == 0);
}

/* ===== #316: moqtail over WebTransport (moqtail_golden.h) =====
 * Each case replays the captured moqtail clients' packets into a hub set up
 * like the harness (tasks/i316-moqt/server/main.c: moqt_interop plus the
 * chat hub's switching settings and GOAWAY on SIGTERM, 2000 ms), ticking it
 * at the captured times, and requires the bytes the hub sends each session
 * to be the ones the live hub sent moqtail, which moqtail accepted. */

#define MTML_T0 1000 /* hub clock at the first captured packet */
static u8 mtml_cache[1u << 20];

static wired_wt_session* mtml_sess(u8 s) {
  return (wired_wt_session*)(usz)(s + 1); /* SESS_A.. */
}

static wired_span mtml_data(const mtml_case* c, const mtml_ev* e) {
  return wired_span_of(c->sdata + e->at, e->len);
}

static void mtml_on_open(const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)c;
  (void)uri;
  wired_moqt_on_session(
      &mtraw_hub, mtml_sess(e->s), moqtrun_test_proto("/"),
      moqtrun_test_proto("moqt-22"));
}

static void mtml_on_stream(
    const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)uri;
  wired_moqt_on_stream_data(
      &mtraw_hub, mtml_sess(e->s), e->sid, mtml_data(c, e), e->fin);
}

static void mtml_on_dg(const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)uri;
  wired_moqt_on_datagram(&mtraw_hub, mtml_sess(e->s), mtml_data(c, e));
}

static void mtml_on_reset(
    const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)c;
  (void)uri;
  wired_moqt_on_stream_reset(
      &mtraw_hub, mtml_sess(e->s), e->sid, e->fin, e->extra);
}

static void mtml_on_close(
    const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)c;
  (void)uri;
  wired_moqt_on_session_close(&mtraw_hub, mtml_sess(e->s));
}

static void mtml_on_goaway(
    const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)c;
  (void)e;
  CHECK(wired_moqt_goaway(&mtraw_hub, uri, 2000) == 1);
}

static void mtml_on_tick(const mtml_case* c, const mtml_ev* e, wired_span uri) {
  (void)c;
  (void)e;
  (void)uri;
}

/* srvrun with an on_step hook never waits longer than SRVRUN_PTO_MS for
 * input (srvrun_bounded_wait_forced), so the live hub also ticked at least
 * that often between the captured packets. The ssts case depends on it
 * (the 0xff01 tier observes on ticks), so a change to SRVRUN_PTO_MS
 * legitimately breaks that golden. */
static void mtml_tick_gap(u32 from, u32 to) {
  for (u32 t = from + SRVRUN_PTO_MS; t < to; t += SRVRUN_PTO_MS) {
    wired_moqt_tick(&mtraw_hub, MTML_T0 + t);
  }
}

/* Replays c's events [0, n). */
static void mtml_replay_to(const mtml_case* c, wired_span uri, u32 n) {
  static void (*const on[])(const mtml_case*, const mtml_ev*, wired_span) = {
      mtml_on_open,  mtml_on_stream, mtml_on_dg,  mtml_on_reset,
      mtml_on_close, mtml_on_goaway, mtml_on_tick};
  static const u64 algs[] = {
      MOQCTL_SSTS_ALG_BACKPRESSURE, MOQCTL_SSTS_ALG_DEFAULT};
  moqtrun_test_reset();
  wired_moqt_init(&mtraw_hub, moqtrun_test_io());
  mtraw_hub.multi_publisher   = 1;
  mtraw_hub.newest_group_only = 1;
  mtraw_hub.switch_track      = 1;
  mtraw_hub.ssts_algs         = algs;
  mtraw_hub.ssts_alg_n        = 2;
  wired_moqt_cache_attach(&mtraw_hub, mtml_cache, sizeof mtml_cache);
  for (u32 i = 0; i < n; i++) {
    mtml_tick_gap(i ? c->ev[i - 1].ms : c->ev[i].ms, c->ev[i].ms);
    wired_moqt_tick(&mtraw_hub, MTML_T0 + c->ev[i].ms);
    on[c->ev[i].kind](c, &c->ev[i], uri);
  }
  CHECK(g_overflow == 0);
}

static void mtml_replay(const mtml_case* c, wired_span uri) {
  mtml_replay_to(c, uri, c->n_ev);
}

/* The hub's bytes to s on stream sid (a bidi reply, or a uni stream it
 * opened: the test io numbers those from 100, above any client bidi). */
static usz mtml_sent_on(wired_wt_session* s, u64 sid, u8* out, usz cap) {
  usz n = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    const moqtrun_test_call* c = &g_calls[i];
    int kept = c->s == s && c->stream_id == sid && c->kind != 6 &&
               c->kind != 7 && c->kind != 10 && c->kind != 13 && c->kind != 11;
    if (!kept || n + c->payload_len > cap) {
      continue;
    }
    CHECK(c->wire_len == c->payload_len); /* recorded whole */
    bytes_memcpy(out + n, c->payload, c->payload_len);
    n += c->payload_len;
  }
  return n;
}

/* The k-th call of s whose kind is in kinds (a bitmask), or 0. */
static const moqtrun_test_call* mtml_nth(
    wired_wt_session* s, u32 kinds, u32 k) {
  for (usz i = 0; i < g_n_calls; i++) {
    int hit = g_calls[i].s == s && ((kinds >> g_calls[i].kind) & 1);
    if (hit && k-- == 0) {
      return &g_calls[i];
    }
  }
  return 0;
}

#define MTML_UNI ((1u << 4) | (1u << 5) | (1u << 8))
#define MTML_DG (1u << 9)

/* One captured run of hub bytes against what the replayed hub sent. */
static int mtml_want_ok(const mtml_case* c, const mtml_want* w, u32* kth) {
  static u8                buf[4096];
  wired_wt_session*        s   = mtml_sess(w->s);
  const moqtrun_test_call* got = 0;
  usz                      n   = 0;
  if (w->what == 0) {
    n = mtml_sent_on(s, w->sid, buf, sizeof buf);
  } else if (w->what == 1) {
    got = mtml_nth(s, MTML_UNI, kth[w->s * 2]++);
    n   = got ? mtml_sent_on(s, got->stream_id, buf, sizeof buf) : 0;
  } else {
    got = mtml_nth(s, MTML_DG, kth[w->s * 2 + 1]++);
    n   = got ? got->payload_len : 0;
    bytes_memcpy(buf, got ? got->payload : buf, n);
  }
  return n == w->len && ct_diffn(buf, c->wdata + w->at, n) == 0;
}

/* Every captured hub run matches, and the hub sent nothing more of these
 * kinds than moqtail received. */
static void mtml_check(const mtml_case* c) {
  u32 kth[8] = {0};
  u32 bad    = 0;
  for (u32 i = 0; i < c->n_want; i++) {
    bad += !mtml_want_ok(c, &c->want[i], kth);
  }
  CHECK(bad == 0);
  for (u8 s = 0; s < c->n_sess; s++) {
    CHECK(mtml_nth(mtml_sess(s), MTML_UNI, kth[s * 2]) == 0);
    CHECK(mtml_nth(mtml_sess(s), MTML_DG, kth[s * 2 + 1]) == 0);
  }
}

/* draft-22 11.2.1 / 3.1.3.1: moqtail's OBJECT_DATAGRAMs (types 0x00,
 * 0x02 END_OF_GROUP, 0x04 ZERO_OBJECT_ID; alias 7) relayed to the moqtail
 * subscriber byte for byte, the 14 after its SUBSCRIBE_OK. */
static void test_moqtrun_moqtail_datagram(void) {
  mtml_replay(&mtml_dg, wired_span_of(0, 0));
  mtml_check(&mtml_dg);
  CHECK(mtraw_hub.stat_dg_sent == 14 && mtraw_hub.stat_dg_bad == 0);
}

/* draft-22 3.6.1 / 9.2: GOAWAY with New Session URI and Timeout 2000 on
 * the control stream; moqtail then closes the session itself (and
 * reconnects to the URI), so the hub sends nothing further. */
static void test_moqtrun_moqtail_goaway(void) {
  mtml_replay(&mtml_goaway, moqtrun_test_proto("moqt://127.0.0.1:14481"));
  mtml_check(&mtml_goaway);
  CHECK(moqtrun_test_count_kind(11) == 0);
}

/* draft-22 3.6.1: a moqtail publisher kept past GOAWAY (its harness build
 * ignores GOAWAY) is closed with GOAWAY_TIMEOUT once the 2000 ms Timeout
 * and the hub's grace have run. */
static void test_moqtrun_moqtail_goaway_timeout(void) {
  const moqtrun_test_call* c;
  mtml_replay(&mtml_timeout, wired_span_of(0, 0));
  mtml_check(&mtml_timeout);
  c = moqtrun_test_last_kind(11);
  CHECK(moqtrun_test_count_kind(11) == 1);
  CHECK(c && c->stream_id == WIRED_MOQTRUN_CLOSE_GOAWAY_TIMEOUT);
}

/* draft-22 9.18 PREFIX_OVERLAP read the way moqtail's relay reads it
 * (one prefix contains the other): moqtail's SUBSCRIBE_NAMESPACE i316/a
 * then i316/b on one session gets REQUEST_OK twice; i316/a then i316/a/x
 * gets REQUEST_ERROR PREFIX_OVERLAP. */
static void test_moqtrun_moqtail_prefix_overlap(void) {
  mtml_replay(&mtml_overlap, wired_span_of(0, 0));
  mtml_check(&mtml_overlap);
}

/* moqtail's SWITCH_FROM (Soft, then Hard; Publish Done) from hi to lo:
 * hi ends at G-1 with PUBLISH_DONE TRACK_ENDED, lo starts at G, every Group
 * reaches the subscriber once. */
static void test_moqtrun_moqtail_switch(void) {
  mtml_replay(&mtml_soft, wired_span_of(0, 0));
  mtml_check(&mtml_soft);
  mtml_replay(&mtml_hard, wired_span_of(0, 0));
  mtml_check(&mtml_hard);
}

static int mtml_ev_on(const mtml_ev* e, u8 s, u32 sid) {
  return e->kind == 1 && e->s == s && e->sid == sid;
}

/* The index of c's last stream-data event of session s on stream sid. */
static u32 mtml_last_on(const mtml_case* c, u8 s, u32 sid) {
  u32 k = 0;
  for (u32 i = 0; i < c->n_ev; i++) {
    k = mtml_ev_on(&c->ev[i], s, sid) ? i : k;
  }
  return k;
}

/* The browser is session 2, after both publishers. */
#define MTML_SSTS_BROWSER 2

static const wired_moqtrun_peer* mtml_ssts_peer(void) {
  return moqtrun_find_by_wt(&mtraw_hub, mtml_sess(MTML_SSTS_BROWSER));
}

/* draft-22 SSTS against moqtail-ts in Chrome (case ssts, 2026-12-13; the
 * browser's messages timed by its own log, see gen_golden.py): the hub
 * answers SETUP SSTS_ALGORITHMS [0xff01, 0] with the same list, both
 * SUBSCRIBEs with SWITCHING_SET_ASSIGNMENT get SUBSCRIBE_OK, the
 * REQUEST_UPDATE moving the set to algorithm 0 gets REQUEST_OK, every
 * Group after it still reaches the subscriber once on hi, and both
 * subscriptions end with PUBLISH_DONE; byte for byte what moqtail got. */
static void test_moqtrun_moqtail_ssts(void) {
  /* the browser's REQUEST_UPDATE ends its request stream (bidi 4) */
  u32 upd = mtml_last_on(&mtml_ssts, MTML_SSTS_BROWSER, 4);
  mtml_replay_to(&mtml_ssts, wired_span_of(0, 0), upd);
  CHECK(mtml_ssts_peer()->ssts.algs == 3); /* 0xff01 and 0 negotiated */
  CHECK(mtml_ssts_peer()->ssts.sets[0].n == 2);
  CHECK(
      mtml_ssts_peer()->ssts.sets[0].algorithm_id ==
      MOQCTL_SSTS_ALG_BACKPRESSURE);
  mtml_replay_to(&mtml_ssts, wired_span_of(0, 0), upd + 1);
  /* the same set, both members kept, now under algorithm 0 */
  CHECK(mtml_ssts_peer()->ssts.sets[0].in_use);
  CHECK(mtml_ssts_peer()->ssts.sets[0].n == 2);
  CHECK(mtml_ssts_peer()->ssts.sets[0].algorithm_id == MOQCTL_SSTS_ALG_DEFAULT);
  mtml_replay(&mtml_ssts, wired_span_of(0, 0));
  mtml_check(&mtml_ssts);
}

/* ===== moq-go over raw QUIC against the chat hub (moqgo_golden.h) =====
 * The Go client's ClientHello extensions and control-stream bytes of the
 * 2026-12-11 run, fed to a hub set up as examples/moqt_chat sets its own
 * (srv/chatsrv_hub.c: the switching settings, the authority policy of
 * --public-url moqgo_uri). */

static struct mtrp_moqgo_seen_s {
  int calls;
  int path_ok;
  int has_authority;
} mtrp_moqgo_seen;

/* Admits, noting whether the PATH is the join URI's
 * "/?room=<id>&host=<hex>". */
static u32 mtrp_moqgo_admit(
    void*                       ctx,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason) {
  char want[128];
  (void)ctx;
  (void)s;
  (void)reason;
  snprintf(
      want, sizeof want, "/?room=%s&host=%s", moqgo_room_open, moqgo_host_open);
  mtrp_moqgo_seen.calls++;
  mtrp_moqgo_seen.path_ok = rq->has_path && wired_span_eq_cstr(rq->path, want);
  mtrp_moqgo_seen.has_authority = rq->has_authority;
  return 0;
}

/* SESS_A joins that hub over raw QUIC under moqt-22 and sends the captured
 * bytes on its control stream (uni 2). */
static void mtrp_moqgo_session(const u8* setup, usz n) {
  static const u64 algs[] = {
      MOQCTL_SSTS_ALG_BACKPRESSURE, MOQCTL_SSTS_ALG_DEFAULT};
  static wired_moquri_authority authority;
  mtrp_moqgo_seen = (struct mtrp_moqgo_seen_s){0};
  CHECK(wired_moquri_authority_set(&authority, wired_span_cstr(moqgo_uri)));
  moqtrun_test_reset();
  wired_moqt_init(&mtraw_hub, moqtrun_test_io());
  mtraw_hub.switch_track                = 1;
  mtraw_hub.ssts_algs                   = algs;
  mtraw_hub.ssts_alg_n                  = 2;
  mtraw_hub.admit                       = mtrp_moqgo_admit;
  mtraw_hub.raw_policy.accept_authority = wired_moquri_accept_authority;
  mtraw_hub.raw_policy.ctx              = &authority;
  wired_moqt_on_session_raw(&mtraw_hub, SESS_A, moqtrun_test_proto("moqt-22"));
  mt_feed(&mtraw_hub, SESS_A, 2, wired_span_of(setup, n), 0);
}

/* The hub admitted, sent no close, and its SETUP is the 23 bytes moq-go
 * accepted. */
static int mtrp_moqgo_admitted(void) {
  return mtrp_moqgo_seen.calls == 1 && mtrp_moqgo_seen.path_ok &&
         mtrp_moqgo_seen.has_authority && moqtrun_test_count_kind(11) == 0 &&
         mtrp_sent_is(
             moqtrun_test_last_kind(5), moqgo_want_setup,
             sizeof moqgo_want_setup);
}

/* The ALPN extension picks moqt-22 from the chat's list (draft 22); the
 * SETUP carries PATH and AUTHORITY once each (a repeat is not MOQCTL_OK),
 * the admission hook is asked with the URI's path and query, and the hub
 * answers with the captured SETUP. */
static void test_moqtrun_rawpeer_moqgo_setup(void) {
  wired_span   tok = {0, 0};
  moqctl_setup m   = {0};
  usz          off = 0;
  usz          n   = sizeof moqgo_setup_join;
  char         list[64];
  CHECK(wired_moqt_wt_protocols(list, sizeof list) != 0);
  CHECK(salpn_raw_pick(moqgo_alpn, sizeof moqgo_alpn, list, &tok) == SALPN_RAW);
  CHECK(tok.n == 7 && ct_diffn(tok.p, (const u8*)"moqt-22", 7) == 0);
  CHECK(
      moqctl_setup_take_v(
          MOQVER_D22, wired_span_of(moqgo_setup_join + 4, n - 4), &off, &m) ==
      MOQCTL_OK);
  CHECK(m.has_path == 1 && m.has_authority == 1);
  CHECK(wired_span_eq_cstr(m.authority, moqgo_uri + sizeof "moqt://" - 1));
  mtrp_moqgo_session(moqgo_setup_join, n);
  CHECK(moqtrun_find_by_wt(&mtraw_hub, SESS_A)->ver == MOQVER_D22);
  CHECK(mtrp_moqgo_admitted());
  CHECK(moqsess_established(&mtraw_hub.peers[0].sess));
}

/* moqt://127.0.0.1:<port> against a hub that answers to localhost:<port>:
 * the policy closes INVALID_AUTHORITY (0x19 with an empty reason, what the
 * client reported) before the admission hook, and no hub SETUP is sent. */
static void test_moqtrun_rawpeer_moqgo_other_authority(void) {
  mtrp_moqgo_session(
      moqgo_setup_other_authority, sizeof moqgo_setup_other_authority);
  CHECK(mtrp_moqgo_seen.calls == 0);
  CHECK(mtraw_close_code() == 0x19);
  CHECK(moqtrun_test_last_kind(11)->payload_len == 0);
  CHECK(moqtrun_test_count_kind(5) == 0);
}

/* AUTHORITY "LOCALHOST:<port>", as the client sent it for the URI typed in
 * upper case: the same server, accepted. */
static void test_moqtrun_rawpeer_moqgo_upper_authority(void) {
  mtrp_moqgo_session(
      moqgo_setup_upper_authority, sizeof moqgo_setup_upper_authority);
  CHECK(mtrp_moqgo_admitted());
}

/* RFC 6066 3: the captured server_name extension is one host_name, the
 * host of the URI the run dialed. The server decides nothing from it; this
 * keeps the captured value and the run record together. */
static void test_moqtrun_rawpeer_moqgo_sni(void) {
  const char* host = moqgo_uri + sizeof "moqt://" - 1;
  usz         n    = sizeof moqgo_sni;
  CHECK(n > 5 && moqgo_sni[0] == 0 && moqgo_sni[1] == n - 2);
  CHECK(moqgo_sni[2] == 0 && moqgo_sni[3] == 0 && moqgo_sni[4] == n - 5);
  CHECK(ct_diffn(moqgo_sni + 5, (const u8*)host, n - 5) == 0);
  CHECK(host[n - 5] == ':');
}

void test_moqtrun_rawpeer(void) {
  test_moqtrun_rawpeer_alpn();
  test_moqtrun_rawpeer_setup();
  test_moqtrun_rawpeer_publish_namespace();
  test_moqtrun_rawpeer_subscribe_error();
  test_moqtrun_moqtail_datagram();
  test_moqtrun_moqtail_goaway();
  test_moqtrun_moqtail_goaway_timeout();
  test_moqtrun_moqtail_prefix_overlap();
  test_moqtrun_moqtail_switch();
  test_moqtrun_moqtail_ssts();
  test_moqtrun_rawpeer_moqgo_setup();
  test_moqtrun_rawpeer_moqgo_other_authority();
  test_moqtrun_rawpeer_moqgo_upper_authority();
  test_moqtrun_rawpeer_moqgo_sni();
}
