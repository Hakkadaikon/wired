#include "app/moqt/run/moqtrun.h"

#include "app/moqt/ctl/moqctl.h"
#include "app/moqt/data/moqdata.h"
#include "app/moqt/ver/moqver.h"
#include "common/bytes/util/ct.h"
#include "moqt_golden.h"
#include "moqt_setup_fixture.h"
#include "test.h"

/* draft-ietf-moq-transport-19 hub relay: wires the six MOQT domains
 * onto the WT app API. The real srvrun sends (open/append) are replaced by
 * recording stubs bound through wired_moqt_io, so this test never links the
 * QUIC/TLS stack. */

/* ===================== recording io stub ===================== */

/* Room for a full request pool's replies (mtrq_fill) on top of a
 * scenario's own calls. */
#define MOQTRUN_TEST_MAX_CALLS (512 + 2 * WIRED_MOQTRUN_MAX_REQS)
#define MOQTRUN_TEST_MAX_PAYLOAD 256

typedef struct {
  int kind; /* 1=open_bidi_stream 3=stream_send 4=send_uni
             * 5=open_uni_stream 6=stream_fin 7=stream_reset
             * 8=send_uni2 9=send_datagram 10=stream_hold
             * 11=close_session (error code in stream_id)
             * 12=stream_reply_open
             * 13=stream_stop (error code in fin) */
  wired_wt_session* s;
  u64               stream_id; /* stream_send/stream_fin/stream_reset only */
  int               fin;       /* stream_send only */
  u8                payload[MOQTRUN_TEST_MAX_PAYLOAD]; /* may be truncated */
  usz               payload_len;  /* TRUE length, even if truncated above */
  u64               payload_hash; /* FNV-1a 64 over the untruncated bytes */
  int               refused;      /* stream_send only: returned 0 */
  usz               wire_len;     /* the untruncated length */
  /* draft of s when the call was recorded (the hub was alive then; a test
   * reads the record after its helper's hub is gone) */
  int ver;
} moqtrun_test_call;

static moqtrun_test_call g_calls[MOQTRUN_TEST_MAX_CALLS];

/* The hub the running scenario last fed (mt_feed; 0 after a reset), so
 * a reply recorded for a session is read in that session's own draft
 * (mt_peek_type): sessions of one scenario may run different drafts. */
static wired_moqt_hub* g_mt_hub;
static usz             g_n_calls;
/* Calls recorded past MOQTRUN_TEST_MAX_CALLS: counted instead of written
 * out of bounds. moqtrun_test_reset() asserts this is 0 at the start of
 * every test, so a capacity that's silently too small fails loudly instead
 * of truncating a recording unnoticed. */
static usz g_overflow;
static i64 g_next_stream_id;
/* When >0, the next N stream_send calls are recorded (so a test can still
 * see they happened) but return 0 (rejected) -- simulates the "previous
 * round not yet ACKed" refusal (srvrun.h's wired_server_wt_stream_send
 * doc) without a real QUIC stack. */
static int g_stream_send_reject_n;
/* When set, every stream_send addressed to THIS session is rejected (while
 * other sessions' sends succeed) -- lets a test starve one subscriber
 * without touching its peers. */
static wired_wt_session* g_stream_send_reject_sess;
/* stream_reset's stubbed return: 1 (queued) by default; 0 simulates the
 * SDK's reset latch being full this step (wired_server_wt_stream_reset). */
static int g_stream_reset_ret;
/* stream_fin's stubbed return: 1 by default; 0 simulates the SDK
 * refusing the FIN this step. */
static int g_stream_fin_ret;
/* When >0, the next N send_uni calls are recorded but return -1 (refused)
 * -- simulates send-slot/stream-limit exhaustion on the receiver's
 * connection (wired_server_wt_open_uni's failure return). */
static int g_send_uni_fail_n;
/* When set, every send_uni addressed to THIS session returns -1 (while
 * other sessions' sends succeed) -- the send_uni twin of
 * g_stream_send_reject_sess, for pinning per-subscriber independence at
 * chat's fan-out scale (test_moqtrun_chat_one_of_three_subscribers_
 * refused). */
static wired_wt_session* g_send_uni_reject_sess;
/* send_uni2's twins of the two send_uni knobs above: fail the next N calls
 * outright, or refuse every call addressed to one session. */
static int               g_send_uni2_fail_n;
static wired_wt_session* g_send_uni2_reject_sess;
/* When set, every send_datagram addressed to THIS session returns 0
 * (refused) while other sessions' sends succeed -- the datagram twin of
 * g_send_uni_reject_sess. */
static wired_wt_session* g_send_dg_reject_sess;
/* When >0, the next N open_uni_stream calls are recorded but return -1
 * (refused) -- no uni-stream credit on the subscriber's connection. */
static int g_open_uni_fail_n;
/* When >0, the next N open_bidi_stream calls are recorded but return -1
 * (refused) -- the bidi twin of g_open_uni_fail_n. */
static int g_open_bidi_fail_n;
/* When >= 0, only that many more stream_send calls are accepted; every
 * later one is refused until it is set back to -1 (unlimited). */
static int g_stream_send_ok_n;

/* A fresh Request ID for a fixture (draft-19 10.1: the client's IDs are
 * even and never repeat): 0 mod 4 and one varint byte.
 * shortcut: it cycles 4..124, so a session sending 31+ of them would
 * repeat one; no test does. */
static u8 moqtrun_test_rid_next = 0;

static u8 moqtrun_test_rid_take(void) {
  moqtrun_test_rid_next = (u8)(moqtrun_test_rid_next % 124 + 4);
  return moqtrun_test_rid_next;
}

/* Golden-request Request IDs: 0 mod 4 within 10000..16380 (two varint
 * bytes), so they repeat neither moqtrun_test_rid_take's nor the mtst
 * fixtures' (2 mod 4) nor the fetch fixtures' stream-numbered ones.
 * shortcut: the cycle repeats after ~1600 requests; no session sends
 * that many. */
static u64 moqtrun_test_rid_big = 10000;

/* msg (n bytes: a golden request, 1-byte Type, 2-byte Length, then a
 * 1-byte Request ID at offset 3) re-spelled with the next big Request ID
 * as two varint bytes, the Length grown by one; the new length (msg has
 * room for one more byte). */
static usz moqtrun_test_rid_stamp(u8* msg, usz n) {
  u16 len = (u16)(((u16)msg[1] << 8 | msg[2]) + 1);
  moqtrun_test_rid_big =
      moqtrun_test_rid_big >= 16380 ? 10004 : moqtrun_test_rid_big + 4;
  for (usz i = n; i > 4; i--) {
    msg[i] = msg[i - 1];
  }
  moqvi_encode(msg + 3, moqtrun_test_rid_big);
  msg[1] = (u8)(len >> 8);
  msg[2] = (u8)len;
  return n + 1;
}

/* golden (a SUBSCRIBE or PUBLISH vector, n bytes) under a fresh Request
 * ID (moqtrun_test_rid_stamp), staged in a buffer the next call reuses:
 * a test resending one golden request would otherwise repeat its ID. */
static wired_span moqtrun_test_stamped(const u8* golden, usz n) {
  static u8 buf[64];
  bytes_memcpy(buf, golden, n);
  return wired_span_of(buf, moqtrun_test_rid_stamp(buf, n));
}

static void moqtrun_test_reset(void) {
  g_mt_hub = 0;
  CHECK(g_overflow == 0); /* prior test silently overflowed the recorder */
  g_n_calls                 = 0;
  g_overflow                = 0;
  g_next_stream_id          = 100;
  g_stream_send_reject_n    = 0;
  g_stream_send_reject_sess = 0;
  g_stream_reset_ret        = 1;
  g_stream_fin_ret          = 1;
  g_send_uni_fail_n         = 0;
  g_send_uni_reject_sess    = 0;
  g_send_uni2_fail_n        = 0;
  g_send_uni2_reject_sess   = 0;
  g_send_dg_reject_sess     = 0;
  g_open_uni_fail_n         = 0;
  g_open_bidi_fail_n        = 0;
  g_stream_send_ok_n        = -1;
}

/* The MOQT draft (MOQVER_* id) every harness-joined session runs.
 * moqtrun_test_allver() re-runs a scenario list once per draft, so
 * version-invariant hub behavior is pinned under all of them; outside
 * that driver it stays draft-19, the empty-token default. */
static int g_moqtrun_test_ver = MOQVER_D19;

/* The session close code a scenario expects where draft-23 12.2 names
 * d23 and draft-18..22 close PROTOCOL_VIOLATION. */
static u32 mt_cc(u32 d23) {
  return (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_CLOSE_CODES23)
             ? d23
             : WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION;
}

/* draft-23 9 re-spelling for the scenarios. Their goldens and builders
 * write the draft-18..22 envelope (16-bit Length); mt_feed hands a
 * delivery that is a whole run of such messages to a vi64-Length session
 * (MOQVER_CAP_CTL_LEN_VI) re-spelled, and mt_peek_type reads the hub's
 * output in the scenario's draft, so every scenario also drives the
 * draft-23 envelope end to end. Anything else (a split message, zero
 * padding, Object data, bytes already in vi64) passes through
 * unchanged. */
static u8 mt_respell_buf[MOQCTL_MAX_MSG_LEN + 64];

/* The draft of session s in the hub being fed, else the scenario's. */
static int mt_ver_of_sess(wired_wt_session* s) {
  const wired_moqtrun_peer* q = g_mt_hub ? moqtrun_find_by_wt(g_mt_hub, s) : 0;
  return q ? q->ver : g_moqtrun_test_ver;
}

/* The draft of the session whose recorded call buf points into (taken
 * when the call was recorded); else the scenario's. */
static int mt_ver_of_buf(const u8* p) {
  for (usz i = 0; i < g_n_calls; i++) {
    const moqtrun_test_call* c = &g_calls[i];
    if (p >= c->payload && p < c->payload + MOQTRUN_TEST_MAX_PAYLOAD) {
      return c->ver;
    }
  }
  return g_moqtrun_test_ver;
}

static int mt_peek_type(
    wired_span buf, usz* off, u64* type_out, wired_span* body) {
  return moqctl_peek_type_v(mt_ver_of_buf(buf.p), buf, off, type_out, body);
}

/* One 16-bit-Length message at in+*off appended to out (at *o) with a
 * vi64 Length; 0 when in does not hold a whole one there or out is
 * full. */
static int mt_respell_one(wired_span in, usz* off, u8* out, usz* o) {
  usz        at = *off;
  u64        type;
  wired_span body;
  if (moqctl_peek_type(in, off, &type, &body) == MOQCTL_INSUFFICIENT ||
      type == 0) {
    return 0; /* not a message run: zero padding parses as Type 0 */
  }
  usz tl = *off - at - 2 - body.n; /* the Type's bytes */
  if (*o + tl + 9 + body.n > sizeof mt_respell_buf) {
    return 0;
  }
  bytes_memcpy(out + *o, in.p + at, tl);
  *o += tl;
  *o += moqvi_encode(out + *o, body.n);
  bytes_memcpy(out + *o, body.p, body.n);
  *o += body.n;
  return 1;
}

/* in re-spelled into mt_respell_buf; its length, 0 unless in is a whole
 * run of 16-bit-Length messages. */
static usz mt_respell(wired_span in) {
  usz off = 0;
  usz o   = 0;
  while (off < in.n) {
    if (!mt_respell_one(in, &off, mt_respell_buf, &o)) {
      return 0;
    }
  }
  return o;
}

/* The SETUP moqtrun_test_session's join sent: it goes out in the legacy
 * binding's negotiated draft-19 envelope, before the scenario's draft is
 * set, so it is read in that spelling whatever the scenario runs. */
static int moqtrun_test_setup_peek(
    wired_span buf, usz* off, u64* type_out, wired_span* body) {
  return moqctl_peek_type_v(MOQVER_D19, buf, off, type_out, body);
}

/* buf (n bytes of whole 16-bit-Length messages) re-spelled in place for
 * the scenario's draft, for a test that feeds it in parts; its length. */
static usz mt_spell(u8* buf, usz n) {
  usz m = 0;
  if (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_CTL_LEN_VI) {
    m = mt_respell(wired_span_of(buf, n));
  }
  if (m) {
    bytes_memcpy(buf, mt_respell_buf, m);
  }
  return m ? m : n;
}

static void wired_moqt_on_stream_data_direct(
    wired_moqt_hub* hub, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  wired_moqt_on_stream_data(hub, s, sid, d, fin);
}

static void mt_feed(
    wired_moqt_hub* hub, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  const wired_moqtrun_peer* p = hub ? moqtrun_find_by_wt(hub, s) : 0;
  usz                       n = 0;
  g_mt_hub                    = hub;
  if (p && (moqver_caps(p->ver) & MOQVER_CAP_CTL_LEN_VI)) {
    n = mt_respell(d);
  }
  if (n) {
    d = wired_span_of(mt_respell_buf, n);
  }
  wired_moqt_on_stream_data_direct(hub, s, sid, d, fin);
}

/* WT subprotocol token negotiating g_moqtrun_test_ver (moqver.h's table
 * order), for the scenarios that drive the uni control-stream pair. */
static const char* moqtrun_test_ver_tok(void) {
  static const char* const tok[MOQVER_COUNT] = {
      "moqt-23", "moqt-22", "moqt-19", "moqt-18"};
  return tok[g_moqtrun_test_ver];
}

/* The first session of an empty hub restarts moqtrun_test_rid_stamp's
 * cycle, so the cycle never wraps (to a lower ID, a repeat for the hub's
 * window) in the middle of a session. */
static void moqtrun_test_rid_hub_fresh(const wired_moqt_hub* hub) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    if (hub->peers[i].in_use) {
      return;
    }
  }
  moqtrun_test_rid_big = 10000;
}

/* A WT session joins with no subprotocol (the single-bidi control binding
 * every scenario here drives), then runs draft g_moqtrun_test_ver: the
 * per-draft decisions read p->ver's cap bits, not the binding. */
static void moqtrun_test_session(wired_moqt_hub* hub, wired_wt_session* s) {
  moqtrun_test_rid_hub_fresh(hub);
  wired_moqt_on_session(hub, s, wired_span_of(0, 0), wired_span_of(0, 0));
  wired_moqtrun_peer* p = moqtrun_find_by_wt(hub, s);
  if (p) {
    p->ver = g_moqtrun_test_ver;
  }
}

/* Runs fn once per supported draft whose caps hold every bit of need and
 * none of deny: a scenario whose expectation is a per-draft difference
 * names that difference's MOQVER_CAP_* bit, never a draft number. A
 * failure is followed by the draft id it hit. */
static void moqtrun_test_vers(u64 need, u64 deny, void (*fn)(void)) {
  for (int v = 0; v < MOQVER_COUNT; v++) {
    u64 caps  = moqver_caps(v);
    int fails = wired_test_fails;
    if ((caps & need) != need || (caps & deny)) {
      continue;
    }
    g_moqtrun_test_ver = v;
    fn();
    if (wired_test_fails != fails) {
      printf("  ^ under MOQVER id %d\n", v);
    }
  }
  g_moqtrun_test_ver = MOQVER_D19;
}

/* fn under every supported draft. */
static void moqtrun_test_allver(void (*fn)(void)) {
  moqtrun_test_vers(0, 0, fn);
}

/* What a repeat SUBSCRIBE for a track the peer already holds gets: draft-18
 * refuses it DUPLICATE_SUBSCRIPTION, later drafts re-answer SUBSCRIBE_OK. */
static u64 moqtrun_test_resub_reply(void) {
  u64 dup = moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_DUP_SUBSCRIPTION;
  return dup ? MOQCTL_T_REQUEST_ERROR : MOQCTL_T_SUBSCRIBE_OK;
}

/* FNV-1a 64 (not an RFC algorithm, a well-known public-domain hash;
 * http://www.isthe.com/chongo/tech/comp/fnv/). Used only to detect
 * recorded-payload corruption/truncation in this test stub. */
static u64 moqtrun_test_fnv1a64(u64 h, const u8* p, usz n) {
  for (usz i = 0; i < n; i++) {
    h ^= p[i];
    h *= 1099511628211ULL; /* FNV prime */
  }
  return h;
}
#define MOQTRUN_TEST_FNV1A64_SEED 14695981039346656037ULL

static void moqtrun_test_record(
    int kind, wired_wt_session* s, u64 stream_id, int fin, wired_span p) {
  if (g_n_calls >= MOQTRUN_TEST_MAX_CALLS) {
    g_overflow++;
    return;
  }
  moqtrun_test_call* c = &g_calls[g_n_calls++];
  c->kind              = kind;
  c->s                 = s;
  c->stream_id         = stream_id;
  c->fin               = fin;
  c->refused           = 0;
  c->ver               = mt_ver_of_sess(s);
  c->payload_len =
      p.n < MOQTRUN_TEST_MAX_PAYLOAD ? p.n : MOQTRUN_TEST_MAX_PAYLOAD;
  for (usz i = 0; i < c->payload_len; i++) {
    c->payload[i] = p.p[i];
  }
  c->payload_hash = moqtrun_test_fnv1a64(MOQTRUN_TEST_FNV1A64_SEED, p.p, p.n);
  c->wire_len     = p.n;
}

static i64 moqtrun_test_open_bidi_stream(
    wired_wt_session* s, wired_span payload) {
  i64 sid = g_next_stream_id++;
  moqtrun_test_record(1, s, (u64)sid, 0, payload);
  if (g_open_bidi_fail_n > 0) {
    g_open_bidi_fail_n--;
    return -1;
  }
  return sid;
}

static int moqtrun_test_stream_send_ret(wired_wt_session* s) {
  if (g_stream_send_reject_n > 0) {
    g_stream_send_reject_n--;
    return 0;
  }
  if (g_stream_send_reject_sess && s == g_stream_send_reject_sess) {
    return 0;
  }
  if (g_stream_send_ok_n == 0) {
    return 0;
  }
  if (g_stream_send_ok_n > 0) {
    g_stream_send_ok_n--;
  }
  return 1;
}

static int moqtrun_test_stream_send(
    wired_wt_session* s, u64 stream_id, wired_span payload, int fin) {
  usz before = g_n_calls;
  moqtrun_test_record(3, s, stream_id, fin, payload);
  int r = moqtrun_test_stream_send_ret(s);
  if (!r && g_n_calls > before) {
    g_calls[before].refused = 1;
  }
  return r;
}

/* wired_server_wt_open_uni-shaped: one-shot open+send+FIN, the primitive
 * chat's relay uses (moqtrun_relay_open_new's fin=1 branch). */
static i64 moqtrun_test_send_uni(wired_wt_session* s, wired_span payload) {
  i64 sid = g_next_stream_id++;
  moqtrun_test_record(4, s, (u64)sid, 1, payload);
  if (g_send_uni_fail_n > 0) {
    g_send_uni_fail_n--;
    return -1;
  }
  if (g_send_uni_reject_sess && s == g_send_uni_reject_sess) {
    return -1;
  }
  return sid;
}

/* io.send_uni2-shaped: one-shot open+send+FIN of head||body, the primitive
 * the hub's live track uses. Records head||body as one call (truncated to
 * the recorder's buffer; payload_len keeps the TRUE total so a test can
 * still check the real length -- never read payload past
 * MOQTRUN_TEST_MAX_PAYLOAD). */
static i64 moqtrun_test_send_uni2(
    wired_wt_session* s, wired_span head, wired_span body) {
  i64 sid    = g_next_stream_id++;
  usz before = g_n_calls;
  moqtrun_test_record(8, s, (u64)sid, 1, head);
  if (g_n_calls == before) {
    return sid; /* overflow: head wasn't recorded */
  }
  moqtrun_test_call* c    = &g_calls[g_n_calls - 1];
  usz                room = MOQTRUN_TEST_MAX_PAYLOAD - c->payload_len;
  usz                take = body.n < room ? body.n : room;
  for (usz i = 0; i < take; i++) {
    c->payload[c->payload_len + i] = body.p[i];
  }
  c->payload_len = head.n + body.n; /* true length, buffer may be shorter */
  c->payload_hash =
      moqtrun_test_fnv1a64(c->payload_hash, body.p, body.n); /* head+body */
  if (g_send_uni2_fail_n > 0) {
    g_send_uni2_fail_n--;
    return -1;
  }
  if (g_send_uni2_reject_sess && s == g_send_uni2_reject_sess) {
    return -1;
  }
  return sid;
}

/* wired_server_wt_open_uni_stream-shaped: opens without FIN, the primitive
 * audio's relay uses to start a subscriber's long-lived stream
 * (moqtrun_relay_open_new's fin=0 branch). */
static i64 moqtrun_test_open_uni_stream(
    wired_wt_session* s, wired_span payload) {
  i64 sid = g_next_stream_id++;
  moqtrun_test_record(5, s, (u64)sid, 0, payload);
  if (g_open_uni_fail_n > 0) {
    g_open_uni_fail_n--;
    return -1;
  }
  return sid;
}

/* wired_server_wt_stream_fin-shaped: ends stream_id with no further bytes
 * -- the primitive moqtrun_relay_append_existing uses for a bare FIN
 * (moqtrun_is_bare_fin). */
static int moqtrun_test_stream_fin(wired_wt_session* s, u64 stream_id) {
  moqtrun_test_record(6, s, stream_id, 1, wired_span_of(0, 0));
  return g_stream_fin_ret;
}

/* wired_server_wt_stream_reset-shaped: abandons stream_id (the primitive
 * the busy-streak shed uses, moqtrun_relay_shed_one). Returns
 * g_stream_reset_ret so a test can simulate the SDK refusing (latch full). */
static int moqtrun_test_stream_reset(
    wired_wt_session* s, u64 stream_id, u32 error_code) {
  /* the error code rides the recorder's fin field */
  moqtrun_test_record(7, s, stream_id, (int)error_code, wired_span_of(0, 0));
  return g_stream_reset_ret;
}

/* wired_server_wt_send_datagram_to-shaped: queues one datagram (the
 * primitive wired_moqt_on_datagram's fan-out uses). Returns 0 (refused)
 * for the session named by g_send_dg_reject_sess, 1 otherwise. */
static int moqtrun_test_send_datagram(wired_wt_session* s, wired_span payload) {
  moqtrun_test_record(9, s, 0, 0, payload);
  if (g_send_dg_reject_sess && s == g_send_dg_reject_sess) {
    return 0;
  }
  return 1;
}

/* wired_server_wt_stream_hold-shaped: records the publisher-credit
 * hold/release calls the reliable relay makes (the hold value rides the
 * recorder's fin field). */
static int moqtrun_test_stream_hold(
    wired_wt_session* s, u64 stream_id, int hold) {
  moqtrun_test_record(10, s, stream_id, hold, wired_span_of(0, 0));
  return 1;
}

/* wired_server_wt_close_session-shaped: records the close (the error code
 * rides the recorder's stream_id field, the reason its payload). */
static int moqtrun_test_close_session(
    wired_wt_session* s, u32 error_code, wired_span reason) {
  moqtrun_test_record(11, s, error_code, 0, reason);
  return 1;
}

/* wired_server_wt_stream_reply_open-shaped: the first reply round on a
 * peer-opened request stream. */
static int moqtrun_test_stream_reply_open(
    wired_wt_session* s, u64 stream_id, wired_span payload) {
  moqtrun_test_record(12, s, stream_id, 0, payload);
  return 1;
}

/* wired_server_wt_stream_stop-shaped: records the STOP_SENDING ask (the
 * error code rides the recorder's fin field, like stream_reset). */
static int moqtrun_test_stream_stop(
    wired_wt_session* s, u64 stream_id, u32 error_code) {
  moqtrun_test_record(13, s, stream_id, (int)error_code, wired_span_of(0, 0));
  return 1;
}

/* The one hub the single-hub tests share (each re-inits it): a hub is
 * ~10 MB, past the 8 MB default stack, and one static copy per test
 * would overflow the unity binary's 2 GB .bss. */
static wired_moqt_hub mt_hub_shared;

static wired_moqt_io moqtrun_test_io(void) {
  wired_moqt_io io;
  io.open_bidi_stream  = moqtrun_test_open_bidi_stream;
  io.stream_send       = moqtrun_test_stream_send;
  io.send_uni          = moqtrun_test_send_uni;
  io.open_uni_stream   = moqtrun_test_open_uni_stream;
  io.stream_fin        = moqtrun_test_stream_fin;
  io.stream_reset      = moqtrun_test_stream_reset;
  io.send_uni2         = moqtrun_test_send_uni2;
  io.send_datagram     = moqtrun_test_send_datagram;
  io.stream_hold       = moqtrun_test_stream_hold;
  io.send_budget       = 0; /* default: unconstrained, like a table without */
  io.close_session     = moqtrun_test_close_session;
  io.stream_reply_open = moqtrun_test_stream_reply_open;
  io.stream_priority   = 0; /* default: off, like a table without */
  io.stream_stop       = moqtrun_test_stream_stop;
  io.est_kbps          = 0; /* default: unknown, like a table without */
  io.stream_sched      = 0; /* default: off, like a table without */
  io.stream_inflight   = 0; /* default: off, like a table without */
  io.stream_unsent     = 0; /* default: no signal, like a table without */
  io.min_rtt_ms        = 0; /* default: unknown, like a table without */
  io.bytes_sent        = 0; /* default: no signal, like a table without */
  return io;
}

static usz moqtrun_test_count_kind(int kind) {
  usz n = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == kind) {
      n++;
    }
  }
  return n;
}

static const moqtrun_test_call* moqtrun_test_last_kind(int kind) {
  for (usz i = g_n_calls; i > 0; i--) {
    if (g_calls[i - 1].kind == kind) {
      return &g_calls[i - 1];
    }
  }
  return 0;
}

/* 1 iff the stream_send payloads accepted since the last reset are, in
 * order, exactly want[0..n): a relayed stream's bytes went out as they
 * arrived (draft-18 5.1), none twice, none skipped. */
static int moqtrun_test_sends_are(const u8* want, usz n) {
  usz off = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    const moqtrun_test_call* c = &g_calls[i];
    if (c->kind != 3 || c->refused) {
      continue;
    }
    if (c->wire_len > n - off ||
        c->payload_hash !=
            moqtrun_test_fnv1a64(
                MOQTRUN_TEST_FNV1A64_SEED, want + off, c->wire_len)) {
      return 0;
    }
    off += c->wire_len;
  }
  return off == n;
}

/* Fixture sessions: opaque wired_wt_session*, never dereferenced by this
 * layer (only compared/stored) -- distinct integer values stand in fine. */
static wired_wt_session* const SESS_A = (wired_wt_session*)(usz)1;
static wired_wt_session* const SESS_B = (wired_wt_session*)(usz)2;
static wired_wt_session* const SESS_C = (wired_wt_session*)(usz)3;
static wired_wt_session* const SESS_D = (wired_wt_session*)(usz)4;

/* ===================== 1. session establishment ===================== */

/* Establishment leg: a fresh WT session gets one control stream
 * opened without FIN, carrying a SETUP envelope (Type 0x2F00). */
static void test_moqtrun_on_session_sends_setup(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  moqtrun_test_session(hub, SESS_A);

  CHECK(moqtrun_test_count_kind(1) == 1);
  const moqtrun_test_call* c = moqtrun_test_last_kind(1);
  CHECK(c->s == SESS_A);
  usz        off = 0;
  u64        type;
  wired_span body;
  CHECK(
      moqtrun_test_setup_peek(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_SETUP);
}

/* The hub's SETUP advertises its filter-range and request-update limits
 * (draft-19 10.4: the defaults 0 would forbid Range Filters and leave
 * REQUEST_UPDATE unbounded). */
static void test_moqtrun_setup_advertises_limits(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  moqtrun_test_session(hub, SESS_A);

  const moqtrun_test_call* c   = moqtrun_test_last_kind(1);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  moqctl_setup             s;
  CHECK(
      moqtrun_test_setup_peek(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  {
    usz boff = 0;
    CHECK(moqctl_setup_take(body, &boff, &s) == MOQCTL_OK);
  }
  CHECK(s.max_filter_ranges == WIRED_MOQTRUN_MAX_FILTER_RANGES);
  CHECK(s.max_request_updates == WIRED_MOQTRUN_MAX_REQ_UPDATES);
}

/* The hub's SETUP: Setup Options of its last control-stream open. */
static moqctl_setup moqtrun_test_hub_setup(wired_moqt_hub* hub) {
  const moqtrun_test_call* c;
  usz                      off = 0, boff = 0;
  u64                      type;
  wired_span               body;
  moqctl_setup             s = {0};
  moqtrun_test_session(hub, SESS_A);
  c = moqtrun_test_last_kind(1);
  CHECK(
      moqtrun_test_setup_peek(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(moqctl_setup_take(body, &boff, &s) == MOQCTL_OK);
  return s;
}

/* draft-19 10.3.1.5 (draft-18 10.3.1.5, draft-22 9.1.5): "An endpoint
 * SHOULD send a MOQT_IMPLEMENTATION option unless specifically configured
 * not to do so", limited to "the implementation name and version" (13.8);
 * no_implementation is that configuration. */
static void test_moqtrun_setup_sends_implementation(void) {
  static const u8 want[] = "wired/0";
  wired_moqt_hub* hub    = &mt_hub_shared;
  moqctl_setup    s;
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  s = moqtrun_test_hub_setup(hub);
  CHECK(s.has_implementation == 1);
  CHECK(s.implementation.n == sizeof(want) - 1);
  for (usz i = 0; i < s.implementation.n; i++) {
    CHECK(s.implementation.p[i] == want[i]);
  }
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  hub->no_implementation = 1;
  s                      = moqtrun_test_hub_setup(hub);
  CHECK(s.has_implementation == 0);
}

/* A second control stream for an already-tracked WT session is a no-op
 * here, not a second SETUP. srvrun's wt_on_session doc says "fires once",
 * but nothing upstream stops a duplicate/retried Extended CONNECT from
 * reaching this callback a second time for the same session -- draft 3.3
 * permits only one control stream per peer, so sending SETUP twice on one
 * WT session would itself be the violation this hub exists to prevent. */
static void test_moqtrun_on_session_twice_is_idempotent(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  moqtrun_test_session(hub, SESS_A);
  moqtrun_test_session(hub, SESS_A);

  CHECK(moqtrun_test_count_kind(1) == 1);
}

static wired_span moqtrun_test_proto(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* The WT subprotocol token decides the peer's stored MOQT draft: a listed
 * token maps to its draft, an empty or unknown token falls back to
 * draft-19 (moqver.h's documented conservative default). */
static void test_moqtrun_on_session_stores_negotiated_ver(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0), moqtrun_test_proto("moqt-18"));
  CHECK(hub->peers[0].ver == MOQVER_D18);

  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0), moqtrun_test_proto("moqt-22"));
  CHECK(hub->peers[0].ver == MOQVER_D22);

  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(hub, SESS_A, wired_span_of(0, 0), wired_span_of(0, 0));
  CHECK(hub->peers[0].ver == MOQVER_D19);

  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0), moqtrun_test_proto("bogus"));
  CHECK(hub->peers[0].ver == MOQVER_D19);
}

/* ============ 1b. control-stream pair (draft-19 3.3 / 10.4) ============ */

/* draft-19 3.3 leniency: a SETUP written back on the hub's legacy bidi
 * control stream is the client's SETUP -- no REQUEST_ERROR goes back, no
 * close, and the session establishes. */
static void test_moqtrun_setup_on_hub_bidi_accepted(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  u8  msg[8];
  usz n = mtctl_setup_msg(msg, 0, 0);

  mt_feed(hub, SESS_A, ctrl, wired_span_of(msg, n), 0);

  CHECK(moqtrun_test_count_kind(3) == 0);  /* no reply sent back */
  CHECK(moqtrun_test_count_kind(11) == 0); /* no close */
  CHECK(moqsess_established(&hub->peers[0].sess));
}

/* draft-19 3.3: a client uni stream of type 0x2F00 is the client's
 * control stream, not discarded -- SETUP decoded, MOQT_IMPLEMENTATION
 * copied onto the peer, session Established. */
static void test_moqtrun_client_uni_ctl_accepted(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  /* Setup Options: MOQT_IMPLEMENTATION (7, raw) = "w" */
  static const u8 impl_opt[] = {0x07, 0x01, 'w'};
  u8              msg[16];
  usz             n = mtctl_uni_ctl(msg, impl_opt, sizeof impl_opt);

  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);

  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(moqsess_established(&hub->peers[0].sess));
  CHECK(hub->peers[0].peer_has_impl == 1);
  CHECK(hub->peers[0].peer_impl_len == 1);
  CHECK(hub->peers[0].peer_impl[0] == 'w');
}

/* The same client uni control stream is accepted on an empty-token
 * (legacy bidi) session too -- the receive side is mode-lenient. */
static void test_moqtrun_client_uni_ctl_accepted_empty_token(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  u8  msg[16];
  usz n = mtctl_uni_ctl(msg, 0, 0);

  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);

  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(moqsess_established(&hub->peers[0].sess));
}

/* draft-19 3.3 leniency: a client-opened bidi whose first message is
 * SETUP is the client control stream -- no request slot, no REQUEST_ERROR
 * or reset back, no SETUP echoed, and the session establishes. */
static void test_moqtrun_client_bidi_setup_accepted(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  u8  msg[8];
  usz n = mtctl_setup_msg(msg, 0, 0);

  mt_feed(hub, SESS_A, 0, mtctl_span(msg, n), 0);

  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(moqtrun_test_count_kind(12) == 0); /* no reply opened on it */
  CHECK(moqtrun_test_count_kind(7) == 0);  /* no reset */
  CHECK(moqtrun_test_count_kind(1) == 0);  /* no bidi: token session */
  CHECK(moqtrun_test_count_kind(5) == 1);  /* hub's SETUP went out once */
  CHECK(moqsess_established(&hub->peers[0].sess));
}

/* draft-19 3.3: after one client control stream is accepted, another one
 * -- a 2nd uni 0x2F00, a 2nd SETUP on the accepted stream, or a
 * SETUP-first bidi -- closes with PROTOCOL_VIOLATION. The first never
 * does. */
static void test_moqtrun_second_ctl_stream_violates(void) {
  u8  uni[16];
  usz un = mtctl_uni_ctl(uni, 0, 0);
  u8  setup[8];
  usz sn = mtctl_setup_msg(setup, 0, 0);
  for (int kind = 0; kind < 3; kind++) {
    moqtrun_test_reset();
    wired_moqt_hub* hub = &mt_hub_shared;
    wired_moqt_init(hub, moqtrun_test_io());
    wired_moqt_on_session(
        hub, SESS_A, wired_span_of(0, 0),
        moqtrun_test_proto(moqtrun_test_ver_tok()));
    mt_feed(hub, SESS_A, 2, mtctl_span(uni, un), 0);
    CHECK(moqtrun_test_count_kind(11) == 0); /* the first is accepted */
    if (kind == 0) {                         /* a 2nd uni 0x2F00 */
      mt_feed(hub, SESS_A, 6, mtctl_span(uni, un), 0);
    }
    if (kind == 1) { /* a 2nd SETUP on the accepted stream */
      mt_feed(hub, SESS_A, 2, mtctl_span(setup, sn), 0);
    }
    if (kind == 2) { /* a SETUP-first bidi after the uni */
      mt_feed(hub, SESS_A, 0, mtctl_span(setup, sn), 0);
    }
    CHECK(moqtrun_test_count_kind(11) == 1);
    const moqtrun_test_call* c = moqtrun_test_last_kind(11);
    CHECK(c && c->stream_id == mt_cc(WIRED_MOQTRUN_CLOSE_UNEXPECTED_MESSAGE));
  }
}

/* Drives SESS_A (token tok) to the point of one client uni control
 * stream carrying SETUP with the given Setup Options; returns the hub. */
static void mtctl_session_with_setup(
    wired_moqt_hub* hub, const char* tok, const u8* opts, usz opts_len) {
  u8  msg[48];
  usz n = mtctl_uni_ctl(msg, opts, opts_len);
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0), moqtrun_test_proto(tok));
  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);
}

/* draft-19 10.4: PATH (0x1) MUST NOT be used over WebTransport -- the
 * session closes INVALID_PATH (0x8), nothing stored, not Established. */
static void test_moqtrun_setup_path_closes_invalid_path(void) {
  wired_moqt_hub* hub        = &mt_hub_shared;
  static const u8 path_opt[] = {0x01, 0x02, '/', 'x'};
  mtctl_session_with_setup(
      hub, moqtrun_test_ver_tok(), path_opt, sizeof path_opt);
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  CHECK(moqtrun_test_count_kind(11) == 1);
  CHECK(c && c->stream_id == WIRED_MOQTRUN_CLOSE_INVALID_PATH);
  CHECK(!moqsess_established(&hub->peers[0].sess));
  CHECK(hub->peers[0].setup_recv == 0);
}

/* draft-19 10.4: AUTHORITY (0x5) likewise -- INVALID_AUTHORITY (0x19). */
static void test_moqtrun_setup_authority_closes_invalid_authority(void) {
  wired_moqt_hub* hub        = &mt_hub_shared;
  static const u8 auth_opt[] = {0x05, 0x01, 'h'};
  mtctl_session_with_setup(
      hub, moqtrun_test_ver_tok(), auth_opt, sizeof auth_opt);
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  CHECK(moqtrun_test_count_kind(11) == 1);
  CHECK(c && c->stream_id == WIRED_MOQTRUN_CLOSE_INVALID_AUTHORITY);
  CHECK(!moqsess_established(&hub->peers[0].sess));
}

/* draft-19 10.4: unknown Setup Options are ignored, and a duplicate of
 * the same unknown option is accepted (KVP Type Delta 0). */
static void test_moqtrun_setup_unknown_options_ignored(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  /* unknown raw option 0x21 "z", its duplicate (delta 0), then
   * MOQT_IMPLEMENTATION "w" (0x21 -> 0x21 -> 0x7 would go backwards, so
   * impl first: 0x7, then delta 0x1A to 0x21, then delta 0 dup). */
  static const u8 opts[] = {0x07, 0x01, 'w', 0x1A, 0x01, 'z', 0x00, 0x01, 'z'};
  mtctl_session_with_setup(hub, moqtrun_test_ver_tok(), opts, sizeof opts);
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(moqsess_established(&hub->peers[0].sess));
  CHECK(hub->peers[0].peer_has_impl == 1);
  CHECK(hub->peers[0].peer_impl[0] == 'w');
}

/* A SETUP body that does not decode (a KVP cut short by the message
 * Length) closes with PROTOCOL_VIOLATION. */
static void test_moqtrun_setup_malformed_closes(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  static const u8 cut[] = {0x07, 0x05, 'w'}; /* raw len 5, 1 byte present */
  mtctl_session_with_setup(hub, moqtrun_test_ver_tok(), cut, sizeof cut);
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  CHECK(moqtrun_test_count_kind(11) == 1);
  CHECK(c && c->stream_id == mt_cc(WIRED_MOQTRUN_CLOSE_MALFORMED_MESSAGE));
}

/* draft-19 3.3: a negotiated moqt-NN token makes the hub open its OWN
 * UNI control stream -- first bytes Stream Type 0x2F00, then its SETUP
 * -- and no bidi at all. */
static void test_moqtrun_token_session_opens_uni_ctl(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));

  CHECK(moqtrun_test_count_kind(1) == 0); /* no bidi */
  CHECK(moqtrun_test_count_kind(5) == 1); /* one keep-open uni */
  const moqtrun_test_call* c = moqtrun_test_last_kind(5);
  CHECK(c && c->payload_len >= 2);
  if (!c || c->payload_len < 2) {
    return;
  }
  CHECK(c->payload[0] == 0xAF); /* Stream Type 0x2F00 (1.4.1 varint) */
  CHECK(c->payload[1] == 0x00);
  /* The same two bytes are also the SETUP message's own Type field --
   * one varint serves both (compare FETCH_HEADER 11.4.4). */
  usz        off = 0;
  u64        type;
  wired_span body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_SETUP);
  CHECK(hub->peers[0].control_stream_id == c->stream_id);
}

/* Empty token: the pre-d17 single bidi stays (the browser cannot
 * negotiate a WT subprotocol) and no uni 0x2F00 ever opens, even as
 * ticks pass. */
static void test_moqtrun_empty_token_keeps_bidi_ctl(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  moqtrun_test_session(hub, SESS_A);
  wired_moqt_tick(hub, 1000);
  wired_moqt_tick(hub, 2000);

  CHECK(moqtrun_test_count_kind(1) == 1);
  CHECK(moqtrun_test_count_kind(5) == 0);
}

/* A refused uni control-stream open (the peer advertised no uni-stream
 * credit yet, draft-ietf-webtrans-http3-16 5.1/5.5) is retried on a
 * later tick: exactly one SETUP ends up out, and no third open follows
 * once one succeeded. */
static void test_moqtrun_refused_uni_ctl_open_retries(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  g_open_uni_fail_n = 1;

  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  CHECK(moqtrun_test_count_kind(5) == 1); /* attempted, refused */

  wired_moqt_tick(hub, 1);
  CHECK(moqtrun_test_count_kind(5) == 2); /* retried, accepted */
  if (moqtrun_test_count_kind(5)) {
    CHECK(
        hub->peers[0].control_stream_id ==
        moqtrun_test_last_kind(5)->stream_id);
  }

  wired_moqt_tick(hub, 2);
  CHECK(moqtrun_test_count_kind(5) == 2); /* opened: no more attempts */
}

/* The bidi twin (legacy session): a refused open is retried, and until
 * it succeeds the failed open is NOT recorded as stream id 0 -- bytes
 * arriving on the client's bidi stream 0 go to the request-stream path
 * (answered via stream_reply_open), never read as hub control bytes. */
static void test_moqtrun_refused_bidi_ctl_open_retries(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  g_open_bidi_fail_n = 1;

  moqtrun_test_session(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(1) == 1); /* attempted, refused */

  wired_moqt_tick(hub, 1);
  CHECK(moqtrun_test_count_kind(1) == 2); /* retried, accepted */

  mt_feed(
      hub, SESS_A, 0,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  CHECK(moqtrun_test_count_kind(12) == 1); /* request stream, not ctl */
}

/* draft-19 3.6/10.4: GOAWAY rides only the hub's own control stream and
 * never precedes SETUP. Queued while the control-stream open is still
 * refused, it goes out on a later tick, on the hub's uni stream, after
 * the open that carried SETUP. */
static void test_moqtrun_goaway_waits_for_ctl_open(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  g_open_uni_fail_n = 1;
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));

  wired_moqt_goaway(hub, wired_span_of(0, 0), 0);
  CHECK(moqtrun_test_count_kind(3) == 0); /* nothing before SETUP */

  wired_moqt_tick(hub, 1); /* open retried: SETUP out */
  wired_moqt_tick(hub, 2); /* queued GOAWAY flushed */
  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* c = moqtrun_test_last_kind(3);
  CHECK(c && c->stream_id == hub->peers[0].control_stream_id);
  if (!c) {
    return;
  }
  usz        off = 0;
  u64        type;
  wired_span body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_GOAWAY);
}

/* The last close recorded for s names code. */
static void mtctl_check_closed(wired_wt_session* s, u32 code) {
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  CHECK(moqtrun_test_count_kind(11) == 1);
  CHECK(c && c->s == s && c->stream_id == code);
}

/* draft-19 3.3: control streams stay open for the session's life -- a
 * FIN on the hub's legacy bidi or on the accepted client control
 * stream closes the session with PROTOCOL_VIOLATION. */
static void test_moqtrun_ctl_fin_violates(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(hub, SESS_A, ctrl, wired_span_of(0, 0), 1);
  mtctl_check_closed(SESS_A, mt_cc(WIRED_MOQTRUN_CLOSE_CLOSED_CONTROL_STREAM));

  u8  msg[16];
  usz n = mtctl_uni_ctl(msg, 0, 0);
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 1);
  mtctl_check_closed(SESS_A, mt_cc(WIRED_MOQTRUN_CLOSE_CLOSED_CONTROL_STREAM));
}

/* A RESET_STREAM / STOP_SENDING on either control stream likewise. */
static void test_moqtrun_ctl_reset_violates(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  wired_moqt_on_stream_reset(hub, SESS_A, ctrl, 0, 0);
  mtctl_check_closed(SESS_A, mt_cc(WIRED_MOQTRUN_CLOSE_CLOSED_CONTROL_STREAM));

  u8  msg[16];
  usz n = mtctl_uni_ctl(msg, 0, 0);
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);
  CHECK(moqtrun_test_count_kind(11) == 0);
  wired_moqt_on_stream_reset(hub, SESS_A, 2, 0, 0);
  mtctl_check_closed(SESS_A, mt_cc(WIRED_MOQTRUN_CLOSE_CLOSED_CONTROL_STREAM));
}

/* draft-19 3.3: on a token session, request streams arriving before
 * SETUP completed both directions are buffered, not processed (no
 * reply, no reset) -- and processed once the client SETUP lands. */
static void test_moqtrun_token_requests_held_until_established(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));

  mt_feed(
      hub, SESS_A, 0,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  CHECK(moqtrun_test_count_kind(12) == 0); /* no reply yet */
  CHECK(moqtrun_test_count_kind(7) == 0);  /* and no reset */
  CHECK(moqtrun_test_count_kind(11) == 0);

  u8  msg[16];
  usz n = mtctl_uni_ctl(msg, 0, 0);
  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);
  CHECK(moqtrun_test_count_kind(12) == 1); /* processed after SETUP */
}

/* Object streams arriving before establishment are buffered too and
 * processed after: the held PUBLISH then the held SUBGROUP stream both
 * land once the client SETUP does. */
static void test_moqtrun_token_object_stream_held_until_established(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));

  mt_feed(
      hub, SESS_A, 0,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);
  mt_feed(
      hub, SESS_A, 6,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);
  CHECK(hub->peers[0].tracks[0].in_use == 0); /* nothing processed */

  u8  msg[16];
  usz n = mtctl_uni_ctl(msg, 0, 0);
  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);
  CHECK(hub->peers[0].tracks[0].in_use == 1);      /* PUBLISH landed */
  CHECK(hub->peers[0].tracks[0].has_largest == 1); /* Object landed */
}

/* A request stream the hold buffer cannot take is reset EXCESSIVE_LOAD
 * at arrival -- before establishment, never after. */
static void test_moqtrun_token_unbufferable_request_reset(void) {
  static u8 junk[WIRED_MOQTRUN_HOLD_BUF];
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));

  junk[0] = 0x01; /* no Stream Type decodes from it as 0x2F00 */
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6, wired_span_of(junk, sizeof junk - 32), 0);
  mt_feed(
      hub, SESS_A, 0,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  CHECK(moqtrun_test_count_kind(7) == 1);
  const moqtrun_test_call* c = moqtrun_test_last_kind(7);
  CHECK(c && c->stream_id == 0);
  CHECK(c && c->fin == 0x9); /* EXCESSIVE_LOAD rides the fin field */
}

/* A token session with SETUP still incomplete: A's PUBLISH in two
 * deliveries on request stream 0 (the second follows the first into the
 * hold, moqtrun_dispatch_client_bidi, never read as a fresh stream), then
 * two uni Object streams each cut after one byte of the SUBGROUP_HEADER
 * Type: stream 6's first byte waits in p->pre (moqtrun_pre_stash), stream
 * 10's -- pre already taken -- is held, and so are both streams' rest. */
/* The stamped golden PUBLISH as the session's draft spells it (mt_feed's
 * respelling), its Track Name "alice" turned into AF 00 "ice": cut at *at,
 * the rest reads as a SETUP Type (0x2F00) if taken as a fresh stream. */
static wired_span mthold_publish(usz* at) {
  static u8  b[64];
  wired_span pub = moqtrun_test_stamped(
      g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN);
  usz        n = (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_CTL_LEN_VI)
                     ? mt_respell(pub)
                     : 0;
  wired_span s = n ? wired_span_of(mt_respell_buf, n) : pub;
  bytes_memcpy(b, s.p, s.n);
  for (*at = 0; b[*at] != 'a' || b[*at + 1] != 'l'; (*at)++) {
  }
  b[*at]     = 0xAF;
  b[*at + 1] = 0x00;
  return wired_span_of(b, s.n);
}

static void mthold_split_streams(wired_moqt_hub* hub) {
  const u8*  g = g_moqt_data_subgroup_stream_basic;
  usz        n = G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN, at;
  wired_span b = mthold_publish(&at);
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  wired_moqt_on_stream_data_direct(hub, SESS_A, 0, wired_span_of(b.p, at), 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 0, wired_span_of(b.p + at, b.n - at), 0);
  wired_moqt_on_stream_data_direct(hub, SESS_A, 6, wired_span_of(g, 1), 0);
  wired_moqt_on_stream_data_direct(hub, SESS_A, 10, wired_span_of(g, 1), 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 10, wired_span_of(g + 1, n - 1), 1);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6, wired_span_of(g + 1, n - 1), 1);
}

/* Stream 14: the golden SUBGROUP stream with payload AF 00, cut right
 * before it -- a later delivery that, read as a fresh stream, would be a
 * client control stream (Stream Type 0x2F00). */
static void mthold_ctl_lookalike(wired_moqt_hub* hub) {
  u8  b[G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN];
  usz n = sizeof b;
  bytes_memcpy(b, g_moqt_data_subgroup_stream_basic, n);
  b[n - 2] = 0xAF;
  b[n - 1] = 0x00;
  wired_moqt_on_stream_data_direct(hub, SESS_A, 14, wired_span_of(b, n - 2), 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 14, wired_span_of(b + n - 2, 2), 1);
}

/* draft-19 3.3: held deliveries replay in arrival order once the client
 * SETUP lands; stream 10's one-byte first record is re-stashed by the
 * replay and its held rest completes it (moqtrun_dispatch_held), so the
 * Object lands and nothing is misread as a new stream. */
static void test_moqtrun_token_split_streams_replayed(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              msg[16];
  mthold_split_streams(hub);
  mthold_ctl_lookalike(hub);
  CHECK(hub->peers[0].tracks[0].in_use == 0);
  CHECK(hub->peers[0].hold_len != 0 && hub->peers[0].pre_n == 0);
  usz n = mtctl_uni_ctl(msg, 0, 0);
  mt_feed(hub, SESS_A, 2, mtctl_span(msg, n), 0);
  CHECK(hub->peers[0].tracks[0].in_use == 1);
  CHECK(hub->peers[0].tracks[0].has_largest == 1);
  CHECK(moqtrun_test_count_kind(11) == 0 && hub->peers[0].pre_n == 0);
}

/* Mid-Object bytes (the golden Object's payload "hi"): read as a fresh
 * stream head they are no known Stream Type. */
static const u8 mtsink_mid[] = {0x68, 0x69};

/* Pre-SETUP, an Object stream whose first delivery outgrows the hold is
 * asked to stop and its later bytes discarded, not held as a fresh head
 * (which would replay as an unknown Stream Type). */
static void test_moqtrun_hold_full_object_stream_sinks(void) {
  static u8       big[WIRED_MOQTRUN_HOLD_BUF];
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  wired_moqtrun_peer* p = moqtrun_find_by_wt(hub, SESS_A);
  bytes_memcpy(
      big, g_moqt_data_subgroup_stream_basic,
      G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6, wired_span_of(big, sizeof big), 0);
  CHECK(p->hold_len == 0 && moqtrun_sink_has(p, 6));
  CHECK(moqtrun_test_count_kind(13) == 1);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6, wired_span_of(mtsink_mid, 2), 0);
  CHECK(p->hold_len == 0 && moqtrun_test_count_kind(11) == 0);
}

/* Live sink entries naming sid (at most one). */
static usz mtsink_count(const wired_moqtrun_peer* p, u64 sid) {
  usz n = 0;
  for (usz i = 0; i < WIRED_MOQTRUN_SINKS; i++) {
    n += p->sink[i] == (sid | MOQTRUN_SINK_LIVE);
  }
  return n;
}

/* Pre-SETUP, a stream whose head is held and whose later deliveries keep
 * outgrowing the hold is recorded and asked to stop once, not per
 * delivery. */
static void test_moqtrun_hold_overflow_sinks_once(void) {
  static u8       big[WIRED_MOQTRUN_HOLD_BUF];
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  wired_moqt_on_session(
      hub, SESS_A, wired_span_of(0, 0),
      moqtrun_test_proto(moqtrun_test_ver_tok()));
  wired_moqtrun_peer* p = moqtrun_find_by_wt(hub, SESS_A);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      0);
  CHECK(p->hold_len != 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6, wired_span_of(big, sizeof big), 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 6, wired_span_of(big, sizeof big), 0);
  CHECK(mtsink_count(p, 6) == 1 && moqtrun_test_count_kind(13) == 1);
}

/* ===================== 2. PUBLISH / SUBSCRIBE ===================== */

/* PUBLISH is accepted and answered with REQUEST_OK on the control
 * stream (no FIN: the control stream stays open for later messages). */
static void test_moqtrun_publish_replies_request_ok(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  const moqtrun_test_call* opened = moqtrun_test_last_kind(1);
  u64                      ctrl   = opened->stream_id;

  mt_feed(
      hub, SESS_A, ctrl,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);

  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* c = moqtrun_test_last_kind(3);
  CHECK(c->fin == 0);
  usz        off = 0;
  u64        type;
  wired_span body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_OK);
}

/* Drives session A through PUBLISH so its track ("chat"/"room1"/"alice",
 * the shared golden vector) is live -- shared setup for the SUBSCRIBE
 * tests below. */
static u64 moqtrun_test_publish_alice(wired_moqt_hub* hub) {
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl_a = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_A, ctrl_a,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);
  return ctrl_a;
}

/* Both g_moqt_ctl_publish_basic and g_moqt_ctl_subscribe_basic share the
 * same layout up to the Track Name (Type+Len, Request ID, 2 Namespace
 * fields "chat"/"room1"), so one rewrite covers both: replaces the 5-byte
 * "alice" Track Name (length byte at offset 16, bytes at 17) with the
 * given name and backpatches the 16-bit Message Length (offset 1-2) by
 * name_len - 5. Returns the new total length. */
static usz moqtrun_test_rename_track(
    const u8* src, usz src_len, const u8* name, usz name_len, u8* dst) {
  usz tail = src_len - 22; /* bytes after "alice" (offset 22) */
  bytes_memcpy(dst, src, 16);
  dst[16] = (u8)name_len;
  bytes_memcpy(dst + 17, name, name_len);
  bytes_memcpy(dst + 17 + name_len, src + 22, tail);
  u16 new_body_len = (u16)((u16)(src[1] << 8 | src[2]) + name_len - 5);
  dst[1]           = (u8)(new_body_len >> 8);
  dst[2]           = (u8)(new_body_len & 0xFF);
  return moqtrun_test_rid_stamp(dst, 17 + name_len + tail);
}

static usz moqtrun_test_rename_track_to_audio(
    const u8* src, usz src_len, u8* dst) {
  static const u8 suffix[11] = {'a', 'l', 'i', 'c', 'e', '/',
                                'a', 'u', 'd', 'i', 'o'};
  return moqtrun_test_rename_track(src, src_len, suffix, 11, dst);
}

/* Drives session A through a second PUBLISH, of the "alice/audio" track
 * (Track Alias 1, same as g_moqt_ctl_publish_basic's -- the two tracks are
 * distinguished by name/slot, not alias, until each track's own alias is
 * recorded via moqtrun_track_by_alias in production; this test suite gives
 * audio a distinct alias below to exercise that path). */
static void moqtrun_test_publish_alice_audio(wired_moqt_hub* hub, u64 ctrl_a) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_rename_track_to_audio(
      g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN, buf);
  buf[n - 2] = 0x02; /* Track Alias: 2 (distinct from chat's 1) */
  mt_feed(hub, SESS_A, ctrl_a, wired_span_of(buf, n), 0);
}

/* Builds a SUBSCRIBE naming "alice/audio" instead of "alice". */
static usz moqtrun_test_subscribe_audio_msg(u8* buf) {
  return moqtrun_test_rename_track_to_audio(
      g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN, buf);
}

/* g_moqt_data_subgroup_stream_basic with its Track Alias byte (offset 1)
 * replaced -- lets a test address the audio track's Object stream
 * distinctly from chat's (whose golden Track Alias is 1). */
static usz moqtrun_test_subgroup_with_alias(u8 alias, u8* buf) {
  bytes_memcpy(
      buf, g_moqt_data_subgroup_stream_basic,
      G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN);
  buf[1] = alias;
  return G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN;
}

/* SUBSCRIBE naming an already-PUBLISHed track ("alice", matching
 * the golden PUBLISH's name) gets SUBSCRIBE_OK with an assigned alias. */
static void test_moqtrun_subscribe_matching_publish_replies_ok(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  const moqtrun_test_call* c = moqtrun_test_last_kind(3);
  CHECK(c->s == SESS_B);
  usz        off = 0;
  u64        type;
  wired_span body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_SUBSCRIBE_OK);
  moqctl_subscribe_ok ok;
  usz                 body_off = 0;
  CHECK(
      moqctl_subscribe_ok_take(g_moqtrun_test_ver, body, &body_off, &ok) ==
      MOQCTL_OK);
  (void)ok; /* alias value itself is hub-assigned, not pinned */
}

/* SUBSCRIBE naming a track nobody has PUBLISHed yet gets
 * REQUEST_ERROR DOES_NOT_EXIST. */
static void test_moqtrun_subscribe_without_publish_replies_error(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_ERROR);
  moqctl_request_error e;
  usz                  body_off = 0;
  CHECK(moqctl_request_error_take(body, &body_off, &e) == MOQCTL_OK);
  CHECK(e.error_code == MOQCTL_ERR_DOES_NOT_EXIST);
}

/* Session B sends prefix || SUBSCRIBE(alice) in one delivery after A has
 * published alice; returns the hub's one reply round to B. */
static const moqtrun_test_call* mtskip_prefix_then_subscribe(
    const u8* prefix, usz sdrv_prefix_len) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              buf[MOQTRUN_TEST_MAX_PAYLOAD];
  wired_moqt_io   io = moqtrun_test_io();
  io.close_session   = 0; /* a table without close: skip, never close */
  moqtrun_test_reset();
  wired_moqt_init(hub, io);
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  bytes_memcpy(buf, prefix, sdrv_prefix_len);
  bytes_memcpy(
      buf + sdrv_prefix_len, g_moqt_ctl_subscribe_basic,
      G_MOQT_CTL_SUBSCRIBE_BASIC_LEN);
  mt_feed(
      hub, SESS_B, ctrl_b,
      wired_span_of(buf, sdrv_prefix_len + G_MOQT_CTL_SUBSCRIBE_BASIC_LEN), 0);
  return moqtrun_test_last_kind(3);
}

/* Type of the message at *off in reply c, advancing *off past it. */
static u64 mtskip_next_type(const moqtrun_test_call* c, usz* off) {
  u64        type = 0;
  wired_span body;
  mt_peek_type(wired_span_of(c->payload, c->payload_len), off, &type, &body);
  return type;
}

/* An io table without close_session: an unknown Type is skipped by its
 * Length; the SUBSCRIBE behind it is still answered, and nothing is sent
 * for the unknown message itself. */
static void test_moqtrun_unknown_type_skipped_then_subscribe_answered(void) {
  static const u8          unknown[] = {0x99, 0x01, 0x00, 0x02, 0xAA, 0xBB};
  const moqtrun_test_call* c =
      mtskip_prefix_then_subscribe(unknown, sizeof unknown);
  usz off = 0;
  CHECK(c->s == SESS_B);
  CHECK(mtskip_next_type(c, &off) == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(off == c->payload_len);
}

/* SS4 / SS10.6: a known request this hub does not serve on the control
 * stream (TRACK_STATUS: it rides a request stream, 10.14) gets
 * REQUEST_ERROR NOT_SUPPORTED, and the following SUBSCRIBE is still
 * answered in the same reply round. (A REQUEST_UPDATE there closes the
 * session from draft-19 on, tests/app/moqtrun_misc_test.c.) */
static void test_moqtrun_unimplemented_request_not_supported_then_subscribe(
    void) {
  static const u8          tstat[] = {0x0D, 0x00, 0x01, 0x02};
  const moqtrun_test_call* c =
      mtskip_prefix_then_subscribe(tstat, sizeof tstat);
  usz                  off = 0;
  u64                  type;
  wired_span           body;
  moqctl_request_error e;
  usz                  body_off = 0;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_ERROR);
  CHECK(moqctl_request_error_take(body, &body_off, &e) == MOQCTL_OK);
  CHECK(e.error_code == MOQCTL_ERR_NOT_SUPPORTED);
  CHECK(mtskip_next_type(c, &off) == MOQCTL_T_SUBSCRIBE_OK);
}

/* A known non-request message the hub does not implement (NAMESPACE,
 * 0x8) carries no request to refuse: skipped silently. */
static void test_moqtrun_unimplemented_non_request_skipped(void) {
  static const u8          ns[] = {0x08, 0x00, 0x01, 0x00};
  const moqtrun_test_call* c    = mtskip_prefix_then_subscribe(ns, sizeof ns);
  usz                      off  = 0;
  CHECK(mtskip_next_type(c, &off) == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(off == c->payload_len);
}

/* ---- control-stream reassembly across deliveries ---- */

/* Room for one TRACK_STATUS envelope one byte over the largest Length any
 * draft accepts (65536) plus a SUBSCRIBE behind it. */
#define MTASM_BUF (MOQCTL_MAX_MSG_LEN + 128)

static wired_moqt_hub mtasm_hub;
static u64            mtasm_ctrl_b;
static u8             mtasm_buf[MTASM_BUF];

/* A publishes alice; B joins with WT subprotocol tok ("" = draft-19)
 * (control stream mtasm_ctrl_b). A non-empty token is a draft-19 3.3
 * uni-pair session: B's control messages ride B's OWN uni control
 * stream (established here), while an empty token keeps B writing back
 * on the hub's bidi. */
static void mtasm_setup_ver(const char* tok) {
  moqtrun_test_reset();
  wired_moqt_init(&mtasm_hub, moqtrun_test_io());
  moqtrun_test_publish_alice(&mtasm_hub);
  wired_moqt_on_session(
      &mtasm_hub, SESS_B, wired_span_of(0, 0), moqtrun_test_proto(tok));
  if (tok[0]) {
    u8  msg[16];
    usz n = mtctl_uni_ctl(msg, 0, 0);
    mt_feed(&mtasm_hub, SESS_B, 2, mtctl_span(msg, n), 0);
    mtasm_ctrl_b = 2;
    return;
  }
  mtasm_ctrl_b = moqtrun_test_last_kind(1)->stream_id;
}

/* B joins without a token and runs the scenario's draft. */
static void mtasm_setup(void) {
  mtasm_setup_ver("");
  moqtrun_find_by_wt(&mtasm_hub, SESS_B)->ver = g_moqtrun_test_ver;
}

/* 1 when B's draft spells the Length as a vi64 (draft-23 9): mtasm_buf
 * is then built in that spelling. */
static int mtasm_vi(void) {
  const wired_moqtrun_peer* b = moqtrun_find_by_wt(&mtasm_hub, SESS_B);
  return (moqver_caps(b ? b->ver : g_moqtrun_test_ver) &
          MOQVER_CAP_CTL_LEN_VI) != 0;
}

/* Bytes as written: mtasm_buf is already in the scenario's spelling, and
 * a split message must reach the hub split. */
static void mtasm_feed(usz from, usz to) {
  wired_moqt_on_stream_data_direct(
      &mtasm_hub, SESS_B, mtasm_ctrl_b,
      wired_span_of(mtasm_buf + from, to - from), 0);
}

/* A Length at p as the envelope spells it: 16 bits, or with vi a vi64
 * (draft-23 9; 65535 is C0 FF FF: 110 + 21 bits). Returns its size. */
static usz mtasm_len(u8* p, usz len, int vi) {
  if (vi) {
    return moqvi_encode(p, len);
  }
  p[0] = (u8)(len >> 8);
  p[1] = (u8)len;
  return 2;
}

/* TRACK_STATUS (0xD, on the control stream answered NOT_SUPPORTED)
 * with a body_len-byte body, then SUBSCRIBE(alice), into mtasm_buf, with
 * vi64 Lengths when vi (draft-23 9). Returns the total length. */
static usz mtasm_tstat_then_subscribe_v(usz body_len, int vi) {
  usz sl       = G_MOQT_CTL_SUBSCRIBE_BASIC_LEN - 3; /* the golden's body */
  usz at       = 1 + mtasm_len(mtasm_buf + 1, body_len, vi);
  mtasm_buf[0] = 0x0D;
  bytes_memset(mtasm_buf + at, 0, body_len);
  mtasm_buf[at] = moqtrun_test_rid_take(); /* the SUBSCRIBE behind keeps 0 */
  at += body_len;
  mtasm_buf[at] = g_moqt_ctl_subscribe_basic[0];
  at += 1 + mtasm_len(mtasm_buf + at + 1, sl, vi);
  bytes_memcpy(mtasm_buf + at, g_moqt_ctl_subscribe_basic + 3, sl);
  return at + sl;
}

static usz mtasm_tstat_then_subscribe(usz body_len) {
  return mtasm_tstat_then_subscribe_v(body_len, mtasm_vi());
}

/* Types of every reply message B received, concatenated in order. */
static usz mtasm_reply_types(u64* out, usz cap) {
  usz n = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 3 || g_calls[i].s != SESS_B) {
      continue;
    }
    usz off = 0;
    while (off < g_calls[i].payload_len && n < cap) {
      out[n++] = mtskip_next_type(&g_calls[i], &off);
    }
  }
  return n;
}

/* draft-ietf-moq-transport-19 SS10: a stream is a byte sequence, so a
 * SUBSCRIBE split anywhere across two deliveries is reassembled and
 * answered exactly once -- nothing for the first part alone. */
static void test_moqtrun_ctl_split_subscribe_answered_once(void) {
  /* the golden's 16-bit Length is one byte longer than its vi64 one */
  usz vi = (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_CTL_LEN_VI) != 0;
  for (usz k = 1; k < G_MOQT_CTL_SUBSCRIBE_BASIC_LEN - vi; k++) {
    u64 types[4];
    mtasm_setup();
    usz n = mtasm_tstat_then_subscribe(0) - 1 - (mtasm_vi() ? 1 : 2);
    bytes_move_down(mtasm_buf, mtasm_buf + 1 + (mtasm_vi() ? 1 : 2), n);
    mtasm_feed(0, k);
    CHECK(mtasm_reply_types(types, 4) == 0);
    mtasm_feed(k, n);
    CHECK(mtasm_reply_types(types, 4) == 1);
    CHECK(types[0] == MOQCTL_T_SUBSCRIBE_OK);
  }
}

/* A whole message plus half of the next: the first is answered at once,
 * the second when its rest arrives. */
static void test_moqtrun_ctl_message_then_half(void) {
  u64 types[4];
  mtasm_setup();
  usz n    = mtasm_tstat_then_subscribe(1);
  usz half = 4 + G_MOQT_CTL_SUBSCRIBE_BASIC_LEN / 2;
  mtasm_feed(0, half);
  CHECK(mtasm_reply_types(types, 4) == 1);
  CHECK(types[0] == MOQCTL_T_REQUEST_ERROR);
  mtasm_feed(half, n);
  CHECK(mtasm_reply_types(types, 4) == 2);
  CHECK(types[1] == MOQCTL_T_SUBSCRIBE_OK);
}

/* A message whose Length is exactly the cap is handled. */
static void test_moqtrun_ctl_max_length_accepted(void) {
  u64 types[4];
  mtasm_setup();
  mtasm_feed(0, mtasm_tstat_then_subscribe(WIRED_MOQTRUN_CTL_MSG_MAX));
  CHECK(mtasm_reply_types(types, 4) == 2);
  CHECK(types[0] == MOQCTL_T_REQUEST_ERROR);
  CHECK(types[1] == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(moqtrun_test_count_kind(11) == 0); /* unimplemented: no close */
}

/* Exactly one close of B with code, and no reply at all: the SUBSCRIBE
 * behind the offending message is not answered. */
static void mtasm_check_closed(u32 code) {
  u64                      types[4];
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  CHECK(moqtrun_test_count_kind(11) == 1);
  if (!c) {
    return;
  }
  CHECK(c->s == SESS_B);
  CHECK(c->stream_id == code);
  CHECK(mtasm_reply_types(types, 4) == 0);
}

/* draft-ietf-moq-transport-19 SS10: an unknown message type MUST close
 * the session. */
static void test_moqtrun_ctl_unknown_type_closes_session(void) {
  mtasm_setup();
  usz n        = mtasm_tstat_then_subscribe(2);
  mtasm_buf[0] = 0x3E; /* 1-byte varint, no draft-19 type */
  mtasm_feed(0, n);
  mtasm_check_closed(mt_cc(WIRED_MOQTRUN_CLOSE_UNEXPECTED_MESSAGE));
  mtasm_feed(0, n); /* more bytes after the close are not dispatched */
  mtasm_check_closed(mt_cc(WIRED_MOQTRUN_CLOSE_UNEXPECTED_MESSAGE));
}

/* B (joined with tok) sends a 2-byte-body message of Type type, then
 * SUBSCRIBE(alice). */
static void mtasm_feed_typed(const char* tok, u8 type) {
  mtasm_setup_ver(tok);
  usz n        = mtasm_tstat_then_subscribe(2);
  mtasm_buf[0] = type;
  mtasm_feed(0, n);
}

/* draft-18 SS10.5: 0x1E (the table's PUBLISH_OK) is handled exactly like
 * REQUEST_OK 0x7 -- only on a draft-18 session; draft-19 closes. */
static void test_moqtrun_ctl_publish_ok_alias_d18_only(void) {
  u64 want[4], got[4];
  usz nw;
  mtasm_feed_typed("", (u8)MOQCTL_T_REQUEST_OK);
  nw = mtasm_reply_types(want, 4);
  mtasm_feed_typed("moqt-18", (u8)MOQCTL_T_PUBLISH_OK18);
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(mtasm_reply_types(got, 4) == nw);
  for (usz i = 0; i < nw; i++) {
    CHECK(got[i] == want[i]);
  }
  mtasm_feed_typed("", (u8)MOQCTL_T_PUBLISH_OK18);
  mtasm_check_closed(WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION);
}

/* draft-22 SS9.10: PUBLISH_STATE_NOTIFY belongs on a subscription's own
 * request stream, from its publisher (that path is pinned in
 * moqtrun_upd_test.c) -- on the control stream even a draft-22 session
 * closes with PROTOCOL_VIOLATION. draft-19 closes on it one layer
 * earlier, as an unknown type (moqctl_test pins the peek split). */
static void test_moqtrun_ctl_publish_state_notify_d22_only(void) {
  mtasm_feed_typed("moqt-22", (u8)MOQCTL_T_PUBLISH_STATE_NOTIFY);
  mtasm_check_closed(WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION);
  mtasm_feed_typed("moqt-19", (u8)MOQCTL_T_PUBLISH_STATE_NOTIFY);
  mtasm_check_closed(WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION);
}

/* The smallest body that no longer fits the inline reassembly buffer
 * (header + body > WIRED_MOQTRUN_CTL_MSG_MAX + WIRED_MOQTRUN_CTL_HDR_MAX),
 * so it needs a pool buffer. */
#define MTASM_POOLED (WIRED_MOQTRUN_CTL_MSG_MAX + WIRED_MOQTRUN_CTL_HDR_MAX)

/* The TRACK_STATUS's NOT_SUPPORTED, then the SUBSCRIBE's SUBSCRIBE_OK, as
 * B's replies (read in the scenario's envelope); no close. */
static void mtasm_check_both_answered(void) {
  u64 types[4];
  CHECK(mtasm_reply_types(types, 4) == 2);
  CHECK(types[0] == MOQCTL_T_REQUEST_ERROR);
  CHECK(types[1] == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(moqtrun_test_count_kind(11) == 0);
}

/* A body_len TRACK_STATUS + SUBSCRIBE delivered in two parts at cut. */
static void mtasm_large_one(usz body_len, usz cut) {
  mtasm_setup();
  usz n = mtasm_tstat_then_subscribe(body_len);
  mtasm_feed(0, cut);
  mtasm_feed(cut, n);
  mtasm_check_both_answered();
}

/* Every draft lets a peer send a 65535-byte body (draft-23 9.1.8): a
 * message past the inline buffer is reassembled in a pooled one --
 * split after its header, inside it, or after its first byte -- and the
 * SUBSCRIBE behind it is still answered. */
static void test_moqtrun_ctl_large_message_reassembled(void) {
  mtasm_large_one(WIRED_MOQTRUN_CTL_MSG_MAX + 1, 10);
  mtasm_large_one(MTASM_POOLED, 10);
  mtasm_large_one(MTASM_POOLED, MTASM_POOLED);
  mtasm_large_one(MOQCTL_MAX_MSG_LEN, 10);
  mtasm_large_one(MOQCTL_MAX_MSG_LEN, 2000);
  mtasm_large_one(MOQCTL_MAX_MSG_LEN, 1);
}

/* The pool buffer goes back once the large message is consumed: more large
 * messages than the pool has buffers, one after another on one stream,
 * are all handled, and every buffer is free afterwards. */
static void test_moqtrun_ctl_large_messages_reuse_pool(void) {
  u64 types[WIRED_MOQTRUN_CTL_POOL + 2];
  usz hdr = 3; /* Type + a 2-byte Length either way (1042 < 2^14) */
  mtasm_setup();
  for (usz i = 0; i < WIRED_MOQTRUN_CTL_POOL + 2; i++) {
    mtasm_tstat_then_subscribe(MTASM_POOLED);
    mtasm_feed(0, hdr + MTASM_POOLED); /* the TRACK_STATUS alone */
  }
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(
      mtasm_reply_types(types, sizeof types / sizeof types[0]) ==
      WIRED_MOQTRUN_CTL_POOL + 2);
  for (usz i = 0; i < WIRED_MOQTRUN_CTL_POOL; i++) {
    CHECK(
        !mtasm_hub.ctl_owner[i] ||
        mtasm_hub.ctl_owner[i]->big != mtasm_hub.ctl_pool[i]);
  }
}

/* A large message finding every pool buffer leased (held by other
 * sessions' half-received large messages) closes its session
 * INTERNAL_ERROR -- the limit is the hub's, the peer broke no rule. */
static void test_moqtrun_ctl_pool_exhausted_closes(void) {
  wired_wt_session* const others[] = {SESS_C, SESS_D};
  usz                     n;
  mtasm_setup();
  n = mtasm_tstat_then_subscribe(MTASM_POOLED);
  for (usz i = 0; i < WIRED_MOQTRUN_CTL_POOL; i++) {
    wired_moqt_on_session(
        &mtasm_hub, others[i], wired_span_of(0, 0), wired_span_of(0, 0));
    moqtrun_find_by_wt(&mtasm_hub, others[i])->ver = g_moqtrun_test_ver;
    wired_moqt_on_stream_data_direct(
        &mtasm_hub, others[i], moqtrun_test_last_kind(1)->stream_id,
        wired_span_of(mtasm_buf, 10), 0);
  }
  CHECK(moqtrun_test_count_kind(11) == 0);
  mtasm_feed(0, n);
  mtasm_check_closed(WIRED_MOQTRUN_CLOSE_INTERNAL_ERROR);
}

/* draft-23 9: a Length over the hub's MAX_CONTROL_MESSAGE_SIZE (65535,
 * the default it never raises) closes FIELD_LENGTH_EXCEEDED (0x401),
 * whether the message arrives whole or split; the SUBSCRIBE behind it is
 * not answered. A 16-bit Length cannot exceed it. */
static void test_moqtrun_ctl_d23_over_limit_closes(void) {
  usz n;
  if (!mtasm_vi()) {
    return;
  }
  mtasm_setup();
  mtasm_feed(0, mtasm_tstat_then_subscribe(MOQCTL_MAX_MSG_LEN + 1));
  mtasm_check_closed(WIRED_MOQTRUN_CLOSE_FIELD_LENGTH_EXCEEDED);
  mtasm_setup();
  n = mtasm_tstat_then_subscribe(MOQCTL_MAX_MSG_LEN + 1);
  mtasm_feed(0, 10);
  mtasm_feed(10, n);
  mtasm_check_closed(WIRED_MOQTRUN_CLOSE_FIELD_LENGTH_EXCEEDED);
}

/* With an io table without close_session the over-limit message is
 * skipped by its Length and the SUBSCRIBE behind it is answered. */
static void test_moqtrun_ctl_d23_over_limit_skipped_without_close(void) {
  u64 types[4];
  if (!mtasm_vi()) {
    return;
  }
  mtasm_setup();
  mtasm_hub.io.close_session = 0;
  mtasm_feed(0, mtasm_tstat_then_subscribe(MOQCTL_MAX_MSG_LEN + 1));
  CHECK(mtasm_reply_types(types, 4) == 1);
  CHECK(types[0] == MOQCTL_T_SUBSCRIBE_OK);
}

/* draft-23 9 + #1595: a non-minimal vi64 Length is legal -- a SUBSCRIBE
 * whose Length takes two bytes (80 xx) is answered. */
static void test_moqtrun_ctl_d23_nonminimal_length(void) {
  u64 types[4];
  usz sl = G_MOQT_CTL_SUBSCRIBE_BASIC_LEN - 3;
  if (!mtasm_vi()) {
    return;
  }
  mtasm_setup();
  mtasm_buf[0] = g_moqt_ctl_subscribe_basic[0];
  mtasm_buf[1] = 0x80;
  mtasm_buf[2] = (u8)sl;
  bytes_memcpy(mtasm_buf + 3, g_moqt_ctl_subscribe_basic + 3, sl);
  mtasm_feed(0, 3 + sl);
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(mtasm_reply_types(types, 4) == 1);
  CHECK(types[0] == MOQCTL_T_SUBSCRIBE_OK);
}

/* ---- draft-23 9.1.8 MAX_CONTROL_MESSAGE_SIZE on a session ---- */

static wired_moqt_hub mtmcs_hub;

/* A draft-23 client (uni control-stream pair) sends a SETUP with opts. */
static void mtmcs_setup(const u8* opts, usz n) {
  u8  msg[32];
  usz m;
  moqtrun_test_reset();
  wired_moqt_init(&mtmcs_hub, moqtrun_test_io());
  wired_moqt_on_session(
      &mtmcs_hub, SESS_A, wired_span_of(0, 0), moqtrun_test_proto("moqt-23"));
  m = mtctl_uni_ctl(msg, opts, n);
  mt_feed(&mtmcs_hub, SESS_A, 2, mtctl_span(msg, m), 0);
}

/* The client's value is remembered, 65535 when absent (9.1.8); one below
 * 65535 closes MALFORMED_KEY_VALUE (0x6). */
static void test_moqtrun_setup_d23_max_ctl_size(void) {
  static const u8 big[] = {0x09, 0x03, 0xC1, 0x00, 0x00}; /* 65536 */
  static const u8 low[] = {0x09, 0x01, 0x05};
  mtmcs_setup(0, 0);
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(mtmcs_hub.peers[0].peer_max_ctl == 65535);
  mtmcs_setup(big, sizeof big);
  CHECK(moqtrun_test_count_kind(11) == 0);
  CHECK(mtmcs_hub.peers[0].peer_max_ctl == 65536);
  mtmcs_setup(low, sizeof low);
  CHECK(moqtrun_test_count_kind(11) == 1);
  CHECK(moqtrun_test_last_kind(11)->stream_id == MOQCTL_CLOSE_KVFMT_ERROR);
}

/* The hub's own draft-23 SETUP carries no MAX_CONTROL_MESSAGE_SIZE (its
 * limit is the 65535 default). */
static void test_moqtrun_setup_d23_hub_omits_max_ctl_size(void) {
  const moqtrun_test_call* c;
  usz                      off = 0, boff = 0;
  u64                      type;
  wired_span               body;
  moqctl_setup             s;
  mtmcs_setup(0, 0);
  c = moqtrun_test_last_kind(5);
  CHECK(c != 0);
  if (!c) {
    return;
  }
  CHECK(
      moqctl_peek_type_v(
          MOQVER_D23, wired_span_of(c->payload, c->payload_len), &off, &type,
          &body) == MOQCTL_OK);
  CHECK(type == MOQCTL_T_SETUP);
  CHECK(moqctl_setup_take_v(MOQVER_D23, body, &boff, &s) == MOQCTL_OK);
  CHECK(!s.has_max_ctl_size);
}

/* A body of *(const usz*)m bytes, byte i = (u8)(i + 1). */
static int mtenv_body(wired_mspan buf, usz* off, const void* m) {
  usz n = *(const usz*)m;
  if (*off > buf.n || buf.n - *off < n) {
    return 0;
  }
  for (usz i = 0; i < n; i++) {
    buf.p[*off + i] = (u8)(i + 1);
  }
  *off += n;
  return 1;
}

static u8 mtenv_buf[MOQCTL_MAX_MSG_LEN + 32];

/* Envelope of an n-byte body under ver into mtenv_buf: its total size, or
 * 0 when refused; the body is checked to sit right after a hdr-byte
 * header. */
static usz mtenv_put(int ver, usz n, usz hdr) {
  u8* buf = mtenv_buf;
  usz got = moqtrun_envelope_put(
      ver, wired_mspan_of(buf, sizeof mtenv_buf), MOQCTL_T_SUBSCRIBE,
      mtenv_body, &n);
  if (got) {
    CHECK(got == hdr + n);
    CHECK(buf[hdr] == 1 && buf[hdr + n - 1] == (u8)n);
  }
  return got;
}

/* draft-23 9: the Length is a vi64 written minimally (05; 80 C8 for 200;
 * C0 FF FF for 65535), draft-18..22 keep 16 bits; 9.1.8: a body over
 * 65535 -- the floor of every peer's MAX_CONTROL_MESSAGE_SIZE and the
 * 16-bit maximum -- is never sent. */
static void test_moqtrun_envelope_length_spelling(void) {
  CHECK(mtenv_put(MOQVER_D23, 5, 2) == 7);
  CHECK(mtenv_buf[0] == 0x03 && mtenv_buf[1] == 0x05);
  CHECK(mtenv_put(MOQVER_D23, 200, 3) == 203);
  CHECK(mtenv_buf[1] == 0x80 && mtenv_buf[2] == 0xC8);
  CHECK(mtenv_put(MOQVER_D23, MOQCTL_MAX_MSG_LEN, 4) != 0);
  CHECK(mtenv_buf[1] == 0xC0 && mtenv_buf[2] == 0xFF && mtenv_buf[3] == 0xFF);
  CHECK(mtenv_put(MOQVER_D22, 5, 3) == 8);
  CHECK(mtenv_buf[1] == 0x00 && mtenv_buf[2] == 0x05);
  CHECK(mtenv_put(MOQVER_D22, MOQCTL_MAX_MSG_LEN, 3) != 0);
  CHECK(mtenv_put(MOQVER_D23, MOQCTL_MAX_MSG_LEN + 1, 4) == 0);
  CHECK(mtenv_put(MOQVER_D22, MOQCTL_MAX_MSG_LEN + 1, 3) == 0);
  CHECK(mtenv_put(MOQVER_D19, MOQCTL_MAX_MSG_LEN + 1, 3) == 0);
}

/* An envelope that does not fit buf is refused, not written past it: no
 * room for the Type, for the Length, or for the body. */
static void test_moqtrun_envelope_no_room(void) {
  usz n = 5;
  for (usz cap = 0; cap < 8; cap++) {
    CHECK(
        moqtrun_envelope_put(
            MOQVER_D22, wired_mspan_of(mtenv_buf, cap), MOQCTL_T_SUBSCRIBE,
            mtenv_body, &n) == 0);
  }
  CHECK(
      moqtrun_envelope_put(
          MOQVER_D22, wired_mspan_of(mtenv_buf, 8), MOQCTL_T_SUBSCRIBE,
          mtenv_body, &n) == 8);
}

/* Local twin of moqtrun_test_last_reply_type (defined later in this file,
 * after the blob-track tests) so this earlier test does not forward-
 * reference it in the same translation unit. */
static u64 mtsub_last_reply_type(void) {
  const moqtrun_test_call* c = moqtrun_test_last_kind(3);
  if (!c) {
    return 0;
  }
  usz        off = 0;
  u64        type;
  wired_span body;
  if (mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) !=
      MOQCTL_OK) {
    return 0;
  }
  return type;
}

/* draft-ietf-moq-transport-19 13.1 relays SHOULD bound subscription state:
 * a track's subs[] slot table is fixed at WIRED_MOQTRUN_MAX_SUBS -- one per
 * possible other peer. Every other peer the hub can hold subscribes to the
 * same track and each gets SUBSCRIBE_OK: the table fits the whole room
 * exactly, and a peer re-sending SUBSCRIBE keeps its one slot rather than
 * eating a second (test_moqtrun_duplicate_subscribe_reuses_slot), so no
 * live peer is ever refused for lack of a slot. */
static void test_moqtrun_subscribe_fits_every_other_peer(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);

  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS; i++) {
    moqtrun_test_reset();
    wired_wt_session* s = (wired_wt_session*)(usz)(100 + i);
    moqtrun_test_session(hub, s);
    u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
    mt_feed(
        hub, s, ctrl,
        moqtrun_test_stamped(
            g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
        0);
    CHECK(mtsub_last_reply_type() == MOQCTL_T_SUBSCRIBE_OK);
  }
}

/* ===================== 3. Object relay ===================== */

/* An Object arriving on a publisher's data stream
 * is relayed to one Established subscriber as exactly one fresh uni
 * stream, opened, sent, and FIN'd in a single io.send_uni call --
 * wired_server_wt_stream_send never accepts an empty payload (a FIN needs
 * a final non-empty slice to ride on), so a bare open_uni_stream + empty
 * stream_send(fin=1) can never actually close the stream in production;
 * send_uni is the primitive that does. */
static void test_moqtrun_object_relay_to_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset(); /* only observe the relay's own calls */
  mt_feed(
      hub, SESS_A, /* data stream id, distinct from control */ 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* chat: publisher's one-shot stream, FIN'd */);

  CHECK(moqtrun_test_count_kind(4) == 1);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->s == SESS_B);
  CHECK(sent->fin == 1);
  CHECK(moqtrun_test_count_kind(3) == 0); /* no separate FIN append */
}

/* The relayed stream's bytes equal the publisher's original bytes,
 * unmodified (payload and framing alike). */
static void test_moqtrun_object_relay_preserves_bytes(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* chat: publisher's one-shot stream, FIN'd */);

  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->payload_len == G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN);
  for (usz i = 0; i < G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN; i++) {
    CHECK(sent->payload[i] == g_moqt_data_subgroup_stream_basic[i]);
  }
}

/* Two Established subscribers, two Objects each get their
 * own fresh uni stream per subscriber -- no stream is shared across
 * Objects or subscribers, and every stream FINs (loss-free, all
 * delivered). */
static void test_moqtrun_object_relay_two_subscribers_two_objects(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_C, ctrl_c,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* chat: publisher's one-shot stream, FIN'd */);
  mt_feed(
      hub, SESS_A, 1002,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);

  /* 2 subscribers * 2 Objects = 4 fresh streams, each one send_uni call
   * (open+send+FIN together), every allocated stream id distinct (no
   * reuse). */
  CHECK(moqtrun_test_count_kind(4) == 4);
  CHECK(moqtrun_test_count_kind(3) == 0);
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 4) {
      continue;
    }
    usz matches = 0;
    for (usz j = 0; j < g_n_calls; j++) {
      if (g_calls[j].kind == 4 &&
          g_calls[j].stream_id == g_calls[i].stream_id) {
        matches++;
      }
    }
    CHECK(matches == 1);
  }
}

/* ===================== 4. loss-free hub defenses ===================== */

/* A SUBSCRIBE carrying a non-zero SUBGROUP_DELIVERY_TIMEOUT is accepted
 * and the value recorded as the subscription's effective subgroup
 * timeout (draft 8; the min() with the publisher's Track Property and
 * the delivery gating live in moqtrun_sub_test.c). */
static void test_moqtrun_subscribe_nonzero_timeout_accepted(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;

  /* SUBSCRIBE with one added Message Parameter: Type 0x06
   * (SUBGROUP_DELIVERY_TIMEOUT, even => varint value), value 5 -- built by
   * hand since no golden vector carries this parameter (draft SS10.2
   * varint parameter encoding: Delta Type then value). */
  u8 sub_with_timeout[G_MOQT_CTL_SUBSCRIBE_BASIC_LEN + 2];
  for (usz i = 0; i < G_MOQT_CTL_SUBSCRIBE_BASIC_LEN; i++) {
    sub_with_timeout[i] = g_moqt_ctl_subscribe_basic[i];
  }
  /* index 22 is the golden's trailing Num Params byte (0x00): bump it to
   * 1, then append Delta Type 0x06, Value 0x05. */
  sub_with_timeout[22] = 0x01;
  sub_with_timeout[23] = 0x06; /* Delta Type (from 0) = 0x06 */
  sub_with_timeout[24] = 0x05; /* Value */
  usz total            = G_MOQT_CTL_SUBSCRIBE_BASIC_LEN + 2;
  /* fix up the 16-bit Message Length (bytes[1..2], was 0x0014) for the two
   * extra body bytes. */
  u16 new_len         = 0x14 + 2;
  sub_with_timeout[1] = (u8)(new_len >> 8);
  sub_with_timeout[2] = (u8)(new_len & 0xFF);

  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_with_timeout, total), 0);

  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(hub->peers[0].tracks[0].subs[0].subgroup_timeout == 5);
}

/* The hub's own SUBSCRIBE_OK never carries a delivery-timeout
 * parameter (Num Params == 0 in the reply this hub builds). */
static void test_moqtrun_subscribe_ok_carries_no_timeout_param(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;

  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  mt_peek_type(wired_span_of(c->payload, c->payload_len), &off, &type, &body);
  moqctl_subscribe_ok ok;
  usz                 body_off = 0;
  moqctl_subscribe_ok_take(g_moqtrun_test_ver, body, &body_off, &ok);
  CHECK(ok.params.n == 0);
}

/* ===================== 4b. subscriber authorization (draft SS13.3)
 * ===================== */

/* Golden SUBSCRIBE with one AUTHORIZATION TOKEN parameter (draft SS10.2.2:
 * Type 0x03, Length-prefixed Token bytes) appended: Num Params (offset 22)
 * becomes 1 and the 16-bit Message Length is backpatched. */
static usz mtauth_subscribe_with_token(u8* dst, const u8* tok, usz n) {
  bytes_memcpy(dst, g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN);
  dst[22] = 0x01;
  dst[23] = 0x03; /* Type Delta from 0 = AUTHORIZATION TOKEN */
  dst[24] = (u8)n;
  bytes_memcpy(dst + 25, tok, n);
  u16 len = (u16)(G_MOQT_CTL_SUBSCRIBE_BASIC_MSG_LEN + 2 + n);
  dst[1]  = (u8)(len >> 8);
  dst[2]  = (u8)(len & 0xFF);
  return moqtrun_test_rid_stamp(dst, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN + 2 + n);
}

/* Recording authorizer: counts calls, remembers what it was shown, answers
 * mtauth_allow. token==0 is remembered as type (u64)-1. */
static int               mtauth_allow;
static u64               mtauth_seen_type;
static usz               mtauth_seen_value_len;
static usz               mtauth_seen_name_len;
static wired_wt_session* mtauth_seen_sess;
static int               mtauth_authorize(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token) {
  *(int*)ctx += 1;
  mtauth_seen_sess      = s;
  mtauth_seen_name_len  = name->name.n;
  mtauth_seen_type      = token ? token->token_type : (u64)-1;
  mtauth_seen_value_len = token ? token->value.n : 0;
  return mtauth_allow;
}

static u64 mtauth_last_error_code(void) {
  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  moqctl_request_error     e;
  usz                      body_off = 0;
  if (mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) !=
      MOQCTL_OK) {
    return (u64)-1;
  }
  if (type != MOQCTL_T_REQUEST_ERROR) {
    return (u64)-1;
  }
  if (moqctl_request_error_take(body, &body_off, &e) != MOQCTL_OK) {
    return (u64)-1;
  }
  return e.error_code;
}

static usz mtauth_active_subs(const wired_moqtrun_track* t) {
  usz n = 0;
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS; i++) {
    n += t->subs[i].active != 0;
  }
  return n;
}

/* draft SS13.3: a relay verifies the presented token before granting a
 * subscription. With an authorizer installed, every SUBSCRIBE is shown to
 * it (Full Track Name + the USE_VALUE token, or no token): a refusal is
 * REQUEST_ERROR UNAUTHORIZED with no sub slot consumed; an acceptance is
 * SUBSCRIBE_OK as before. */
static void test_moqtrun_subscribe_requires_authorization(void) {
  static const u8 tok[] = {0x03, 0x01, 'o', 'k'};
  u8              msg[MOQTRUN_TEST_MAX_PAYLOAD];
  int             calls = 0;
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->authorize_subscribe = mtauth_authorize;
  hub->authorize_ctx       = &calls;
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;

  mtauth_allow = 0;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  CHECK(calls == 1);
  CHECK(mtauth_seen_sess == SESS_B); /* the requesting session */
  CHECK(mtauth_seen_name_len == 5);  /* "alice" */
  CHECK(mtauth_seen_type == (u64)-1);
  CHECK(mtauth_last_error_code() == MOQCTL_ERR_UNAUTHORIZED);
  CHECK(mtauth_active_subs(&hub->peers[0].tracks[0]) == 0);

  mtauth_allow = 1;
  moqtrun_test_reset();
  usz n = mtauth_subscribe_with_token(msg, tok, sizeof tok);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(msg, n), 0);
  CHECK(calls == 2);
  CHECK(mtauth_seen_type == 1);
  CHECK(mtauth_seen_value_len == 2);
  CHECK(mtsub_last_reply_type() == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(mtauth_active_subs(&hub->peers[0].tracks[0]) == 1);
}

/* Code of the hub's last session close, ~0 when it closed none. */
static u64 moqtrun_test_close_code(void) {
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  return c ? c->stream_id : ~(u64)0;
}

/* SUBSCRIBE carrying token (an Alias type) on B's control stream. */
static void mtauth_alias_subscribe(const u8* tok, usz tok_len) {
  u8 msg[MOQTRUN_TEST_MAX_PAYLOAD];
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  usz n      = mtauth_subscribe_with_token(msg, tok, tok_len);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(msg, n), 0);
  CHECK(mtauth_active_subs(&hub->peers[0].tracks[0]) == 0);
}

/* draft-22 8.9 (d19 10.2.2): this hub never advertises
 * MAX_AUTH_TOKEN_CACHE_SIZE, so its token cache is 0 bytes. A REGISTER
 * would exceed it: the session closes AUTH_TOKEN_CACHE_OVERFLOW. No Alias
 * is ever registered, so USE_ALIAS and DELETE name an unknown one:
 * UNKNOWN_AUTH_TOKEN_ALIAS. No sub slot is consumed either way. */
static void test_moqtrun_subscribe_alias_token_rejected(void) {
  static const u8 reg[] = {0x01, 0x07, 0x01, 'x'};
  static const u8 use[] = {0x02, 0x07};
  static const u8 del[] = {0x00, 0x07};
  mtauth_alias_subscribe(reg, sizeof reg);
  CHECK(
      moqtrun_test_close_code() ==
      WIRED_MOQTRUN_CLOSE_AUTH_TOKEN_CACHE_OVERFLOW);
  mtauth_alias_subscribe(use, sizeof use);
  CHECK(
      moqtrun_test_close_code() ==
      WIRED_MOQTRUN_CLOSE_UNKNOWN_AUTH_TOKEN_ALIAS);
  mtauth_alias_subscribe(del, sizeof del);
  CHECK(
      moqtrun_test_close_code() ==
      WIRED_MOQTRUN_CLOSE_UNKNOWN_AUTH_TOKEN_ALIAS);
}

/* ===================== 5. unsupported / non-relay traffic
 * ===================== */

/* A First-type request this hub does not implement (using
 * GOAWAY's Type id as a stand-in "unhandled control type" since this
 * subset's ctl codec does not expose FETCH/TRACK_STATUS encoders) still
 * gets a REQUEST_ERROR NOT_SUPPORTED, not silence. GOAWAY specifically is
 * exercised separately below since it has its own mid-stream semantics. */
static void test_moqtrun_unknown_first_type_gets_not_supported(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl_a = moqtrun_test_last_kind(1)->stream_id;

  /* A syntactically valid envelope with a Type this dispatch table has no
   * PUBLISH/SUBSCRIBE/GOAWAY entry for: REQUEST_OK (0x7), empty body. */
  u8 msg[3] = {0x07, 0x00, 0x00};
  mt_feed(hub, SESS_A, ctrl_a, wired_span_of(msg, sizeof msg), 0);

  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_ERROR);
}

/* A GOAWAY on a request stream (here: the shared control stream,
 * standing in for "a stream other than the very first SETUP exchange") is
 * accepted without the hub emitting any close/reply traffic of its own --
 * distinguishing it from a protocol violation the session layer would
 * have to act on. */
static void test_moqtrun_goaway_on_request_stream_produces_no_reply(void) {
  if (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_CTL_LEN_VI) {
    return; /* a bare GOAWAY body (no envelope) means nothing only in the
             * 16-bit spelling; a vi64 one reads Type 0 Length 0 */
  }
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl_a = moqtrun_test_last_kind(1)->stream_id;

  moqtrun_test_reset();
  moqctl_goaway g = {0};
  u8            buf[16];
  usz           off = 0;
  moqctl_goaway_encode(wired_mspan_of(buf, sizeof buf), &off, &g);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, ctrl_a, wired_span_of(buf, off), 0);

  CHECK(g_n_calls == 0);
}

/* A padding stream's bytes are discarded -- no relay, no reply, no
 * STOP_SENDING -- and so are its later ones, never read as a fresh head. */
static void test_moqtrun_padding_stream_discarded(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999, wired_span_of(g_moqt_data_stream_type_padding, 5), 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 999, wired_span_of(mtsink_mid, 2), 0);

  CHECK(g_n_calls == 0);
}

/* ===================== 6. multi-track peer (chat + audio)
 * ===================== */

/* A peer PUBLISHes chat ("alice") then audio ("alice/audio") on two
 * separate slots -- both get REQUEST_OK, and each is independently
 * SUBSCRIBE-able. */
static void test_moqtrun_peer_publishes_two_tracks(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_reset();
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_OK);
}

/* Renames the golden PUBLISH/SUBSCRIBE template to "alice/screen" --
 * screen-sharing's own track name, distinct from "alice/audio". */
static usz moqtrun_test_rename_track_to_screen(
    const u8* src, usz src_len, u8* dst) {
  static const u8 suffix[12] = {'a', 'l', 'i', 'c', 'e', '/',
                                's', 'c', 'r', 'e', 'e', 'n'};
  return moqtrun_test_rename_track(src, src_len, suffix, 12, dst);
}

/* Drives session A through a third PUBLISH, of the "alice/screen" track
 * (a distinct Track Alias, mirroring moqtrun_test_publish_alice_audio). */
static void moqtrun_test_publish_alice_screen(wired_moqt_hub* hub, u64 ctrl_a) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_rename_track_to_screen(
      g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN, buf);
  buf[n - 2] = 0x03; /* Track Alias: 3 (distinct from chat's 1, audio's 2) */
  mt_feed(hub, SESS_A, ctrl_a, wired_span_of(buf, n), 0);
}

/* Builds a SUBSCRIBE naming "alice/screen" instead of "alice"/"alice/audio". */
static usz moqtrun_test_subscribe_screen_msg(u8* buf) {
  return moqtrun_test_rename_track_to_screen(
      g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN, buf);
}

/* One peer PUBLISHes all 3 tracks the chat app now uses in one session --
 * chat, audio, and screen -- and every one of the three gets its own
 * REQUEST_OK, proving the per-peer limit (raised to 3) actually fits a
 * screen-share alongside chat+audio with no production-code change. */
static void test_moqtrun_peer_publishes_three_tracks(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_reset();
  moqtrun_test_publish_alice_screen(hub, ctrl_a);

  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_OK);
}

/* Type of the hub's reply to a PUBLISH of track name z (the golden
 * PUBLISH re-encoded with that name) from SESS_A on ctrl; 0 if none. */
static u64 moqtrun_test_publish_reply(
    wired_moqt_hub* hub, u64 ctrl, const char* z) {
  static u8 k = 0;
  u8        buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz       len = 0, off = 0;
  u64       type = 0;
  while (z[len]) {
    len++;
  }
  usz n = moqtrun_test_rename_track(
      g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN, (const u8*)z, len,
      buf);
  buf[n - 2] = (u8)(10 + k++ % 100); /* own Track Alias per track (11.1) */
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, ctrl, wired_span_of(buf, n), 0);
  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* c = moqtrun_test_last_kind(3);
  wired_span               body;
  if (!c) {
    return 0;
  }
  mt_peek_type(wired_span_of(c->payload, c->payload_len), &off, &type, &body);
  return type;
}

/* One distinct track name past WIRED_MOQTRUN_MAX_TRACKS_PER_PEER (chat,
 * audio, screen, screen-lo, camera and the four Nostr tracks) gets
 * REQUEST_ERROR instead of silently overwriting an existing track. Every
 * PUBLISH up to the cap must succeed first -- this is what proves the
 * per-peer limit is the cap, not less. */
static void test_moqtrun_track_past_cap_gets_error(void) {
  char name[] = "alice/t0";
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  for (usz t = 2; t < WIRED_MOQTRUN_MAX_TRACKS_PER_PEER; t++) {
    name[7] = (char)('0' + t);
    CHECK(moqtrun_test_publish_reply(hub, ctrl_a, name) == MOQCTL_T_REQUEST_OK);
  }
  CHECK(
      moqtrun_test_publish_reply(hub, ctrl_a, "alice/extra") ==
      MOQCTL_T_REQUEST_ERROR);
}

/* A full moqt_chat room holds, per peer, 9 PUBLISH + 4 namespace requests
 * + 3 other peers x 9 SUBSCRIBEs = 40 request streams; the per-session
 * quarter must leave room above that for fills or a FETCH. */
static void test_moqtrun_session_reqs_fit_full_room(void) {
  /* own PUBLISHes + one SUBSCRIBE per track of each of the 3 others */
  usz tracks     = WIRED_MOQTRUN_MAX_TRACKS_PER_PEER * 4;
  usz namespaces = 4; /* 3 PUBLISH_NAMESPACE + SUBSCRIBE_NAMESPACE */
  usz fill       = 4; /* fills or a FETCH in flight, with spares */
  CHECK(WIRED_MOQTRUN_MAX_REQS_PER_SESSION >= tracks + namespaces + fill);
}

/* A joiner subscribing with history to the 3 other peers' tracks asks one
 * fill per track at once: running plus held fill slots take them all. */
static void test_moqtrun_fills_fit_full_room_join(void) {
  CHECK(2 * WIRED_MOQTRUN_MAX_FETCHES >= 3 * WIRED_MOQTRUN_MAX_TRACKS_PER_PEER);
}

/* Re-PUBLISHing the same track name ("alice") a second time still consumes
 * only one slot -- confirmed by then successfully PUBLISHing "alice/audio"
 * into the (still free) second slot. */
static void test_moqtrun_republish_same_name_reuses_slot(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice(hub); /* re-PUBLISH "alice" again */

  moqtrun_test_reset();
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_REQUEST_OK); /* not REQUEST_ERROR (slot free) */
}

/* SUBSCRIBEing the audio track gets SUBSCRIBE_OK. */
static void test_moqtrun_subscribe_audio_track_replies_ok(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_subscribe_audio_msg(buf);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(buf, n), 0);

  const moqtrun_test_call* c   = moqtrun_test_last_kind(3);
  usz                      off = 0;
  u64                      type;
  wired_span               body;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, &body) ==
      MOQCTL_OK);
  CHECK(type == MOQCTL_T_SUBSCRIBE_OK);
}

/* The same subscriber SUBSCRIBEing chat then audio gets a SUBSCRIBE_OK
 * from each, naming two different aliases: two Tracks MUST NOT share one
 * within a session (draft-22 3.1.3, DUPLICATE_TRACK_ALIAS). */
static void test_moqtrun_chat_and_audio_get_different_aliases(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  const moqtrun_test_call* chat_reply = moqtrun_test_last_kind(3);
  usz                      off1       = 0;
  u64                      type1;
  wired_span               body1;
  mt_peek_type(
      wired_span_of(chat_reply->payload, chat_reply->payload_len), &off1,
      &type1, &body1);
  moqctl_subscribe_ok chat_ok;
  usz                 chat_off = 0;
  moqctl_subscribe_ok_take(g_moqtrun_test_ver, body1, &chat_off, &chat_ok);

  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_subscribe_audio_msg(buf);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(buf, n), 0);
  const moqtrun_test_call* audio_reply = moqtrun_test_last_kind(3);
  usz                      off2        = 0;
  u64                      type2;
  wired_span               body2;
  mt_peek_type(
      wired_span_of(audio_reply->payload, audio_reply->payload_len), &off2,
      &type2, &body2);
  moqctl_subscribe_ok audio_ok;
  usz                 audio_off = 0;
  moqctl_subscribe_ok_take(g_moqtrun_test_ver, body2, &audio_off, &audio_ok);

  CHECK(type1 == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(type2 == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(chat_ok.track_alias != audio_ok.track_alias);
}

/* An Object on the chat track's data stream (Track Alias 1, the golden
 * default) relays only to the chat subscriber, not the audio one. */
static void test_moqtrun_chat_object_relays_only_to_chat_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_C, ctrl_c, wired_span_of(sub_audio, sub_audio_n), 0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* chat: publisher's one-shot stream, FIN'd */);

  CHECK(moqtrun_test_count_kind(4) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* Chat-loss investigation: the field's 4-client room means one chat Object
 * commonly has THREE subscribers (every other participant), a fan-out no
 * existing test exercised (the pre-existing tests here all use one or two
 * SESS_*). A real 1%-loss run showed a chat message missing from every one of
 * its receivers simultaneously (e.g. msg:user3:10 absent for user1, user2, AND
 * user4 alike) -- this pins that moqtrun's own fan-out logic (
 * moqtrun_relay_object's for-loop over track->subs[]) reaches all three
 * unconditionally, ruling out a hub-side "stops after N subscribers" bug
 * as the cause of that all-receivers-missing pattern. */
static void test_moqtrun_chat_object_relays_to_all_three_subscribers(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);

  wired_wt_session* subs[3] = {SESS_B, SESS_C, SESS_D};
  for (usz i = 0; i < 3; i++) {
    moqtrun_test_session(hub, subs[i]);
    u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
    mt_feed(
        hub, subs[i], ctrl,
        moqtrun_test_stamped(
            g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
        0);
  }

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* chat: publisher's one-shot stream, FIN'd */);

  CHECK(moqtrun_test_count_kind(4) == 3); /* one send_uni per subscriber */
  int seen_b = 0, seen_c = 0, seen_d = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 4) {
      continue;
    }
    if (g_calls[i].s == SESS_B) {
      seen_b = 1;
    }
    if (g_calls[i].s == SESS_C) {
      seen_c = 1;
    }
    if (g_calls[i].s == SESS_D) {
      seen_d = 1;
    }
  }
  CHECK(seen_b && seen_c && seen_d);
}

/* Same fan-out, but the MIDDLE subscriber's send_uni is refused (send-slot
 * exhaustion on just that connection): the other two still receive their
 * copy, and the loss is counted (stat_open_drop), never silent -- the
 * per-subscriber independence moqtrun_relay_to_one's own doc promises,
 * now checked at 3-way fan-out instead of the existing 2-way audio test's
 * scale (test_moqtrun_audio_two_subscribers_independent_streams). */
static void test_moqtrun_chat_one_of_three_subscribers_refused(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);

  wired_wt_session* subs[3] = {SESS_B, SESS_C, SESS_D};
  for (usz i = 0; i < 3; i++) {
    moqtrun_test_session(hub, subs[i]);
    u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
    mt_feed(
        hub, subs[i], ctrl,
        moqtrun_test_stamped(
            g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
        0);
  }

  moqtrun_test_reset();
  g_send_uni_reject_sess = SESS_C; /* only C's send_uni is refused */
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);

  CHECK(moqtrun_test_count_kind(4) == 3); /* all three attempted */
  CHECK(hub->stat_open_drop == 1);        /* exactly C's loss is counted */
}

/* An Object on the audio track's data stream (a distinct Track Alias)
 * relays only to the audio subscriber, not the chat one. Audio opens a
 * long-lived relay stream (kind 5), not chat's one-shot send_uni. */
static void test_moqtrun_audio_object_relays_only_to_audio_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_C, ctrl_c, wired_span_of(sub_audio, sub_audio_n), 0);

  moqtrun_test_reset();
  u8  audio_obj[MOQTRUN_TEST_MAX_PAYLOAD];
  usz audio_obj_n = moqtrun_test_subgroup_with_alias(0x02, audio_obj);
  mt_feed(hub, SESS_A, 999, wired_span_of(audio_obj, audio_obj_n), 0);

  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_last_kind(5)->s == SESS_C);
}

/* An Object whose Track Alias matches neither of the publisher's declared
 * tracks (chat=1, audio=2) is relayed nowhere. */
static void test_moqtrun_unknown_alias_object_relays_nowhere(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  u8  unknown_obj[MOQTRUN_TEST_MAX_PAYLOAD];
  usz unknown_obj_n = moqtrun_test_subgroup_with_alias(0x09, unknown_obj);
  mt_feed(hub, SESS_A, 999, wired_span_of(unknown_obj, unknown_obj_n), 0);

  /* only the STOP_SENDING: its later bytes cannot be routed either */
  CHECK(g_n_calls == 1 && moqtrun_test_count_kind(13) == 1);
}

/* Both tracks' SUBSCRIBE_OK replies fit in one dispatch's send_buf without
 * overflow -- two SUBSCRIBEs (chat then audio) arriving back-to-back on the
 * same control-stream call both get their reply queued and flushed. */
static void test_moqtrun_two_subscribe_oks_one_dispatch_no_overflow(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;

  u8  two_subs[MOQTRUN_TEST_MAX_PAYLOAD];
  usz off = 0;
  bytes_memcpy(
      two_subs, g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN);
  off += G_MOQT_CTL_SUBSCRIBE_BASIC_LEN;
  off += moqtrun_test_rename_track_to_audio(
      g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN,
      two_subs + off);

  moqtrun_test_reset(); /* only observe this dispatch's own replies */
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(two_subs, off), 0);

  CHECK(moqtrun_test_count_kind(3) == 1); /* one stream_send, two replies */
  const moqtrun_test_call* c         = moqtrun_test_last_kind(3);
  usz                      check_off = 0;
  u64                      t1;
  wired_span               b1;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &check_off, &t1, &b1) ==
      MOQCTL_OK);
  CHECK(t1 == MOQCTL_T_SUBSCRIBE_OK);
  u64        t2;
  wired_span b2;
  CHECK(
      mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &check_off, &t2, &b2) ==
      MOQCTL_OK);
  CHECK(t2 == MOQCTL_T_SUBSCRIBE_OK);
}

/* ===================== 7. multi-Object data stream decode
 * ===================== */

/* Builds a SUBGROUP_HEADER (track_alias=1, group/subgroup 0, default
 * priority, explicit first-object mode so subgroup_id needs no
 * resolution) followed by n_objects Objects, each with a 1-byte payload
 * (its own index) and Object ID == its index (id_delta 0 for the first,
 * else 1). Returns the total bytes written. */
/* The relay's Object loop from a fresh SUBGROUP_HEADER, no track. */
static usz moqtrun_test_decode_loop(
    wired_span data, usz* off, const moqdata_subhdr* hdr) {
  moqdata_objseq seq = moqdata_objseq_of(hdr->type);
  return moqtrun_decode_object_loop(0, data, off, &seq, hdr->group_id, 0);
}

static usz moqtrun_test_build_multi_object_stream(usz n_objects, u8* buf) {
  moqdata_subhdr h = {0};
  h.type =
      0x30; /* mode 0b00 (explicit subgroup_id=0), no props, default priority */
  usz off = 0;
  moqdata_subhdr_put(wired_mspan_of(buf, MOQTRUN_TEST_MAX_PAYLOAD), &off, &h);
  for (usz i = 0; i < n_objects; i++) {
    u8         payload_byte = (u8)i;
    wired_span payload      = wired_span_of(&payload_byte, 1);
    moqdata_obj_put(
        wired_mspan_of(buf, MOQTRUN_TEST_MAX_PAYLOAD), &off, i == 0 ? 0 : 1,
        payload);
  }
  return off;
}

/* A stream with a single Object decodes the same via the loop as the
 * former one-shot path: exactly 1 Object, *off lands at the stream's end. */
static void test_moqtrun_decode_loop_single_object_matches_one_shot(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz total = moqtrun_test_build_multi_object_stream(1, buf);

  usz            off = 0;
  moqdata_subhdr hdr;
  CHECK(
      moqdata_subhdr_take(wired_span_of(buf, total), &off, &hdr) == MOQDATA_OK);
  usz n = moqtrun_test_decode_loop(wired_span_of(buf, total), &off, &hdr);
  CHECK(n == 1);
  CHECK(off == total);
}

/* 2 and 3 concatenated Objects on one stream all decode, *off reaching the
 * buffer's end. */
static void test_moqtrun_decode_loop_multiple_objects(void) {
  usz counts[2] = {2, 3};
  for (usz c = 0; c < 2; c++) {
    u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
    usz total = moqtrun_test_build_multi_object_stream(counts[c], buf);

    usz            off = 0;
    moqdata_subhdr hdr;
    CHECK(
        moqdata_subhdr_take(wired_span_of(buf, total), &off, &hdr) ==
        MOQDATA_OK);
    usz n = moqtrun_test_decode_loop(wired_span_of(buf, total), &off, &hdr);
    CHECK(n == counts[c]);
    CHECK(off == total);
  }
}

/* A stream truncated mid-way through its last Object decodes only the
 * complete ones, and *off stops at the end of the last complete Object
 * (never mid-Object). */
static void test_moqtrun_decode_loop_stops_at_truncation(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz total     = moqtrun_test_build_multi_object_stream(3, buf);
  usz truncated = total - 1; /* cuts into the 3rd Object's payload byte */

  usz            off = 0;
  moqdata_subhdr hdr;
  CHECK(
      moqdata_subhdr_take(wired_span_of(buf, truncated), &off, &hdr) ==
      MOQDATA_OK);
  usz        header_end = off;
  wired_span data       = wired_span_of(buf, truncated);
  usz        n          = moqtrun_test_decode_loop(data, &off, &hdr);
  CHECK(n == 2); /* only the first 2 Objects were whole */
  CHECK(off > header_end);
  CHECK(off < truncated); /* stopped short of the truncated tail */
}

/* An Object whose cumulative Object ID overflows (VIOLATION, per
 * moqdata_obj_take's doc) stops the loop there -- objects decoded
 * before it are still counted, the VIOLATION-shaped one is not. */
static void test_moqtrun_decode_loop_stops_at_violation(void) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  moqdata_subhdr h = {0};
  h.type           = 0x30;
  usz off          = 0;
  moqdata_subhdr_put(wired_mspan_of(buf, sizeof buf), &off, &h);
  u8         payload_byte = 0;
  wired_span payload      = wired_span_of(&payload_byte, 1);
  moqdata_obj_put(wired_mspan_of(buf, sizeof buf), &off, 0, payload);
  /* 2nd Object: id_delta = UINT64_MAX overflows Object ID accumulation. */
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, 0xFFFFFFFFFFFFFFFFULL, payload);
  usz total = off;

  usz            decode_off = 0;
  moqdata_subhdr hdr;
  CHECK(
      moqdata_subhdr_take(wired_span_of(buf, total), &decode_off, &hdr) ==
      MOQDATA_OK);
  usz n =
      moqtrun_test_decode_loop(wired_span_of(buf, total), &decode_off, &hdr);
  CHECK(n == 1); /* the 2nd (VIOLATION) Object is not counted */
}

/* A multi-Object audio-track stream still relays whole, in exactly one
 * open_uni_stream call (audio's long-lived relay stream, opened without
 * FIN since the publisher's own stream has not FIN'd), unmodified
 * byte-for-byte -- the loop only changes how many Objects are validated
 * before relaying, not the relay's own transparency. */
static void test_moqtrun_multi_object_stream_relays_in_one_send_uni(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_audio, sub_audio_n), 0);

  u8  stream[MOQTRUN_TEST_MAX_PAYLOAD];
  usz total = moqtrun_test_build_multi_object_stream(3, stream);
  stream[1] = 0x02; /* Track Alias byte: audio's declared alias */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(stream, total), 0);

  CHECK(moqtrun_test_count_kind(5) == 1);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(5);
  CHECK(sent->s == SESS_B);
  CHECK(sent->fin == 0);
  CHECK(sent->payload_len == total);
  for (usz i = 0; i < total; i++) {
    CHECK(sent->payload[i] == stream[i]);
  }
}

/* The audio track's real shape: moqtVoiceClient.ts's sendOpusFrame writes
 * the SUBGROUP_HEADER + first Object in ONE call, then appends further
 * Objects to the SAME stream_id in LATER calls that carry no header at
 * all. Confirms the second (header-less) call still resolves to the same
 * track and relays -- the wired_moqtrun_track data_stream_id binding this
 * exercises. */
static void test_moqtrun_data_stream_continues_across_calls_without_header(
    void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_audio, sub_audio_n), 0);

  /* First call: SUBGROUP_HEADER (audio's declared alias 2) + one Object. */
  moqdata_subhdr h = {0};
  h.type           = 0x30;
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_off = 0;
  moqdata_subhdr_put(wired_mspan_of(first, sizeof first), &first_off, &h);
  first[1]            = 0x02; /* Track Alias byte: audio's declared alias */
  u8         payload0 = 7;
  wired_span p0       = wired_span_of(&payload0, 1);
  moqdata_obj_put(wired_mspan_of(first, sizeof first), &first_off, 0, p0);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_off), 0);
  CHECK(
      moqtrun_test_count_kind(5) == 1); /* first call opens the relay stream */

  /* Second call, SAME stream_id (999): no header, just one more Object. */
  u8         second[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        second_off = 0;
  u8         payload1   = 8;
  wired_span p1         = wired_span_of(&payload1, 1);
  moqdata_obj_put(wired_mspan_of(second, sizeof second), &second_off, 1, p1);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0);

  CHECK(moqtrun_test_count_kind(3) == 1); /* second call appends */
  const moqtrun_test_call* sent = moqtrun_test_last_kind(3);
  CHECK(sent->s == SESS_B);
  CHECK(sent->payload_len == second_off);
  for (usz i = 0; i < second_off; i++) {
    CHECK(sent->payload[i] == second[i]);
  }
}

/* A header-less second call on a stream_id this hub has NOT already bound
 * to a track (e.g. no first call ever arrived, or it arrived on a
 * different stream_id) relays nowhere -- offset 0 is read as a bare
 * Object, no SUBGROUP_HEADER to resolve a track from. */
static void test_moqtrun_unbound_stream_id_relays_nowhere(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_audio, sub_audio_n), 0);

  u8         payload0 = 7;
  wired_span p0       = wired_span_of(&payload0, 1);
  u8         bare[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        bare_off = 0;
  moqdata_obj_put(wired_mspan_of(bare, sizeof bare), &bare_off, 0, p0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999 /* never seen before */, wired_span_of(bare, bare_off),
      0);

  /* Its first varint (Object ID delta 0) is no Stream Type: nothing is
   * relayed and the session closes (draft-19 3.4). */
  CHECK(g_n_calls == 1);
  CHECK(
      moqtrun_test_last_kind(11) &&
      moqtrun_test_last_kind(11)->stream_id ==
          mt_cc(WIRED_MOQTRUN_CLOSE_INVALID_STREAM_HEADER));
}

/* ===================== 8. audio long-lived relay stream
 * ===================== */

/* Establishes SESS_A publishing chat+audio and SESS_B subscribed to audio,
 * returning ctrl_a (SESS_A's control stream, for further PUBLISHes/data). */
static u64 moqtrun_test_setup_audio_relay(wired_moqt_hub* hub) {
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_audio, sub_audio_n), 0);
  return ctrl_a;
}

/* The first Object relayed on the audio track opens the subscriber's relay
 * stream (open_uni_stream, not send_uni) without FIN; a second Object on the
 * SAME publisher stream_id appends to that SAME stream_id via stream_send,
 * still without FIN -- no second open_uni_stream call. */
static void test_moqtrun_audio_first_object_opens_then_appends(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  moqtrun_test_reset();
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0 /* fin */);

  CHECK(moqtrun_test_count_kind(5) == 1); /* opened, not send_uni */
  CHECK(moqtrun_test_count_kind(4) == 0);
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  CHECK(opened->fin == 0);
  u64 relay_stream_id = opened->stream_id;

  u8         payload1 = 9;
  wired_span p1       = wired_span_of(&payload1, 1);
  u8         second[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        second_off = 0;
  moqdata_obj_put(wired_mspan_of(second, sizeof second), &second_off, 1, p1);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0 /* fin */);

  CHECK(moqtrun_test_count_kind(5) == 0); /* no second stream opened */
  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* appended = moqtrun_test_last_kind(3);
  CHECK(appended->stream_id == relay_stream_id);
  CHECK(appended->fin == 0);
}

/* Establishes SESS_A publishing chat+audio+screen and SESS_B subscribed to
 * screen, returning ctrl_a -- the screen twin of
 * moqtrun_test_setup_audio_relay, proving relays[] is set up identically
 * for a third, differently-named track. */
static u64 moqtrun_test_setup_screen_relay(wired_moqt_hub* hub) {
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  moqtrun_test_publish_alice_screen(hub, ctrl_a);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_screen[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_screen_n = moqtrun_test_subscribe_screen_msg(sub_screen);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_screen, sub_screen_n), 0);
  return ctrl_a;
}

/* Screen's own twin of test_moqtrun_audio_first_object_opens_then_appends:
 * the first Object relayed on the SCREEN track opens the subscriber's
 * relay stream (open_uni_stream, no FIN) and a second Object on the same
 * publisher stream_id appends to that same stream_id (stream_send, still
 * no FIN) -- proving a screen-share relay behaves exactly like the
 * long-lived audio relay, and that its relays[] slot (tracks[2], distinct
 * from audio's tracks[1]) is genuinely independent: this track was never
 * touched by the audio setup/append calls above. */
static void test_moqtrun_screen_first_object_opens_then_appends(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_screen_relay(hub);

  moqtrun_test_reset();
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x03, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0 /* fin */);

  CHECK(moqtrun_test_count_kind(5) == 1); /* opened, not send_uni */
  CHECK(moqtrun_test_count_kind(4) == 0);
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  CHECK(opened->fin == 0);
  u64 relay_stream_id = opened->stream_id;

  u8         payload1 = 9;
  wired_span p1       = wired_span_of(&payload1, 1);
  u8         second[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        second_off = 0;
  moqdata_obj_put(wired_mspan_of(second, sizeof second), &second_off, 1, p1);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0 /* fin */);

  CHECK(moqtrun_test_count_kind(5) == 0); /* no second stream opened */
  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* appended = moqtrun_test_last_kind(3);
  CHECK(appended->stream_id == relay_stream_id);
  CHECK(appended->fin == 0);
}

/* A publisher that drops WITHOUT FINing its relay stream (a crash, or any
 * disconnect mid-share) leaves each subscriber's relay stream open on the
 * transport: the hub's own bookkeeping forgets it (moqtrun_drop_peer_subs),
 * but nothing tells the SUBSCRIBER's session that stream is dead, so their
 * WebTransport stack keeps counting it against their own peer-granted
 * uni-stream limit forever. The publisher's drop ends its subscriptions
 * (draft 10.11), so every such stream is reset (io.stream_reset) then,
 * exactly once -- the re-PUBLISH finds none left -- otherwise every
 * drop+reshare cycle burns one uni-stream slot on every subscriber permanently,
 * until their whole connection eventually runs out and nothing (chat included)
 * can open a new stream to them at all. */
static void test_moqtrun_republish_resets_orphaned_relay_stream(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_screen_relay(hub);

  moqtrun_test_reset();
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x03, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0 /* fin */);
  u64 orphan_stream_id = moqtrun_test_last_kind(5)->stream_id;

  moqtrun_test_reset();
  wired_moqt_on_session_close(hub, SESS_A); /* sharer drops mid-share */
  CHECK(moqtrun_test_count_kind(7) == 1);   /* its subscription ends: reset */
  CHECK(moqtrun_test_last_kind(7)->s == SESS_B);
  CHECK(moqtrun_test_last_kind(7)->stream_id == orphan_stream_id);

  moqtrun_test_reset();
  u64 ctrl_a2 = moqtrun_test_publish_alice(hub); /* rejoin + re-PUBLISH chat */
  moqtrun_test_publish_alice_audio(hub, ctrl_a2);
  moqtrun_test_publish_alice_screen(hub, ctrl_a2);

  CHECK(moqtrun_test_count_kind(7) == 0); /* the orphan is reset exactly once */
}

/* When the publisher's own stream FINs, the subscriber's relay stream is
 * closed (stream_send fin=1) in the same call -- and the NEXT Object (on a
 * fresh publisher stream_id) opens a brand new relay stream rather than
 * appending to the closed one. */
static void test_moqtrun_audio_publisher_fin_closes_and_reopens(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0 /* fin */);

  /* The next whole Object (ID Delta 0, "hi"), then FIN. */
  static const u8 next[] = {0x00, 0x02, 0x68, 0x69};
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(next, sizeof next), 1 /* fin */);

  CHECK(moqtrun_test_count_kind(11) == 0); /* a well-formed stream */
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->fin == 1);
  CHECK(moqtrun_test_count_kind(5) == 0);

  /* A fresh publisher stream_id after the close opens a fresh relay
   * stream, not an append to the now-closed one. */
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 1001, wired_span_of(first, first_n), 0 /* fin */);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_count_kind(3) == 0);
}

/* Chat keeps its pre-existing one-shot-per-Object shape: every relayed chat
 * Object still goes out via send_uni (fresh stream, FIN'd immediately),
 * never open_uni_stream/stream_send -- a regression check that the audio
 * long-lived-stream path did not change chat's relay. */
static void test_moqtrun_chat_still_uses_send_uni_every_object(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* chat's publisher stream is always one-shot, FIN'd */);
  mt_feed(
      hub, SESS_A, 1002,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);

  CHECK(moqtrun_test_count_kind(4) == 2);
  CHECK(moqtrun_test_count_kind(5) == 0);
  CHECK(moqtrun_test_count_kind(3) == 0);
}

/* A stream_send rejection (0 -- the previous round not yet ACKed) drops
 * that one Object silently: no crash, and the relay stream stays bound for
 * the NEXT Object, which appends normally. */
static void test_moqtrun_stream_send_rejection_drops_frame_not_fatal(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  u64 relay_stream_id = moqtrun_test_last_kind(5)->stream_id;

  u8         payload1 = 9;
  wired_span p1       = wired_span_of(&payload1, 1);
  u8         second[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        second_off = 0;
  moqdata_obj_put(wired_mspan_of(second, sizeof second), &second_off, 1, p1);

  g_stream_send_reject_n = 1; /* the next stream_send call is refused */
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0);
  CHECK(
      moqtrun_test_last_kind(3)->stream_id == relay_stream_id); /* attempted */
  CHECK(hub->stat_relay_drop == 1); /* the dropped round is counted */

  /* a 3rd Object still appends to the SAME stream, unaffected by the
   * earlier rejection. */
  u8         payload2 = 10;
  wired_span p2       = wired_span_of(&payload2, 1);
  u8         third[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        third_off = 0;
  moqdata_obj_put(wired_mspan_of(third, sizeof third), &third_off, 1, p2);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(third, third_off), 0);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == relay_stream_id);
  CHECK(moqtrun_test_count_kind(5) == 0); /* still no re-open */
  CHECK(hub->stat_relay_drop == 1 && hub->stat_relay_sent == 1);
}

/* Two subscribers to the same audio track each get their OWN relay stream
 * (distinct stream ids, both bound independently) -- confirming per-sub,
 * not per-track, send_stream_id state. */
static void test_moqtrun_audio_two_subscribers_independent_streams(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_b[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_b_n = moqtrun_test_subscribe_audio_msg(sub_b);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_b, sub_b_n), 0);

  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_c[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_c_n = moqtrun_test_subscribe_audio_msg(sub_c);
  mt_feed(hub, SESS_C, ctrl_c, wired_span_of(sub_c, sub_c_n), 0);

  moqtrun_test_reset();
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);

  CHECK(moqtrun_test_count_kind(5) == 2); /* one open per subscriber */
  u64 sid_b = 0, sid_c = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 5) {
      continue;
    }
    if (g_calls[i].s == SESS_B) {
      sid_b = g_calls[i].stream_id;
    }
    if (g_calls[i].s == SESS_C) {
      sid_c = g_calls[i].stream_id;
    }
  }
  CHECK(sid_b != 0 && sid_c != 0 && sid_b != sid_c);

  u8         payload1 = 9;
  wired_span p1       = wired_span_of(&payload1, 1);
  u8         second[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        second_off = 0;
  moqdata_obj_put(wired_mspan_of(second, sizeof second), &second_off, 1, p1);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0);
  CHECK(moqtrun_test_count_kind(3) == 2); /* each subscriber's own append */
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 3) {
      continue;
    }
    if (g_calls[i].s == SESS_B) {
      CHECK(g_calls[i].stream_id == sid_b);
    }
    if (g_calls[i].s == SESS_C) {
      CHECK(g_calls[i].stream_id == sid_c);
    }
  }
}

/* A refused one-shot relay open (send_uni returning failure: the
 * receiver's send slots or stream limit exhausted) loses that ONE
 * subscriber's copy of the message -- it must be counted in
 * stat_open_drop (never silent), while the other subscriber's copy still
 * goes out. */
static void test_moqtrun_send_uni_failure_counts_open_drop(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_C, ctrl_c,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  g_send_uni_fail_n = 1; /* the FIRST subscriber's open is refused */
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1 /* one-shot: data + FIN together */);
  CHECK(moqtrun_test_count_kind(4) == 2); /* both sends attempted */
  CHECK(hub->stat_open_drop == 1);        /* the refused one is counted */
}

/* A fresh keep-open publisher stream arriving with every relay entry of
 * its track busy is not relayed at all -- that whole stream's payload is
 * lost for EVERY subscriber, so it must be counted (stat_relay_full),
 * never silent. */
static void test_moqtrun_relay_table_full_counts(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  for (usz i = 0; i <= WIRED_MOQTRUN_MAX_RELAYS; i++) {
    mt_feed(
        hub, SESS_A, 999 + 4 * (u64)i,
        wired_span_of(
            g_moqt_data_subgroup_stream_basic,
            G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
        0 /* keep-open: each claims a relay entry */);
  }
  CHECK(moqtrun_test_count_kind(5) == WIRED_MOQTRUN_MAX_RELAYS);
  CHECK(hub->stat_relay_full == 1); /* the one past the table is counted */

  moqtrun_test_reset(); /* the unrelayed stream's reset releases nothing */
  wired_moqt_on_stream_reset(
      hub, SESS_A, 999 + 4 * (u64)WIRED_MOQTRUN_MAX_RELAYS, 1, 0);
  CHECK(moqtrun_test_count_kind(7) == 0);
  for (usz r = 0; r < WIRED_MOQTRUN_MAX_RELAYS; r++) {
    CHECK(hub->peers[0].tracks[0].relays[r].in_use == 1);
  }
}

/* The golden SUBGROUP stream's first delivery on sid, kept open. */
static void mtsink_head(wired_moqt_hub* hub, u64 sid) {
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, sid,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      0);
}

/* A publishes alice, B subscribes, and keep-open streams 999 + 4i claim
 * `full` of alice's relay entries; the call log starts empty. */
static wired_moqtrun_peer* mtsink_setup(wired_moqt_hub* hub, usz full) {
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  for (usz i = 0; i < full; i++) {
    mtsink_head(hub, 999 + 4 * (u64)i);
  }
  moqtrun_test_reset();
  return moqtrun_find_by_wt(hub, SESS_A);
}

#define MTSINK_SID (999 + 4 * (u64)WIRED_MOQTRUN_MAX_RELAYS)

/* Every relay entry busy: the next stream is counted, asked to stop
 * (EXCESSIVE_LOAD) and its later bytes are discarded, never re-classified
 * as a fresh head (which would close A with INVALID_STREAM_HEADER); its
 * FIN releases its record, and a FIN on a relayed stream frees an entry
 * a new stream relays through again. */
static void test_moqtrun_relay_full_sinks_continuation(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  wired_moqtrun_peer* p   = mtsink_setup(hub, WIRED_MOQTRUN_MAX_RELAYS);
  mtsink_head(hub, MTSINK_SID);
  CHECK(hub->stat_relay_full == 1);
  CHECK(moqtrun_test_count_kind(13) == 1);
  const moqtrun_test_call* c = moqtrun_test_last_kind(13);
  CHECK(c && c->stream_id == MTSINK_SID && c->fin == 0x9);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, MTSINK_SID, wired_span_of(mtsink_mid, 2), 0);
  CHECK(moqtrun_test_count_kind(11) == 0 && !p->closing);
  CHECK(moqtrun_test_count_kind(3) == 0 && moqtrun_test_count_kind(5) == 0);
  CHECK(moqtrun_sink_has(p, MTSINK_SID));
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, MTSINK_SID, wired_span_of(0, 0), 1);
  CHECK(!moqtrun_sink_has(p, MTSINK_SID));
  wired_moqt_on_stream_data_direct(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  mtsink_head(hub, MTSINK_SID + 4);
  CHECK(moqtrun_test_count_kind(5) == 1 && hub->stat_relay_full == 1);
  CHECK(moqtrun_test_count_kind(11) == 0);
}

/* The unrelayed stream's RESET_STREAM releases its record too. */
static void test_moqtrun_relay_full_sink_reset_frees(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  wired_moqtrun_peer* p   = mtsink_setup(hub, WIRED_MOQTRUN_MAX_RELAYS);
  mtsink_head(hub, MTSINK_SID);
  CHECK(moqtrun_sink_has(p, MTSINK_SID));
  wired_moqt_on_stream_reset(hub, SESS_A, MTSINK_SID, 1, 0);
  CHECK(!moqtrun_sink_has(p, MTSINK_SID));
  CHECK(moqtrun_test_count_kind(11) == 0);
}

/* RFC 9000 2.2: a head split across deliveries waits in p->pre; that
 * stream's reset frees the slot, so a later split head is kept there,
 * completed and relayed. */
static void test_moqtrun_pre_reset_frees_slot(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  wired_moqtrun_peer* p   = mtsink_setup(hub, 0);
  const u8*           g   = g_moqt_data_subgroup_stream_basic;
  usz                 n   = G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN;
  wired_moqt_on_stream_data_direct(hub, SESS_A, 1002, wired_span_of(g, 1), 0);
  CHECK(p->pre_n == 1);
  wired_moqt_on_stream_reset(hub, SESS_A, 1002, 1, 0);
  CHECK(p->pre_n == 0);
  wired_moqt_on_stream_data_direct(hub, SESS_A, 1006, wired_span_of(g, 1), 0);
  CHECK(p->pre_n == 1 && p->pre_sid == 1006);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 1006, wired_span_of(g + 1, n - 1), 0);
  CHECK(moqtrun_test_count_kind(5) == 1 && moqtrun_test_count_kind(11) == 0);
}

/* Two heads split at once: the second finds p->pre taken, so it is asked
 * to stop and its rest discarded -- not read as a fresh head -- while
 * the first completes and relays. */
static void test_moqtrun_pre_busy_second_split_sinks(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  wired_moqtrun_peer* p   = mtsink_setup(hub, 0);
  const u8*           g   = g_moqt_data_subgroup_stream_basic;
  usz                 n   = G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN;
  wired_moqt_on_stream_data_direct(hub, SESS_A, 1002, wired_span_of(g, 1), 0);
  wired_moqt_on_stream_data_direct(hub, SESS_A, 1006, wired_span_of(g, 1), 0);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 1006, wired_span_of(g + 1, n - 1), 0);
  CHECK(moqtrun_test_count_kind(11) == 0 && !p->closing);
  CHECK(moqtrun_test_count_kind(13) == 1 && moqtrun_sink_has(p, 1006));
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 1002, wired_span_of(g + 1, n - 1), 0);
  CHECK(moqtrun_test_count_kind(5) == 1 && moqtrun_test_count_kind(11) == 0);
}

/* ===================== 8b. busy-streak shed (stale backlog -> reset)
 * ===================== */

/* One header-less Object round (payload byte v) on publisher stream
 * pub_sid -- an append to an already-started relay. */
static void moqtrun_test_send_audio_round(
    wired_moqt_hub* hub, u64 pub_sid, u8 v) {
  u8         buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        off = 0;
  wired_span p   = wired_span_of(&v, 1);
  moqdata_obj_put(wired_mspan_of(buf, sizeof buf), &off, 1, p);
  mt_feed(hub, SESS_A, pub_sid, wired_span_of(buf, off), 0);
}

/* Starts the audio relay (SESS_A publishing, SESS_B subscribed, first
 * Object delivered) and returns the subscriber-side relay stream id. */
static u64 moqtrun_test_start_busy_fixture(wired_moqt_hub* hub) {
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  return moqtrun_test_last_kind(5)->stream_id;
}

/* Sustained busy sheds the stream at the threshold, not before: K-1
 * consecutive refused rounds leave it bound (a transient burst must not
 * churn streams), the K-th refusal resets it exactly once (stream_reset on
 * the relay stream's own id, counted in stat_relay_reset), and the NEXT
 * round re-opens a fresh stream carrying the saved SUBGROUP_HEADER alone
 * -- the same late-open path a late subscriber takes, so the client's
 * decoder sees a well-formed stream head at the newest frame. */
static void test_moqtrun_busy_streak_sheds_after_threshold(void) {
  wired_moqt_hub* hub              = &mt_hub_shared;
  u64             relay_stream_id  = moqtrun_test_start_busy_fixture(hub);
  const wired_moqtrun_relay* relay = &hub->peers[0].tracks[1].relays[0];

  moqtrun_test_reset();
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY - 1;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY - 1; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  CHECK(moqtrun_test_count_kind(7) == 0); /* K-1: still bound */
  CHECK(hub->stat_relay_reset == 0);

  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  moqtrun_test_send_audio_round(hub, 999, 9); /* K-th refusal */
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->stream_id == relay_stream_id);
  CHECK(moqtrun_test_last_kind(7)->s == SESS_B);
  CHECK(hub->stat_relay_reset == 1);

  /* Next round: late-open with the saved header, no append to the dead
   * stream. */
  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 10);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_count_kind(3) == 0);
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  CHECK(opened->payload_len == relay->hdr_len);
  CHECK(opened->payload[0] == (relay->hdr[0] & ~0x40)); /* mid-subgroup */
  for (usz i = 1; i < opened->payload_len; i++) {
    CHECK(opened->payload[i] == relay->hdr[i]);
  }

  /* And the round after that appends normally to the fresh stream. */
  u64 fresh_id = opened->stream_id;
  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 11);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == fresh_id);
}

/* An accepted round in the middle of a busy run zeroes the streak: two
 * separated sub-threshold bursts never add up to a shed. */
static void test_moqtrun_busy_streak_success_resets(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_busy_fixture(hub);

  moqtrun_test_reset();
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY - 1;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY - 1; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  moqtrun_test_send_audio_round(hub, 999, 20); /* accepted: streak -> 0 */
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY - 1;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY - 1; v++) {
    moqtrun_test_send_audio_round(hub, 999, (u8)(30 + v));
  }
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(hub->stat_relay_reset == 0);
}

/* After a shed, the publisher's own bare FIN must NOT be forwarded to the
 * abandoned stream id: the subscriber slot is unbound, and a FIN-only
 * round never late-opens a stream just to close it. */
static void test_moqtrun_shed_stream_skips_publisher_fin(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_busy_fixture(hub);

  moqtrun_test_reset();
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  CHECK(moqtrun_test_count_kind(7) == 1); /* shed happened */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_count_kind(6) == 0); /* no stream_fin on the dead id */
  CHECK(moqtrun_test_count_kind(3) == 0);
}

/* Opens publisher stream pub_sid on the audio track at Group group and
 * returns the subscriber-side relay stream it opened. */
static u64 moqtrun_test_open_audio_group(
    wired_moqt_hub* hub, u64 pub_sid, u8 group) {
  u8  head[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n   = moqtrun_test_subgroup_with_alias(0x02, head);
  head[2] = group;
  mt_feed(hub, SESS_A, pub_sid, wired_span_of(head, n), 0);
  return moqtrun_test_last_kind(5)->stream_id;
}

/* A newer Group's stream resets the subscriber's stream of the older one
 * even after the publisher FIN'd it: its unsent backlog is stale, and
 * draining it first would hold the newer Group back. */
static void test_moqtrun_newer_group_resets_finished_older_stream(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->newest_group_only = 1;
  moqtrun_test_setup_audio_relay(hub);
  u64 old_sid = moqtrun_test_open_audio_group(hub, 999, 0);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);

  moqtrun_test_reset();
  u64 new_sid = moqtrun_test_open_audio_group(hub, 1003, 1);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->stream_id == old_sid);
  CHECK(moqtrun_test_last_kind(7)->s == SESS_B);
  CHECK(new_sid != old_sid);
}

/* An older Group's publisher stream still open when a newer one starts:
 * its subscriber stream is reset once and its later rounds go nowhere --
 * no append to the dead stream, no late re-open of the stale Group. */
static void test_moqtrun_newer_group_cuts_open_older_relay(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->newest_group_only = 1;
  moqtrun_test_setup_audio_relay(hub);
  u64 old_sid = moqtrun_test_open_audio_group(hub, 999, 0);
  moqtrun_test_open_audio_group(hub, 1003, 1);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 7);
  moqtrun_test_send_audio_round(hub, 999, 8);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_count_kind(3) == 0); /* no append */
  CHECK(moqtrun_test_count_kind(5) == 0); /* no re-open */
  CHECK(moqtrun_test_count_kind(6) == 0); /* no FIN on the dead id */
  CHECK(old_sid != 0);
}

/* draft-22 7.4: "A relay MUST NOT reorder or drop objects received on a
 * multi-object stream" -- by default a newer Group's stream leaves the
 * older one alone, and the older publisher stream's later rounds still
 * reach the subscriber. */
static void test_moqtrun_newer_group_keeps_older_by_default(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_open_audio_group(hub, 999, 0);
  moqtrun_test_open_audio_group(hub, 1003, 1);
  CHECK(moqtrun_test_count_kind(7) == 0);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 7);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_count_kind(7) == 0);
}

/* A reliable (ring-backed) track delivers every Group whole: a newer
 * Group's stream resets nothing. */
static void test_moqtrun_newer_group_keeps_reliable_stream(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100;
  moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_open_audio_group(hub, 999, 0);
  moqtrun_test_reset();
  moqtrun_test_open_audio_group(hub, 1003, 1);
  moqtrun_test_send_audio_round(hub, 999, 7);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_count_kind(7) == 0);
}

/* A re-PUBLISH restarts Group numbering: the new incarnation's Group 0
 * is not stale against the old one's Group 5. */
static void test_moqtrun_republish_forgets_newest_group(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_open_audio_group(hub, 999, 5);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  moqtrun_test_reset();
  moqtrun_test_open_audio_group(hub, 1003, 0);
  moqtrun_test_send_audio_round(hub, 1003, 7);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_count_kind(3) == 1);
}

/* A second stream of the same Group leaves the first alone. */
static void test_moqtrun_same_group_stream_keeps_sibling(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_open_audio_group(hub, 999, 3);
  moqtrun_test_reset();
  moqtrun_test_open_audio_group(hub, 1003, 3);
  CHECK(moqtrun_test_count_kind(7) == 0);
}

/* The streak is per subscriber: starving ONE subscriber's session sheds
 * only that subscriber's stream -- the healthy peer's stream keeps
 * receiving every round untouched. */
static void test_moqtrun_busy_shed_isolated_per_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_b[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_b_n = moqtrun_test_subscribe_audio_msg(sub_b);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_b, sub_b_n), 0);
  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_c[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_c_n = moqtrun_test_subscribe_audio_msg(sub_c);
  mt_feed(hub, SESS_C, ctrl_c, wired_span_of(sub_c, sub_c_n), 0);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B; /* starve B only */
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->s == SESS_B);
  CHECK(hub->stat_relay_reset == 1);
  /* C received every round; only B's sends were refused. */
  usz c_sends = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == 3 && g_calls[i].s == SESS_C) {
      c_sends++;
    }
  }
  CHECK(c_sends == WIRED_MOQTRUN_RESET_AFTER_BUSY);
}

/* io.stream_reset returning 0 (the SDK's reset latch full this step) keeps
 * the stream bound and retries the shed on the NEXT busy round -- and once
 * the reset is finally accepted, the shed completes (fresh late-open
 * afterward). The refusal never half-applies. */
static void test_moqtrun_shed_refused_retries_next_round(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_busy_fixture(hub);

  moqtrun_test_reset();
  g_stream_reset_ret     = 0; /* SDK refuses the reset */
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY + 1;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  CHECK(moqtrun_test_count_kind(7) == 1); /* attempted, refused */
  CHECK(hub->stat_relay_reset == 0);
  moqtrun_test_send_audio_round(hub, 999, 20); /* still busy: retried */
  CHECK(moqtrun_test_count_kind(7) == 2);
  CHECK(hub->stat_relay_reset == 0);

  g_stream_reset_ret     = 1; /* latch drained: reset now accepted */
  g_stream_send_reject_n = 1;
  moqtrun_test_send_audio_round(hub, 999, 21);
  CHECK(moqtrun_test_count_kind(7) == 3);
  CHECK(hub->stat_relay_reset == 1);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 22);
  CHECK(moqtrun_test_count_kind(5) == 1); /* fresh late-open */
}

/* A re-PUBLISH (rejoin) clears every relay -- and with them any
 * accumulated busy streak: the fresh incarnation's first refused round
 * starts counting from zero, not from the dead relay's leftovers. */
static void test_moqtrun_republish_clears_busy_streak(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_b[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_b_n = moqtrun_test_subscribe_audio_msg(sub_b);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_b, sub_b_n), 0);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);

  moqtrun_test_reset();
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY - 1;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY - 1; v++) {
    moqtrun_test_send_audio_round(hub, 999, v); /* streak at K-1 */
  }

  moqtrun_test_publish_alice_audio(hub, ctrl_a); /* rejoin: relays clear */
  mt_feed(hub, SESS_A, 1001, wired_span_of(first, first_n), 0);

  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  moqtrun_test_send_audio_round(hub, 1001, 20);
  CHECK(moqtrun_test_count_kind(7) == 0); /* fresh streak: 1 of K, no shed */
  CHECK(hub->stat_relay_reset == 0);
}

/* A real browser's write()+close() can land as TWO separate wired_moqt_
 * on_stream_data calls: the message bytes (fin=0), then a byte-less
 * fin=1 call carrying only the stream's own FIN (confirmed against a real
 * WebTransport client -- see moqtrun_is_bare_fin's doc). Even for chat
 * (whose publisher stream is conceptually one-shot), the FIRST call's
 * fin=0 means it cannot yet be relayed via send_uni -- it must open the
 * subscriber's stream and wait, same as audio's first frame -- and the
 * bare-FIN second call must close that stream via stream_fin, not
 * stream_send (which never accepts an empty payload). */
static void test_moqtrun_chat_split_data_then_bare_fin_relays_and_closes(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      0 /* data, no fin yet */);

  CHECK(moqtrun_test_count_kind(5) == 1); /* opened, held open */
  CHECK(moqtrun_test_count_kind(4) == 0); /* not yet a one-shot send_uni */
  u64 relay_stream_id = moqtrun_test_last_kind(5)->stream_id;

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1 /* bare FIN, no bytes */);

  CHECK(moqtrun_test_count_kind(6) == 1); /* stream_fin, not stream_send */
  CHECK(moqtrun_test_last_kind(6)->stream_id == relay_stream_id);
  CHECK(moqtrun_test_count_kind(3) == 0);
}

/* Same split as above, but for audio's long-lived stream mid-call: a
 * bare-FIN call on a stream that already appended at least one Object
 * still closes via stream_fin, not a rejected empty stream_send. */
static void test_moqtrun_audio_split_data_then_bare_fin_closes(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  u64 relay_stream_id = moqtrun_test_last_kind(5)->stream_id;

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);

  CHECK(moqtrun_test_count_kind(6) == 1);
  CHECK(moqtrun_test_last_kind(6)->stream_id == relay_stream_id);
  CHECK(moqtrun_test_count_kind(3) == 0);

  /* The next Object (fresh publisher stream_id) opens a new relay stream,
   * confirming the closed one was actually unbound. */
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 1001, wired_span_of(first, first_n), 0);
  CHECK(moqtrun_test_count_kind(5) == 1);
}

/* Two chat messages whose publisher streams OVERLAP: msg2's data arrives
 * before msg1's bare FIN (a real browser sends each message's data and FIN
 * as separate calls, and cross-stream delivery order is not guaranteed --
 * under concurrent voice traffic this interleaving happens routinely).
 * Each message must ride its OWN relay stream, and EACH stream must be
 * closed by its own publisher's FIN -- the pre-relay-map design bound one
 * stream per track/sub, so msg2 got appended onto msg1's still-open relay
 * stream and msg1's late FIN resolved to nothing, wedging the subscriber's
 * read-to-EOF forever (observed as near-100% chat loss with voice on). */
static void test_moqtrun_interleaved_chat_messages_close_independently(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  /* msg1 data (fin=0, publisher stream 999) -> opens relay stream A. */
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      0);
  CHECK(moqtrun_test_count_kind(5) == 1);
  u64 relay_a = moqtrun_test_last_kind(5)->stream_id;

  /* msg2 data (fin=0, publisher stream 1003) arrives BEFORE msg1's FIN ->
   * must open its OWN relay stream B, never append onto A. (No reset here:
   * moqtrun_test_reset would rewind the stub's stream-id counter and hand B
   * the same id as A, breaking the identity check below.) */
  mt_feed(
      hub, SESS_A, 1003,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      0);
  CHECK(moqtrun_test_count_kind(5) == 2);
  CHECK(moqtrun_test_count_kind(3) == 0); /* no append onto A */
  u64 relay_b = moqtrun_test_last_kind(5)->stream_id;
  CHECK(relay_b != relay_a);

  /* msg1's late bare FIN (999) still closes A -- not B, not nothing. */
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_count_kind(6) == 1);
  CHECK(moqtrun_test_last_kind(6)->stream_id == relay_a);

  /* msg2's bare FIN (1003) closes B. */
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 1003, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_count_kind(6) == 1);
  CHECK(moqtrun_test_last_kind(6)->stream_id == relay_b);
}

/* A subscriber that joins AFTER the audio publisher's long-lived stream
 * already started (the real app's normal order: voice starts streaming the
 * moment a client connects, before any peer has subscribed) still gets a
 * relay stream -- opened late, carrying the saved SUBGROUP_HEADER alone
 * (FIRST_OBJECT cleared), with later rounds appending normally. Without the
 * late open, the whole call stayed silent for everyone who wasn't subscribed at
 * the instant of the very first Opus frame (observed as decodedFrameCounts=0 in
 * e2e). */
static void test_moqtrun_late_subscriber_gets_late_opened_stream(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  /* First voice frame arrives with NO subscriber yet: nothing opens, but
   * the relay entry (and its saved header) is recorded. */
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  CHECK(moqtrun_test_count_kind(5) == 0);

  /* Now SESS_B subscribes to the audio track. */
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_audio, sub_audio_n), 0);

  /* Next frame (bare Object, same publisher stream): late-opens B's relay
   * stream carrying the saved SUBGROUP_HEADER alone. The header here is
   * the golden stream's first 2 bytes (Type 0x70 rewritten alias 0x02 --
   * Group ID rides mode 0b00's explicit field within those bytes for this
   * golden vector's small values). */
  u8         payload1 = 9;
  wired_span p1       = wired_span_of(&payload1, 1);
  u8         second[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        second_off = 0;
  moqdata_obj_put(wired_mspan_of(second, sizeof second), &second_off, 1, p1);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0);
  CHECK(moqtrun_test_count_kind(5) == 1); /* late open, header only */
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  CHECK(opened->s == SESS_B);
  CHECK(opened->payload_len > 0);
  CHECK(opened->payload_len < first_n); /* header alone, no Objects */
  /* The stream's own header bytes, FIRST_OBJECT (0x40) cleared: this
   * stream starts mid-subgroup (draft-22 2.2 / 11.3.1). */
  CHECK(opened->payload[0] == (first[0] & ~0x40));
  for (usz i = 1; i < opened->payload_len; i++) {
    CHECK(opened->payload[i] == first[i]);
  }
  u64 late_sid = opened->stream_id;

  /* The round after that appends to the late-opened stream normally. */
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(second, second_off), 0);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == late_sid);
  CHECK(moqtrun_test_count_kind(5) == 0);
  /* Its first Object is the late stream's first: the subscriber reads its
   * Object ID Delta as the Object ID (11.3.1), so the hub re-framed it to
   * the absolute ID the publisher's chain reached. */
  const moqtrun_test_call* app = moqtrun_test_last_kind(3);
  moqdata_objseq           seq = moqdata_objseq_of(first[0]);
  moqdata_obj              obj;
  usz                      off = 0;
  CHECK(
      moqdata_obj_take(
          wired_span_of(app->payload, app->payload_len), &off, &seq, &obj) ==
      MOQDATA_OK);
  CHECK(obj.object_id == hub->peers[0].tracks[1].relays[0].seq.prev_id);
  CHECK(off == app->payload_len);
}

/* Subgroup ID mode 0b01 (Subgroup ID = the stream's first Object ID,
 * 11.3.1): a late-opened stream's first Object is a later one, so the hub
 * spells the Subgroup ID out (mode 0b10) in the late-open header. */
static void test_moqtrun_late_open_sgid_mode1_explicit(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz            n = 0;
  u8             v = 7;
  moqdata_subhdr h = {0};
  h.type           = 0x72; /* FIRST_OBJECT, default priority, mode 0b01 */
  h.track_alias    = 0x02;
  moqdata_subhdr_put(wired_mspan_of(buf, sizeof buf), &n, &h);
  moqdata_obj_put(wired_mspan_of(buf, sizeof buf), &n, 5, wired_span_of(&v, 1));
  mt_feed(hub, SESS_A, 999, wired_span_of(buf, n), 0);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub_audio, sub_audio_n), 0);
  n = 0;
  moqdata_obj_put(wired_mspan_of(buf, sizeof buf), &n, 0, wired_span_of(&v, 1));
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(buf, n), 0);
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  moqdata_subhdr           got;
  usz                      off = 0;
  CHECK(opened != 0);
  CHECK(
      moqdata_subhdr_take(
          wired_span_of(opened->payload, opened->payload_len), &off, &got) ==
      MOQDATA_OK);
  CHECK(!got.subgroup_id_pending && got.subgroup_id == 5);
}

/* draft-18 5.1 ("A publisher SHOULD begin sending incomplete objects when
 * available"): an Object split across two deliveries goes out as it
 * arrives once its header is in -- its head now, the rest on completion,
 * never a byte twice (moqtrun_cut.c). */
static void test_moqtrun_torn_object_cut_through(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);

  /* One 5-byte-payload Object, split mid-payload across two deliveries. */
  u8  payload[5] = {1, 2, 3, 4, 5};
  u8  obj[MOQTRUN_TEST_MAX_PAYLOAD];
  usz obj_n = 0;
  moqdata_obj_put(
      wired_mspan_of(obj, sizeof obj), &obj_n, 1, wired_span_of(payload, 5));
  usz cut = obj_n - 3; /* tear inside the payload */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(obj, cut), 0);
  CHECK(moqtrun_test_sends_are(obj, cut)); /* header in: its head goes out */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(obj + cut, obj_n - cut), 0);
  CHECK(moqtrun_test_sends_are(obj + cut, obj_n - cut)); /* only the rest */
}

/* Deliveries [head of A] / [rest of A][B][head of C] / [rest of C] go out
 * exactly as they arrive (draft-18 5.1): every round's bytes continue the
 * subscriber stream where the previous one stopped. */
static void test_moqtrun_relay_forwards_bytes_as_they_arrive(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);

  u8  pa[3] = {0xA, 0xA, 0xA};
  u8  pb[4] = {0xB, 0xB, 0xB, 0xB};
  u8  pc[5] = {0xC, 0xC, 0xC, 0xC, 0xC};
  u8  abc[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = 0;
  moqdata_obj_put(wired_mspan_of(abc, sizeof abc), &n, 1, wired_span_of(pa, 3));
  usz a_end = n;
  moqdata_obj_put(wired_mspan_of(abc, sizeof abc), &n, 1, wired_span_of(pb, 4));
  usz b_end = n;
  moqdata_obj_put(wired_mspan_of(abc, sizeof abc), &n, 1, wired_span_of(pc, 5));
  usz cut1 = a_end - 2; /* first delivery tears inside A */
  usz cut2 = b_end + 3; /* second delivery ends inside C */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(abc, cut1), 0);
  CHECK(moqtrun_test_sends_are(abc, cut1));

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(abc + cut1, cut2 - cut1), 0);
  CHECK(moqtrun_test_count_kind(3) == 2); /* rest of A + B, then C's head */
  CHECK(moqtrun_test_sends_are(abc + cut1, cut2 - cut1));

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(abc + cut2, n - cut2), 0);
  CHECK(moqtrun_test_sends_are(abc + cut2, n - cut2)); /* C completes */
}

/* The OPENING delivery can be torn too: header + one whole Object + the
 * head of a second. The relay stream opens carrying the whole-Object
 * prefix, the torn head follows it at once (draft-18 5.1), and the next
 * delivery sends only the rest. */
static void test_moqtrun_fresh_delivery_tail_cut_through(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  wire[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_subgroup_with_alias(0x02, wire); /* header + 1 obj */
  usz whole_end = n;
  u8  p2[4]     = {9, 9, 9, 9};
  moqdata_obj_put(
      wired_mspan_of(wire, sizeof wire), &n, 1, wired_span_of(p2, 4));
  usz cut = whole_end + 2; /* tear inside the 2nd Object */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(wire, cut), 0);
  CHECK(moqtrun_test_count_kind(5) == 1);
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  CHECK(opened->payload_len == whole_end); /* torn tail not in the open */
  for (usz i = 0; i < whole_end; i++) {
    CHECK(opened->payload[i] == wire[i]);
  }

  CHECK(moqtrun_test_sends_are(wire + whole_end, cut - whole_end));

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(wire + cut, n - cut), 0);
  CHECK(moqtrun_test_sends_are(wire + cut, n - cut));
}

/* The OPENING delivery can even be torn before its FIRST Object completes
 * (a 200KB attachment's first slice easily ends mid-Object): with no FIN,
 * the header alone is worth accepting -- the relay opens each subscriber's
 * stream carrying just the header, holds the torn head as the first
 * fragment, and the next delivery completes it. Dropping the stream here
 * would orphan every later (header-less) delivery on it. */
static void test_moqtrun_fresh_torn_first_object_accepted(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8  wire[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n        = moqtrun_test_subgroup_with_alias(0x02, wire); /* hdr + obj0 */
  usz obj0_end = n;
  usz hdr_end  = 0;
  moqdata_subhdr hdr;
  CHECK(
      moqdata_subhdr_take(wired_span_of(wire, n), &hdr_end, &hdr) ==
      MOQDATA_OK);
  u8 p2[4] = {9, 9, 9, 9};
  moqdata_obj_put(
      wired_mspan_of(wire, sizeof wire), &n, 1, wired_span_of(p2, 4));
  usz cut = (hdr_end + obj0_end) / 2; /* tear inside Object 0 */
  CHECK(hdr_end < cut && cut < obj0_end);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(wire, cut), 0);
  CHECK(moqtrun_test_count_kind(5) == 1); /* opened despite 0 whole Objects */
  const moqtrun_test_call* opened = moqtrun_test_last_kind(5);
  CHECK(opened->payload_len == hdr_end); /* header alone, torn head held */
  for (usz i = 0; i < hdr_end; i++) {
    CHECK(opened->payload[i] == wire[i]);
  }

  CHECK(moqtrun_test_sends_are(wire + hdr_end, cut - hdr_end)); /* 5.1 */

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(wire + cut, n - cut), 0);
  CHECK(moqtrun_test_count_kind(5) == 0); /* same stream, no reopen */
  CHECK(moqtrun_test_sends_are(wire + cut, n - cut)); /* in order */
}

/* A one-shot delivery (FIN with the data) whose Objects are ALL torn has
 * no continuation coming: header + zero complete Objects relays nothing --
 * no one-shot send, no stream opened -- and the FIN mid-Object closes the
 * session PROTOCOL_VIOLATION (draft-19 11.4). */
static void test_moqtrun_fresh_oneshot_no_object_discarded(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);

  u8             wire[MOQTRUN_TEST_MAX_PAYLOAD];
  usz            n       = moqtrun_test_subgroup_with_alias(0x02, wire);
  usz            hdr_end = 0;
  moqdata_subhdr hdr;
  CHECK(
      moqdata_subhdr_take(wired_span_of(wire, n), &hdr_end, &hdr) ==
      MOQDATA_OK);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(wire, hdr_end + 1), 1 /* fin */);
  CHECK(g_n_calls == 1); /* nothing complete, nothing sent: only the close */
  CHECK(
      moqtrun_test_close_code() == mt_cc(WIRED_MOQTRUN_CLOSE_TRUNCATED_OBJECT));
}

/* An undeliverable tail larger than one whole relayable Object is dropped
 * (torn frame for that stream) and counted on the hub; an in-bounds tail is
 * saved without touching the counter. */
static void test_moqtrun_frag_overflow_counted(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  static u8           tail[WIRED_MOQTRUN_RELAY_FRAG_MAX + 1];
  wired_moqtrun_relay relay = {0};
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_relay_save_frag(hub, &relay, tail, sizeof tail, 0);
  CHECK(relay.frag_len == 0 && hub->stat_frag_drop == 1);
  moqtrun_relay_save_frag(hub, &relay, tail, 3, 0);
  CHECK(relay.frag_len == 3 && hub->stat_frag_drop == 1);
}

/* Writes Object 1 (the golden stream's next Object) framed to exactly
 * obj_bytes on the wire -- Object ID Delta + Payload Length + payload, the
 * unit the held-fragment limit counts -- and returns its length. */
static usz moqtrun_test_big_object(usz obj_bytes, u8* out) {
  static u8 pay[WIRED_MOQTRUN_RELAY_FRAG_MAX + 1];
  usz       n = 0;
  for (usz i = 0; i < sizeof pay; i++) {
    pay[i] = (u8)(i * 7);
  }
  usz guess = obj_bytes - 4; /* same Payload Length width as the end */
  moqdata_obj_put(
      wired_mspan_of(out, obj_bytes + 8), &n, 1, wired_span_of(pay, guess));
  usz frame = n - guess;
  n         = 0;
  moqdata_obj_put(
      wired_mspan_of(out, obj_bytes + 8), &n, 1,
      wired_span_of(pay, obj_bytes - frame));
  return n;
}

/* Opens publisher stream sid on alias (header + Object 0 whole), then
 * delivers the first head bytes of obj: the relay now holds a fragment. */
static void moqtrun_test_open_torn(
    wired_moqt_hub* hub, u8 alias, u64 sid, const u8* obj, usz head) {
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_subgroup_with_alias(alias, first);
  mt_feed(hub, SESS_A, sid, wired_span_of(first, n), 0);
  mt_feed(hub, SESS_A, sid, wired_span_of(obj, head), 0);
}

static void moqtrun_test_subscribe_audio_as(
    wired_moqt_hub* hub, wired_wt_session* sess);

/* Delivers one small whole Object on publisher stream sid. */
static void moqtrun_test_send_small_obj(wired_moqt_hub* hub, u64 sid) {
  u8  pay[3] = {1, 2, 3};
  u8  buf[16];
  usz n = 0;
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &n, 1, wired_span_of(pay, 3));
  mt_feed(hub, SESS_A, sid, wired_span_of(buf, n), 0);
}

static usz moqtrun_test_frag_free(const wired_moqt_hub* hub) {
  usz n = 0;
  for (usz i = 0; i < WIRED_MOQTRUN_FRAG_POOL; i++) {
    n += (usz)moqtrun_frag_slot_free(hub, i);
  }
  return n;
}

/* Held fragments share one hub-wide pool: with every buffer taken by a
 * torn Object, the next stream's torn Object is dropped and counted (the
 * over-limit rule) and that stream stops relaying -- its subscriber stream
 * is reset and its later bytes, now mid-Object, are never forwarded --
 * while the streams that hold a buffer still complete their Objects
 * intact and give the buffer back on completion. */
static void test_moqtrun_frag_pool_exhaustion_drops_extra(void) {
  static u8       obj[WIRED_MOQTRUN_RELAY_FRAG_MAX + 8];
  static const u8 alias[WIRED_MOQTRUN_FRAG_POOL + 1] = {3, 3, 3, 3, 1,
                                                        1, 1, 1, 2};
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_screen_relay(hub);
  moqtrun_test_subscribe_audio_as(hub, SESS_C);
  usz n = moqtrun_test_big_object(WIRED_MOQTRUN_RELAY_FRAG_MAX, obj);
  CHECK(n == WIRED_MOQTRUN_RELAY_FRAG_MAX);
  for (usz i = 0; i <= WIRED_MOQTRUN_FRAG_POOL; i++) {
    moqtrun_test_open_torn(hub, alias[i], 999 + 4 * i, obj, n - 1);
  }
  CHECK(hub->stat_frag_drop == 1); /* only the 9th found no buffer */
  CHECK(moqtrun_test_frag_free(hub) == 0);
  CHECK(moqtrun_test_count_kind(7) == 1); /* the 9th's subscriber stream */
  CHECK(moqtrun_test_last_kind(7)->s == SESS_C);

  moqtrun_test_reset();
  for (usz i = 0; i < 4; i++) { /* the screen streams complete their Object */
    mt_feed(hub, SESS_A, 999 + 4 * i, wired_span_of(obj + n - 1, 1), 0);
  }
  CHECK(moqtrun_test_count_kind(3) == 4); /* the head went out (5.1) */
  u64 want = moqtrun_test_fnv1a64(MOQTRUN_TEST_FNV1A64_SEED, obj + n - 1, 1);
  for (usz i = 0; i < g_n_calls; i++) {
    CHECK(g_calls[i].kind != 3 || g_calls[i].payload_hash == want);
  }
  CHECK(moqtrun_test_frag_free(hub) == 4);

  moqtrun_test_reset(); /* the dropped stream's later bytes go nowhere */
  mt_feed(
      hub, SESS_A, 999 + 4 * WIRED_MOQTRUN_FRAG_POOL,
      wired_span_of(obj + n - 1, 1), 0);
  moqtrun_test_send_small_obj(hub, 999 + 4 * WIRED_MOQTRUN_FRAG_POOL);
  CHECK(g_n_calls == 0);
}

/* A held fragment's buffer goes back to the pool when its publisher
 * stream is reset and when the publisher's session closes. */
static void test_moqtrun_frag_pool_released_on_reset_and_close(void) {
  static u8 obj[WIRED_MOQTRUN_RELAY_FRAG_MAX + 8];
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_screen_relay(hub);
  usz n = moqtrun_test_big_object(WIRED_MOQTRUN_RELAY_FRAG_MAX, obj);
  moqtrun_test_open_torn(hub, 3, 999, obj, n - 1);
  moqtrun_test_open_torn(hub, 2, 1003, obj, n - 1);
  CHECK(moqtrun_test_frag_free(hub) == WIRED_MOQTRUN_FRAG_POOL - 2);
  wired_moqt_on_stream_reset(hub, SESS_A, 999, 1, 0);
  CHECK(moqtrun_test_frag_free(hub) == WIRED_MOQTRUN_FRAG_POOL - 1);
  wired_moqt_on_session_close(hub, SESS_A);
  CHECK(moqtrun_test_frag_free(hub) == WIRED_MOQTRUN_FRAG_POOL);
}

/* Delivers obj[0..n) to publisher stream 999 in chunk-byte deliveries,
 * then its last byte alone: the relay's held tail peaks at n - 1 bytes. */
static void moqtrun_test_deliver_to_last_byte(
    wired_moqt_hub* hub, const u8* obj, usz n, usz chunk) {
  for (usz off = 0; off < n - 1; off += chunk) {
    usz k = n - 1 - off < chunk ? n - 1 - off : chunk;
    mt_feed(hub, SESS_A, 999, wired_span_of(obj + off, k), 0);
  }
  mt_feed(hub, SESS_A, 999, wired_span_of(obj + n - 1, 1), 0);
}

/* An Object of exactly WIRED_MOQTRUN_RELAY_FRAG_MAX framed bytes, torn
 * across many deliveries, is relayed as it arrives and byte-identical, and its
 * pool buffer is free again once it completes. */
static void test_moqtrun_relay_max_object_intact(void) {
  static u8 obj[WIRED_MOQTRUN_RELAY_FRAG_MAX + 8];
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  usz n = moqtrun_test_big_object(WIRED_MOQTRUN_RELAY_FRAG_MAX, obj);
  CHECK(n == WIRED_MOQTRUN_RELAY_FRAG_MAX);

  moqtrun_test_reset();
  moqtrun_test_deliver_to_last_byte(hub, obj, n, 1000);
  CHECK(moqtrun_test_sends_are(obj, n)); /* slice by slice (5.1) */
  CHECK(hub->stat_frag_drop == 0);
  CHECK(moqtrun_test_frag_free(hub) == WIRED_MOQTRUN_FRAG_POOL);
}

/* One byte more is over the limit: once its held tail reaches
 * WIRED_MOQTRUN_RELAY_FRAG_MAX bytes it is dropped and counted, the
 * subscriber's stream is reset, and nothing more of that publisher stream
 * is relayed -- its next bytes start mid-Object and could otherwise decode
 * as a bogus whole Object. */
static void test_moqtrun_relay_object_over_max_dropped(void) {
  static u8 obj[WIRED_MOQTRUN_RELAY_FRAG_MAX + 8];
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  usz n = moqtrun_test_big_object(WIRED_MOQTRUN_RELAY_FRAG_MAX + 1, obj);
  CHECK(n == WIRED_MOQTRUN_RELAY_FRAG_MAX + 1);

  moqtrun_test_reset();
  moqtrun_test_deliver_to_last_byte(hub, obj, n - 1, 1000); /* tail = cap */
  CHECK(moqtrun_test_count_kind(3) != 0); /* its head went out (5.1)... */
  CHECK(hub->stat_frag_drop == 1);        /* ...so the stream is reset */
  CHECK(moqtrun_test_count_kind(7) == 1);

  moqtrun_test_reset();
  moqtrun_test_send_small_obj(hub, 999);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(g_n_calls == 0);
}

/* Drops an over-cap tail on audio stream 999 (subscriber B): the relay is
 * poisoned and B's stream reset. */
static void moqtrun_test_poison_audio(wired_moqt_hub* hub) {
  static u8 obj[WIRED_MOQTRUN_RELAY_FRAG_MAX + 8];
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  usz n = moqtrun_test_big_object(WIRED_MOQTRUN_RELAY_FRAG_MAX + 1, obj);
  moqtrun_test_deliver_to_last_byte(hub, obj, n - 1, 1000);
  CHECK(hub->stat_frag_drop == 1);
}

/* A poisoned relay stays sunk through its session's close: nothing more is
 * forwarded, and the pool is whole. (A reset frees it instead:
 * test_moqtrun_reset_frees_poisoned_entry; the transport refuses a reset
 * stream's later bytes, test_srvloop_wt_uni_long_released_replay_ignored.) */
static void test_moqtrun_poison_survives_close(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_poison_audio(hub);
  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_reset();
  moqtrun_test_send_small_obj(hub, 999);
  CHECK(g_n_calls == 0);
  CHECK(moqtrun_test_frag_free(hub) == WIRED_MOQTRUN_FRAG_POOL);
}

/* ===================== session teardown ===================== */

/* A closed session's peer slot is freed: the SAME wt pointer re-registers
 * as a fresh peer and receives a fresh SETUP. The SDK reuses connection-
 * slot memory (a reconnecting client often gets a pointer-identical
 * session), so without the free, on_session's duplicate guard mistook the
 * reconnect for the dead peer and never sent SETUP -- the client stayed
 * mute until the process restarted. */
static void test_moqtrun_close_frees_peer_for_reregistration(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(1) == 1);

  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_session(hub, SESS_A);

  CHECK(moqtrun_test_count_kind(1) == 2); /* fresh SETUP for the reconnect */
}

/* Closing a subscriber deactivates its entries on every other peer's
 * tracks: a later Object on the publisher's track is not relayed to the
 * dead session. */
static void test_moqtrun_close_drops_subscriptions(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  wired_moqt_on_session_close(hub, SESS_B);
  moqtrun_test_reset(); /* only observe the relay's own calls */
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);

  CHECK(moqtrun_test_count_kind(4) == 0); /* nothing relayed to the dead B */
  CHECK(hub->stat_relay_sent == 0);
}

/* Registers session s and returns its control stream id. */
static u64 moqtrun_test_join(wired_moqt_hub* hub, wired_wt_session* s) {
  moqtrun_test_session(hub, s);
  return moqtrun_test_last_kind(1)->stream_id;
}

/* Publisher s PUBLISHes a track named name (Track Alias alias) on ctrl. */
static void moqtrun_test_publish_named(
    wired_moqt_hub*   hub,
    wired_wt_session* s,
    u64               ctrl,
    const u8*         name,
    usz               name_len,
    u8                alias) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_rename_track(
      g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN, name, name_len,
      buf);
  buf[n - 2] = alias;
  mt_feed(hub, s, ctrl, wired_span_of(buf, n), 0);
}

/* Subscriber s SUBSCRIBEs to the track named name on ctrl. */
static void moqtrun_test_subscribe_named(
    wired_moqt_hub*   hub,
    wired_wt_session* s,
    u64               ctrl,
    const u8*         name,
    usz               name_len) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_rename_track(
      g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN, name,
      name_len, buf);
  mt_feed(hub, s, ctrl, wired_span_of(buf, n), 0);
}

/* Publisher A's chat Object (the golden SUBGROUP stream, alias 1) arrives
 * on a fresh data stream; returns how many subscriber streams it opened. */
static usz moqtrun_test_relay_alice_chat(wired_moqt_hub* hub) {
  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);
  return moqtrun_test_count_kind(4);
}

/* A subscriber re-sending SUBSCRIBE for a track it already holds (the
 * client resends every second until a chunk arrives, and an idle track
 * never sends one) is answered SUBSCRIBE_OK with its existing slot, not a
 * fresh one: past the table's capacity the resends would otherwise turn
 * into DOES_NOT_EXIST for everyone, and a later Object would be relayed to
 * the same peer once per slot it had piled up. */
static void test_moqtrun_duplicate_subscribe_reuses_slot(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);

  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS + 1; i++) {
    moqtrun_test_reset();
    mt_feed(
        hub, SESS_B, ctrl_b,
        moqtrun_test_stamped(
            g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
        0);
    CHECK(
        mtsub_last_reply_type() ==
        (i ? moqtrun_test_resub_reply() : MOQCTL_T_SUBSCRIBE_OK));
  }

  CHECK(moqtrun_test_relay_alice_chat(hub) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* The publisher drops and rejoins, re-PUBLISHing the same name: its
 * subscriber, whose client still believes the subscription stands, is
 * re-attached and receives the rejoined publisher's next Object. */
static void test_moqtrun_republish_reattaches_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_publish_alice(hub); /* rejoin + re-PUBLISH "alice" */

  CHECK(moqtrun_test_relay_alice_chat(hub) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* A subscriber re-attached to a rejoined publisher starts over: the new
 * incarnation's Group 0 is not stale against the old one's Group 5. */
static void test_moqtrun_reattach_forgets_newest_group(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  u8  head[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n   = moqtrun_test_subgroup_with_alias(0x01, head);
  head[2] = 5;
  mt_feed(hub, SESS_A, 999, wired_span_of(head, n), 0);

  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_publish_alice(hub); /* rejoin + re-PUBLISH "alice" */
  moqtrun_test_reset();
  head[2] = 0;
  mt_feed(hub, SESS_A, 999, wired_span_of(head, n), 0);
  u8  v   = 7, buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz off = 0;
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, 1, wired_span_of(&v, 1));
  mt_feed(hub, SESS_A, 999, wired_span_of(buf, off), 0);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_count_kind(3) == 1);
}

/* Session s joins and PUBLISHes "alice" (alias 1): the same participant
 * id arriving on a second, newer session while its old one lingers. */
static void moqtrun_test_publish_alice_on(
    wired_moqt_hub* hub, wired_wt_session* s) {
  u64 ctrl = moqtrun_test_join(hub, s);
  mt_feed(
      hub, s, ctrl,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);
}

/* Session s sends alice's chat Object on a fresh data stream; returns how
 * many subscriber streams it opened. */
static usz moqtrun_test_relay_chat_on(
    wired_moqt_hub* hub, wired_wt_session* s) {
  moqtrun_test_reset();
  mt_feed(
      hub, s, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);
  return moqtrun_test_count_kind(4);
}

/* alice rejoins on a new session (C) before her old one (A) is reaped by
 * the idle timeout. A subscriber arriving now must be attached to the
 * newest publisher -- the one alice's client actually sends on -- not to
 * the lingering one that happens to sit in a lower peer slot. */
static void test_moqtrun_subscribe_resolves_newest_publisher(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_on(hub, SESS_C);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  CHECK(moqtrun_test_relay_chat_on(hub, SESS_C) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* The newer session's PUBLISH supersedes the old session's same-name
 * track: its subscribers move to the new track, and the lingering
 * session's own stray Objects no longer reach them. */
static void test_moqtrun_newer_publish_supersedes_old_track(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_publish_alice_on(hub, SESS_C);

  CHECK(moqtrun_test_relay_chat_on(hub, SESS_C) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
  CHECK(moqtrun_test_relay_chat_on(hub, SESS_A) == 0);
}

/* A's track is retired (superseded by C) while A's Group stream 999 is
 * mid-Object: the stream is asked to stop (CANCELLED) and its next bytes
 * are discarded, not read as a fresh head that would close A; its FIN
 * frees the record. */
static void test_moqtrun_retire_sinks_open_streams(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  wired_moqtrun_peer* p   = mtsink_setup(hub, 1);
  moqtrun_test_publish_alice_on(hub, SESS_C);
  CHECK(moqtrun_sink_has(p, 999));
  const moqtrun_test_call* c = moqtrun_test_last_kind(13);
  CHECK(c && c->s == SESS_A && c->stream_id == 999 && c->fin == 0x1);
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 999, wired_span_of(mtsink_mid, 2), 0);
  CHECK(moqtrun_test_count_kind(11) == 0 && !p->closing);
  wired_moqt_on_stream_data_direct(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(!moqtrun_sink_has(p, 999));
}

/* A closed session's track left behind (its relays kept for the stale
 * reset) is superseded: no STOP_SENDING goes to the gone session. */
static void test_moqtrun_retire_closed_session_no_stop(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  mtsink_setup(hub, 1);
  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_publish_alice_on(hub, SESS_C);
  CHECK(moqtrun_test_count_kind(13) == 0);
}

/* The same session re-PUBLISHes the same name (the rejoin flow) while its
 * Group stream 999 is mid-Object: the reclaimed slot's old relay sinks,
 * so the stream's next bytes do not close A; its reset frees the record. */
static void test_moqtrun_republish_sinks_open_streams(void) {
  wired_moqt_hub*     hub    = &mt_hub_shared;
  wired_moqtrun_peer* p      = mtsink_setup(hub, 1);
  u64                 ctrl_a = p->control_stream_id;
  mt_feed(
      hub, SESS_A, ctrl_a,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);
  CHECK(moqtrun_sink_has(p, 999));
  wired_moqt_on_stream_data_direct(
      hub, SESS_A, 999, wired_span_of(mtsink_mid, 2), 0);
  CHECK(moqtrun_test_count_kind(11) == 0 && !p->closing);
  wired_moqt_on_stream_reset(hub, SESS_A, 999, 1, 0);
  CHECK(!moqtrun_sink_has(p, 999));
}

/* WIRED_MOQTRUN_SINKS covers every stream the transport lets a peer hold
 * open, so a full set is not reachable from an honest peer; if it
 * fills anyway, a new stream is still asked to stop but not recorded, and
 * no earlier record is overwritten. */
static void test_moqtrun_sink_full_keeps_records(void) {
  wired_moqt_hub*     hub = &mt_hub_shared;
  wired_moqtrun_peer* p   = mtsink_setup(hub, 0);
  u8                  b[MOQTRUN_TEST_MAX_PAYLOAD];
  usz                 n = moqtrun_test_subgroup_with_alias(0x09, b);
  for (usz i = 0; i <= WIRED_MOQTRUN_SINKS; i++) {
    wired_moqt_on_stream_data_direct(
        hub, SESS_A, 2002 + 4 * (u64)i, wired_span_of(b, n), 0);
  }
  for (usz i = 0; i < WIRED_MOQTRUN_SINKS; i++) {
    CHECK(moqtrun_sink_has(p, 2002 + 4 * (u64)i));
  }
  CHECK(!moqtrun_sink_has(p, 2002 + 4 * (u64)WIRED_MOQTRUN_SINKS));
  CHECK(moqtrun_test_count_kind(13) == WIRED_MOQTRUN_SINKS + 1);
  CHECK(
      WIRED_MOQTRUN_SINKS ==
      WIRED_SRVLOOP_MAX_WT_UNI_STREAMS + WIRED_SRVLOOP_MAX_WT_STREAMS);
}

/* Order independence: the rejoined session C (newer) PUBLISHes first and
 * the dying attempt A (older) PUBLISHes the same name late. A must not
 * take the name back -- its PUBLISH is refused and C keeps delivering to
 * the subscriber. */
static void test_moqtrun_older_late_publish_does_not_supersede(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_join(hub, SESS_A); /* older, still silent */
  moqtrun_test_publish_alice_on(hub, SESS_C);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, ctrl_a,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);
  CHECK(mtsub_last_reply_type() == MOQCTL_T_REQUEST_ERROR);

  CHECK(moqtrun_test_relay_chat_on(hub, SESS_C) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
  CHECK(moqtrun_test_relay_chat_on(hub, SESS_A) == 0);
}

/* The superseded session is finally reaped: its close must not take the
 * moved subscription with it. */
static void test_moqtrun_superseded_close_keeps_new_delivery(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  moqtrun_test_publish_alice_on(hub, SESS_C);

  wired_moqt_on_session_close(hub, SESS_A);

  CHECK(moqtrun_test_relay_chat_on(hub, SESS_C) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* Each of three other participants publishes chat+audio+screen (nine
 * names); B subscribes to all nine, oldest first. The first publisher then
 * drops and rejoins: its chat Object must still reach B -- the name B
 * subscribed to first has to survive eight newer ones. */
static void test_moqtrun_reattach_survives_nine_subscribed_names(void) {
  static const u8 names[9][12] = {
      {'a', 'l', 'i', 'c', 'e'},
      {'a', 'l', 'i', 'c', 'e', '/', 'a', 'u', 'd', 'i', 'o'},
      {'a', 'l', 'i', 'c', 'e', '/', 's', 'c', 'r', 'e', 'e', 'n'},
      {'c', 'a', 'r', 'o', 'l'},
      {'c', 'a', 'r', 'o', 'l', '/', 'a', 'u', 'd', 'i', 'o'},
      {'c', 'a', 'r', 'o', 'l', '/', 's', 'c', 'r', 'e', 'e', 'n'},
      {'d', 'a', 'v', 'e'},
      {'d', 'a', 'v', 'e', '/', 'a', 'u', 'd', 'i', 'o'},
      {'d', 'a', 'v', 'e', '/', 's', 'c', 'r', 'e', 'e', 'n'},
  };
  static const usz lens[9] = {5, 11, 12, 5, 11, 12, 4, 10, 11};
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_wt_session* const pubs[3] = {SESS_A, SESS_C, SESS_D};
  for (usz p = 0; p < 3; p++) {
    u64 ctrl = moqtrun_test_join(hub, pubs[p]);
    for (usz t = 0; t < 3; t++) {
      moqtrun_test_publish_named(
          hub, pubs[p], ctrl, names[p * 3 + t], lens[p * 3 + t], (u8)(t + 1));
    }
  }
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  for (usz i = 0; i < 9; i++) {
    moqtrun_test_subscribe_named(hub, SESS_B, ctrl_b, names[i], lens[i]);
  }

  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_reset();
  moqtrun_test_publish_alice(hub); /* rejoin + re-PUBLISH "alice" */

  CHECK(moqtrun_test_relay_alice_chat(hub) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* A subscriber that drops and re-registers (the SDK often hands the same
 * session pointer back) starts with no remembered names: the publisher's
 * later re-PUBLISH must not re-attach it to a track it never re-SUBSCRIBEd
 * to on its new session. */
static void test_moqtrun_reconnected_subscriber_is_not_reattached(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  wired_moqt_on_session_close(hub, SESS_B);
  moqtrun_test_join(hub, SESS_B); /* same pointer, fresh session */
  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_publish_alice(hub);

  CHECK(moqtrun_test_relay_alice_chat(hub) == 0);
}

/* A peer that had subscribed to a name and then PUBLISHes that name itself
 * (the original publisher gone) is not attached as its own subscriber. */
static void test_moqtrun_publisher_is_not_reattached_to_own_track(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);

  wired_moqt_on_session_close(hub, SESS_A);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN),
      0);

  moqtrun_test_reset();
  mt_feed(
      hub, SESS_B, 999,
      wired_span_of(
          g_moqt_data_subgroup_stream_basic,
          G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN),
      1);
  CHECK(moqtrun_test_count_kind(4) == 0);
}

/* A SUBSCRIBE refused with DOES_NOT_EXIST (nothing PUBLISHed yet) is not
 * remembered: when the name is PUBLISHed later, the peer -- which never
 * received SUBSCRIBE_OK -- is not silently attached. */
static void test_moqtrun_refused_subscribe_is_not_remembered(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_b = moqtrun_test_join(hub, SESS_B);
  mt_feed(
      hub, SESS_B, ctrl_b,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
  CHECK(mtsub_last_reply_type() == MOQCTL_T_REQUEST_ERROR);

  moqtrun_test_publish_alice(hub);

  CHECK(moqtrun_test_relay_alice_chat(hub) == 0);
}

/* Closing a session the hub never registered (or one already closed) is a
 * no-op that leaves live peers untouched. */
static void test_moqtrun_close_unknown_session_noop(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_session(hub, SESS_A);

  wired_moqt_on_session_close(hub, SESS_B); /* never registered */
  wired_moqt_on_session_close(hub, SESS_A);
  wired_moqt_on_session_close(hub, SESS_A); /* already closed */

  moqtrun_test_session(hub, SESS_B);
  CHECK(moqtrun_test_count_kind(1) == 2); /* A's SETUP + B's SETUP */
}

/* Register/close churn far past the 32-slot peer table: every reconnect
 * still gets its SETUP (a leaked slot per disconnect used to exhaust the
 * table and silently refuse everyone after). */
static void test_moqtrun_close_reregister_churn(void) {
  wired_moqt_hub* hub =
      &mt_hub_shared; /* one hub across the churn, reset only the recorder */
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  for (usz i = 0; i < 2 * WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    moqtrun_test_reset();
    moqtrun_test_session(hub, SESS_A);
    CHECK(moqtrun_test_count_kind(1) == 1);
    wired_moqt_on_session_close(hub, SESS_A);
  }
}

/* ===================== 12. hub-owned blob track ===================== */

static const u8 MOVIE_NAME[5] = {'m', 'o', 'v', 'i', 'e'};

/* SUBSCRIBE golden vector with its 5-byte Track Name ("alice", offset 17)
 * replaced by "movie" -- same length, so no Length backpatch. */
static usz moqtrun_test_subscribe_movie_msg(u8* buf) {
  bytes_memcpy(buf, g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN);
  bytes_memcpy(buf + 17, MOVIE_NAME, 5);
  return moqtrun_test_rid_stamp(buf, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN);
}

static u8 g_test_blob[256];
static u8 g_test_wire[MOQDATA_BLOB_WIRE_CAP(sizeof g_test_blob)];
/* A re-publish frames into its own buffer (callers alternate two wires)
 * while the earlier wire may still be held as a view by an already-sent
 * subscriber. */
static u8 g_test_wire2[MOQDATA_BLOB_WIRE_CAP(sizeof g_test_blob)];

/* Publishes a small (recorder-sized) blob and returns its framed length
 * (the framing itself is moqdata_blob_build's, pinned in moqdata_test). */
static usz moqtrun_test_publish_small_blob(wired_moqt_hub* hub, usz n) {
  for (usz i = 0; i < n; i++) {
    g_test_blob[i] = (u8)(i * 7 + 3);
  }
  return wired_moqt_publish_blob(
      hub, wired_span_of(MOVIE_NAME, 5), 8, wired_span_of(g_test_blob, n),
      wired_mspan_of(g_test_wire, sizeof g_test_wire));
}

/* Drives peer s through a SUBSCRIBE for "movie" on its control stream
 * (wired_moqt_on_session is idempotent, so calling this twice for one
 * session is a re-SUBSCRIBE). */
static void moqtrun_test_subscribe_movie(
    wired_moqt_hub* hub, wired_wt_session* s) {
  moqtrun_test_session(hub, s);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_subscribe_movie_msg(buf);
  mt_feed(hub, s, ctrl, wired_span_of(buf, n), 0);
}

/* Type of the last control reply (0 when none); *body receives its body. */
static u64 moqtrun_test_last_reply(wired_span* body) {
  const moqtrun_test_call* c = moqtrun_test_last_kind(3);
  if (!c) {
    return 0;
  }
  usz off  = 0;
  u64 type = 0;
  if (mt_peek_type(
          wired_span_of(c->payload, c->payload_len), &off, &type, body) !=
      MOQCTL_OK) {
    return 0;
  }
  return type;
}

static u64 moqtrun_test_last_reply_type(void) {
  wired_span body;
  return moqtrun_test_last_reply(&body);
}

/* An empty blob publishes nothing -- SUBSCRIBE "movie" stays
 * DOES_NOT_EXIST, no stream opened. */
static void test_moqtrun_blob_empty_not_published(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  CHECK(moqtrun_test_publish_small_blob(hub, 0) == 0);

  moqtrun_test_subscribe_movie(hub, SESS_A);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_REQUEST_ERROR);
  CHECK(moqtrun_test_count_kind(4) == 0);
}

/* A wire buffer too small for the framing returns 0 and leaves the hub
 * without a blob track. */
static void test_moqtrun_blob_wire_too_small(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  CHECK(
      wired_moqt_publish_blob(
          hub, wired_span_of(MOVIE_NAME, 5), 8, wired_span_of(g_test_blob, 100),
          wired_mspan_of(g_test_wire, 100)) == 0);

  moqtrun_test_subscribe_movie(hub, SESS_A);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_REQUEST_ERROR);
  CHECK(moqtrun_test_count_kind(4) == 0);
}

/* SUBSCRIBE "movie" gets SUBSCRIBE_OK carrying the blob's own alias (the
 * one its framed header has) and exactly one send_uni to that session
 * carrying the framed bytes verbatim. */
static void test_moqtrun_blob_subscribe_sends_once(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  usz wl = moqtrun_test_publish_small_blob(hub, 100);
  CHECK(wl > 100 && wl < MOQTRUN_TEST_MAX_PAYLOAD);

  moqtrun_test_subscribe_movie(hub, SESS_A);

  wired_span body;
  CHECK(moqtrun_test_last_reply(&body) == MOQCTL_T_SUBSCRIBE_OK);
  moqctl_subscribe_ok ok;
  usz                 body_off = 0;
  CHECK(
      moqctl_subscribe_ok_take(g_moqtrun_test_ver, body, &body_off, &ok) ==
      MOQCTL_OK);
  CHECK(ok.track_alias == 8);
  CHECK(moqtrun_test_count_kind(4) == 1);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->s == SESS_A);
  CHECK(sent->payload_len == wl);
  CHECK(ct_diffn(sent->payload, g_test_wire, wl) == 0);
}

/* A repeat SUBSCRIBE from the same peer is answered SUBSCRIBE_OK again but
 * does not send a second copy. */
static void test_moqtrun_blob_resubscribe_no_resend(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);

  moqtrun_test_subscribe_movie(hub, SESS_A);
  moqtrun_test_subscribe_movie(hub, SESS_A);

  CHECK(moqtrun_test_last_reply_type() == moqtrun_test_resub_reply());
  CHECK(moqtrun_test_count_kind(4) == 1);
}

/* A re-publish (same name, same alias) reframes into a second wire; a
 * subscriber already sent the first copy is not resent, but a subscriber
 * arriving after the re-publish gets the new bytes. */
static void test_moqtrun_blob_republish_later_subscriber_gets_new(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);
  moqtrun_test_subscribe_movie(hub, SESS_A);

  for (usz i = 0; i < 100; i++) {
    g_test_blob[i] = 0x5a;
  }
  usz wl2 = wired_moqt_publish_blob(
      hub, wired_span_of(MOVIE_NAME, 5), 8, wired_span_of(g_test_blob, 100),
      wired_mspan_of(g_test_wire2, sizeof g_test_wire2));
  CHECK(wl2 > 100);

  moqtrun_test_subscribe_movie(hub, SESS_B);

  wired_span body;
  CHECK(moqtrun_test_last_reply(&body) == MOQCTL_T_SUBSCRIBE_OK);
  moqctl_subscribe_ok ok;
  usz                 body_off = 0;
  CHECK(
      moqctl_subscribe_ok_take(g_moqtrun_test_ver, body, &body_off, &ok) ==
      MOQCTL_OK);
  CHECK(ok.track_alias == 8);
  CHECK(moqtrun_test_count_kind(4) == 2);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->s == SESS_B);
  CHECK(sent->payload_len == wl2);
  CHECK(ct_diffn(sent->payload, g_test_wire2, wl2) == 0);
}

/* A re-publish that fails to fit (wire too small) leaves the previous
 * framed bytes live: a later subscriber still gets the original blob. */
static void test_moqtrun_blob_republish_failure_keeps_old(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  usz wl = moqtrun_test_publish_small_blob(hub, 100);

  u8 tiny[4];
  CHECK(
      wired_moqt_publish_blob(
          hub, wired_span_of(MOVIE_NAME, 5), 8, wired_span_of(g_test_blob, 100),
          wired_mspan_of(tiny, sizeof tiny)) == 0);

  moqtrun_test_subscribe_movie(hub, SESS_B);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->payload_len == wl);
  CHECK(ct_diffn(sent->payload, g_test_wire, wl) == 0);
}

/* A re-publish with an empty blob also fails to fit (moqdata_blob_fits:
 * b.n != 0) and leaves the previous framed bytes live. */
static void test_moqtrun_blob_republish_empty_keeps_old(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  usz wl = moqtrun_test_publish_small_blob(hub, 100);

  CHECK(
      wired_moqt_publish_blob(
          hub, wired_span_of(MOVIE_NAME, 5), 8, wired_span_of(g_test_blob, 0),
          wired_mspan_of(g_test_wire2, sizeof g_test_wire2)) == 0);

  moqtrun_test_subscribe_movie(hub, SESS_B);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->payload_len == wl);
  CHECK(ct_diffn(sent->payload, g_test_wire, wl) == 0);
}

/* A re-publish with a Track Name past WIRED_MOQTRUN_MAX_NAME is refused
 * before the wire is ever touched (moqtrun_key_oversized, checked ahead of
 * moqdata_blob_build) and leaves the previous framed bytes live. */
static void test_moqtrun_blob_republish_name_oversized_keeps_old(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  usz wl = moqtrun_test_publish_small_blob(hub, 100);

  static u8 long_name[WIRED_MOQTRUN_MAX_NAME + 1];
  CHECK(
      wired_moqt_publish_blob(
          hub, wired_span_of(long_name, sizeof long_name), 8,
          wired_span_of(g_test_blob, 100),
          wired_mspan_of(g_test_wire2, sizeof g_test_wire2)) == 0);

  moqtrun_test_subscribe_movie(hub, SESS_B);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(4);
  CHECK(sent->payload_len == wl);
  CHECK(ct_diffn(sent->payload, g_test_wire, wl) == 0);
}

static const u8 MOVIE2_NAME[8] = {'m', 'o', 'v', 'i', 'e', '/', 'v', '2'};

/* The hub holds exactly one blob slot (hub->blob_track / hub->blob_wire): a
 * re-publish under a DIFFERENT name replaces it outright, rather than
 * adding a second track. An old-name SUBSCRIBE afterward is refused the
 * same way an unknown track is -- it does not still see the old bytes. */
static void test_moqtrun_blob_republish_different_name_replaces(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);
  moqtrun_test_subscribe_movie(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(4) == 1);

  CHECK(
      wired_moqt_publish_blob(
          hub, wired_span_of(MOVIE2_NAME, 8), 9,
          wired_span_of(g_test_blob, 100),
          wired_mspan_of(g_test_wire2, sizeof g_test_wire2)) > 0);

  moqtrun_test_subscribe_movie(hub, SESS_B); /* still asks for "movie" */
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_REQUEST_ERROR);
  CHECK(moqtrun_test_count_kind(4) == 1); /* no send for the gone old name */
}

/* Two peers each get their own copy on their own session. */
static void test_moqtrun_blob_two_peers_each_get_copy(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);

  moqtrun_test_subscribe_movie(hub, SESS_A);
  moqtrun_test_subscribe_movie(hub, SESS_B);

  CHECK(moqtrun_test_count_kind(4) == 2);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
  usz to_a = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == 4 && g_calls[i].s == SESS_A) {
      to_a++;
    }
  }
  CHECK(to_a == 1);
}

/* A refused send_uni is reported as REQUEST_ERROR (no subscription
 * recorded, open drop counted) so a later re-SUBSCRIBE sends afresh. */
static void test_moqtrun_blob_send_refused_then_retry(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);

  g_send_uni_fail_n = 1;
  moqtrun_test_subscribe_movie(hub, SESS_A);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_REQUEST_ERROR);
  CHECK(hub->stat_open_drop == 1);

  moqtrun_test_subscribe_movie(hub, SESS_A);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(moqtrun_test_count_kind(4) == 2); /* the refused try + the good one */
  CHECK(moqtrun_test_last_kind(4)->payload_len > 100);
}

/* Closing a session forgets its blob subscription, so a reconnect landing
 * in the same peer slot receives the blob again. */
static void test_moqtrun_blob_close_then_reconnect_resends(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);

  moqtrun_test_subscribe_movie(hub, SESS_A);
  wired_moqt_on_session_close(hub, SESS_A);
  moqtrun_test_subscribe_movie(hub, SESS_B); /* reuses A's freed slot */

  CHECK(moqtrun_test_count_kind(4) == 2);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* The hub's blob answers a SUBSCRIBE for its name even when a peer has
 * PUBLISHed a track under the same name (hub-owned wins). */
static void test_moqtrun_blob_shadows_peer_track_of_same_name(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_small_blob(hub, 100);
  /* Peer A PUBLISHes "movie": the golden PUBLISH's 5-byte name is also at
   * offset 17 (moqtrun_test_rename_track_to_audio's layout note). */
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl_a = moqtrun_test_last_kind(1)->stream_id;
  u8  pub[MOQTRUN_TEST_MAX_PAYLOAD];
  bytes_memcpy(pub, g_moqt_ctl_publish_basic, G_MOQT_CTL_PUBLISH_BASIC_LEN);
  bytes_memcpy(pub + 17, MOVIE_NAME, 5);
  mt_feed(
      hub, SESS_A, ctrl_a, wired_span_of(pub, G_MOQT_CTL_PUBLISH_BASIC_LEN), 0);

  moqtrun_test_subscribe_movie(hub, SESS_B);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(moqtrun_test_count_kind(4) == 1);
  CHECK(moqtrun_test_last_kind(4)->s == SESS_B);
}

/* ===================== 13. hub-owned live track ===================== */

static const u8   LIVE_NAME[5] = {'m', 'o', 'v', 'i', 'e'};
static u8         g_live_frag[3][64];
static wired_span g_live_frags[3];

/* Three distinct 40/50/60-byte fragments, cadence 2000 ms from t0=1000. */
static void moqtrun_test_publish_live(wired_moqt_hub* hub) {
  for (usz f = 0; f < 3; f++) {
    for (usz i = 0; i < 40 + 10 * f; i++) {
      g_live_frag[f][i] = (u8)(f * 50 + i);
    }
    g_live_frags[f] = wired_span_of(g_live_frag[f], 40 + 10 * f);
  }
  CHECK(
      wired_moqt_publish_live(
          hub, wired_span_of(LIVE_NAME, 5), 8, g_live_frags, 3, 2000, 1000) ==
      1);
}

/* Same shape as moqtrun_test_subscribe_movie (name "movie"). */
static void moqtrun_test_subscribe_live(
    wired_moqt_hub* hub, wired_wt_session* s) {
  moqtrun_test_subscribe_movie(hub, s);
}

/* Decodes a recorded send_uni2 call as SUBGROUP_HEADER + one Object;
 * returns the Group ID and copies the payload to out (n bytes). */
static u64 moqtrun_test_live_group(
    const moqtrun_test_call* c, u8* out, usz* n) {
  usz            off = 0;
  moqdata_subhdr hdr;
  CHECK(
      moqdata_subhdr_take(
          wired_span_of(c->payload, c->payload_len), &off, &hdr) == MOQDATA_OK);
  CHECK(hdr.track_alias == 8);
  moqdata_objseq seq = moqdata_objseq_of(hdr.type);
  moqdata_obj    obj;
  CHECK(
      moqdata_obj_take(
          wired_span_of(c->payload, c->payload_len), &off, &seq, &obj) ==
      MOQDATA_OK);
  CHECK(obj.object_id == 0);
  CHECK(off == c->payload_len);
  bytes_memcpy(out, obj.payload.p, obj.payload.n);
  *n = obj.payload.n;
  return hdr.group_id;
}

static void test_moqtrun_live_publish_rejects_bad_args(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  g_live_frags[0] = wired_span_of(g_live_frag[0], 4);
  CHECK(
      wired_moqt_publish_live(
          hub, wired_span_of(LIVE_NAME, 5), 8, g_live_frags, 0, 2000, 0) == 0);
  CHECK(
      wired_moqt_publish_live(
          hub, wired_span_of(LIVE_NAME, 5), 8, g_live_frags, 1, 0, 0) == 0);
}

/* A zero-length fragment cannot frame as a valid Object (an empty payload
 * needs the explicit Status varint the live head never carries), so the
 * whole publish is refused and the track never exists. */
static void test_moqtrun_live_empty_fragment_rejected(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  g_live_frags[0] = wired_span_of(g_live_frag[0], 4);
  g_live_frags[1] = wired_span_of(g_live_frag[1], 0); /* empty middle */
  g_live_frags[2] = wired_span_of(g_live_frag[2], 4);
  CHECK(
      wired_moqt_publish_live(
          hub, wired_span_of(LIVE_NAME, 5), 8, g_live_frags, 3, 2000, 0) == 0);
  wired_moqt_tick(hub, 1000);
  moqtrun_test_subscribe_live(hub, SESS_A);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_REQUEST_ERROR);
  CHECK(moqtrun_test_count_kind(8) == 0);
}

/* A Track Name past WIRED_MOQTRUN_MAX_NAME is refused (0, no track),
 * never truncated into a different name. */
static void test_moqtrun_hub_track_name_oversized_refused(void) {
  static u8       long_name[WIRED_MOQTRUN_MAX_NAME + 1];
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  wired_span name = wired_span_of(long_name, sizeof long_name);
  CHECK(
      wired_moqt_publish_blob(
          hub, name, 8, wired_span_of(g_test_blob, 4),
          wired_mspan_of(g_test_wire, sizeof g_test_wire)) == 0);
  CHECK(!hub->blob_track.in_use);
  g_live_frags[0] = wired_span_of(g_test_blob, 4);
  CHECK(wired_moqt_publish_live(hub, name, 8, g_live_frags, 1, 2000, 0) == 0);
  CHECK(!hub->live.track.in_use);
}

/* SUBSCRIBE at t=1000+2500 (Group 1): SUBSCRIBE_OK alias 8 and one
 * immediate send of Group 1 = fragment 1. */
static void test_moqtrun_live_subscribe_sends_current_group(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  wired_moqt_tick(hub, 3500);
  moqtrun_test_subscribe_live(hub, SESS_A);

  wired_span body;
  CHECK(moqtrun_test_last_reply(&body) == MOQCTL_T_SUBSCRIBE_OK);
  moqctl_subscribe_ok ok;
  usz                 boff = 0;
  CHECK(
      moqctl_subscribe_ok_take(g_moqtrun_test_ver, body, &boff, &ok) ==
      MOQCTL_OK);
  CHECK(ok.track_alias == 8);
  CHECK(moqtrun_test_count_kind(8) == 1);
  u8  got[64];
  usz n;
  CHECK(moqtrun_test_live_group(moqtrun_test_last_kind(8), got, &n) == 1);
  CHECK(n == 50 && ct_diffn(got, g_live_frag[1], 50) == 0);
  CHECK(hub->stat_live_sent == 1);
}

/* Ticks inside the same Group send nothing; the tick that enters the
 * next Group sends the next fragment; fragments wrap at n_frags. */
static void test_moqtrun_live_tick_advances_groups(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  wired_moqt_tick(hub, 1000);
  moqtrun_test_subscribe_live(hub, SESS_A); /* Group 0 */
  wired_moqt_tick(hub, 1500);
  wired_moqt_tick(hub, 2999);
  CHECK(moqtrun_test_count_kind(8) == 1);
  wired_moqt_tick(hub, 3000); /* Group 1 */
  wired_moqt_tick(hub, 5000); /* Group 2 */
  wired_moqt_tick(hub, 7000); /* Group 3 -> fragment 0 again */
  CHECK(moqtrun_test_count_kind(8) == 4);
  u8  got[64];
  usz n;
  CHECK(moqtrun_test_live_group(moqtrun_test_last_kind(8), got, &n) == 3);
  CHECK(n == 40 && ct_diffn(got, g_live_frag[0], 40) == 0);
}

/* A refused send is retried on the next tick of the SAME Group and
 * abandoned (counted) once the Group advances -- never sent late. */
static void test_moqtrun_live_refused_send_retries_then_drops(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  wired_moqt_tick(hub, 1000);
  moqtrun_test_subscribe_live(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(8) == 1);

  g_send_uni2_fail_n = 1;
  wired_moqt_tick(hub, 3000); /* Group 1: refused */
  CHECK(hub->stat_live_sent == 1);
  wired_moqt_tick(hub, 3100); /* still Group 1: retried, accepted */
  CHECK(hub->stat_live_sent == 2);
  u8  got[64];
  usz n;
  CHECK(moqtrun_test_live_group(moqtrun_test_last_kind(8), got, &n) == 1);

  g_send_uni2_fail_n = 1;
  wired_moqt_tick(hub, 5000); /* Group 2: refused (attempt recorded) */
  usz after_refusal = g_n_calls;
  wired_moqt_tick(hub, 7000); /* Group 3: Group 2 abandoned, 3 sent */
  CHECK(hub->stat_live_drop == 1);
  CHECK(moqtrun_test_live_group(moqtrun_test_last_kind(8), got, &n) == 3);
  /* Once the clock left Group 2, its fragment is never attempted again --
   * the scan starts after the (timely, refused) Group-2 attempt above. */
  for (usz i = after_refusal; i < g_n_calls; i++) {
    if (g_calls[i].kind != 8) {
      continue;
    }
    u8  p[64];
    usz pn;
    CHECK(moqtrun_test_live_group(&g_calls[i], p, &pn) != 2); /* never late */
  }
}

/* Two subscribers are independent: one refused, the other still served. */
static void test_moqtrun_live_two_subscribers_independent(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  wired_moqt_tick(hub, 1000);
  moqtrun_test_subscribe_live(hub, SESS_A);
  moqtrun_test_subscribe_live(hub, SESS_B);
  CHECK(moqtrun_test_count_kind(8) == 2);
  g_send_uni2_reject_sess = SESS_A;
  wired_moqt_tick(hub, 3000);
  CHECK(moqtrun_test_last_kind(8)->s == SESS_B);
  usz to_b = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == 8 && g_calls[i].s == SESS_B) {
      to_b++;
    }
  }
  CHECK(to_b == 2);
  CHECK(hub->stat_live_sent == 3);
}

/* Repeat SUBSCRIBE: SUBSCRIBE_OK again, nothing sent. */
static void test_moqtrun_live_resubscribe_no_resend(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  wired_moqt_tick(hub, 1000);
  moqtrun_test_subscribe_live(hub, SESS_A);
  moqtrun_test_subscribe_live(hub, SESS_A);
  CHECK(moqtrun_test_last_reply_type() == moqtrun_test_resub_reply());
  CHECK(moqtrun_test_count_kind(8) == 1);
}

/* Close stops sends; a reconnect in the same slot starts at the current
 * Group. */
static void test_moqtrun_live_close_then_reconnect(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  wired_moqt_tick(hub, 1000);
  moqtrun_test_subscribe_live(hub, SESS_A);
  wired_moqt_on_session_close(hub, SESS_A);
  wired_moqt_tick(hub, 3000);
  CHECK(moqtrun_test_count_kind(8) == 1);
  wired_moqt_tick(hub, 5000);
  moqtrun_test_subscribe_live(hub, SESS_B);
  u8  got[64];
  usz n;
  CHECK(moqtrun_test_live_group(moqtrun_test_last_kind(8), got, &n) == 2);
}

/* Blob and live tracks coexist and route by name. */
static void test_moqtrun_live_and_blob_coexist(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_live(hub);
  static const u8 INIT_NAME[10] = {'m', 'o', 'v', 'i', 'e',
                                   '/', 'i', 'n', 'i', 't'};
  for (usz i = 0; i < 100; i++) {
    g_test_blob[i] = (u8)i;
  }
  CHECK(
      wired_moqt_publish_blob(
          hub, wired_span_of(INIT_NAME, 10), 9, wired_span_of(g_test_blob, 100),
          wired_mspan_of(g_test_wire, sizeof g_test_wire)) > 0);
  wired_moqt_tick(hub, 1000);
  /* SUBSCRIBE "movie/init": golden SUBSCRIBE with its Track Name renamed
   * (moqtrun_test_rename_track backpatches the Length for the longer
   * name). */
  moqtrun_test_session(hub, SESS_A);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sn = moqtrun_test_rename_track(
      g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN, INIT_NAME, 10,
      buf);
  mt_feed(hub, SESS_A, ctrl, wired_span_of(buf, sn), 0);
  CHECK(moqtrun_test_last_reply_type() == MOQCTL_T_SUBSCRIBE_OK);
  CHECK(moqtrun_test_count_kind(4) == 1); /* blob: send_uni */
  moqtrun_test_subscribe_live(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(8) == 1); /* live: send_uni2 */
}

/* ===================== 9. OBJECT_DATAGRAM relay ===================== */

/* Registers s, opens its control stream, and SUBSCRIBEs it to the chat
 * track ("alice") -- shared setup for the datagram-relay tests below. */
static void moqtrun_test_subscribe_chat(
    wired_moqt_hub* hub, wired_wt_session* s) {
  moqtrun_test_session(hub, s);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  mt_feed(
      hub, s, ctrl,
      moqtrun_test_stamped(
          g_moqt_ctl_subscribe_basic, G_MOQT_CTL_SUBSCRIBE_BASIC_LEN),
      0);
}

/* OBJECT_DATAGRAM (draft-ietf-moq-transport-19 11.3.1) on the chat track:
 * Type 0x08 (DEFAULT_PRIORITY -- no Priority field), Track Alias 1 (the
 * golden PUBLISH's declared alias), Group 0, Object 5, payload "hi". */
static const u8 MOQTRUN_TEST_DG_CHAT[] = {0x08, 0x01, 0x00, 0x05, 'h', 'i'};

/* One chat subscriber receives the publisher's datagram byte-identical
 * (verbatim relay, no re-encode), counted on stat_dg_sent. */
static void test_moqtrun_dg_relays_identical_bytes_to_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);

  moqtrun_test_reset(); /* only observe the relay's own calls */
  wired_moqt_on_datagram(
      hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(moqtrun_test_count_kind(9) == 1);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(9);
  CHECK(sent != 0);
  if (!sent) {
    return;
  }
  CHECK(sent->s == SESS_B);
  CHECK(sent->payload_len == sizeof MOQTRUN_TEST_DG_CHAT);
  for (usz i = 0; i < sizeof MOQTRUN_TEST_DG_CHAT; i++) {
    CHECK(sent->payload[i] == MOQTRUN_TEST_DG_CHAT[i]);
  }
  CHECK(hub->stat_dg_sent == 1);
  CHECK(hub->stat_dg_drop == 0 && hub->stat_dg_bad == 0);
}

/* Three subscribers each receive their own identical copy -- the datagram
 * fan-out reaches every active subscriber, like the stream relay's. */
static void test_moqtrun_dg_relays_to_all_three_subscribers(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);
  moqtrun_test_subscribe_chat(hub, SESS_C);
  moqtrun_test_subscribe_chat(hub, SESS_D);

  moqtrun_test_reset();
  wired_moqt_on_datagram(
      hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(moqtrun_test_count_kind(9) == 3);
  int seen_b = 0, seen_c = 0, seen_d = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 9) {
      continue;
    }
    CHECK(g_calls[i].payload_len == sizeof MOQTRUN_TEST_DG_CHAT);
    for (usz j = 0; j < sizeof MOQTRUN_TEST_DG_CHAT; j++) {
      CHECK(g_calls[i].payload[j] == MOQTRUN_TEST_DG_CHAT[j]);
    }
    if (g_calls[i].s == SESS_B) {
      seen_b = 1;
    }
    if (g_calls[i].s == SESS_C) {
      seen_c = 1;
    }
    if (g_calls[i].s == SESS_D) {
      seen_d = 1;
    }
  }
  CHECK(seen_b && seen_c && seen_d);
  CHECK(hub->stat_dg_sent == 3);
}

/* A datagram on the chat track's alias goes only to the chat subscriber,
 * never to the audio track's subscriber (alias selects the track). */
static void test_moqtrun_dg_chat_alias_only_to_chat_subscriber(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);

  moqtrun_test_subscribe_chat(hub, SESS_B);
  moqtrun_test_session(hub, SESS_C);
  u64 ctrl_c = moqtrun_test_last_kind(1)->stream_id;
  u8  sub_audio[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_audio_n = moqtrun_test_subscribe_audio_msg(sub_audio);
  mt_feed(hub, SESS_C, ctrl_c, wired_span_of(sub_audio, sub_audio_n), 0);

  moqtrun_test_reset();
  wired_moqt_on_datagram(
      hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(moqtrun_test_count_kind(9) == 1);
  CHECK(moqtrun_test_last_kind(9) && moqtrun_test_last_kind(9)->s == SESS_B);
}

/* A datagram whose Track Alias matches none of the sending peer's tracks
 * is dropped whole on stat_dg_bad, sent nowhere. */
static void test_moqtrun_dg_unknown_alias_counts_bad(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);

  moqtrun_test_reset();
  static const u8 dg[] = {0x08, 0x09 /* alias 9: nobody's */, 0x00, 0x05, 'h'};
  wired_moqt_on_datagram(hub, SESS_A, wired_span_of(dg, sizeof dg));

  CHECK(g_n_calls == 0);
  CHECK(hub->stat_dg_bad == 1);
  CHECK(hub->stat_dg_sent == 0 && hub->stat_dg_drop == 0);
}

/* A datagram moqdg_take refuses (Type 0x18: reserved bit 4 set, a
 * VIOLATION per 11.3.1) is dropped whole on stat_dg_bad and closes the
 * sending session PROTOCOL_VIOLATION (11.3.1: MUST close). */
static void test_moqtrun_dg_malformed_counts_bad(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);

  moqtrun_test_reset();
  static const u8 dg[] = {0x18, 0x01, 0x00, 0x05, 'h', 'i'};
  wired_moqt_on_datagram(hub, SESS_A, wired_span_of(dg, sizeof dg));

  CHECK(g_n_calls == 1);
  CHECK(
      moqtrun_test_close_code() ==
      mt_cc(WIRED_MOQTRUN_CLOSE_INVALID_STREAM_HEADER));
  CHECK(hub->stat_dg_bad == 1);
  CHECK(hub->stat_dg_sent == 0 && hub->stat_dg_drop == 0);
}

/* The MIDDLE subscriber's send_datagram is refused: the other two still
 * get their copy (per-subscriber independence), and the one loss is
 * counted on stat_dg_drop, never silent. */
static void test_moqtrun_dg_one_of_three_refused(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);
  moqtrun_test_subscribe_chat(hub, SESS_C);
  moqtrun_test_subscribe_chat(hub, SESS_D);

  moqtrun_test_reset();
  g_send_dg_reject_sess = SESS_C; /* only C's send_datagram is refused */
  wired_moqt_on_datagram(
      hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(moqtrun_test_count_kind(9) == 3); /* all three attempted */
  CHECK(hub->stat_dg_sent == 2);
  CHECK(hub->stat_dg_drop == 1);
}

/* A subscriber whose session closed is skipped: no late delivery, no
 * dangling send to a dead session. */
static void test_moqtrun_dg_closed_subscription_skipped(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);
  moqtrun_test_subscribe_chat(hub, SESS_C);
  wired_moqt_on_session_close(hub, SESS_C);

  moqtrun_test_reset();
  wired_moqt_on_datagram(
      hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(moqtrun_test_count_kind(9) == 1);
  CHECK(moqtrun_test_last_kind(9) && moqtrun_test_last_kind(9)->s == SESS_B);
  CHECK(hub->stat_dg_sent == 1);
}

/* A datagram from a session the hub never registered is a no-op: nothing
 * sent, no counter moves (not even stat_dg_bad -- there is no peer whose
 * tracks could judge the alias). */
static void test_moqtrun_dg_unregistered_session_noop(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);

  moqtrun_test_reset();
  wired_moqt_on_datagram(
      hub, SESS_D /* never registered */,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(g_n_calls == 0);
  CHECK(hub->stat_dg_sent == 0 && hub->stat_dg_drop == 0);
  CHECK(hub->stat_dg_bad == 0);
}

/* An io table built without the send_datagram entry (0 -- an older
 * positional initializer): the datagram path must not dereference it.
 * Reaching this far without a crash IS the check; nothing is counted. */
static void test_moqtrun_dg_null_send_datagram_is_noop(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_io   io  = moqtrun_test_io();
  io.send_datagram    = 0;
  wired_moqt_init(hub, io);
  moqtrun_test_publish_alice(hub);
  moqtrun_test_subscribe_chat(hub, SESS_B);

  moqtrun_test_reset();
  wired_moqt_on_datagram(
      hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));

  CHECK(g_n_calls == 0);
  CHECK(hub->stat_dg_sent == 0 && hub->stat_dg_drop == 0);
  CHECK(hub->stat_dg_bad == 0);
}

/* ===================== 10. reliable relay (ring-backed)
 * ===================== */

/* Makes every track reliable (any alias < 100) and establishes the audio
 * relay: SESS_A publishing chat+audio, SESS_B subscribed to audio, first
 * Object delivered on publisher stream 999 -- returns SESS_B's relay
 * stream id. The reliable twin of moqtrun_test_start_busy_fixture. */
static u64 moqtrun_test_start_reliable_fixture(wired_moqt_hub* hub) {
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100; /* audio's alias 2 < 100: reliable */
  moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  return moqtrun_test_last_kind(5)->stream_id;
}

/* A refused reliable-relay send is retried from the ring on a later tick:
 * the retried round carries the same bytes as the refused one, nothing is
 * counted as a lossy drop, and once accepted no duplicate follows. */
static void test_moqt_reliable_relay_retries_refused_send(void) {
  wired_moqt_hub* hub       = &mt_hub_shared;
  u64             relay_sid = moqtrun_test_start_reliable_fixture(hub);

  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_count_kind(3) == 1); /* attempted and refused */
  const moqtrun_test_call* refused = moqtrun_test_last_kind(3);
  CHECK(refused->stream_id == relay_sid);
  usz round_n = refused->payload_len;
  u8  round[MOQTRUN_TEST_MAX_PAYLOAD];
  for (usz i = 0; i < round_n; i++) {
    round[i] = refused->payload[i];
  }
  CHECK(hub->stat_relay_drop == 0); /* a held byte is not a dropped byte */

  moqtrun_test_reset();
  wired_moqt_tick(hub, 5);
  CHECK(moqtrun_test_count_kind(3) == 1); /* retried, not forgotten */
  const moqtrun_test_call* retried = moqtrun_test_last_kind(3);
  CHECK(retried->stream_id == relay_sid);
  CHECK(retried->payload_len == round_n);
  for (usz i = 0; i < round_n; i++) {
    CHECK(retried->payload[i] == round[i]);
  }

  moqtrun_test_reset();
  wired_moqt_tick(hub, 6); /* accepted above: nothing left to resend */
  CHECK(moqtrun_test_count_kind(3) == 0);
}

/* The publisher's FIN reaches a reliable subscriber stream even when the
 * transport refuses the FIN once: it is not counted sent, and the next
 * tick FINs the stream (no subscriber is left with an open stream). */
static void test_moqt_reliable_relay_retries_refused_fin(void) {
  wired_moqt_hub* hub       = &mt_hub_shared;
  u64             relay_sid = moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_reset();
  g_stream_fin_ret = 0;
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(hub->stat_rel_fin_out == 0);
  moqtrun_test_reset();
  wired_moqt_tick(hub, 5);
  CHECK(moqtrun_test_count_kind(6) == 1);
  CHECK(moqtrun_test_last_kind(6)->stream_id == relay_sid);
  CHECK(hub->stat_rel_fin_out == 1);
}

/* Registers sess and SUBSCRIBEs it to the audio track. */
static void moqtrun_test_subscribe_audio_as(
    wired_moqt_hub* hub, wired_wt_session* sess) {
  moqtrun_test_session(hub, sess);
  u64 ctrl = moqtrun_test_last_kind(1)->stream_id;
  u8  sub[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = moqtrun_test_subscribe_audio_msg(sub);
  mt_feed(hub, sess, ctrl, wired_span_of(sub, n), 0);
}

/* The two-subscriber reliable fixture: like moqtrun_test_start_reliable_
 * fixture but with SESS_C also subscribed before the relay starts,
 * returning each subscriber's relay stream id. */
static void moqtrun_test_start_reliable_two_subs(
    wired_moqt_hub* hub, u64* sid_b, u64* sid_c) {
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100;     /* audio's alias 2 < 100: reliable */
  moqtrun_test_setup_audio_relay(hub); /* subscribes SESS_B */
  moqtrun_test_subscribe_audio_as(hub, SESS_C);
  moqtrun_test_reset();
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 5) {
      continue;
    }
    if (g_calls[i].s == SESS_B) {
      *sid_b = g_calls[i].stream_id;
    }
    if (g_calls[i].s == SESS_C) {
      *sid_c = g_calls[i].stream_id;
    }
  }
}

/* Concatenates the payloads of every recorded stream_send addressed to
 * sess into out (bounded by the caller); returns the total length. */
static usz moqtrun_test_concat_sends(wired_wt_session* sess, u8* out, usz cap) {
  usz n = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind != 3 || g_calls[i].s != sess) {
      continue;
    }
    for (usz b = 0; b < g_calls[i].payload_len && n < cap; b++) {
      out[n++] = g_calls[i].payload[b];
    }
  }
  return n;
}

/* One large header-less Object round (payload_n bytes of value v) on
 * publisher stream pub_sid: the watermark tests must fill the ring
 * faster than a refused subscriber drains it, so rounds are ring-scale
 * (static staging: MOQTRUN_TEST_MAX_PAYLOAD is far too small). */
static void moqtrun_test_send_big_round(
    wired_moqt_hub* hub, u64 pub_sid, u8 v, usz payload_n) {
  static u8 payload[WIRED_MOQTREL_ROUND_MAX];
  static u8 buf[WIRED_MOQTREL_ROUND_MAX + 16];
  for (usz i = 0; i < payload_n; i++) {
    payload[i] = v;
  }
  usz off = 0;
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, 1,
      wired_span_of(payload, payload_n));
  mt_feed(hub, SESS_A, pub_sid, wired_span_of(buf, off), 0);
}

/* The publisher's receive credit is held once the ring nears capacity
 * (a refusing subscriber pins reclaim), exactly once -- and released,
 * exactly once, when later ticks drain the backlog past the low
 * watermark. */
static void test_moqt_reliable_relay_holds_then_releases_publisher(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B; /* the subscriber stops accepting */
  for (u8 v = 0; v < 3; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 0); /* 48009 used: under watermark */
  moqtrun_test_send_big_round(hub, 999, 3, 16000);
  CHECK(moqtrun_test_count_kind(10) == 1); /* 64012 used: hold lands */
  const moqtrun_test_call* hold = moqtrun_test_last_kind(10);
  CHECK(hold->fin == 1 && hold->s == SESS_A && hold->stream_id == 999);
  CHECK(hub->stat_rel_overflow == 0);

  g_stream_send_reject_sess = 0; /* the subscriber drains again */
  moqtrun_test_reset();
  wired_moqt_tick(hub, 1); /* 16384 of 64012 drained */
  wired_moqt_tick(hub, 2); /* 32768 drained: still above low watermark */
  CHECK(moqtrun_test_count_kind(10) == 0);
  wired_moqt_tick(hub, 3); /* 49152 drained, 14860 left: released */
  CHECK(moqtrun_test_count_kind(10) == 1);
  const moqtrun_test_call* rel = moqtrun_test_last_kind(10);
  CHECK(rel->fin == 0 && rel->s == SESS_A && rel->stream_id == 999);

  moqtrun_test_reset();
  wired_moqt_tick(hub, 4); /* the tail drains; no second release */
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_count_kind(10) == 0);
}

/* A publisher that keeps sending past the held credit: the round that no
 * longer fits the ring is counted as an overflow and not taken in -- the
 * unsent bytes already in the ring are never overwritten. */
static void test_moqt_reliable_relay_overflow_not_taken(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  usz             round = 16000, fits = (usz)(WIRED_MOQTREL_CAP / round);
  u64             in;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B; /* the subscriber stops accepting */
  for (usz v = 0; v < fits; v++) {
    moqtrun_test_send_big_round(hub, 999, (u8)v, round);
  }
  CHECK(hub->stat_rel_overflow == 0);
  in = hub->stat_rel_in_bytes;
  moqtrun_test_send_big_round(hub, 999, 0xee, round);
  CHECK(hub->stat_rel_overflow == 1);
  CHECK(hub->stat_rel_in_bytes == in);
}

/* A fast and a slow subscriber end up with the SAME complete byte
 * sequence: the slow one's refused rounds stay in the ring (undamaged by
 * the fast one's progress) and drain in order once it accepts again. */
static void test_moqt_reliable_relay_two_speed_subs_no_loss(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  u64             sid_b = 0, sid_c = 0;
  moqtrun_test_start_reliable_two_subs(hub, &sid_b, &sid_c);
  CHECK(sid_b != 0 && sid_c != 0 && sid_b != sid_c);

  u8  exp[64];
  usz exp_n = 0;
  for (u8 v = 1; v <= 3; v++) {
    wired_span p = wired_span_of(&v, 1);
    moqdata_obj_put(wired_mspan_of(exp, sizeof exp), &exp_n, 1, p);
  }

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C; /* C falls behind, B keeps up */
  for (u8 v = 1; v <= 3; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  u8  got_b[64];
  usz got_b_n = moqtrun_test_concat_sends(SESS_B, got_b, sizeof got_b);
  CHECK(got_b_n == exp_n);
  for (usz i = 0; i < exp_n; i++) {
    CHECK(got_b[i] == exp[i]);
  }

  g_stream_send_reject_sess = 0; /* C accepts again */
  moqtrun_test_reset();
  wired_moqt_tick(hub, 1);
  CHECK(moqtrun_test_count_kind(3) == 1); /* one catch-up round, C only */
  u8  got_c[64];
  usz got_c_n = moqtrun_test_concat_sends(SESS_C, got_c, sizeof got_c);
  CHECK(got_c_n == exp_n); /* the whole backlog, byte-identical */
  for (usz i = 0; i < exp_n; i++) {
    CHECK(got_c[i] == exp[i]);
  }
}

/* A subscriber that leaves (session close) stops pinning the ring: the
 * next tick reclaims past its cursor, releases the publisher hold it
 * caused, and the remaining subscriber keeps being served. */
static void test_moqt_reliable_relay_sub_leave_unblocks_ring(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  u64             sid_b = 0, sid_c = 0;
  moqtrun_test_start_reliable_two_subs(hub, &sid_b, &sid_c);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C; /* C stops accepting and pins head */
  for (u8 v = 0; v < 4; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 1); /* the pinned ring held */
  CHECK(moqtrun_test_last_kind(10)->fin == 1);

  wired_moqt_on_session_close(hub, SESS_C);
  moqtrun_test_reset();
  wired_moqt_tick(hub, 1);
  CHECK(moqtrun_test_count_kind(10) == 1); /* leaver unpins: released */
  CHECK(moqtrun_test_last_kind(10)->fin == 0);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 9); /* B is still served */
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->s == SESS_B);
  CHECK(moqtrun_test_last_kind(3)->stream_id == sid_b);
}

/* A subscriber with pending bytes and no accepted send for
 * WIRED_MOQTREL_STALL_MS is shed exactly once (stream_reset, counted on
 * stat_rel_stall): its cursor stops pinning the ring (the hold it caused
 * releases) and the healthy subscriber still finishes with its FIN. */
static void test_moqt_reliable_relay_sheds_stalled_sub(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  u64             sid_b = 0, sid_c = 0;
  moqtrun_test_start_reliable_two_subs(hub, &sid_b, &sid_c);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C; /* C accepts nothing from t=0 on */
  for (u8 v = 0; v < 4; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 1); /* C pins the ring: held */

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C; /* reset cleared the knob: re-arm */
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS / 2); /* not yet stalled */
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(hub->stat_rel_stall == 0);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C;
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1); /* stall clock expires */
  CHECK(moqtrun_test_count_kind(7) == 1);           /* C's stream is reset */
  CHECK(moqtrun_test_last_kind(7)->s == SESS_C);
  CHECK(moqtrun_test_last_kind(7)->stream_id == sid_c);
  CHECK(hub->stat_rel_stall == 1);
  CHECK(moqtrun_test_count_kind(10) == 1); /* shed unpinned: released */
  CHECK(moqtrun_test_last_kind(10)->fin == 0);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1); /* bare publisher FIN */
  CHECK(moqtrun_test_count_kind(6) == 1); /* B closes; C never does */
  CHECK(moqtrun_test_last_kind(6)->s == SESS_B);
  CHECK(moqtrun_test_last_kind(6)->stream_id == sid_b);
  CHECK(hub->rel_pool[0].in_use == 0); /* B done + C shed: pool returned */
  CHECK(hub->stat_rel_stall == 1);     /* shed once, not once per tick */
}

static usz moqtrun_test_rings_in_use(const wired_moqt_hub* hub) {
  usz n = 0;
  for (usz i = 0; i < WIRED_MOQTREL_POOL; i++) {
    if (hub->rel_pool[i].in_use) {
      n++;
    }
  }
  return n;
}

/* Session s joins, PUBLISHes track "p<tag>" (alias 2: reliable under a
 * limit of 100) and opens keep-open data stream sid on it. */
static void moqtrun_test_ring_on(
    wired_moqt_hub* hub, wired_wt_session* s, u8 tag, u64 sid) {
  u8  name[2] = {'p', tag};
  u64 ctrl    = moqtrun_test_join(hub, s);
  moqtrun_test_publish_named(hub, s, ctrl, name, sizeof name, 2);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, s, sid, wired_span_of(first, first_n), 0);
}

/* Sessions 10.. each bind one ring (moqtrun_test_ring_on) until n are bound. */
static void moqtrun_test_fill_pool(wired_moqt_hub* hub, usz n) {
  for (usz i = moqtrun_test_rings_in_use(hub); i < n; i++) {
    moqtrun_test_ring_on(
        hub, (wired_wt_session*)(usz)(10 + i), (u8)('a' + i), 999);
  }
}

/* A finished ring (publisher FIN forwarded to every cursor) returns to
 * the pool: with all four rings bound, closing one stream frees exactly
 * one ring, and the next fresh reliable stream claims it instead of
 * falling back (stat_relay_full stays 0). */
static void test_moqt_reliable_relay_pool_returns_after_all_done(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub); /* stream 999: first ring */
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  moqtrun_test_fill_pool(hub, WIRED_MOQTREL_POOL); /* three more sessions */
  CHECK(moqtrun_test_rings_in_use(hub) == WIRED_MOQTREL_POOL);
  CHECK(hub->stat_relay_full == 0);

  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1); /* finish stream 999 */
  CHECK(moqtrun_test_rings_in_use(hub) == WIRED_MOQTREL_POOL - 1);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 1015, wired_span_of(first, first_n), 0);
  CHECK(moqtrun_test_rings_in_use(hub) == WIRED_MOQTREL_POOL);
  CHECK(hub->stat_relay_full == 0); /* the returned ring, not the fallback */
}

/* While rings are still draining (no publisher FIN yet), none may be
 * stolen: a fresh reliable stream on ANOTHER track finds the pool dry,
 * counts stat_relay_full, and relays lossily (rel_idx -1) -- the four
 * bound rings stay bound. */
static void test_moqt_reliable_relay_pool_kept_while_sub_drains(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100; /* chat, audio, AND screen reliable */
  u64 ctrl_a                = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  moqtrun_test_publish_alice_screen(hub, ctrl_a);
  moqtrun_test_session(hub, SESS_B);
  u64 ctrl_b = moqtrun_test_last_kind(1)->stream_id;
  u8  sub[MOQTRUN_TEST_MAX_PAYLOAD];
  usz sub_n = moqtrun_test_subscribe_audio_msg(sub);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub, sub_n), 0);
  sub_n = moqtrun_test_subscribe_screen_msg(sub);
  mt_feed(hub, SESS_B, ctrl_b, wired_span_of(sub, sub_n), 0);

  moqtrun_test_fill_pool(
      hub, WIRED_MOQTREL_POOL); /* other sessions take every ring */
  CHECK(moqtrun_test_rings_in_use(hub) == WIRED_MOQTREL_POOL);
  CHECK(hub->stat_relay_full == 0);

  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz scr_n = moqtrun_test_subgroup_with_alias(0x03, first);
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 2003, wired_span_of(first, scr_n), 0);
  CHECK(hub->stat_relay_full == 1);       /* the pool miss is counted */
  CHECK(moqtrun_test_count_kind(5) == 1); /* still relayed, lossily */
  CHECK(hub->peers[0].tracks[2].relays[0].rel_idx == -1);
  CHECK(moqtrun_test_rings_in_use(hub) == WIRED_MOQTREL_POOL);
}

/* A track whose alias is NOT below the limit keeps the pre-existing
 * lossy behavior with the limit set: no ring is bound, a refused round
 * is dropped and counted (never retried by the tick), and sustained
 * refusal still sheds through the busy streak, not the stall clock. */
static void test_moqt_relay_lossy_path_unchanged_for_high_alias(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 2; /* audio's alias IS 2: not below it */
  moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  u64 relay_sid = moqtrun_test_last_kind(5)->stream_id;
  CHECK(hub->peers[0].tracks[1].relays[0].rel_idx == -1);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);

  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  moqtrun_test_send_audio_round(hub, 999, 1); /* refused: dropped */
  CHECK(hub->stat_relay_drop == 1);
  moqtrun_test_reset();
  wired_moqt_tick(hub, 5);
  CHECK(moqtrun_test_count_kind(3) == 0); /* lossy: nothing to retry */

  moqtrun_test_reset();
  g_stream_send_reject_n = WIRED_MOQTRUN_RESET_AFTER_BUSY;
  for (u8 v = 0; v < WIRED_MOQTRUN_RESET_AFTER_BUSY; v++) {
    moqtrun_test_send_audio_round(hub, 999, v);
  }
  CHECK(moqtrun_test_count_kind(7) == 1); /* busy streak shed, as ever */
  CHECK(moqtrun_test_last_kind(7)->stream_id == relay_sid);
  CHECK(hub->stat_relay_reset == 1);
  CHECK(hub->stat_rel_stall == 0 && hub->stat_rel_overflow == 0);
}

/* The closing FIN rides the send that carries the stream's last byte --
 * exactly once, never on an earlier round -- and the finished ring (and
 * its relay entry) returns to the pool. */
static void test_moqt_reliable_relay_fin_after_last_byte(void) {
  wired_moqt_hub* hub       = &mt_hub_shared;
  u64             relay_sid = moqtrun_test_start_reliable_fixture(hub);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 7); /* not last: no FIN yet */
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->fin == 0);

  u8         v = 8;
  u8         buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz        off = 0;
  wired_span p   = wired_span_of(&v, 1);
  moqdata_obj_put(wired_mspan_of(buf, sizeof buf), &off, 1, p);
  moqtrun_test_reset();
  mt_feed(
      hub, SESS_A, 999, wired_span_of(buf, off), 1 /* fin with last bytes */);

  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* last = moqtrun_test_last_kind(3);
  CHECK(last->fin == 1);
  CHECK(last->stream_id == relay_sid);
  CHECK(last->payload_len == off);        /* the FIN carried the final bytes */
  CHECK(moqtrun_test_count_kind(6) == 0); /* no separate byte-less FIN */
  CHECK(hub->rel_pool[0].in_use == 0);    /* ring back in the pool */
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 0);

  moqtrun_test_reset();
  wired_moqt_tick(hub, 7); /* done: no duplicate FIN, no resend */
  CHECK(moqtrun_test_count_kind(3) == 0 && moqtrun_test_count_kind(6) == 0);
}

/* Every subscriber left before the publisher's FIN: the ring returns to
 * the pool (nothing left to retry) but the relay entry stays bound, so
 * later deliveries on the same publisher stream still match it -- routed
 * through the lossy continue (which sends nothing with no subscribers)
 * instead of re-entering fresh-stream classification, where mid-Object
 * bytes decoded as a header could resolve to another track. Only the
 * publisher's FIN frees the entry. */
static void test_moqt_reliable_relay_keeps_entry_after_all_subs_leave(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  u64 full_before = hub->stat_relay_full;

  wired_moqt_on_session_close(hub, SESS_B); /* the only subscriber leaves */
  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 9); /* mid-stream, before FIN */
  CHECK(hub->rel_pool[0].in_use == 0); /* nothing left to retry: returned */
  CHECK(hub->peers[0].tracks[1].relays[0].rel_idx == -1);
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 1); /* entry kept */
  CHECK(moqtrun_test_count_kind(3) == 0 && moqtrun_test_count_kind(5) == 0);
  CHECK(moqtrun_test_count_kind(4) == 0);
  CHECK(hub->stat_relay_full == full_before); /* never re-classified */

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 10); /* still matches the entry */
  CHECK(moqtrun_test_count_kind(3) == 0 && moqtrun_test_count_kind(5) == 0);
  CHECK(hub->stat_relay_full == full_before);
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 1);

  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);    /* publisher's FIN */
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 0); /* now it frees */
}

/* A reliable stream that starts with no subscriber at all: the ring waits
 * for one for up to WIRED_MOQTREL_STALL_MS, then returns but keeps the
 * entry, so the stream's later bytes stay recognized (and silently
 * discarded -- no one subscribed) until the publisher's FIN frees it. */
static void test_moqt_reliable_relay_keeps_entry_with_no_subs(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100; /* audio's alias 2 < 100: reliable */
  u64 ctrl_a                = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  CHECK(hub->rel_pool[0].in_use == 1); /* bound at start */

  wired_moqt_tick(hub, 1); /* no cursor yet: waits for a subscriber */
  CHECK(hub->rel_pool[0].in_use == 1);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1); /* nobody came */
  CHECK(hub->rel_pool[0].in_use == 0);
  CHECK(hub->peers[0].tracks[1].relays[0].rel_idx == -1);
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 1);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_count_kind(3) == 0 && moqtrun_test_count_kind(5) == 0);
  CHECK(hub->stat_relay_full == 0); /* never re-classified as fresh */

  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 0);
}

/* A shed subscriber's stream was reset: no later round may stream_send to
 * that stream id -- in particular after the ring returns (its last live
 * cursor left) and the entry falls back to the lossy continue, which
 * would otherwise still see the shed slot's stream as open. The lossy
 * round late-opens the shed subscriber a fresh stream instead. */
static void test_moqt_reliable_relay_never_resends_a_shed_stream(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  u64             sid_b = 0, sid_c = 0;
  moqtrun_test_start_reliable_two_subs(hub, &sid_b, &sid_c);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C; /* C accepts nothing from t=0 on */
  moqtrun_test_send_audio_round(hub, 999, 1);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C; /* reset cleared the knob: re-arm */
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1); /* C sheds */
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->stream_id == sid_c);

  wired_moqt_on_session_close(hub, SESS_B); /* last live cursor leaves */
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 2);
  CHECK(hub->rel_pool[0].in_use == 0); /* ring returned, entry kept */
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 1);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 2); /* lossy continuation now */
  for (usz i = 0; i < g_n_calls; i++) {
    CHECK(!(g_calls[i].kind == 3 && g_calls[i].stream_id == sid_c));
  }
  CHECK(moqtrun_test_count_kind(5) == 1); /* C re-opened afresh instead */
  CHECK(moqtrun_test_last_kind(5)->s == SESS_C);
}

/* A publisher that leaves mid-stream (no FIN) gives its bound ring back
 * to the pool: nothing ever drains a dead publisher's relay (the tick
 * skips peers with in_use 0), so without the return each mid-stream
 * disconnect would leak one of the four rings until every new reliable
 * stream silently fell back to lossy. */
static void test_moqt_reliable_relay_returns_ring_when_publisher_leaves(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B; /* bytes stay pending in the ring */
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);

  wired_moqt_on_session_close(hub, SESS_A); /* publisher drops mid-stream */
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(hub->stat_relay_full == 0);

  moqtrun_test_reset(); /* rejoin + re-PUBLISH: a fresh stream binds again */
  u64 ctrl_a2 = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a2);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 1999, wired_span_of(first, first_n), 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  CHECK(hub->stat_relay_full == 0);
}

/* A re-PUBLISH of the same track name abandons the publisher's old
 * streams and clears their relay entries -- a ring bound to one of those
 * entries must return to the pool with it, not stay in_use forever. */
static void test_moqt_reliable_relay_returns_ring_on_republish(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100; /* audio's alias 2 < 100: reliable */
  u64 ctrl_a                = moqtrun_test_setup_audio_relay(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B; /* bytes stay pending in the ring */
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);

  moqtrun_test_reset();
  moqtrun_test_publish_alice_audio(hub, ctrl_a); /* re-PUBLISH same name */
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(hub->stat_relay_full == 0);
}

/* A newer session PUBLISHing "alice/audio" retires the old session's
 * audio track mid-stream: the ring returns to the pool AND the old
 * publisher stream's credit hold is released -- the old session is still
 * live, and a hold left on its stream would freeze it for good. */
static void test_moqt_reliable_relay_supersede_returns_ring_and_hold(void) {
  static const u8 audio[] = {'a', 'l', 'i', 'c', 'e', '/',
                             'a', 'u', 'd', 'i', 'o'};
  wired_moqt_hub* hub     = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B; /* the subscriber stops accepting */
  for (u8 v = 0; v < 4; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 1); /* hold landed on SESS_A/999 */
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  g_stream_send_reject_sess = 0;

  u64 ctrl_d = moqtrun_test_join(hub, SESS_D);
  moqtrun_test_reset();
  moqtrun_test_publish_named(hub, SESS_D, ctrl_d, audio, sizeof audio, 2);

  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(moqtrun_test_count_kind(10) == 1);
  const moqtrun_test_call* rel = moqtrun_test_last_kind(10);
  CHECK(rel->fin == 0 && rel->s == SESS_A && rel->stream_id == 999);
}

/* ===================== 10b. publisher RESET_STREAM releases the relay
 * ===================== */

/* SESS_A's relay entries in use on track slot t. */
static usz moqtrun_test_relays_held(const wired_moqt_hub* hub, usz t) {
  usz n = 0;
  for (usz r = 0; r < WIRED_MOQTRUN_MAX_RELAYS; r++) {
    n += (usz)hub->peers[0].tracks[t].relays[r].in_use;
  }
  return n;
}

/* The relay stream opened toward sess among the recorded calls (0: none). */
static u64 moqtrun_test_open_sid(wired_wt_session* sess) {
  u64 sid = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == 5 && g_calls[i].s == sess) {
      sid = g_calls[i].stream_id;
    }
  }
  return sid;
}

static void moqtrun_test_pub_reset(wired_moqt_hub* hub, u64 sid) {
  wired_moqt_on_stream_reset(hub, SESS_A, sid, 1, 0);
}

/* A reset lossy stream frees its entry and resets every subscriber's copy
 * at once: no later Group is needed to close them, and nothing repeats. */
static void test_moqtrun_reset_frees_lossy_entry_and_copies(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_subscribe_audio_as(hub, SESS_C);
  moqtrun_test_reset();
  moqtrun_test_open_audio_group(hub, 999, 0);
  u64 sid_b = moqtrun_test_open_sid(SESS_B),
      sid_c = moqtrun_test_open_sid(SESS_C);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1);

  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
  CHECK(moqtrun_test_count_kind(7) == 2);
  CHECK(sid_b != 0 && sid_c != 0);
  for (usz i = 0; i < g_n_calls; i++) {
    CHECK(g_calls[i].kind != 7 || g_calls[i].fin == 0); /* INTERNAL_ERROR */
    CHECK(
        g_calls[i].kind != 7 || g_calls[i].stream_id == sid_b ||
        g_calls[i].stream_id == sid_c);
  }

  moqtrun_test_reset();
  wired_moqt_tick(hub, 5);
  moqtrun_test_pub_reset(hub, 999); /* a second reset finds nothing */
  wired_moqt_on_session_close(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(7) == 0);
}

/* WIRED_MOQTRUN_MAX_RELAYS reset streams leave every entry free: the next
 * stream on the track is relayed and nothing counts as stat_relay_full. */
static void test_moqtrun_reset_streams_leave_entries_free(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  for (u8 i = 0; i < WIRED_MOQTRUN_MAX_RELAYS; i++) {
    moqtrun_test_open_audio_group(hub, 999 + 4 * (u64)i, i);
    moqtrun_test_pub_reset(hub, 999 + 4 * (u64)i);
  }
  moqtrun_test_reset();
  moqtrun_test_open_audio_group(hub, 999 + 4 * WIRED_MOQTRUN_MAX_RELAYS, 9);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(hub->stat_relay_full == 0);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1);
}

/* A FIN already freed the entry and a newer stream took it: a late reset
 * of the old stream id releases nothing. */
static void test_moqtrun_reset_after_fin_keeps_reused_entry(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_open_audio_group(hub, 999, 0);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  moqtrun_test_open_audio_group(hub, 1003, 1);
  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1);
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 1);
  CHECK(moqtrun_test_count_kind(7) == 0);
}

/* A re-PUBLISH tears the old stream down; the next stream's reset frees
 * its own entry; a later re-PUBLISH and the old id's reset release
 * nothing twice. */
static void test_moqtrun_reset_around_republish(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  u64 ctrl_a = moqtrun_test_setup_audio_relay(hub);
  moqtrun_test_open_audio_group(hub, 999, 0);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  moqtrun_test_open_audio_group(hub, 1003, 0);
  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 1003);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
  CHECK(moqtrun_test_count_kind(7) == 1);

  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
}

/* A poisoned relay (copies reset, entry sunk awaiting a FIN) is freed by
 * its publisher's reset without resetting its copies a second time. */
static void test_moqtrun_reset_frees_poisoned_entry(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_poison_audio(hub);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1);
  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(moqtrun_test_frag_free(hub) == WIRED_MOQTRUN_FRAG_POOL);
}

/* A reset ring-backed stream with a caught-up subscriber resets the copy,
 * returns the ring and frees the entry -- all three in one call. */
static void test_moqt_reliable_relay_reset_returns_ring(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u64             sid = moqtrun_test_start_reliable_fixture(hub);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->stream_id == sid);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(hub->peers[0].tracks[1].relays[0].rel_idx == -1);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
  CHECK(moqtrun_test_count_kind(10) == 0); /* no hold to release */

  moqtrun_test_reset();
  wired_moqt_tick(hub, 5);
  CHECK(g_n_calls == 0);
}

/* A reset ring that held its publisher releases the hold once. */
static void test_moqt_reliable_relay_reset_releases_hold(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B;
  for (u8 v = 0; v < 4; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 1);
  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_count_kind(10) == 1);
  CHECK(moqtrun_test_last_kind(10)->fin == 0);
  CHECK(moqtrun_test_last_kind(10)->stream_id == 999);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
}

/* A ring returned early (every subscriber left) keeps its entry for the
 * FIN; the reset frees that entry and leaves the pool count alone. */
static void test_moqt_reliable_relay_reset_after_early_return(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  wired_moqt_on_session_close(hub, SESS_B);
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1);
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
}

/* The FIN was seen while a slow cursor still drains: the reset changes
 * nothing, and the drain finishes and frees ring and entry once. */
static void test_moqt_reliable_relay_reset_while_fin_drains(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B;
  moqtrun_test_send_audio_round(hub, 999, 9);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1);
  CHECK(moqtrun_test_count_kind(7) == 0);

  moqtrun_test_reset(); /* B accepts again */
  wired_moqt_tick(hub, 5);
  CHECK(moqtrun_test_count_kind(7) == 0); /* B's copy ends by FIN */
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
}

/* A subscriber's STOP_SENDING already ended its copy: the publisher's
 * reset resets only the other copy, and ring and entry are released. */
static void test_moqt_reliable_relay_stop_then_reset(void) {
  wired_moqt_hub* hub   = &mt_hub_shared;
  u64             sid_b = 0, sid_c = 0;
  moqtrun_test_start_reliable_two_subs(hub, &sid_b, &sid_c);
  wired_moqt_on_stream_reset(hub, SESS_B, sid_b, 1, 0);
  moqtrun_test_reset();
  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->s == SESS_C);
  CHECK(moqtrun_test_last_kind(7)->stream_id == sid_c);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
}

/* After a reset released everything, retiring the track (a newer session
 * takes the name) and closing the session release nothing twice. */
static void test_moqt_reliable_relay_reset_then_retire_and_close(void) {
  static const u8 audio[] = {'a', 'l', 'i', 'c', 'e', '/',
                             'a', 'u', 'd', 'i', 'o'};
  wired_moqt_hub* hub     = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_pub_reset(hub, 999);
  u64 ctrl_d = moqtrun_test_join(hub, SESS_D);
  moqtrun_test_reset();
  moqtrun_test_publish_named(hub, SESS_D, ctrl_d, audio, sizeof audio, 2);
  wired_moqt_on_session_close(hub, SESS_A);
  CHECK(moqtrun_test_count_kind(7) == 0 && moqtrun_test_count_kind(10) == 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
}

/* One session binds at most MOQTRUN_REL_SESSION_RINGS (2) rings: its
 * third concurrent reliable stream relays lossily, counted on
 * stat_rel_capped (not stat_relay_full: the pool is not dry), while
 * another session still binds one; a reset gives the ring back. */
static void test_moqt_reliable_relay_ring_cap_per_session(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 1003, wired_span_of(first, first_n), 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 2);
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 1007, wired_span_of(first, first_n), 0);
  CHECK(hub->peers[0].tracks[1].relays[2].in_use == 1);
  CHECK(hub->peers[0].tracks[1].relays[2].rel_idx == -1);
  CHECK(moqtrun_test_count_kind(5) == 1); /* still relayed, lossily */
  CHECK(hub->stat_rel_capped == 1);
  CHECK(hub->stat_relay_full == 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 2);

  moqtrun_test_ring_on(hub, SESS_C, '1', 999);
  CHECK(moqtrun_test_rings_in_use(hub) == 3);

  moqtrun_test_pub_reset(hub, 999);
  CHECK(moqtrun_test_rings_in_use(hub) == 2);
  mt_feed(hub, SESS_A, 1011, wired_span_of(first, first_n), 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 3);
  CHECK(hub->stat_rel_capped == 1 && hub->stat_relay_full == 0);
}

/* An open reliable stream whose subscriber is caught up and that brings
 * no byte for longer than WIRED_MOQTREL_STALL_MS returns its ring early;
 * the entry stays (no FIN yet), and the stream's later bytes and FIN
 * still reach the subscriber's same stream, on the lossy path. */
static void test_moqt_reliable_relay_idle_ring_returns(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u64             sid = moqtrun_test_start_reliable_fixture(hub);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS);
  CHECK(moqtrun_test_rings_in_use(hub) == 1); /* not idle long enough */
  moqtrun_test_reset();
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(hub->peers[0].tracks[1].relays[0].rel_idx == -1);
  CHECK(moqtrun_test_relays_held(hub, 1) == 1); /* entry kept to the FIN */
  CHECK(hub->stat_rel_early_return == 1);
  CHECK(moqtrun_test_count_kind(7) == 0); /* the copy stays open */

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == sid);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_count_kind(6) == 1);
  CHECK(moqtrun_test_last_kind(6)->stream_id == sid);
  CHECK(moqtrun_test_relays_held(hub, 1) == 0);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
}

/* A stream that keeps bringing bytes keeps its ring past the idle time. */
static void test_moqt_reliable_relay_busy_ring_kept(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS / 2);
  moqtrun_test_send_audio_round(hub, 999, 9);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  CHECK(hub->stat_rel_early_return == 0);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS / 2 + WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
}

/* moqtrun_rel_idle on one cursor: idle only past WIRED_MOQTREL_STALL_MS
 * with no FIN and the cursor caught up with nothing re-framed or cut
 * ahead; a closed cursor never holds the ring. */
static void test_moqt_reliable_relay_idle_predicate(void) {
  static moqtrel_buf rb;
  moqtrel_reset(&rb);
  rb.tail           = 10;
  rb.subs[0].active = 1;
  rb.subs[0].sent   = 10;
  CHECK(moqtrun_rel_idle(&rb, WIRED_MOQTREL_STALL_MS) == 0);
  CHECK(moqtrun_rel_idle(&rb, WIRED_MOQTREL_STALL_MS + 1) == 1);
  u64 t           = WIRED_MOQTREL_STALL_MS + 1;
  rb.subs[0].sent = 9; /* behind */
  CHECK(moqtrun_rel_idle(&rb, t) == 0);
  rb.subs[0].shed = 1; /* given up: no longer needs the ring */
  CHECK(moqtrun_rel_idle(&rb, t) == 1);
  rb.subs[0].shed         = 0;
  rb.subs[0].sent         = 10;
  rb.subs[0].before_start = 1;
  CHECK(moqtrun_rel_idle(&rb, t) == 0);
  rb.subs[0].before_start = 0;
  rb.subs[0].lead_skip    = 1;
  CHECK(moqtrun_rel_idle(&rb, t) == 0);
  rb.subs[0].lead_skip = 0;
  rb.subs[0].end       = 20;
  CHECK(moqtrun_rel_idle(&rb, t) == 0);
  rb.subs[0].end = 0;
  rb.fin_seen    = 1;
  CHECK(moqtrun_rel_idle(&rb, t) == 0);
}

/* Four sessions each holding one idle, caught-up stream fill the pool
 * only until the idle time: then a fifth session binds a ring. */
static void test_moqt_reliable_relay_idle_rings_refill_pool(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100;
  u64 ctrl_b                = moqtrun_test_join(hub, SESS_B);
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  for (usz i = 0; i < WIRED_MOQTREL_POOL; i++) {
    wired_wt_session* s       = (wired_wt_session*)(usz)(10 + i);
    u8                name[2] = {'p', (u8)('a' + i)};
    moqtrun_test_publish_named(
        hub, s, moqtrun_test_join(hub, s), name, sizeof name, 2);
    moqtrun_test_subscribe_named(hub, SESS_B, ctrl_b, name, sizeof name);
    mt_feed(hub, s, 999, wired_span_of(first, first_n), 0);
  }
  CHECK(moqtrun_test_rings_in_use(hub) == WIRED_MOQTREL_POOL);
  CHECK(moqtrun_test_count_kind(5) == WIRED_MOQTREL_POOL); /* B watches all */
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_rings_in_use(hub) == 0);
  CHECK(hub->stat_rel_early_return == WIRED_MOQTREL_POOL);
  moqtrun_test_ring_on(hub, (wired_wt_session*)(usz)20, 'z', 999);
  CHECK(moqtrun_test_rings_in_use(hub) == 1);
  CHECK(hub->stat_relay_full == 0);
}

/* ===================== 11. reliable relay send budget
 * ===================== */

/* Session credit the send_budget stub reports. A budget test installs the
 * stub on hub->io AFTER its fixture ran, so the fixture's own opening
 * rounds stay unconstrained. */
static usz g_send_budget_val;

static usz moqtrun_test_send_budget(wired_wt_session* s) {
  (void)s;
  return g_send_budget_val;
}

/* A round the session's remaining credit cannot carry (plus the headroom)
 * is deferred -- no stream_send at all, counted on stat_rel_wait -- and
 * retried from the ring once the credit recovers: the retried round
 * carries exactly the deferred bytes, once. */
static void test_moqt_reliable_relay_budget_defers_then_sends_same_span(void) {
  wired_moqt_hub* hub       = &mt_hub_shared;
  u64             relay_sid = moqtrun_test_start_reliable_fixture(hub);
  hub->io.send_budget       = moqtrun_test_send_budget;

  moqtrun_test_reset();
  g_send_budget_val = 0; /* no credit at all */
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_count_kind(3) == 0); /* deferred: never attempted */
  CHECK(hub->stat_rel_wait == 1);
  CHECK(hub->stat_relay_drop == 0); /* a deferred byte is not a dropped one */

  wired_moqt_tick(hub, 5); /* still no credit: deferred again */
  CHECK(moqtrun_test_count_kind(3) == 0);
  CHECK(hub->stat_rel_wait == 2);

  u8  exp[MOQTRUN_TEST_MAX_PAYLOAD];
  usz exp_n = 0;
  u8  v     = 9;
  moqdata_obj_put(
      wired_mspan_of(exp, sizeof exp), &exp_n, 1, wired_span_of(&v, 1));
  g_send_budget_val = exp_n + WIRED_MOQTREL_HEADROOM; /* recovered */
  wired_moqt_tick(hub, 6);
  CHECK(moqtrun_test_count_kind(3) == 1);
  const moqtrun_test_call* sent = moqtrun_test_last_kind(3);
  CHECK(sent->stream_id == relay_sid);
  CHECK(sent->payload_len == exp_n);
  for (usz i = 0; i < exp_n; i++) {
    CHECK(sent->payload[i] == exp[i]);
  }

  moqtrun_test_reset();
  wired_moqt_tick(hub, 7); /* accepted above: nothing left to resend */
  CHECK(moqtrun_test_count_kind(3) == 0);
}

/* The headroom is inviolable: credit of round + headroom - 1 defers, and
 * exactly round + headroom sends -- a lossy screen-share round sharing
 * the session always finds WIRED_MOQTREL_HEADROOM of credit left. */
static void test_moqt_reliable_relay_budget_leaves_headroom(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  hub->io.send_budget = moqtrun_test_send_budget;

  u8  obj[MOQTRUN_TEST_MAX_PAYLOAD];
  usz obj_n = 0;
  u8  v     = 7;
  moqdata_obj_put(
      wired_mspan_of(obj, sizeof obj), &obj_n, 1, wired_span_of(&v, 1));

  moqtrun_test_reset();
  g_send_budget_val = obj_n + WIRED_MOQTREL_HEADROOM - 1; /* one short */
  mt_feed(hub, SESS_A, 999, wired_span_of(obj, obj_n), 0);
  CHECK(moqtrun_test_count_kind(3) == 0);
  CHECK(hub->stat_rel_wait == 1);

  g_send_budget_val = obj_n + WIRED_MOQTREL_HEADROOM; /* exactly enough */
  wired_moqt_tick(hub, 5);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->payload_len == obj_n);
  CHECK(hub->stat_rel_wait == 1); /* the boundary send is not a wait */
}

/* A subscriber whose session credit never recovers is shed by the stall
 * clock exactly like one whose sends are refused: a deferral is not
 * progress, so a credit drought longer than WIRED_MOQTREL_STALL_MS trips
 * moqtrel_stalled, the stream resets, and the ring unpins. */
static void test_moqt_reliable_relay_budget_drought_sheds_sub(void) {
  wired_moqt_hub* hub       = &mt_hub_shared;
  u64             relay_sid = moqtrun_test_start_reliable_fixture(hub);
  hub->io.send_budget       = moqtrun_test_send_budget;

  moqtrun_test_reset();
  g_send_budget_val = 0;                            /* credit never recovers */
  moqtrun_test_send_audio_round(hub, 999, 9);       /* deferred at t=0 */
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS / 2); /* deferred again */
  CHECK(moqtrun_test_count_kind(7) == 0);           /* not yet stalled */
  CHECK(hub->stat_rel_stall == 0);
  CHECK(hub->stat_rel_wait == 2);

  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1); /* clock expires */
  CHECK(moqtrun_test_count_kind(7) == 1); /* the sub's stream is reset */
  CHECK(moqtrun_test_last_kind(7)->stream_id == relay_sid);
  CHECK(hub->stat_rel_stall == 1);
  CHECK(hub->stat_rel_wait == 2); /* the shed tick defers nothing */
}

/* ===== a stream that waits its turn is not a stalled viewer =====
 * Test list (io.bytes_sent is the viewer's whole connection):
 * - a second stream waits 30 s behind the first and arrives whole
 * - a connection that takes nothing: given up right past
 *   WIRED_MOQTREL_STALL_MS, with one stream and with two
 * - a viewer that dies later: the clock runs from its last byte
 * - one waiting viewer beside a fast one: the publisher is held until the
 *   wait ends, at the latest right past WIRED_MOQTREL_WAIT_MAX_MS
 * - the subscription's delivery timeout fires on a waiting stream too */

/* What the bytes_sent stub reports for every session but the idle one,
 * whose count stands still. */
static u64               g_bytes_sent_val;
static wired_wt_session* g_bytes_sent_idle;

static u64 moqtrun_test_bytes_sent(wired_wt_session* s) {
  return s == g_bytes_sent_idle ? 0 : g_bytes_sent_val;
}

/* Installs the stub, after the fixture ran. */
static void moqtrun_test_count_bytes(
    wired_moqt_hub* hub, wired_wt_session* idle) {
  hub->io.bytes_sent = moqtrun_test_bytes_sent;
  g_bytes_sent_val   = 0;
  g_bytes_sent_idle  = idle;
}

/* Publisher stream sid opened on the reliable fixture's track; the
 * subscriber-side stream id. */
static u64 moqtrun_test_second_stream(wired_moqt_hub* hub, u64 sid) {
  u8  first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, sid, wired_span_of(first, first_n), 0);
  return moqtrun_test_last_kind(5)->stream_id;
}

/* Ticks once a second over (from_s, to_s] while the connection takes bytes
 * for other streams and refuses sess. */
static void moqtrun_test_busy_seconds(
    wired_moqt_hub* hub, wired_wt_session* sess, u64 from_s, u64 to_s) {
  for (u64 t = from_s + 1; t <= to_s; t++) {
    moqtrun_test_reset();
    g_stream_send_reject_sess = sess;
    g_bytes_sent_val++;
    wired_moqt_tick(hub, t * 1000);
    CHECK(moqtrun_test_count_kind(7) == 0);
  }
}

static void test_moqt_reliable_relay_second_stream_waits_its_turn(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              exp[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             exp_n = 0;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_count_bytes(hub, 0);
  u64 sid2 = moqtrun_test_second_stream(hub, 1003);

  g_stream_send_ok_n = 0;
  for (u8 v = 1; v <= 3; v++) {
    moqtrun_test_send_audio_round(hub, 1003, v);
    moqdata_obj_put(
        wired_mspan_of(exp, sizeof exp), &exp_n, 1, wired_span_of(&v, 1));
  }
  for (u64 t = 1; t <= 30; t++) { /* one send a second, the first stream's */
    moqtrun_test_reset();
    g_stream_send_ok_n = 1;
    moqtrun_test_send_audio_round(hub, 999, (u8)t);
    CHECK(moqtrun_test_last_kind(3)->stream_id != sid2);
    g_bytes_sent_val++;
    wired_moqt_tick(hub, t * 1000);
    CHECK(moqtrun_test_last_kind(3)->stream_id == sid2);
    CHECK(moqtrun_test_last_kind(3)->refused);
    CHECK(moqtrun_test_count_kind(7) == 0);
  }
  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  mt_feed(hub, SESS_A, 1003, wired_span_of(0, 0), 1);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == sid2);
  CHECK(moqtrun_test_last_kind(3)->fin == 1);
  CHECK(moqtrun_test_sends_are(exp, exp_n));
  CHECK(hub->stat_rel_stall == 0);
}

/* n (1 or 2) streams to a viewer whose connection takes nothing from t = 0:
 * kept through WIRED_MOQTREL_STALL_MS, all given up one ms later. */
static void moqtrun_test_dead_viewer(usz n) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_count_bytes(hub, 0);
  if (n == 2) {
    moqtrun_test_second_stream(hub, 1003);
  }
  g_stream_send_ok_n = 0;
  moqtrun_test_send_audio_round(hub, 999, 1);
  if (n == 2) {
    moqtrun_test_send_audio_round(hub, 1003, 1);
  }
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS);
  CHECK(moqtrun_test_count_kind(7) == 0);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_count_kind(7) == n);
  CHECK(hub->stat_rel_stall == n);
}

static void test_moqt_reliable_relay_dead_viewer_given_up(void) {
  moqtrun_test_dead_viewer(1);
  moqtrun_test_dead_viewer(2);
}

/* The connection's last byte goes out at 5 s: given up 10 s after it. */
static void test_moqt_reliable_relay_viewer_dies_while_waiting(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_count_bytes(hub, 0);
  g_stream_send_ok_n = 0;
  moqtrun_test_send_audio_round(hub, 999, 1);
  moqtrun_test_busy_seconds(hub, SESS_B, 0, 5);
  wired_moqt_tick(hub, 5000 + WIRED_MOQTREL_STALL_MS);
  CHECK(moqtrun_test_count_kind(7) == 0);
  wired_moqt_tick(hub, 5001 + WIRED_MOQTREL_STALL_MS);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(hub->stat_rel_stall == 1);
}

/* B keeps up and C waits: the ring fills to the hold with C's backlog. */
static void moqtrun_test_wait_beside_fast(wired_moqt_hub* hub) {
  u64 sid_b = 0, sid_c = 0;
  moqtrun_test_start_reliable_two_subs(hub, &sid_b, &sid_c);
  moqtrun_test_count_bytes(hub, SESS_B); /* B has nothing else to take */
  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_C;
  for (u8 v = 0; v < 4; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 1);
  CHECK(moqtrun_test_last_kind(10)->fin == 1);
}

/* C's turn comes after 30 s: nothing is lost and the hold ends. */
static void test_moqt_reliable_relay_waiting_viewer_beside_fast(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_wait_beside_fast(hub);
  moqtrun_test_busy_seconds(hub, SESS_C, 0, 30);
  moqtrun_test_reset();
  CHECK(hub->rel_pool[0].tail - hub->rel_pool[0].head > 4 * 16000);
  for (u64 t = 0; t < 8; t++) {
    wired_moqt_tick(hub, 30001 + t);
  }
  CHECK(hub->rel_pool[0].head == hub->rel_pool[0].tail);
  CHECK(moqtrun_test_count_kind(10) == 1);
  CHECK(moqtrun_test_last_kind(10)->fin == 0);

  /* the publisher goes on: still on the ring, for it was held and not idle,
   * and B, caught up for 30 s, is not taken as stalled */
  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 1);
  CHECK(hub->rel_pool[0].in_use == 1);
  CHECK(moqtrun_test_count_kind(3) == 2);
  CHECK(hub->stat_rel_stall == 0);
}

/* C's turn never comes: B and the publisher wait for it no longer than
 * WIRED_MOQTREL_WAIT_MAX_MS. */
static void test_moqt_reliable_relay_wait_is_bounded(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_wait_beside_fast(hub);
  moqtrun_test_busy_seconds(
      hub, SESS_C, 0, WIRED_MOQTREL_WAIT_MAX_MS / 1000); /* last at the limit */
  CHECK(moqtrun_test_count_kind(10) == 0);
  g_bytes_sent_val++;
  wired_moqt_tick(hub, WIRED_MOQTREL_WAIT_MAX_MS + 1);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->s == SESS_C);
  CHECK(moqtrun_test_count_kind(10) == 1);
  CHECK(moqtrun_test_last_kind(10)->fin == 0);
}

static void test_moqt_reliable_relay_wait_keeps_delivery_timeout(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_count_bytes(hub, 0);
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS; i++) {
    hub->peers[0].tracks[1].subs[i].has_delivery_timeout = 1;
    hub->peers[0].tracks[1].subs[i].delivery_timeout     = 3000;
  }
  g_stream_send_ok_n = 0;
  moqtrun_test_send_audio_round(hub, 999, 1);
  moqtrun_test_busy_seconds(hub, SESS_B, 0, 2);
  g_bytes_sent_val++;
  wired_moqt_tick(hub, 3001);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->fin == MOQTRUN_RESET_DELIVERY_TIMEOUT);
  CHECK(hub->stat_rel_stall == 0);
}

/* A cursor at its End Object whose FIN the transport refuses, with later
 * bytes in the ring behind it, still pins them: not caught up, given up
 * right past WIRED_MOQTREL_STALL_MS. */
static void test_moqt_reliable_relay_refused_end_fin_is_timed(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrel_buf* rb = &hub->rel_pool[0];
  for (usz i = 0; i < WIRED_MOQTREL_MAX_SUBS; i++) {
    rb->subs[i].end = rb->tail;
  }
  g_stream_fin_ret = 0;
  moqtrun_test_send_audio_round(hub, 999, 1);
  CHECK(rb->head < rb->tail);
  for (u64 t = 1; t <= WIRED_MOQTREL_STALL_MS / 1000; t++) {
    wired_moqt_tick(hub, t * 1000);
  }
  CHECK(moqtrun_test_count_kind(7) == 0);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(hub->stat_rel_stall == 1);
  g_stream_fin_ret = 1;
}

/* An io table without send_budget (0 -- every existing positional
 * initializer) is unconstrained: rounds send immediately and
 * stat_rel_wait never moves. */
static void test_moqt_reliable_relay_no_send_budget_unchanged(void) {
  wired_moqt_hub* hub       = &mt_hub_shared;
  u64             relay_sid = moqtrun_test_start_reliable_fixture(hub);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 9);
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == relay_sid);
  CHECK(hub->stat_rel_wait == 0);
}

/* The reliable fixture with NO subscriber yet: SESS_A publishing
 * chat+audio, the first audio delivery (header + one Object, copied to
 * first) on publisher stream 999. Returns its length. */
static usz moqtrun_test_start_reliable_no_subs(wired_moqt_hub* hub, u8* first) {
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  hub->reliable_alias_limit = 100; /* audio's alias 2 < 100: reliable */
  u64 ctrl_a                = moqtrun_test_publish_alice(hub);
  moqtrun_test_publish_alice_audio(hub, ctrl_a);
  usz first_n = moqtrun_test_subgroup_with_alias(0x02, first);
  mt_feed(hub, SESS_A, 999, wired_span_of(first, first_n), 0);
  return first_n;
}

/* The bytes a late subscriber must read after the header: the opening
 * delivery's Objects, then one 1-byte Object per value in [lo, hi]. */
static usz moqtrun_test_late_expect(
    const u8* first, usz first_n, usz hdr_n, u8 lo, u8 hi, u8* exp) {
  usz n = 0;
  for (usz i = hdr_n; i < first_n; i++) {
    exp[n++] = first[i];
  }
  for (u8 v = lo; v <= hi; v++) {
    moqdata_obj_put(wired_mspan_of(exp, 64), &n, 1, wired_span_of(&v, 1));
  }
  return n;
}

/* 1 iff sess got exactly one relay stream opened with the saved header
 * and its stream_sends carry exp byte-for-byte (no gap, no duplicate). */
static int moqtrun_test_got_whole(
    wired_wt_session* sess,
    const u8*         first,
    usz               hdr_n,
    const u8*         exp,
    usz               exp_n) {
  const moqtrun_test_call* open = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == 5 && g_calls[i].s == sess) {
      open = &g_calls[i];
    }
  }
  if (!open || open->payload_len != hdr_n) {
    return 0;
  }
  for (usz i = 0; i < hdr_n; i++) {
    if (open->payload[i] != first[i]) {
      return 0;
    }
  }
  u8  got[64];
  usz got_n = moqtrun_test_concat_sends(sess, got, sizeof got);
  if (got_n != exp_n) {
    return 0;
  }
  for (usz i = 0; i < exp_n; i++) {
    if (got[i] != exp[i]) {
      return 0;
    }
  }
  return 1;
}

/* A subscriber accepted while a reliable stream is already in progress
 * (it started with nobody subscribed) still receives the WHOLE stream:
 * the saved header, every byte from the start in order, then the FIN --
 * and the ring never returns before the publisher's FIN. */
static void test_moqt_reliable_relay_late_sub_gets_whole_stream(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             first_n = moqtrun_test_start_reliable_no_subs(hub, first);
  wired_moqt_tick(hub, 1);                    /* nobody subscribed yet */
  moqtrun_test_send_audio_round(hub, 999, 7); /* still nobody */
  moqtrun_test_subscribe_audio_as(hub, SESS_B);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 8);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  wired_moqt_tick(hub, 2);
  wired_moqt_tick(hub, 3); /* nothing may be sent twice */

  usz hdr_n = hub->peers[0].tracks[1].relays[0].hdr_len;
  u8  exp[64];
  usz exp_n = moqtrun_test_late_expect(first, first_n, hdr_n, 7, 8, exp);
  CHECK(hdr_n != 0);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_got_whole(SESS_B, first, hdr_n, exp, exp_n));
  CHECK(moqtrun_test_count_kind(6) == 1); /* closed exactly once */
  CHECK(moqtrun_test_last_kind(6)->s == SESS_B);
  CHECK(hub->stat_rel_early_return == 0);
  CHECK(hub->rel_pool[0].in_use == 0); /* returned after the FIN */
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 0);
}

/* A second late subscriber arriving AFTER the publisher's FIN, while the
 * ring is still bound (the first late subscriber is refusing sends, so
 * nothing was reclaimed), also gets the whole stream -- its FIN riding
 * the last byte. With no cursor at all the ring returns in the very call
 * that sees the FIN, so the "after FIN" join needs a pinning cursor. */
static void test_moqt_reliable_relay_late_sub_after_fin_gets_whole(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             first_n = moqtrun_test_start_reliable_no_subs(hub, first);
  moqtrun_test_subscribe_audio_as(hub, SESS_B);
  g_stream_send_reject_sess = SESS_B; /* B attaches but cannot drain */
  moqtrun_test_send_audio_round(hub, 999, 8);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  CHECK(hub->rel_pool[0].in_use == 1);
  moqtrun_test_subscribe_audio_as(hub, SESS_C);

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B;
  wired_moqt_tick(hub, 1);
  usz hdr_n = hub->peers[0].tracks[1].relays[0].hdr_len;
  u8  exp[64];
  usz exp_n = moqtrun_test_late_expect(first, first_n, hdr_n, 8, 8, exp);
  CHECK(moqtrun_test_got_whole(SESS_C, first, hdr_n, exp, exp_n));
  CHECK(moqtrun_test_last_kind(3)->s == SESS_C);
  CHECK(moqtrun_test_last_kind(3)->fin == 1);

  moqtrun_test_reset(); /* B drains again: everything closes */
  wired_moqt_tick(hub, 2);
  CHECK(moqtrun_test_last_kind(3)->s == SESS_B);
  CHECK(moqtrun_test_last_kind(3)->fin == 1);
  CHECK(hub->rel_pool[0].in_use == 0);
  CHECK(hub->stat_rel_early_return == 0);
}

/* A reliable stream nobody ever subscribes to, larger than the ring keeps
 * unheld: the publisher is held at the watermark like any other ring,
 * but only for WIRED_MOQTREL_STALL_MS -- then the hold is released and
 * the ring returns (the lossy fallback), so no hold is ever permanent. */
static void test_moqt_reliable_relay_unsubscribed_hold_is_bounded(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              first[MOQTRUN_TEST_MAX_PAYLOAD];
  moqtrun_test_start_reliable_no_subs(hub, first);
  moqtrun_test_reset();
  for (u8 v = 0; v < 4; v++) {
    moqtrun_test_send_big_round(hub, 999, v, 16000);
  }
  CHECK(moqtrun_test_count_kind(10) == 1); /* held at the watermark */
  CHECK(moqtrun_test_last_kind(10)->fin == 1);
  CHECK(hub->stat_rel_overflow == 0);

  moqtrun_test_reset();
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS); /* still waiting */
  CHECK(moqtrun_test_count_kind(10) == 0);
  wired_moqt_tick(hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(moqtrun_test_count_kind(10) == 1); /* released */
  CHECK(moqtrun_test_last_kind(10)->fin == 0);
  CHECK(hub->rel_pool[0].in_use == 0);
  CHECK(hub->peers[0].tracks[1].relays[0].rel_idx == -1);
  CHECK(hub->peers[0].tracks[1].relays[0].in_use == 1);
  CHECK(hub->stat_rel_early_return == 1);
}

/* A slot reused after a late subscriber finished: C late-joins after the
 * FIN (B pins the ring at the header), completes, leaves; D takes C's
 * slot and must get its own whole stream and FIN, not C's stale
 * fin_done. */
static void test_moqt_reliable_relay_reused_slot_gets_whole_stream(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             first_n = moqtrun_test_start_reliable_no_subs(hub, first);
  moqtrun_test_subscribe_audio_as(hub, SESS_B);
  g_stream_send_reject_sess = SESS_B; /* B pins head at the header */
  moqtrun_test_send_audio_round(hub, 999, 8);
  mt_feed(hub, SESS_A, 999, wired_span_of(0, 0), 1);
  moqtrun_test_subscribe_audio_as(hub, SESS_C);
  wired_moqt_tick(hub, 1); /* C: whole stream + FIN */
  wired_moqt_on_session_close(hub, SESS_C);
  moqtrun_test_subscribe_audio_as(hub, SESS_D); /* reuses C's slot */

  moqtrun_test_reset();
  g_stream_send_reject_sess = SESS_B;
  wired_moqt_tick(hub, 2);
  usz hdr_n = hub->peers[0].tracks[1].relays[0].hdr_len;
  u8  exp[64];
  usz exp_n = moqtrun_test_late_expect(first, first_n, hdr_n, 8, 8, exp);
  CHECK(moqtrun_test_got_whole(SESS_D, first, hdr_n, exp, exp_n));
  CHECK(moqtrun_test_last_kind(3)->s == SESS_D);
  CHECK(moqtrun_test_last_kind(3)->fin == 1);
}

/* A late subscriber whose stream open is refused gets no cursor (counted
 * on stat_open_drop) and is retried on the next drain, still receiving
 * the whole stream. */
static void test_moqt_reliable_relay_late_open_refused_retries(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             first_n = moqtrun_test_start_reliable_no_subs(hub, first);
  moqtrun_test_subscribe_audio_as(hub, SESS_B);

  moqtrun_test_reset();
  g_open_uni_fail_n = 1;
  moqtrun_test_send_audio_round(hub, 999, 8);
  CHECK(hub->stat_open_drop == 1);
  CHECK(hub->rel_pool[0].subs[0].active == 0); /* no cursor */
  CHECK(moqtrun_test_count_kind(3) == 0);

  moqtrun_test_reset();
  wired_moqt_tick(hub, 1); /* retried */
  usz hdr_n = hub->peers[0].tracks[1].relays[0].hdr_len;
  u8  exp[64];
  usz exp_n = moqtrun_test_late_expect(first, first_n, hdr_n, 8, 8, exp);
  CHECK(moqtrun_test_got_whole(SESS_B, first, hdr_n, exp, exp_n));
}

/* Negative: once bytes past the header were reclaimed (B, subscribed from
 * the start, already took them), a later subscriber is NOT attached from
 * the start -- it would get a torn stream -- and nothing opens for it. */
static void test_moqt_reliable_relay_no_late_attach_after_reclaim(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_start_reliable_fixture(hub);
  moqtrun_test_send_audio_round(hub, 999, 8); /* B drains: head moves */
  moqtrun_test_subscribe_audio_as(hub, SESS_C);

  moqtrun_test_reset();
  moqtrun_test_send_audio_round(hub, 999, 9);
  wired_moqt_tick(hub, 1);
  CHECK(moqtrun_test_count_kind(5) == 0); /* no stream opened for C */
  CHECK(hub->rel_pool[0].subs[1].active == 0);
  CHECK(moqtrun_test_last_kind(3)->s == SESS_B);
}

/* A late subscriber joining while an Object is torn across deliveries
 * (its head held as the relay's fragment) still gets a byte-exact
 * stream: the ring only ever holds whole Objects. */
static void test_moqt_reliable_relay_late_sub_across_torn_object(void) {
  wired_moqt_hub* hub = &mt_hub_shared;
  u8              first[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             first_n    = moqtrun_test_start_reliable_no_subs(hub, first);
  u8              payload[5] = {1, 2, 3, 4, 5};
  u8              obj[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             obj_n = 0;
  moqdata_obj_put(
      wired_mspan_of(obj, sizeof obj), &obj_n, 1, wired_span_of(payload, 5));
  usz cut = obj_n - 3; /* tear inside the payload */
  mt_feed(hub, SESS_A, 999, wired_span_of(obj, cut), 0);
  moqtrun_test_subscribe_audio_as(hub, SESS_B);

  moqtrun_test_reset();
  mt_feed(hub, SESS_A, 999, wired_span_of(obj + cut, obj_n - cut), 1);
  usz hdr_n = hub->peers[0].tracks[1].relays[0].hdr_len;
  u8  exp[64];
  usz exp_n = 0;
  for (usz i = hdr_n; i < first_n; i++) {
    exp[exp_n++] = first[i];
  }
  for (usz i = 0; i < obj_n; i++) {
    exp[exp_n++] = obj[i];
  }
  CHECK(moqtrun_test_got_whole(SESS_B, first, hdr_n, exp, exp_n));
  CHECK(moqtrun_test_last_kind(3)->fin == 1);
}

/* ===================== recording stub hardening ===================== */

/* Recording past MOQTRUN_TEST_MAX_CALLS must count instead of write out of
 * bounds: 129 calls into a 128-slot recorder overflows by exactly one. */
static void test_moqtrun_recording_overflow_counts_and_does_not_crash(void) {
  moqtrun_test_reset();
  for (int i = 0; i < MOQTRUN_TEST_MAX_CALLS + 1; i++) {
    moqtrun_test_stream_fin(SESS_A, (u64)i);
  }
  CHECK(g_n_calls == MOQTRUN_TEST_MAX_CALLS);
  CHECK(g_overflow == 1);
  /* this test deliberately overflows; clear it so the next test's
   * moqtrun_test_reset() CHECK(g_overflow == 0) doesn't fail on OUR
   * overflow instead of a real one. */
  g_overflow = 0;
}

/* A payload longer than MOQTRUN_TEST_MAX_PAYLOAD is truncated in
 * c->payload (by design -- the fixed buffer can't grow), so two payloads
 * that differ only past the truncation boundary look identical by
 * payload_len + the truncated bytes alone. payload_hash is computed over
 * the untruncated input and must still tell them apart. */
static void test_moqtrun_payload_hash_detects_tail_past_truncation(void) {
  moqtrun_test_reset();
  u8 a[MOQTRUN_TEST_MAX_PAYLOAD + 8];
  u8 b[MOQTRUN_TEST_MAX_PAYLOAD + 8];
  for (usz i = 0; i < sizeof a; i++) {
    a[i] = b[i] = (u8)i;
  }
  b[sizeof b - 1] ^= 0xff; /* differ only past the truncation boundary */
  moqtrun_test_stream_send(SESS_A, 1, wired_span_of(a, sizeof a), 0);
  moqtrun_test_stream_send(SESS_A, 2, wired_span_of(b, sizeof b), 0);
  /* stream_send's record() caps payload_len at MOQTRUN_TEST_MAX_PAYLOAD too
   * (unlike send_uni2, which restores the true total) -- so length alone
   * can't tell these two calls apart either. */
  CHECK(g_calls[0].payload_len == MOQTRUN_TEST_MAX_PAYLOAD);
  CHECK(g_calls[1].payload_len == MOQTRUN_TEST_MAX_PAYLOAD);
  for (usz i = 0; i < MOQTRUN_TEST_MAX_PAYLOAD; i++) {
    CHECK(g_calls[0].payload[i] == g_calls[1].payload[i]); /* truncated copy
                                                            * looks equal */
  }
  CHECK(g_calls[0].payload_hash != g_calls[1].payload_hash); /* hash tells
                                                                 them apart */
  moqtrun_test_reset();
}

/* A delivery handed a NULL app context (no hub) is ignored, never
 * dereferenced. */
static void test_moqtrun_stream_data_null_hub_is_noop(void) {
  moqtrun_test_reset();
  u8 b[1] = {0};
  mt_feed(0, SESS_A, 0, wired_span_of(b, sizeof b), 0);
  CHECK(g_n_calls == 0);
}

/* Re-attaching a name the peer never recorded claims no subscription:
 * the "not found" index is one past sub_state, never read through. */
static void test_moqtrun_reattach_unknown_name_claims_no_slot(void) {
  moqtrun_test_reset();
  wired_moqt_hub* hub = &mt_hub_shared;
  wired_moqt_init(hub, moqtrun_test_io());
  moqtrun_test_publish_alice(hub);
  wired_moqtrun_track* t = &hub->peers[0].tracks[0];
  CHECK(t->in_use);
  static const u8 nobody[] = {'n', 'o', 'b', 'o', 'd', 'y'};
  moqtrun_reattach_one_sub(
      hub, t, 0, moqtrun_key_name(wired_span_of(nobody, sizeof nobody)));
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS; i++) {
    CHECK(!t->subs[i].active);
  }
}

/* Version-invariant scenarios: every supported draft. */
static void mtall_main(void) {
  test_moqtrun_recording_overflow_counts_and_does_not_crash();
  test_moqtrun_payload_hash_detects_tail_past_truncation();
  test_moqtrun_on_session_sends_setup();
  test_moqtrun_setup_advertises_limits();
  test_moqtrun_setup_sends_implementation();
  test_moqtrun_on_session_twice_is_idempotent();
  test_moqtrun_setup_on_hub_bidi_accepted();
  test_moqtrun_client_uni_ctl_accepted();
  test_moqtrun_client_uni_ctl_accepted_empty_token();
  test_moqtrun_client_bidi_setup_accepted();
  test_moqtrun_second_ctl_stream_violates();
  test_moqtrun_setup_path_closes_invalid_path();
  test_moqtrun_setup_authority_closes_invalid_authority();
  test_moqtrun_setup_unknown_options_ignored();
  test_moqtrun_setup_malformed_closes();
  test_moqtrun_token_session_opens_uni_ctl();
  test_moqtrun_empty_token_keeps_bidi_ctl();
  test_moqtrun_refused_uni_ctl_open_retries();
  test_moqtrun_refused_bidi_ctl_open_retries();
  test_moqtrun_goaway_waits_for_ctl_open();
  test_moqtrun_ctl_fin_violates();
  test_moqtrun_ctl_reset_violates();
  test_moqtrun_token_requests_held_until_established();
  test_moqtrun_token_object_stream_held_until_established();
  test_moqtrun_token_unbufferable_request_reset();
  test_moqtrun_token_split_streams_replayed();
  test_moqtrun_hold_full_object_stream_sinks();
  test_moqtrun_hold_overflow_sinks_once();
  test_moqtrun_publish_replies_request_ok();
  test_moqtrun_subscribe_matching_publish_replies_ok();
  test_moqtrun_subscribe_without_publish_replies_error();
  test_moqtrun_unknown_type_skipped_then_subscribe_answered();
  test_moqtrun_unimplemented_request_not_supported_then_subscribe();
  test_moqtrun_unimplemented_non_request_skipped();
  test_moqtrun_ctl_split_subscribe_answered_once();
  test_moqtrun_ctl_message_then_half();
  test_moqtrun_ctl_max_length_accepted();
  test_moqtrun_ctl_unknown_type_closes_session();
  test_moqtrun_ctl_publish_ok_alias_d18_only();
  test_moqtrun_ctl_publish_state_notify_d22_only();
  test_moqtrun_ctl_large_message_reassembled();
  test_moqtrun_ctl_large_messages_reuse_pool();
  test_moqtrun_ctl_pool_exhausted_closes();
  test_moqtrun_ctl_d23_over_limit_closes();
  test_moqtrun_ctl_d23_over_limit_skipped_without_close();
  test_moqtrun_ctl_d23_nonminimal_length();
  test_moqtrun_envelope_length_spelling();
  test_moqtrun_envelope_no_room();
  test_moqtrun_setup_d23_max_ctl_size();
  test_moqtrun_setup_d23_hub_omits_max_ctl_size();
  test_moqtrun_subscribe_fits_every_other_peer();
  test_moqtrun_object_relay_to_subscriber();
  test_moqtrun_object_relay_preserves_bytes();
  test_moqtrun_object_relay_two_subscribers_two_objects();
  test_moqtrun_subscribe_nonzero_timeout_accepted();
  test_moqtrun_subscribe_ok_carries_no_timeout_param();
  test_moqtrun_subscribe_requires_authorization();
  test_moqtrun_subscribe_alias_token_rejected();
  test_moqtrun_unknown_first_type_gets_not_supported();
  test_moqtrun_goaway_on_request_stream_produces_no_reply();
  test_moqtrun_padding_stream_discarded();
  test_moqtrun_peer_publishes_two_tracks();
  test_moqtrun_peer_publishes_three_tracks();
  test_moqtrun_track_past_cap_gets_error();
  test_moqtrun_session_reqs_fit_full_room();
  test_moqtrun_fills_fit_full_room_join();
  test_moqtrun_republish_same_name_reuses_slot();
  test_moqtrun_subscribe_audio_track_replies_ok();
  test_moqtrun_chat_and_audio_get_different_aliases();
  test_moqtrun_chat_object_relays_only_to_chat_subscriber();
  test_moqtrun_chat_object_relays_to_all_three_subscribers();
  test_moqtrun_chat_one_of_three_subscribers_refused();
  test_moqtrun_audio_object_relays_only_to_audio_subscriber();
  test_moqtrun_unknown_alias_object_relays_nowhere();
  test_moqtrun_two_subscribe_oks_one_dispatch_no_overflow();
  test_moqtrun_decode_loop_single_object_matches_one_shot();
  test_moqtrun_decode_loop_multiple_objects();
  test_moqtrun_decode_loop_stops_at_truncation();
  test_moqtrun_decode_loop_stops_at_violation();
  test_moqtrun_multi_object_stream_relays_in_one_send_uni();
  test_moqtrun_data_stream_continues_across_calls_without_header();
  test_moqtrun_unbound_stream_id_relays_nowhere();
  test_moqtrun_audio_first_object_opens_then_appends();
  test_moqtrun_screen_first_object_opens_then_appends();
  test_moqtrun_republish_resets_orphaned_relay_stream();
  test_moqtrun_audio_publisher_fin_closes_and_reopens();
  test_moqtrun_chat_still_uses_send_uni_every_object();
  test_moqtrun_stream_send_rejection_drops_frame_not_fatal();
  test_moqtrun_audio_two_subscribers_independent_streams();
  test_moqtrun_send_uni_failure_counts_open_drop();
  test_moqtrun_relay_table_full_counts();
  test_moqtrun_relay_full_sinks_continuation();
  test_moqtrun_relay_full_sink_reset_frees();
  test_moqtrun_pre_reset_frees_slot();
  test_moqtrun_pre_busy_second_split_sinks();
  test_moqtrun_busy_streak_sheds_after_threshold();
  test_moqtrun_newer_group_resets_finished_older_stream();
  test_moqtrun_newer_group_cuts_open_older_relay();
  test_moqtrun_same_group_stream_keeps_sibling();
  test_moqtrun_republish_forgets_newest_group();
  test_moqtrun_reattach_forgets_newest_group();
  test_moqtrun_newer_group_keeps_reliable_stream();
  test_moqtrun_newer_group_keeps_older_by_default();
  test_moqtrun_busy_streak_success_resets();
  test_moqtrun_shed_stream_skips_publisher_fin();
  test_moqtrun_busy_shed_isolated_per_subscriber();
  test_moqtrun_shed_refused_retries_next_round();
  test_moqtrun_republish_clears_busy_streak();
  test_moqtrun_chat_split_data_then_bare_fin_relays_and_closes();
  test_moqtrun_audio_split_data_then_bare_fin_closes();
  test_moqtrun_interleaved_chat_messages_close_independently();
  test_moqtrun_late_subscriber_gets_late_opened_stream();
  test_moqtrun_late_open_sgid_mode1_explicit();
  test_moqtrun_torn_object_cut_through();
  test_moqtrun_relay_forwards_bytes_as_they_arrive();
  test_moqtrun_fresh_delivery_tail_cut_through();
  test_moqtrun_fresh_torn_first_object_accepted();
  test_moqtrun_fresh_oneshot_no_object_discarded();
  test_moqtrun_frag_overflow_counted();
  test_moqtrun_frag_pool_exhaustion_drops_extra();
  test_moqtrun_frag_pool_released_on_reset_and_close();
  test_moqtrun_relay_max_object_intact();
  test_moqtrun_relay_object_over_max_dropped();
  test_moqtrun_poison_survives_close();
  test_moqtrun_close_frees_peer_for_reregistration();
  test_moqtrun_close_drops_subscriptions();
  test_moqtrun_duplicate_subscribe_reuses_slot();
  test_moqtrun_republish_reattaches_subscriber();
  test_moqtrun_reattach_survives_nine_subscribed_names();
  test_moqtrun_subscribe_resolves_newest_publisher();
  test_moqtrun_newer_publish_supersedes_old_track();
  test_moqtrun_retire_sinks_open_streams();
  test_moqtrun_retire_closed_session_no_stop();
  test_moqtrun_republish_sinks_open_streams();
  test_moqtrun_sink_full_keeps_records();
  test_moqtrun_older_late_publish_does_not_supersede();
  test_moqtrun_superseded_close_keeps_new_delivery();
  test_moqtrun_reconnected_subscriber_is_not_reattached();
  test_moqtrun_publisher_is_not_reattached_to_own_track();
  test_moqtrun_refused_subscribe_is_not_remembered();
  test_moqtrun_close_unknown_session_noop();
  test_moqtrun_close_reregister_churn();
  test_moqtrun_blob_empty_not_published();
  test_moqtrun_blob_wire_too_small();
  test_moqtrun_blob_subscribe_sends_once();
  test_moqtrun_blob_resubscribe_no_resend();
  test_moqtrun_blob_republish_later_subscriber_gets_new();
  test_moqtrun_blob_republish_failure_keeps_old();
  test_moqtrun_blob_republish_empty_keeps_old();
  test_moqtrun_blob_republish_name_oversized_keeps_old();
  test_moqtrun_blob_republish_different_name_replaces();
  test_moqtrun_blob_two_peers_each_get_copy();
  test_moqtrun_blob_send_refused_then_retry();
  test_moqtrun_blob_close_then_reconnect_resends();
  test_moqtrun_blob_shadows_peer_track_of_same_name();
  test_moqtrun_live_publish_rejects_bad_args();
  test_moqtrun_hub_track_name_oversized_refused();
  test_moqtrun_live_empty_fragment_rejected();
  test_moqtrun_live_subscribe_sends_current_group();
  test_moqtrun_live_tick_advances_groups();
  test_moqtrun_live_refused_send_retries_then_drops();
  test_moqtrun_live_two_subscribers_independent();
  test_moqtrun_live_resubscribe_no_resend();
  test_moqtrun_live_close_then_reconnect();
  test_moqtrun_live_and_blob_coexist();
  test_moqtrun_dg_relays_identical_bytes_to_subscriber();
  test_moqtrun_dg_relays_to_all_three_subscribers();
  test_moqtrun_dg_chat_alias_only_to_chat_subscriber();
  test_moqtrun_dg_unknown_alias_counts_bad();
  test_moqtrun_dg_malformed_counts_bad();
  test_moqtrun_dg_one_of_three_refused();
  test_moqtrun_dg_closed_subscription_skipped();
  test_moqtrun_dg_unregistered_session_noop();
  test_moqtrun_dg_null_send_datagram_is_noop();
  test_moqt_reliable_relay_retries_refused_send();
  test_moqt_reliable_relay_retries_refused_fin();
  test_moqt_reliable_relay_fin_after_last_byte();
  test_moqt_reliable_relay_holds_then_releases_publisher();
  test_moqt_reliable_relay_overflow_not_taken();
  test_moqt_reliable_relay_two_speed_subs_no_loss();
  test_moqt_reliable_relay_sub_leave_unblocks_ring();
  test_moqt_reliable_relay_sheds_stalled_sub();
  test_moqt_reliable_relay_pool_returns_after_all_done();
  test_moqt_reliable_relay_pool_kept_while_sub_drains();
  test_moqt_relay_lossy_path_unchanged_for_high_alias();
  test_moqt_reliable_relay_keeps_entry_after_all_subs_leave();
  test_moqt_reliable_relay_keeps_entry_with_no_subs();
  test_moqt_reliable_relay_never_resends_a_shed_stream();
  test_moqt_reliable_relay_returns_ring_when_publisher_leaves();
  test_moqt_reliable_relay_returns_ring_on_republish();
  test_moqt_reliable_relay_supersede_returns_ring_and_hold();
  test_moqt_reliable_relay_budget_defers_then_sends_same_span();
  test_moqt_reliable_relay_budget_leaves_headroom();
  test_moqt_reliable_relay_budget_drought_sheds_sub();
  test_moqt_reliable_relay_second_stream_waits_its_turn();
  test_moqt_reliable_relay_dead_viewer_given_up();
  test_moqt_reliable_relay_viewer_dies_while_waiting();
  test_moqt_reliable_relay_waiting_viewer_beside_fast();
  test_moqt_reliable_relay_wait_is_bounded();
  test_moqt_reliable_relay_wait_keeps_delivery_timeout();
  test_moqt_reliable_relay_refused_end_fin_is_timed();
  test_moqt_reliable_relay_no_send_budget_unchanged();
  test_moqt_reliable_relay_late_sub_gets_whole_stream();
  test_moqt_reliable_relay_late_sub_after_fin_gets_whole();
  test_moqt_reliable_relay_unsubscribed_hold_is_bounded();
  test_moqt_reliable_relay_reused_slot_gets_whole_stream();
  test_moqt_reliable_relay_late_open_refused_retries();
  test_moqt_reliable_relay_no_late_attach_after_reclaim();
  test_moqt_reliable_relay_late_sub_across_torn_object();
  test_moqtrun_reset_frees_lossy_entry_and_copies();
  test_moqtrun_reset_streams_leave_entries_free();
  test_moqtrun_reset_after_fin_keeps_reused_entry();
  test_moqtrun_reset_around_republish();
  test_moqtrun_reset_frees_poisoned_entry();
  test_moqt_reliable_relay_reset_returns_ring();
  test_moqt_reliable_relay_reset_releases_hold();
  test_moqt_reliable_relay_reset_after_early_return();
  test_moqt_reliable_relay_reset_while_fin_drains();
  test_moqt_reliable_relay_stop_then_reset();
  test_moqt_reliable_relay_reset_then_retire_and_close();
  test_moqt_reliable_relay_ring_cap_per_session();
  test_moqt_reliable_relay_idle_ring_returns();
  test_moqt_reliable_relay_busy_ring_kept();
  test_moqt_reliable_relay_idle_predicate();
  test_moqt_reliable_relay_idle_rings_refill_pool();
}

/* draft-19 13.1 bounded subscription state: a hub-owned track (blob or
 * live) has no publisher session, so every session the hub holds may
 * subscribe -- one more than subs[] has slots. The last is refused
 * INTERNAL_ERROR (REQUEST_ERROR), never given a slot it does not have. */
static void mtown_full(int live) {
  wired_moqt_hub* hub = &mt_hub_shared;
  moqtrun_test_reset();
  wired_moqt_init(hub, moqtrun_test_io());
  if (live) {
    moqtrun_test_publish_live(hub);
  } else {
    CHECK(moqtrun_test_publish_small_blob(hub, 10) != 0);
  }
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    moqtrun_test_reset();
    moqtrun_test_subscribe_movie(hub, (wired_wt_session*)(usz)(100 + i));
    CHECK(
        moqtrun_test_last_reply_type() == (i < WIRED_MOQTRUN_MAX_SUBS
                                               ? MOQCTL_T_SUBSCRIBE_OK
                                               : MOQCTL_T_REQUEST_ERROR));
  }
}

static void test_moqtrun_own_track_full_refused(void) {
  mtown_full(0);
  mtown_full(1);
}

void test_moqtrun(void) {
  test_moqtrun_own_track_full_refused();
  test_moqtrun_on_session_stores_negotiated_ver();
  test_moqtrun_stream_data_null_hub_is_noop();
  test_moqtrun_reattach_unknown_name_claims_no_slot();
  moqtrun_test_allver(mtall_main);
}
