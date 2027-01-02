#include "app/webrtc/ice/icelite.h"

#include "app/webrtc/stun/stun.h"
#include "app/webrtc/stun_vectors.h"
#include "common/bytes/util/be.h"
#include "common/platform/rng/rng.h"
#include "test.h"

/* The ICE-lite agent (RFC 8445 7.3, 8.2, 9; RFC 7675 5.1; RFC 8489 6.3.1,
 * 9.1.3). Requests and replies of the fixed vectors come from Python;
 * the sequences use requests signed by the codec those vectors pin. */

static const rtcaddr icet_a = {{203, 0, 113, 7}, 54321, 0};
static const rtcaddr icet_b = {{198, 51, 100, 9}, 40000, 0};

static icelite    icet_ag;
static u8         icet_out[ICELITE_OUT_MAX];
static wired_obuf icet_rp;

/* A request to come: the fields a test does not name are those of an
 * ordinary check from a controlling browser. */
typedef struct {
  const u8* ufrag;    /* 0 = the agent's */
  const u8* pwd;      /* 0 = the agent's */
  u32       tx;       /* transaction; 0 = a fresh one */
  u32       prio;     /* 0 = 1000 */
  int       nominate; /* USE-CANDIDATE */
  int       controlled;
  int       no_user;
  int       no_mac;
  u16       unknown; /* an attribute of this type, 0 = none */
} icet_req;

static u8  icet_msg[STUN_MSG_MAX];
static u32 icet_tx;

static void icet_user(stun_w* w, const u8* ufrag) {
  u8 user[ICELITE_UFRAG + 5];
  bytes_memcpy(user, ufrag, ICELITE_UFRAG);
  bytes_memcpy(user + ICELITE_UFRAG, ":Kw3f", 5);
  stun_w_attr(w, STUN_USERNAME, wired_span_of(user, sizeof user));
}

static void icet_attrs(stun_w* w, const icet_req* r) {
  u8 be[8] = {0};
  be_put_be32(be, r->prio ? r->prio : 1000);
  stun_w_attr(w, STUN_PRIORITY, wired_span_of(be, 4));
  stun_w_attr(
      w, r->controlled ? STUN_ICE_CONTROLLED : STUN_ICE_CONTROLLING,
      wired_span_of(be, 8));
  if (r->nominate) {
    stun_w_attr(w, STUN_USE_CANDIDATE, wired_span_of(0, 0));
  }
  if (r->unknown) {
    stun_w_attr(w, r->unknown, wired_span_of(0, 0));
  }
}

static wired_span icet_build(const icet_req* r) {
  wired_obuf o        = obuf_of(icet_msg, sizeof icet_msg);
  u8         txid[12] = {0};
  stun_w     w;
  be_put_be32(txid, r->tx ? r->tx : ++icet_tx);
  stun_w_open(&w, &o, STUN_BINDING_REQUEST, txid);
  if (!r->no_user) {
    icet_user(&w, r->ufrag ? r->ufrag : icet_ag.cur.ufrag);
  }
  icet_attrs(&w, r);
  if (!r->no_mac) {
    stun_w_mac(
        &w, STUN_MESSAGE_INTEGRITY,
        wired_span_of(r->pwd ? r->pwd : icet_ag.cur.pwd, ICELITE_PWD));
  }
  CHECK(stun_w_close(&w));
  return wired_span_of(o.p, o.len);
}

static unsigned icet_feed(u64 now, const rtcaddr* from, wired_span dg) {
  icet_rp = obuf_of(icet_out, sizeof icet_out);
  return icelite_on_stun(&icet_ag, now, from, dg, &icet_rp);
}

/* Send r from an address; the flags. */
static unsigned icet_send(u64 now, const rtcaddr* from, icet_req r) {
  return icet_feed(now, from, icet_build(&r));
}

static wired_span icet_reply(void) {
  return wired_span_of(icet_out, icet_rp.len);
}

/* The error code of the reply, 0 for a success, -1 for no reply. */
static int icet_code(void) {
  stun_attr a;
  if (!stun_ok(icet_reply())) {
    return -1;
  }
  if (stun_type(icet_reply()) == STUN_BINDING_SUCCESS) {
    return 0;
  }
  CHECK(stun_type(icet_reply()) == STUN_BINDING_ERROR);
  CHECK(stun_find(icet_reply(), STUN_ERROR_CODE, &a));
  return a.v.p[2] * 100 + a.v.p[3];
}

static int icet_reply_is(const char* hex) {
  u8 b[STUNV_MAX];
  return bytes_span_eq(icet_reply(), stunv_hex(b, hex));
}

/* A new agent with the credentials of the fixed vectors. */
static void icet_start(void) {
  CHECK(icelite_init(&icet_ag));
  bytes_memcpy(icet_ag.cur.ufrag, "abcdEFGH", ICELITE_UFRAG);
  bytes_memcpy(icet_ag.cur.pwd, "0123456789abcdefghijklmn", ICELITE_PWD);
}

static int icet_selected_is(const rtcaddr* a) {
  rtcaddr s;
  return icelite_selected(&icet_ag, &s) && rtcaddr_eq(&s, a);
}

static int icet_pending_is(const rtcaddr* a) {
  rtcaddr s;
  return icelite_pending(&icet_ag, &s) && rtcaddr_eq(&s, a);
}

static int icet_no_pending(void) {
  rtcaddr s;
  return !icelite_pending(&icet_ag, &s);
}

static int icet_none_selected(void) {
  rtcaddr s;
  return !icelite_selected(&icet_ag, &s) && icet_no_pending();
}

/* An agent that selected icet_a at time 0. */
static void icet_start_selected(void) {
  icet_start();
  CHECK(
      icet_send(0, &icet_a, (icet_req){.nominate = 1}) ==
      (ICELITE_REPLY | ICELITE_SELECTED));
}

static wired_span icet_cs(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* ---- credentials ---- */

static int icet_ice_chars(wired_span s) {
  static const char set[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  int ok = 1;
  for (usz i = 0; i < s.n; i++) {
    ok &= bytes_find(icet_cs(set), 0, s.p[i]) < 64;
  }
  return ok;
}

/* 8445-010, 8839-032, 033: 48 and 144 random bits as ice-chars. */
static void test_icelite_random_credentials(void) {
  static icelite x, y;
  CHECK(icelite_init(&x) && icelite_init(&y));
  CHECK(icelite_ufrag(&x).n == 8 && icelite_pwd(&x).n == 24);
  CHECK(icet_ice_chars(icelite_ufrag(&x)) && icet_ice_chars(icelite_pwd(&x)));
  CHECK(!bytes_span_eq(icelite_ufrag(&x), icelite_ufrag(&y)));
  CHECK(!bytes_span_eq(icelite_pwd(&x), icelite_pwd(&y)));
  CHECK(icelite_owns(&x, icelite_ufrag(&x)));
  CHECK(!icelite_owns(&x, icelite_ufrag(&y)));
  CHECK(!icelite_owns(&x, bytes_sub(icelite_ufrag(&x), 0, 7)));
}

static void test_icelite_needs_randomness(void) {
  static icelite x;
  rng_test_fail_after(0);
  CHECK(!icelite_init(&x));
  rng_test_fail_after(-1);
}

/* 8839-028: 4-256 and 22-256 ice-chars. */
static void test_icelite_remote_grammar(void) {
  static u8 c[257];
  bytes_memset(c, 'a', sizeof c);
  const wired_span uf = wired_span_of(c, 4), pw = wired_span_of(c, 22);
  icet_start();
  CHECK(!icelite_set_remote(&icet_ag, wired_span_of(c, 3), pw));
  CHECK(!icelite_set_remote(&icet_ag, wired_span_of(c, 257), pw));
  CHECK(!icelite_set_remote(&icet_ag, uf, wired_span_of(c, 21)));
  CHECK(!icelite_set_remote(&icet_ag, uf, wired_span_of(c, 257)));
  CHECK(!icelite_set_remote(&icet_ag, icet_cs("ab-d"), pw));
  CHECK(!icelite_set_remote(&icet_ag, uf, icet_cs("aaaaaaaaaaaaaaaaaaaaa:")));
  CHECK(icelite_set_remote(&icet_ag, uf, pw) == 1);
  icet_start();
  CHECK(
      icelite_set_remote(
          &icet_ag, wired_span_of(c, 256), wired_span_of(c, 256)) == 1);
  icet_start();
  CHECK(
      icelite_set_remote(
          &icet_ag, icet_cs("+/09"), icet_cs("AZaz09+/AZaz09+/AZaz09")) == 1);
}

/* ---- replies ---- */

/* 8445-015, 016, 017, 018, 020, 025, 8489-004, 017, 030, 031: a check
 * answered before the peer's credentials are known, with our password, for
 * the address it came from. */
static void test_icelite_answers_python_vectors(void) {
  static const rtcaddr v6 = {
      {0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33,
       0x44, 0x55, 0x66, 0x77},
      32853,
      1};
  u8 b[STUNV_MAX];
  icet_start();
  CHECK(
      icet_feed(5, &icet_a, stunv_hex(b, STUNV_ICE_REQ)) ==
      (ICELITE_REPLY | ICELITE_SELECTED));
  CHECK(icet_reply_is(STUNV_ICE_OK4));
  CHECK(icet_selected_is(&icet_a));
  icet_start();
  icet_feed(5, &v6, stunv_hex(b, STUNV_ICE_REQ));
  CHECK(icet_reply_is(STUNV_ICE_OK6));
  CHECK(icet_selected_is(&v6));
}

/* 8489-029: SHA256 is answered with SHA256 alone. */
static void test_icelite_answers_sha256(void) {
  u8 b[STUNV_MAX];
  icet_start();
  icet_feed(5, &icet_a, stunv_hex(b, STUNV_ICE_REQ256));
  CHECK(icet_reply_is(STUNV_ICE_OK256));
  CHECK(icet_selected_is(&icet_a));
}

/* 8489-025, 032: no USERNAME or no integrity: 400 without a MAC. */
static void test_icelite_400_without_credentials(void) {
  const icet_req r[2] = {
      {.tx = 1, .nominate = 1, .no_user = 1},
      {.tx = 1, .nominate = 1, .no_mac = 1}};
  icet_start();
  for (usz i = 0; i < 2; i++) {
    u8 want[STUNV_MAX];
    CHECK(icet_send(0, &icet_a, r[i]) == ICELITE_REPLY);
    /* the vector but for the transaction ID and so the FINGERPRINT */
    stunv_hex(want, STUNV_ICE_400);
    CHECK(icet_rp.len == 48);
    CHECK(bytes_span_eq(
        wired_span_of(icet_out + 20, 20), wired_span_of(want + 20, 20)));
    CHECK(icet_code() == 400);
    CHECK(stun_mac_type(icet_reply()) == 0);
    CHECK(icet_none_selected());
  }
}

/* 8489-026, 027, 032, 048: wrong name or password: 401 without a MAC and
 * no trace in the agent. */
static void test_icelite_401_leaves_no_state(void) {
  static icelite  before;
  static const u8 nul[ICELITE_PWD];
  const icet_req  r[3] = {
      {.nominate = 1, .ufrag = (const u8*)"abcdEFGI"},
      {.nominate = 1, .pwd = (const u8*)"0123456789abcdefghijklmo"},
      {.nominate = 1, .ufrag = nul, .pwd = nul}}; /* the unused old slot */
  icet_start_selected();
  bytes_memcpy(&before, &icet_ag, sizeof before); /* padding too */
  for (usz i = 0; i < 3; i++) {
    CHECK(icet_send(9, &icet_b, r[i]) == ICELITE_REPLY);
    CHECK(icet_code() == 401);
    CHECK(stun_mac_type(icet_reply()) == 0);
    CHECK(icet_rp.len == 52);
    CHECK(bytes_span_eq(
        wired_span_of((const u8*)&before, sizeof before),
        wired_span_of((const u8*)&icet_ag, sizeof icet_ag)));
  }
}

/* The browsers' captured checks belong to another agent. */
static void test_icelite_401_for_another_agent(void) {
  static const char* const m[2] = {STUNV_CHROME, STUNV_FIREFOX};
  icet_start();
  for (usz i = 0; i < 2; i++) {
    u8 b[STUNV_MAX];
    CHECK(icet_feed(0, &icet_a, stunv_hex(b, m[i])) == ICELITE_REPLY);
    CHECK(icet_code() == 401);
    CHECK(icet_none_selected());
  }
}

/* 8489-008, 009, 010, 021, 028: nothing but a sound request is answered. */
static void test_icelite_silent_on_the_rest(void) {
  static const u16 type[4] = {0x0011, 0x0101, 0x0111, 0x0003};
  icet_start();
  for (usz i = 0; i < 4; i++) {
    u8         txid[12] = {0};
    wired_obuf o        = obuf_of(icet_msg, sizeof icet_msg);
    stun_w     w;
    stun_w_open(&w, &o, type[i], txid);
    icet_user(&w, icet_ag.cur.ufrag);
    icet_attrs(&w, &(icet_req){.nominate = 1});
    stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, icelite_pwd(&icet_ag));
    CHECK(stun_w_close(&w));
    CHECK(icet_feed(0, &icet_a, wired_span_of(o.p, o.len)) == 0);
    CHECK(icet_rp.len == 0);
  }
  icet_build(&(icet_req){.nominate = 1});
  icet_msg[30] ^= 1;
  CHECK(icet_feed(0, &icet_a, wired_span_of(icet_msg, 88)) == 0);
  CHECK(icet_feed(0, &icet_a, wired_span_of(0, 0)) == 0);
  CHECK(icet_none_selected());
}

/* 8489-011, 014: 420 names the type, is authenticated, and comes before
 * the nomination and the role; not before authentication. */
static void test_icelite_420_unknown_required(void) {
  stun_attr a;
  icet_req  r = {.nominate = 1, .controlled = 1, .unknown = 0x7001};
  icet_start();
  CHECK(icet_send(0, &icet_a, r) == ICELITE_REPLY);
  CHECK(icet_code() == 420);
  CHECK(stun_mac_ok(icet_reply(), icelite_pwd(&icet_ag)));
  CHECK(stun_find(icet_reply(), STUN_UNKNOWN_ATTRIBUTES, &a));
  CHECK(a.v.n == 2 && a.v.p[0] == 0x70 && a.v.p[1] == 0x01);
  CHECK(icet_none_selected());
  r.pwd = (const u8*)"0123456789abcdefghijklmo";
  icet_send(0, &icet_a, r);
  CHECK(icet_code() == 401);
  CHECK(
      icet_send(0, &icet_a, (icet_req){.nominate = 1, .unknown = 0xc057}) & 2);
}

/* 8445-012, 022, 023: a peer that thinks it is controlled gets 487 and
 * nothing else happens; as controlling it is taken. */
static void test_icelite_487_role_conflict(void) {
  u8 want[STUNV_MAX];
  icet_start();
  CHECK(
      icet_send(0, &icet_a, (icet_req){.nominate = 1, .controlled = 1}) ==
      ICELITE_REPLY);
  CHECK(icet_code() == 487);
  CHECK(stun_mac_ok(icet_reply(), icelite_pwd(&icet_ag)));
  stunv_hex(want, STUNV_ICE_487);
  CHECK(bytes_span_eq(
      wired_span_of(icet_out + 20, 24), wired_span_of(want + 20, 24)));
  CHECK(icet_none_selected());
  CHECK(icet_send(1, &icet_a, (icet_req){.nominate = 1}) == 3);
  CHECK(icet_code() == 0);
}

/* 8489-022: USE-CANDIDATE that an attacker put behind the MAC. */
static void test_icelite_ignores_appended_nomination(void) {
  wired_span dg;
  wired_obuf o;
  stun_w     w;
  icet_start();
  dg    = icet_build(&(icet_req){0});
  o     = obuf_of(icet_msg, sizeof icet_msg);
  w     = (stun_w){&o, 1};
  o.len = dg.n - 8;
  stun_w_attr(&w, STUN_USE_CANDIDATE, wired_span_of(0, 0));
  CHECK(stun_w_close(&w));
  CHECK(icet_feed(0, &icet_a, wired_span_of(o.p, o.len)) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(icet_none_selected());
}

/* 8489-007, 049: the largest list of unknown attributes still fits; a reply
 * that does not fit is not sent. No reply is over 3 times the request. */
static void test_icelite_reply_size(void) {
  u8         txid[12] = {1};
  wired_obuf o        = obuf_of(icet_msg, sizeof icet_msg);
  stun_w     w;
  wired_span dg;
  icet_start();
  stun_w_open(&w, &o, STUN_BINDING_REQUEST, txid);
  icet_user(&w, icet_ag.cur.ufrag);
  while (o.len + 32 < STUN_MSG_MAX) {
    stun_w_attr(&w, 0x7001, wired_span_of(0, 0));
  }
  stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, icelite_pwd(&icet_ag));
  CHECK(stun_w_close(&w));
  dg = wired_span_of(o.p, o.len);
  CHECK(icet_feed(0, &icet_a, dg) == ICELITE_REPLY);
  CHECK(icet_code() == 420);
  icet_rp = obuf_of(icet_out, 100);
  CHECK(icelite_on_stun(&icet_ag, 0, &icet_a, dg, &icet_rp) == 0);
  CHECK(icet_rp.len == 0);
  o = obuf_of(icet_msg, sizeof icet_msg);
  stun_w_open(&w, &o, STUN_BINDING_REQUEST, txid); /* the smallest request */
  CHECK(stun_w_close(&w));
  CHECK(icet_feed(0, &icet_a, wired_span_of(o.p, o.len)) == ICELITE_REPLY);
  CHECK(icet_rp.len <= 3 * o.len);
}

/* ---- nomination ---- */

/* 8445-025, 027, 037: a check alone selects nothing. */
static void test_icelite_selects_on_nomination_only(void) {
  icet_start();
  CHECK(icet_send(0, &icet_a, (icet_req){0}) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(icet_none_selected());
  CHECK(!icelite_consent(&icet_ag, 0));
  CHECK(icet_send(1, &icet_a, (icet_req){.nominate = 1}) == 3);
  CHECK(icet_selected_is(&icet_a) && icet_no_pending());
  CHECK(icelite_consent(&icet_ag, 1));
  CHECK(icet_send(2, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
}

/* 8445-029: a new peer-reflexive address waits, reported once, until data
 * from it confirms it; checks from every address are answered. */
static void test_icelite_moves_on_confirmation(void) {
  icet_start_selected();
  CHECK(icet_send(1, &icet_b, (icet_req){0}) == ICELITE_REPLY);
  CHECK(icet_no_pending());
  CHECK(icet_send(2, &icet_b, (icet_req){.nominate = 1}) == 3);
  CHECK(icet_code() == 0);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icet_send(3, &icet_b, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(!icelite_confirm(&icet_ag, &icet_a));
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icelite_confirm(&icet_ag, &icet_b));
  CHECK(icet_selected_is(&icet_b) && icet_no_pending());
  CHECK(!icelite_confirm(&icet_ag, &icet_b));
}

/* Port and family are part of the address. */
static void test_icelite_address_identity(void) {
  rtcaddr p = icet_a, f = icet_a;
  p.port++;
  f.v6 = 1;
  icet_start_selected();
  CHECK(icet_send(1, &p, (icet_req){.nominate = 1}) == 3);
  CHECK(icet_send(2, &f, (icet_req){.nominate = 1}) == 3);
  p         = icet_a;
  p.addr[9] = 1; /* not part of an IPv4 address */
  CHECK(rtcaddr_eq(&p, &icet_a));
}

/* Nominating the selected address again drops the pending one. */
static void test_icelite_nomination_returns(void) {
  icet_start_selected();
  icet_send(1, &icet_b, (icet_req){.nominate = 1});
  CHECK(icet_send(2, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(icet_selected_is(&icet_a) && icet_no_pending());
}

/* 8445-028: aggressive nomination. A pair below the selected priority is
 * not announced, one above is. Data from the lower one still confirms it:
 * then the peer itself uses it. */
static void test_icelite_priority_of_nominations(void) {
  icet_start_selected(); /* priority 1000 */
  CHECK(
      icet_send(1, &icet_b, (icet_req){.nominate = 1, .prio = 999}) ==
      ICELITE_REPLY);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icelite_confirm(&icet_ag, &icet_b));
  CHECK(icet_send(2, &icet_a, (icet_req){.nominate = 1, .prio = 1001}) == 3);
}

/* ---- replay ---- */

/* 8489-015: a retransmission gets the same answer and changes nothing. */
static void test_icelite_retransmission(void) {
  u8  first[ICELITE_OUT_MAX];
  usz n;
  icet_start();
  CHECK(icet_send(0, &icet_a, (icet_req){.nominate = 1, .tx = 7}) == 3);
  n = icet_rp.len;
  bytes_memcpy(first, icet_out, n);
  CHECK(
      icet_send(20000, &icet_a, (icet_req){.nominate = 1, .tx = 7}) ==
      ICELITE_REPLY);
  CHECK(bytes_span_eq(icet_reply(), wired_span_of(first, n)));
  CHECK(!icelite_consent(&icet_ag, 30000)); /* not new: no consent */
}

/* A captured nomination sent again from elsewhere is refused with 400
 * (8445-026); a captured plain check is answered without effect. */
static void test_icelite_replay_from_elsewhere(void) {
  icet_start_selected();
  icet_send(1, &icet_a, (icet_req){.nominate = 1, .tx = 7});
  CHECK(
      icet_send(2, &icet_b, (icet_req){.nominate = 1, .tx = 7}) ==
      ICELITE_REPLY);
  CHECK(icet_code() == 400);
  CHECK(stun_mac_ok(icet_reply(), icelite_pwd(&icet_ag)));
  CHECK(icet_selected_is(&icet_a) && icet_no_pending());
  icet_send(3, &icet_b, (icet_req){.tx = 8});
  CHECK(icet_send(20000, &icet_a, (icet_req){.tx = 8}) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(!icelite_consent(&icet_ag, 30001));
}

/* ICELITE_SEEN requests are remembered; past that a replay can only become
 * pending, which data has to confirm. */
static void test_icelite_replay_window(void) {
  icet_start();
  icet_send(0, &icet_a, (icet_req){.nominate = 1, .tx = 7});
  for (usz i = 1; i < ICELITE_SEEN; i++) {
    icet_send(i, &icet_a, (icet_req){0});
  }
  icet_send(90, &icet_b, (icet_req){.nominate = 1, .tx = 7});
  CHECK(icet_code() == 400);
  icet_send(91, &icet_a, (icet_req){0});
  CHECK(icet_send(92, &icet_b, (icet_req){.nominate = 1, .tx = 7}) == 3);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
}

/* ---- consent ---- */

/* 7675-001, 004, 005, 006, 007: 30 s from the last fresh check of the
 * selected 5-tuple; what comes after is answered but revives nothing. */
static void test_icelite_consent_expires(void) {
  icet_start_selected();
  CHECK(icelite_consent(&icet_ag, 29999));
  CHECK(!icelite_consent(&icet_ag, 30000));
  icet_send(10000, &icet_a, (icet_req){0});
  icet_send(20000, &icet_b, (icet_req){0}); /* another 5-tuple */
  CHECK(icelite_consent(&icet_ag, 39999));
  CHECK(!icelite_consent(&icet_ag, 40000));
  CHECK(icet_send(40000, &icet_a, (icet_req){0}) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(!icelite_consent(&icet_ag, 40000));
  CHECK(icet_send(40001, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(icet_code() == 400);
  CHECK(!icelite_consent(&icet_ag, 40001));
}

/* A new 5-tuple has its own consent, counted from its own checks, and the
 * old one does not extend it. */
static void test_icelite_consent_moves_with_pair(void) {
  icet_start_selected();
  icet_send(31000, &icet_b, (icet_req){.nominate = 1});
  CHECK(!icelite_consent(&icet_ag, 31000));
  icet_send(32000, &icet_b, (icet_req){0});
  CHECK(icelite_confirm(&icet_ag, &icet_b));
  CHECK(icelite_consent(&icet_ag, 61999));
  icet_send(40000, &icet_a, (icet_req){0});
  CHECK(!icelite_consent(&icet_ag, 62000));
}

/* ---- restart ---- */

static const char icet_pw1[] = "remotepasswordremote01";
static const char icet_pw2[] = "remotepasswordremote02";

static icelite_cred icet_restart(void) {
  icelite_cred was = icet_ag.cur;
  CHECK(
      icelite_set_remote(&icet_ag, icet_cs("rem2"), icet_cs(icet_pw2)) ==
      ICELITE_RESTARTED);
  return was;
}

static void icet_start_with_remote(void) {
  icet_start_selected();
  CHECK(icelite_set_remote(&icet_ag, icet_cs("rem1"), icet_cs(icet_pw1)) == 1);
}

/* 8839-014, 015, 8445-030: the same credentials again are no restart; new
 * ones change both of ours. */
static void test_icelite_restart_changes_credentials(void) {
  icelite_cred was;
  icet_start_with_remote();
  was = icet_ag.cur;
  CHECK(icelite_set_remote(&icet_ag, icet_cs("rem1"), icet_cs(icet_pw1)) == 1);
  CHECK(bytes_span_eq(
      icelite_ufrag(&icet_ag), wired_span_of(was.ufrag, ICELITE_UFRAG)));
  icet_restart();
  CHECK(!bytes_span_eq(
      icelite_ufrag(&icet_ag), wired_span_of(was.ufrag, ICELITE_UFRAG)));
  CHECK(!bytes_span_eq(
      icelite_pwd(&icet_ag), wired_span_of(was.pwd, ICELITE_PWD)));
  CHECK(icelite_owns(&icet_ag, wired_span_of(was.ufrag, ICELITE_UFRAG)));
  CHECK(icelite_owns(&icet_ag, icelite_ufrag(&icet_ag)));
}

/* A refused or failed change leaves the agent alone. */
static void test_icelite_restart_failure(void) {
  static icelite before;
  icet_start_with_remote();
  bytes_memcpy(&before, &icet_ag, sizeof before); /* padding too */
  CHECK(!icelite_set_remote(&icet_ag, icet_cs("rem"), icet_cs(icet_pw2)));
  rng_test_fail_after(0);
  CHECK(!icelite_set_remote(&icet_ag, icet_cs("rem2"), icet_cs(icet_pw2)));
  rng_test_fail_after(-1);
  CHECK(bytes_span_eq(
      wired_span_of((const u8*)&before, sizeof before),
      wired_span_of((const u8*)&icet_ag, sizeof icet_ag)));
}

/* 8445-013, 031, 7675-009: until the peer nominates anew the old pair goes
 * on, with its consent and the old password; then the old one is gone. */
static void test_icelite_restart_keeps_old_pair(void) {
  icelite_cred was;
  icet_req     old = {0};
  icet_start_with_remote();
  was       = icet_restart();
  old.ufrag = was.ufrag;
  old.pwd   = was.pwd;
  CHECK(icet_selected_is(&icet_a));
  CHECK(icet_send(20000, &icet_a, old) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(stun_mac_ok(icet_reply(), wired_span_of(was.pwd, ICELITE_PWD)));
  CHECK(icelite_consent(&icet_ag, 49999));
  old.nominate = 1; /* the browser still nominates the pair it has */
  CHECK(icet_send(20000, &icet_a, old) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(icelite_owns(&icet_ag, wired_span_of(was.ufrag, ICELITE_UFRAG)));
  old.pwd = icet_ag.cur.pwd; /* never the other generation's password */
  icet_send(20001, &icet_a, old);
  CHECK(icet_code() == 401);
  CHECK(icet_send(20002, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  old.pwd = was.pwd;
  icet_send(20003, &icet_a, old);
  CHECK(icet_code() == 401);
  CHECK(!icelite_owns(&icet_ag, wired_span_of(was.ufrag, ICELITE_UFRAG)));
}

/* 7675-006, 007: a lapsed pair comes back by nomination under the new
 * credentials, not under the old ones. */
static void test_icelite_restart_regains_consent(void) {
  icelite_cred was;
  icet_start_with_remote();
  was = icet_restart();
  icet_send(
      31000, &icet_a,
      (icet_req){.nominate = 1, .ufrag = was.ufrag, .pwd = was.pwd});
  CHECK(icet_code() == 400);
  icet_send(31001, &icet_a, (icet_req){0});
  CHECK(!icelite_consent(&icet_ag, 31001));
  CHECK(icet_send(31002, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(icet_code() == 0);
  CHECK(icelite_consent(&icet_ag, 31002));
}

/* A restart onto another address waits for confirmation as ever, and is
 * announced though the old session had nominated it below the selected
 * pair: old priorities do not count (8445-030). */
static void test_icelite_restart_to_new_address(void) {
  icet_start_with_remote();
  icet_send(1, &icet_b, (icet_req){.nominate = 1, .prio = 1});
  icet_restart();
  CHECK(icet_send(1, &icet_b, (icet_req){.nominate = 1, .prio = 1}) == 3);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icelite_confirm(&icet_ag, &icet_b));
  CHECK(icet_selected_is(&icet_b));
  CHECK(icet_ag.old.gen == 0);
}

void test_icelite(void) {
  test_icelite_random_credentials();
  test_icelite_needs_randomness();
  test_icelite_remote_grammar();
  test_icelite_answers_python_vectors();
  test_icelite_answers_sha256();
  test_icelite_400_without_credentials();
  test_icelite_401_leaves_no_state();
  test_icelite_401_for_another_agent();
  test_icelite_silent_on_the_rest();
  test_icelite_420_unknown_required();
  test_icelite_487_role_conflict();
  test_icelite_ignores_appended_nomination();
  test_icelite_reply_size();
  test_icelite_selects_on_nomination_only();
  test_icelite_moves_on_confirmation();
  test_icelite_address_identity();
  test_icelite_nomination_returns();
  test_icelite_priority_of_nominations();
  test_icelite_retransmission();
  test_icelite_replay_from_elsewhere();
  test_icelite_replay_window();
  test_icelite_consent_expires();
  test_icelite_consent_moves_with_pair();
  test_icelite_restart_changes_credentials();
  test_icelite_restart_failure();
  test_icelite_restart_keeps_old_pair();
  test_icelite_restart_regains_consent();
  test_icelite_restart_to_new_address();
}
