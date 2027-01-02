#include "app/webrtc/ice/icelite.h"

#include "app/webrtc/stun/stun.h"
#include "app/webrtc/stun_vectors.h"
#include "common/bytes/text/text.h"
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
  usz       prio_n;   /* octets of it, 0 = 4 */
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
  stun_w_attr(w, STUN_PRIORITY, wired_span_of(be, r->prio_n ? r->prio_n : 4));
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

static void icet_start_first(void) {
  icet_start();
  CHECK(
      icet_send(0, &icet_a, (icet_req){.nominate = 1}) ==
      (ICELITE_REPLY | ICELITE_SELECTED));
}

/* An agent that selected icet_a at time 0, and does not ask it. */
static void icet_start_selected(void) {
  icet_start_first();
  CHECK(icet_pending_is(&icet_a));
  icet_ag.pend.gen = 0;
}

static wired_span icet_cs(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* ---- the path check of a new address ---- */

static const char icet_pw1[] = "remotepasswordremote01";
static const char icet_pw2[] = "remotepasswordremote02";

static void icet_start_with_remote(void) {
  icet_start_selected();
  CHECK(icelite_set_remote(&icet_ag, icet_cs("rem1"), icet_cs(icet_pw1)) == 1);
}

static u8         icet_pr[ICELITE_OUT_MAX];
static wired_obuf icet_pro;
static rtcaddr    icet_to;

static int icet_probe(u64 now) {
  icet_pro = obuf_of(icet_pr, sizeof icet_pr);
  return icelite_probe(&icet_ag, now, &icet_to, &icet_pro);
}

static wired_span icet_probed(void) {
  return wired_span_of(icet_pr, icet_pro.len);
}

/* The peer's answer to the last request we sent, with these defects. */
typedef struct {
  u16         type; /* 0 = success */
  const char* pwd;  /* 0 = the peer's */
  int         flip; /* another transaction */
  int         no_mac;
  u16         unknown;
} icet_ans;

static wired_span icet_answer(icet_ans r) {
  wired_obuf o = obuf_of(icet_msg, sizeof icet_msg);
  u8         tx[12];
  stun_w     w;
  bytes_memcpy(tx, icet_pr + 8, 12);
  tx[11] ^= (u8)r.flip;
  stun_w_open(&w, &o, r.type ? r.type : STUN_BINDING_SUCCESS, tx);
  stun_w_xaddr(&w, &icet_a);
  if (r.unknown) {
    stun_w_attr(&w, r.unknown, wired_span_of(0, 0));
  }
  if (!r.no_mac) {
    stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, icet_cs(r.pwd ? r.pwd : icet_pw1));
  }
  CHECK(stun_w_close(&w));
  return wired_span_of(o.p, o.len);
}

static int icet_answered(u64 now, const rtcaddr* from, icet_ans r) {
  return icelite_on_answer(&icet_ag, now, from, icet_answer(r));
}

/* Our request goes to `to`, and its answer selects it. */
static int icet_prove(u64 now, const rtcaddr* to) {
  return icet_probe(now) && rtcaddr_eq(&icet_to, to) &&
         icet_answered(now, to, (icet_ans){0}) && icet_selected_is(to);
}

/* ---- the first address ---- */

static void icet_start_asking(void) {
  icet_start_first();
  CHECK(icelite_set_remote(&icet_ag, icet_cs("rem1"), icet_cs(icet_pw1)) == 1);
}

/* It is used at once, and its answer tells the round trip. */
static void test_icelite_asks_the_first_address(void) {
  icet_start_asking();
  CHECK(icet_selected_is(&icet_a) && !icet_ag.proven);
  CHECK(icet_probe(10) && rtcaddr_eq(&icet_to, &icet_a));
  CHECK(!icet_answered(40, &icet_a, (icet_ans){.flip = 1}) && !icet_ag.proven);
  CHECK(icet_answered(45, &icet_a, (icet_ans){0}));
  CHECK(icet_ag.proven && icet_ag.rtt_ms == 35);
  CHECK(icet_selected_is(&icet_a) && icet_no_pending() && !icet_probe(99));
  icet_start_asking();
  CHECK(icet_probe(10) && icet_answered(10, &icet_a, (icet_ans){0}));
  CHECK(icet_ag.rtt_ms == 1); /* 0 would mean unknown */
}

/* Which of two equal requests was answered cannot be told (RFC 6298 3). */
static void test_icelite_no_trip_from_a_repeat(void) {
  icet_start_asking();
  CHECK(icet_probe(10) && icet_probe(60));
  CHECK(icet_answered(65, &icet_a, (icet_ans){0}));
  CHECK(icet_ag.proven && icet_ag.rtt_ms == 0);
}

/* Chrome nominates the address again with every check. */
static void test_icelite_asks_on_when_named_again(void) {
  icet_start_asking();
  CHECK(icet_probe(10));
  CHECK(icet_send(20, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(icet_pending_is(&icet_a) && icet_probe(60));
  CHECK(icet_answered(70, &icet_a, (icet_ans){0}) && icet_ag.proven);
}

/* No answer changes nothing, and a second address takes the place. */
static void test_icelite_first_address_unanswered(void) {
  icet_start_asking();
  CHECK(icet_probe(10) && !icet_probe(4000) && icet_no_pending());
  CHECK(icet_selected_is(&icet_a) && !icet_ag.proven);
  icet_start_asking();
  CHECK(
      icet_send(20, &icet_b, (icet_req){.nominate = 1}) ==
      (ICELITE_REPLY | ICELITE_SELECTED));
  CHECK(icet_pending_is(&icet_b) && icet_selected_is(&icet_a));
}

/* The selected address neither answers nor speaks, and another one does: it
 * is asked instead, though it did not nominate (a browser that moved right
 * after its only nomination). */
static void test_icelite_first_question_gives_way(void) {
  icet_start_asking();
  CHECK(icet_probe(10));
  icet_send(1999, &icet_b, (icet_req){0});
  CHECK(icet_pending_is(&icet_a));
  icet_send(2000, &icet_b, (icet_req){0});
  CHECK(icet_pending_is(&icet_b) && icet_selected_is(&icet_a));
  CHECK(icet_probe(2000) && icet_answered(2001, &icet_b, (icet_ans){0}));
  CHECK(icet_selected_is(&icet_b) && icet_ag.proven);
}

/* RFC 8489 6.1, 6.3.1.1, 14.14, and 16.1.2: an option, and nothing to a
 * stranger. */
static void test_icelite_software(void) {
  stun_attr a;
  icet_start_asking();
  CHECK(!stun_find(icet_reply(), STUN_SOFTWARE, &a));
  CHECK(icet_probe(10) && !stun_find(icet_probed(), STUN_SOFTWARE, &a));
  icet_start_asking();
  icet_ag.software = icet_cs("wired");
  icet_send(1, &icet_a, (icet_req){.nominate = 1});
  CHECK(stun_find(icet_reply(), STUN_SOFTWARE, &a));
  CHECK(wired_span_eq_cstr(a.v, "wired"));
  CHECK(stun_mac_ok(icet_reply(), icelite_pwd(&icet_ag)));
  CHECK(icet_probe(10) && stun_find(icet_probed(), STUN_SOFTWARE, &a));
  CHECK(wired_span_eq_cstr(a.v, "wired"));
  icet_send(
      2, &icet_a, (icet_req){.pwd = (const u8*)"0123456789abcdefghijklmo"});
  CHECK(icet_code() == 401 && !stun_find(icet_reply(), STUN_SOFTWARE, &a));
  icet_send(3, &icet_a, (icet_req){.no_mac = 1});
  CHECK(icet_code() == 400 && !stun_find(icet_reply(), STUN_SOFTWARE, &a));
}

static void test_icelite_first(void) {
  test_icelite_asks_the_first_address();
  test_icelite_no_trip_from_a_repeat();
  test_icelite_asks_on_when_named_again();
  test_icelite_first_address_unanswered();
  test_icelite_first_question_gives_way();
  test_icelite_software();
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
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_a));
  CHECK(icelite_consent(&icet_ag, 1));
  CHECK(icet_send(2, &icet_a, (icet_req){.nominate = 1}) == ICELITE_REPLY);
}

/* 8445-029: a new peer-reflexive address waits, reported once, until it
 * answers us; checks from every address are answered. */
static void test_icelite_moves_on_answer(void) {
  icet_start_with_remote();
  CHECK(icet_send(1, &icet_b, (icet_req){0}) == ICELITE_REPLY);
  CHECK(icet_no_pending());
  CHECK(icet_send(2, &icet_b, (icet_req){.nominate = 1}) == 3);
  CHECK(icet_code() == 0);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icet_send(3, &icet_b, (icet_req){.nominate = 1}) == ICELITE_REPLY);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icet_prove(4, &icet_b) && icet_no_pending());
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

/* 8445-028: of several nominated pairs the one with the highest priority is
 * used. A lower one waits until the selected address has been silent for
 * 2 s, plain checks aside: then the peer itself uses the other. */
static void test_icelite_priority_of_nominations(void) {
  const icet_req low = {.nominate = 1, .prio = 999};
  icet_start_with_remote(); /* priority 1000 */
  CHECK(icet_send(1, &icet_b, low) == ICELITE_REPLY);
  CHECK(icet_code() == 0 && icet_no_pending());
  icelite_alive(&icet_ag, 500);
  icet_send(2400, &icet_a, (icet_req){0});
  CHECK(icet_send(2499, &icet_b, low) == ICELITE_REPLY && icet_no_pending());
  CHECK(icet_send(2500, &icet_b, low) == 3 && icet_prove(2500, &icet_b));
  CHECK(icet_send(2501, &icet_a, (icet_req){.nominate = 1, .prio = 1001}) == 3);
  CHECK(icet_prove(2501, &icet_a));
  /* it takes the place of no other proposal either */
  icet_send(2502, &icet_b, (icet_req){.nominate = 1, .prio = 1001});
  {
    rtcaddr c = icet_b;
    c.port++;
    icet_send(2503, &c, low);
  }
  CHECK(icet_pending_is(&icet_b));
}

/* RFC 8445 16.1: PRIORITY has four octets. Any other length ranks lowest,
 * whatever the octets there say. */
static void test_icelite_priority_length(void) {
  for (usz n = 1; n <= 8; n++) {
    icet_start_selected(); /* priority 1000 */
    CHECK(
        icet_send(
            1, &icet_b,
            (icet_req){.nominate = 1, .prio = 0x7fffffff, .prio_n = n}) ==
        (n == 4 ? 3 : ICELITE_REPLY));
    CHECK(icet_code() == 0);
  }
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
 * pending, and a copy gets no answer to our request. */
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

/* a new 5-tuple has its own consent, counted from its answer,
 * and the old one does not extend it. */
static void test_icelite_consent_moves_with_pair(void) {
  icet_start_with_remote();
  icet_send(31000, &icet_b, (icet_req){.nominate = 1});
  CHECK(!icelite_consent(&icet_ag, 31000));
  CHECK(icet_prove(32000, &icet_b));
  CHECK(icelite_consent(&icet_ag, 61999));
  icet_send(40000, &icet_a, (icet_req){0});
  CHECK(!icelite_consent(&icet_ag, 62000));
}

/* ---- restart ---- */

static icelite_cred icet_restart(void) {
  icelite_cred was = icet_ag.cur;
  CHECK(
      icelite_set_remote(&icet_ag, icet_cs("rem2"), icet_cs(icet_pw2)) ==
      ICELITE_RESTARTED);
  return was;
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

/* A restart drops the proposal of the old session, whose credentials make
 * no new one; the new session's has to answer as ever, and is
 * announced though the old session had nominated it below the selected
 * pair: old priorities do not count (8445-030). */
static void test_icelite_restart_to_new_address(void) {
  icelite_cred was;
  icet_start_with_remote();
  icet_send(1, &icet_b, (icet_req){.nominate = 1, .prio = 1});
  was = icet_restart();
  CHECK(icet_no_pending() && !icet_probe(1));
  icet_send(
      1, &icet_b,
      (icet_req){.nominate = 1, .ufrag = was.ufrag, .pwd = was.pwd});
  CHECK(icet_no_pending());
  CHECK(icet_send(1, &icet_b, (icet_req){.nominate = 1, .prio = 1}) == 3);
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icet_probe(1));
  CHECK(icet_answered(1, &icet_b, (icet_ans){.pwd = icet_pw2}));
  CHECK(icet_selected_is(&icet_b));
  CHECK(icet_ag.old.gen == 0);
}

/* ---- the path check of a new address ---- */

/* icet_a selected, icet_b nominated at 1000, its check sent. */
static void icet_start_probed(void) {
  icet_start_with_remote();
  icet_send(1000, &icet_b, (icet_req){.nominate = 1});
  CHECK(icet_probe(1000) && rtcaddr_eq(&icet_to, &icet_b));
}

/* The request has what RFC 8445 7.1 and 7.2.2 ask of a controlled agent. */
static void test_icelite_probe_request(void) {
  stun_attr a;
  u8        user[14];
  icet_start_probed();
  CHECK(stun_ok(icet_probed()));
  CHECK(stun_type(icet_probed()) == STUN_BINDING_REQUEST);
  CHECK(stun_mac_ok(icet_probed(), icet_cs(icet_pw1)));
  CHECK(stun_find(icet_probed(), STUN_USERNAME, &a));
  bytes_memcpy(user, "rem1:", 5);
  bytes_memcpy(user + 5, icet_ag.cur.ufrag, 8);
  CHECK(bytes_span_eq(a.v, wired_span_of(user, 13)));
  CHECK(stun_find(icet_probed(), STUN_PRIORITY, &a) && a.v.n == 4);
  CHECK(stun_find(icet_probed(), STUN_ICE_CONTROLLED, &a) && a.v.n == 8);
  CHECK(!stun_find(icet_probed(), STUN_USE_CANDIDATE, &a));
}

/* T-68: the octets Python's hmac and zlib give for this transaction. */
static void test_icelite_probe_python_vector(void) {
  u8 b[STUNV_MAX];
  icet_start_with_remote();
  icet_send(1000, &icet_b, (icet_req){.nominate = 1});
  for (u8 i = 0; i < 12; i++) {
    icet_ag.path.txid[i] = (u8)(i + 1);
    icet_ag.tie[i % 8]   = (u8)(0xa0 + i % 8);
  }
  CHECK(icet_probe(1000));
  CHECK(bytes_span_eq(
      icet_probed(),
      stunv_hex(
          b,
          "000100482112a4420102030405060708090a0b0c0006000d72656d313a616263"
          "6445464748000000002400046effffff80290008a0a1a2a3a4a5a6a700080014"
          "4f03913794596202c1bf6c606109bb4cd1f1563080280004ac0caff7")));
}

/* The answer selects, and it is consent (RFC 7675 5.1). */
static void test_icelite_probe_selects(void) {
  icet_start_probed();
  CHECK(icet_selected_is(&icet_a));
  CHECK(icet_answered(3999, &icet_b, (icet_ans){0}));
  CHECK(icet_selected_is(&icet_b) && icet_no_pending());
  CHECK(icelite_consent(&icet_ag, 33998) && !icelite_consent(&icet_ag, 33999));
  CHECK(!icet_answered(3999, &icet_b, (icet_ans){0})); /* once */
  CHECK(!icet_probe(4000));
}

static void test_icelite_probe_bad_answers(void) {
  rtcaddr port = icet_b;
  port.port++;
  icet_start_probed();
  CHECK(!icet_answered(1001, &icet_a, (icet_ans){0}));
  CHECK(!icet_answered(1001, &port, (icet_ans){0}));
  CHECK(!icet_answered(1001, &icet_b, (icet_ans){.flip = 1}));
  CHECK(!icet_answered(1001, &icet_b, (icet_ans){.pwd = icet_pw2}));
  CHECK(!icet_answered(1001, &icet_b, (icet_ans){.no_mac = 1}));
  CHECK(!icet_answered(1001, &icet_b, (icet_ans){.unknown = 0x7001}));
  CHECK(!icet_answered(
      1001, &icet_b, (icet_ans){.type = STUN_BINDING_ERROR, .no_mac = 1}));
  CHECK(!icet_answered(
      1001, &icet_b, (icet_ans){.type = STUN_BINDING_ERROR, .flip = 1}));
  CHECK(!icelite_on_answer(&icet_ag, 1001, &icet_b, icet_cs("")));
  CHECK(icet_selected_is(&icet_a) && icet_pending_is(&icet_b));
  CHECK(icet_answered(3999, &icet_b, (icet_ans){0}));
}

/* An error under the right password, and the time, end the proposal. */
static void test_icelite_probe_ends(void) {
  icet_start_probed();
  CHECK(!icet_answered(1001, &icet_b, (icet_ans){.type = STUN_BINDING_ERROR}));
  CHECK(icet_selected_is(&icet_a) && icet_no_pending());
  CHECK(!icet_answered(1002, &icet_b, (icet_ans){0}));
  icet_start_probed();
  CHECK(!icet_answered(1000 + ICELITE_PROBE_LIFE_MS, &icet_b, (icet_ans){0}));
  CHECK(icet_selected_is(&icet_a) && icet_no_pending());
}

/* No answer counts before a request was sent. */
static void test_icelite_probe_unasked(void) {
  icet_start_with_remote();
  icet_send(1000, &icet_b, (icet_req){.nominate = 1});
  bytes_memcpy(icet_pr + 8, icet_ag.path.txid, 12);
  CHECK(!icet_answered(1000, &icet_b, (icet_ans){0}));
}

/* 50, 100, 200, 400 ms apart, the same transaction, then silence; a
 * nomination after the proposal ended starts a new one. */
static void test_icelite_probe_pace(void) {
  static const u64 at[4] = {1050, 1150, 1350, 1750};
  u8               first[12];
  icet_start_probed();
  bytes_memcpy(first, icet_pr + 8, 12);
  for (usz i = 0; i < 4; i++) {
    icet_send(at[i] - 1, &icet_b, (icet_req){0}); /* credit */
    CHECK(!icet_probe(at[i] - 1));
    CHECK(icet_probe(at[i]));
    CHECK(bytes_span_eq(
        wired_span_of(first, 12), wired_span_of(icet_pr + 8, 12)));
  }
  icet_send(2000, &icet_b, (icet_req){.nominate = 1});
  CHECK(!icet_probe(2549)); /* the check still runs */
  CHECK(!icet_probe(3999) && icet_pending_is(&icet_b));
  CHECK(!icet_probe(4000) && icet_no_pending());
  icet_send(5000, &icet_b, (icet_req){.nominate = 1});
  CHECK(icet_probe(5000));
  CHECK(
      !bytes_span_eq(wired_span_of(first, 12), wired_span_of(icet_pr + 8, 12)));
}

/* One nomination buys at most three times its octets, replies included,
 * and a repeated one nothing. */
static void test_icelite_probe_amplification(void) {
  icet_req r    = {.nominate = 1, .tx = 77};
  usz      got  = icet_build(&r).n;
  usz      sent = 0;
  icet_start_with_remote();
  icet_send(1000, &icet_b, r);
  sent = icet_rp.len;
  for (u64 t = 1000; t < 9000; t += 10) {
    sent += icet_probe(t) ? icet_pro.len : 0;
  }
  CHECK(sent > got && sent <= 3 * got);
  icet_send(9000, &icet_b, r);
  CHECK(!icet_probe(9000));
}

/* Nothing is sent without a proposal, without the peer's password, or when
 * the proposal lapsed. */
static void test_icelite_probe_needs(void) {
  icet_start_selected();
  CHECK(!icet_probe(0));
  icet_send(0, &icet_b, (icet_req){.nominate = 1});
  CHECK(!icet_probe(0));
  CHECK(icelite_set_remote(&icet_ag, icet_cs("rem1"), icet_cs(icet_pw1)) == 1);
  CHECK(icet_probe(2999));
  icet_start_with_remote();
  icet_send(0, &icet_b, (icet_req){.nominate = 1});
  CHECK(!icet_probe(3000));
}

/* No random octets: no guessable transaction. */
static void test_icelite_probe_needs_randomness(void) {
  icet_start_with_remote();
  rng_test_fail_after(0);
  icet_send(1, &icet_b, (icet_req){.nominate = 1});
  rng_test_fail_after(-1);
  CHECK(icet_no_pending() && !icet_probe(1));
}

/* The longest credentials of an offer fit a request. */
static void test_icelite_probe_longest(void) {
  u8 name[256];
  bytes_memset(name, 'x', sizeof name);
  icet_start_selected();
  CHECK(
      icelite_set_remote(
          &icet_ag, wired_span_of(name, 256), wired_span_of(name, 256)) == 1);
  for (u64 t = 0; t < 6; t++) {
    icet_send(t, &icet_b, (icet_req){.nominate = 1});
  }
  CHECK(icet_probe(6));
  CHECK(stun_mac_ok(icet_probed(), wired_span_of(name, 256)));
}

/* ---- a new address without a nomination ---- */

/* icet_a selected and last heard, by the caller, at 10000. */
static void icet_start_roaming(void) {
  icet_start_with_remote();
  icelite_alive(&icet_ag, 10000);
}

/* Only when the selected address is silent for 2 s, whether it was media or
 * a check that came from there last; never before one was selected. */
static void test_icelite_roam_needs_silence(void) {
  icet_start();
  icet_send(20000, &icet_b, (icet_req){0});
  CHECK(icet_none_selected());
  icet_start_roaming();
  icet_send(11999, &icet_b, (icet_req){0});
  CHECK(icet_no_pending() && !icet_probe(11999));
  icet_send(12000, &icet_b, (icet_req){0});
  CHECK(icet_pending_is(&icet_b) && icet_selected_is(&icet_a));
  icet_start_roaming();
  icet_send(11000, &icet_a, (icet_req){0});
  icet_send(12999, &icet_b, (icet_req){0});
  CHECK(icet_no_pending());
  icet_send(13000, &icet_b, (icet_req){0});
  CHECK(icet_pending_is(&icet_b));
}

/* The switch is that of a nominated address: our request, the answer with
 * the peer's password, and the consent of the new address alone. */
static void test_icelite_roam_proven(void) {
  icet_start_roaming();
  icet_send(13000, &icet_b, (icet_req){0});
  CHECK(icet_probe(13000) && rtcaddr_eq(&icet_to, &icet_b));
  CHECK(!icet_answered(13001, &icet_b, (icet_ans){.pwd = icet_pw2}));
  CHECK(!icelite_consent(&icet_ag, 30000)); /* icet_a's, from 0 */
  CHECK(icet_answered(13001, &icet_b, (icet_ans){0}));
  CHECK(icet_selected_is(&icet_b) && icet_no_pending());
  CHECK(icelite_consent(&icet_ag, 43000) && !icelite_consent(&icet_ag, 43001));
  icet_send(15000, &icet_a, (icet_req){0}); /* and now icet_b is heard */
  CHECK(icet_no_pending());
  icet_send(15001, &icet_a, (icet_req){0});
  CHECK(icet_pending_is(&icet_a));
}

/* Without an answer: as many requests as for a nomination, and nothing. */
static void test_icelite_roam_unanswered(void) {
  int n = 0;
  icet_start_roaming();
  icet_send(13000, &icet_b, (icet_req){0});
  for (u64 t = 13000; t < 16000; t += 10) {
    n += icet_probe(t);
  }
  CHECK(n > 0 && n <= ICELITE_PROBES);
  CHECK(icet_selected_is(&icet_a) && icelite_consent(&icet_ag, 29999));
  CHECK(!icelite_consent(&icet_ag, 30000));
}

/* Not a copy of a check, and not one with a wrong password. */
static void test_icelite_roam_needs_fresh_check(void) {
  icet_start_roaming();
  icet_send(10001, &icet_a, (icet_req){.tx = 7});
  icet_send(15000, &icet_b, (icet_req){.tx = 7});
  CHECK(icet_no_pending());
  icet_send(
      15000, &icet_b, (icet_req){.pwd = (const u8*)"wrongwrongwrongwrongwron"});
  CHECK(icet_no_pending());
}

/* A nomination takes its place, and it takes that of none. */
static void test_icelite_roam_yields_to_nomination(void) {
  rtcaddr c = icet_b;
  c.port++;
  icet_start_roaming();
  icet_send(13000, &icet_b, (icet_req){0});
  icet_send(13001, &c, (icet_req){.nominate = 1});
  CHECK(icet_pending_is(&c));
  icet_send(13002, &icet_b, (icet_req){0});
  CHECK(icet_pending_is(&c));
  CHECK(icet_probe(13002) && rtcaddr_eq(&icet_to, &c));
  CHECK(icet_answered(13003, &c, (icet_ans){0}) && icet_selected_is(&c));
}

/* The old path speaks again: it stays, unless a nomination is pending. */
static void test_icelite_roam_ends_when_old_path_speaks(void) {
  icet_start_roaming();
  icet_send(13000, &icet_b, (icet_req){0});
  CHECK(icet_probe(13000));
  icelite_alive(&icet_ag, 13001);
  CHECK(icet_no_pending() && !icet_answered(13002, &icet_b, (icet_ans){0}));
  icet_send(13003, &icet_b, (icet_req){.nominate = 1});
  icelite_alive(&icet_ag, 13004);
  CHECK(icet_pending_is(&icet_b));
}

static void test_icelite_roaming(void) {
  test_icelite_roam_needs_silence();
  test_icelite_roam_proven();
  test_icelite_roam_unanswered();
  test_icelite_roam_needs_fresh_check();
  test_icelite_roam_yields_to_nomination();
  test_icelite_roam_ends_when_old_path_speaks();
}

static void test_icelite_path(void) {
  test_icelite_roaming();
  test_icelite_probe_request();
  test_icelite_probe_python_vector();
  test_icelite_probe_selects();
  test_icelite_probe_bad_answers();
  test_icelite_probe_ends();
  test_icelite_probe_unasked();
  test_icelite_probe_pace();
  test_icelite_probe_amplification();
  test_icelite_probe_needs();
  test_icelite_probe_needs_randomness();
  test_icelite_probe_longest();
}

void test_icelite(void) {
  test_icelite_path();
  test_icelite_first();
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
  test_icelite_moves_on_answer();
  test_icelite_address_identity();
  test_icelite_nomination_returns();
  test_icelite_priority_of_nominations();
  test_icelite_priority_length();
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
