#include "app/sctp_bench.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* The State Cookie, INIT collisions and restarts: RFC 9260 5.1.3, 5.1.5,
 * 5.2. */

static sctpb_end sctpck_was;
static u8        sctpck_ck[256];
static usz       sctpck_n;
static u32       sctpck_tag, sctpck_tsn; /* ours, in the INIT ACK */

/* INIT with this tag to A; keeps the cookie it answers with. */
static void sctpck_ask(u32 tag) {
  wired_span b;
  usz        at = 16;
  sctpb_pkt(0);
  sctpb_chunk(1, 0);
  sctpb_init_body(tag, 100000, 65535, 65535, 1000);
  sctpb_exts();
  sctpb_clear(&sctpb_a);
  sctpb_feed();
  b = sctpb_sent(2);
  CHECK(b.p != 0);
  if (!b.p) {
    return;
  }
  sctpck_tag = sctpb_word(b, 0);
  sctpck_tsn = sctpb_word(b, 12);
  while (at + 4 <= b.n && be_get_be16(b.p + at) != 7) {
    at += (be_get_be16(b.p + at + 2) + 3u) & ~3u;
  }
  sctpck_n = be_get_be16(b.p + at + 2) - 4u;
  CHECK(at + 4 + sctpck_n <= b.n && sctpck_n <= sizeof sctpck_ck);
  bytes_memcpy(sctpck_ck, b.p + at + 4, sctpck_n);
  sctpb_clear(&sctpb_a);
}

static void sctpck_echo_to(u32 tag, usz n) {
  sctpb_pkt(tag);
  sctpb_chunk(10, 0);
  sctpb_bytes(sctpck_ck, n);
}

static void sctpck_echo(void) {
  sctpck_echo_to(sctpck_tag, sctpck_n);
  sctpb_feed();
}

/* 9260-056/066/080/118: the cookie makes the association; DATA beside it
 * is taken and acknowledged at once. */
static void test_sctpck_passive_open(void) {
  u8 t;
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_CLOSED);
  sctpck_echo_to(sctpck_tag, sctpck_n);
  sctpb_data(1000, 4, 0, 3, 9);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED && sctpb_a.ups == 1);
  CHECK(sctpb_a.nout == 1 && sctpb_a.nmsg == 1 && sctpb_a.msg[0].n == 9);
  (void)sctpb_at(0, 0, &t);
  CHECK(t == 11);
  CHECK(sctpb_word(sctpb_sent(3), 0) == 1000);
}

/* 9260-074/077/078, CVE-2026-55663, CVE-2026-53224: every bit of the
 * cookie counts, its length too, and the tag and ports it was made for;
 * DATA beside a bad one is not read. */
static void test_sctpck_tampered(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  sctpck_was = sctpb_a;
  for (usz i = 0; i < sctpck_n; i++) {
    sctpck_ck[i] ^= 0x10;
    sctpck_echo_to(sctpck_tag, sctpck_n);
    sctpb_data(1000, 4, 0, 3, 9);
    sctpb_feed();
    sctpck_ck[i] ^= 0x10;
  }
  for (usz n = 0; n < sctpck_n; n++) {
    sctpck_echo_to(sctpck_tag, n);
    sctpb_feed();
  }
  sctpck_ck[sctpck_n] = 0;
  sctpck_echo_to(sctpck_tag, sctpck_n + 1);
  sctpb_feed();
  sctpck_echo_to(sctpck_tag ^ 1, sctpck_n);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctpck_was));
  sctpb_a.s.cfg.local_port = 5001;
  sctpck_echo_to(sctpck_tag, sctpck_n);
  be_put_be16((u8*)sctpb_done().p + 2, 5001);
  sctpb_feed();
  CHECK(sctpb_a.nout == 0 && sctp_state(&sctpb_a.s) == SCTP_CLOSED);
  sctpb_a.s.cfg.local_port = 5000;
  sctpck_echo();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED);
}

/* 9260-079: 60 s, and not a millisecond more. */
static void test_sctpck_lifetime(void) {
  for (u64 late = 0; late < 2; late++) {
    sctpb_init(&sctpb_a, 0);
    sctpck_ask(77);
    sctpb_a.now += 60000 + late;
    sctpck_echo();
    CHECK((sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED) == !late);
    CHECK(sctpb_count(9) == late);
  }
  CHECK(be_get_be16(sctpb_sent(9).p) == 3);
  CHECK(be_get_be32(sctpb_a.out[0] + 4) == 77);
}

/* 9260-074: a cookie under a key that was replaced. */
static void test_sctpck_key_rotates(void) {
  u8 old[256];
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  bytes_memcpy(old, sctpck_ck, sctpck_n);
  sctpb_a.now += 3600000;
  sctpck_ask(77);
  bytes_memcpy(sctpck_ck, old, sctpck_n);
  sctpck_echo_to(be_get_be32(old + 12), sctpck_n);
  sctpb_feed();
  CHECK(sctpb_a.nout == 0 && sctp_state(&sctpb_a.s) == SCTP_CLOSED);
}

/* 9260-088/094, CVE-2013-2206, CVE-2014-5077: the cookie again, even an
 * old one, gets COOKIE ACK and touches nothing else. */
static void test_sctpck_duplicate(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  sctpck_echo();
  CHECK(sctpb_send(1, 3000));
  sctpb_pkt(sctpck_tag);
  sctpb_data(1002, 4, 1, 3, 9);
  sctpb_feed();
  sctpb_clear(&sctpb_a);
  sctpck_was = sctpb_a;
  sctpb_a.now += 61000;
  sctpb_pkt(sctpck_tag);
  sctpck_echo();
  CHECK(sctpb_count(11) == 1 && sctpb_a.ups == 1 && sctpb_a.downs == 0);
  CHECK(sctpb_a.s.tx_end == sctpck_was.s.tx_end);
  CHECK(sctpb_a.s.flight == sctpck_was.s.flight);
  CHECK(sctpb_a.s.rx_n == 1);
}

/* 9260-081/083: INIT while ours is out: the same tag and TSN, no change. */
static void test_sctpck_init_in_cookie_wait(void) {
  u32 tsn;
  sctpb_init(&sctpb_a, 0);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  tsn            = sctpb_word(sctpb_sent(1), 12);
  sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
  sctpck_ask(77);
  CHECK(sctpck_tag == sctpb_a.my_tag && be_get_be32(sctpck_ck + 20) == tsn);
  CHECK(be_get_be32(sctpck_ck + 32) == 0 && be_get_be32(sctpck_ck + 36) == 0);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_WAIT);
  CHECK(sctpb_a.s.tm[SCTP_T1] != 0);
  /* action B (9260-092): the peer's cookie ends the setup */
  sctpck_echo();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED && sctpb_a.ups == 1);
  CHECK(sctpb_a.s.tm[SCTP_T1] == 0 && sctpb_count(11) == 1);
}

/* 9260-092: the peer answered our INIT, then started over with a new tag
 * while our cookie is out. Of its second INIT all counts, not the tag alone:
 * the first had I-DATA and another TSN. */
static void test_sctpck_collision_new_peer_tag(void) {
  sctpb_offer(0, 1);
  sctpb_init(&sctpb_a, 0);
  sctpb_plain();
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(2, 0);
  sctpb_init_body(66, 1500, 1, 1, 5);
  sctpb_exts_idata();
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_ECHOED);
  CHECK(sctpb_a.s.idata && sctpb_a.s.rx_cum == 4);
  sctpck_ask(77);                          /* TSN 1000, without I-DATA */
  CHECK(be_get_be32(sctpck_ck + 32) != 0); /* tie-tags: 9260-082 */
  sctpck_echo();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED);
  CHECK(be_get_be32(sctpb_a.out[0] + 4) == 77);
  CHECK(!sctpb_a.s.idata && sctpb_a.s.rx_cum == 999);
  CHECK(sctpb_a.s.peer_fwd && sctpb_a.s.peer_rst);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 4, 0, 3, 9);
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].n == 9 && !sctpb_a.downs);
}

static void sctpck_hook_abort(void) {
  sctp_abort(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
}

/* RFC 9260 9.1: ended in on_up: nothing bundled behind the cookie is read. */
static void test_sctpck_abort_in_up(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  sctpb_a.hook = sctpck_hook_abort;
  sctpck_echo_to(sctpck_tag, sctpck_n);
  sctpb_data(1000, 4, 0, 3, 9);
  sctpb_feed();
  CHECK(sctpb_a.ups == 1 && sctpb_a.nmsg == 0);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_CLOSED && sctpb_count(6) == 1);
}

/* RFC 9260 5.2.4, action B: once the association stands, a cookie with
 * another tag of the peer changes that tag and nothing else, whatever it says
 * of the rest: I-DATA or not, TSNs, window. */
static void test_sctpck_collision_while_up(void) {
  sctpb_offer(0, 1);
  sctpb_init(&sctpb_a, 0);
  sctpb_plain();
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
  sctpck_ask(77); /* without I-DATA */
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(2, 0);
  sctpb_init_body(66, 1 << 20, 9, 9, 5);
  sctpb_exts_idata();
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_feed();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(11, 0);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED && sctpb_a.s.idata);
  CHECK(sctpb_send(1, 3000));
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_idata(6, 1, 0, 53, 3, 9); /* TSN 5 is missing */
  sctpb_feed();
  sctpb_clear(&sctpb_a);
  sctpck_was = sctpb_a;
  sctpck_echo();
  CHECK(sctpb_count(11) == 1 && be_get_be32(sctpb_a.out[0] + 4) == 77);
  CHECK(sctpb_a.ups == 1 && !sctpb_a.downs);
  CHECK(sctpb_a.s.peer_tag == 77);
  sctpb_a.s.peer_tag = 66;
  sctpb_a.nout       = 0;
  CHECK(sctpb_same(&sctpb_a, &sctpck_was));
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_sack(sctpb_a.s.tx_tsn - 1, 1 << 20);
  sctpb_feed();
  CHECK(sctpb_a.s.flight == 0 && sctpb_a.s.tx_una == sctpb_a.s.tx_end);
}

/* 9260-084/085/090: an INIT to a standing association changes nothing; its
 * cookie restarts it, and both the application and the numbers start
 * over. */
static void test_sctpck_restart(void) {
  sctpb_up(0);
  CHECK(sctpb_send(1, 5000));
  sctpck_was = sctpb_a;
  sctpck_ask(78);
  CHECK(sctpck_tag != sctpb_a.my_tag);
  CHECK(sctpb_a.s.tx_end == sctpck_was.s.tx_end && sctpb_a.downs == 0);
  CHECK(sctpb_a.s.peer_tag == SCTPB_PEER_TAG);
  sctpck_echo();
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_RESTART);
  CHECK(sctpb_a.ups == 2 && sctpb_a.s.tx_end == 0);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED);
  CHECK(be_get_be32(sctpb_a.out[0] + 4) == 78 && sctpb_count(11) == 1);
  sctpb_pkt(sctpck_tag);
  sctpb_data(1000, 1, 0, 3, 5);
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 1);
}

/* 9260-089, CVE-2026-80890: too late to restart. */
static void test_sctpck_restart_expired(void) {
  sctpb_up(0);
  sctpck_ask(78);
  sctpb_a.now += 60001;
  sctpck_echo();
  CHECK(sctpb_a.downs == 0 && sctpb_count(9) == 1);
  CHECK(be_get_be16(sctpb_sent(9).p) == 3);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED);
}

/* 9260-093/095: cookies that fit no row of table 12. */
static void test_sctpck_no_row(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77); /* before the association: no tie-tags */
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_clear(&sctpb_a);
  sctpck_was = sctpb_a;
  sctpck_echo();
  CHECK(sctpb_same(&sctpb_a, &sctpck_was));
  sctpb_up(0);
  bytes_memcpy(sctpb_a.s.key, sctpck_was.s.key, 32);
  sctpb_a.s.key_at = sctpck_was.s.key_at;
  sctpck_was       = sctpb_a;
  sctpck_echo();
  CHECK(sctpb_same(&sctpb_a, &sctpck_was));
}

/* 9260-093: row C: our tag in the cookie is an old one, the peer's is right
 * and there are no tie-tags. Silence, and the timers run on. */
static void test_sctpck_row_c(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(66);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(2, 0);
  sctpb_init_body(66, 1500, 1, 1, 5);
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_ECHOED);
  CHECK(sctpb_a.s.peer_tag == 66 && sctpck_tag != sctpb_a.my_tag);
  sctpb_clear(&sctpb_a);
  sctpck_was = sctpb_a;
  sctpck_echo();
  CHECK(sctpb_same(&sctpb_a, &sctpck_was) && sctpb_a.s.tm[SCTP_T1] != 0);
}

/* 9260-091/192: a restart while we shut down. */
static void test_sctpck_restart_in_shutdown(void) {
  sctpb_up(0);
  sctpck_ask(78);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(7, 0);
  sctpb_u32(sctpb_a.my_tsn - 1);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_ACK_SENT);
  sctpb_clear(&sctpb_a);
  sctpck_echo();
  CHECK(sctpb_count(8) == 1 && be_get_be16(sctpb_sent(9).p) == 10);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_ACK_SENT && sctpb_a.ups == 1);
  sctpb_clear(&sctpb_a);
  sctpb_pkt(0);
  sctpb_chunk(1, 0);
  sctpb_init_body(79, 1500, 1, 1, 5);
  sctpb_feed();
  CHECK(sctpb_count(8) == 1 && sctpb_count(2) == 0);
}

/* 9260-063: ten thousand INITs leave no trace. */
static void test_sctpck_flood(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  sctpck_was = sctpb_a;
  for (u32 i = 0; i < 10000; i++) {
    sctpb_pkt(0);
    sctpb_chunk(1, 0);
    sctpb_init_body(i + 1, 1500, 1, 1, i);
    sctpb_feed();
  }
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_same(&sctpb_a, &sctpck_was));
}

/* CVE-2026-89479, CVE-2026-98548: set up and shut down by one packet: the
 * early SHUTDOWN ACK answers nothing, and what follows the end is not
 * read. */
static void test_sctpck_up_and_down_at_once(void) {
  sctpb_init(&sctpb_a, 0);
  sctpck_ask(77);
  sctpck_echo_to(sctpck_tag, sctpck_n);
  sctpb_chunk(7, 0);
  sctpb_u32(sctpck_tsn - 1);
  sctpb_chunk(8, 0);
  sctpb_data(1000, 4, 0, 3, 9);
  sctpb_feed();
  CHECK(sctpb_a.ups == 1 && sctpb_a.downs == 0);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_ACK_SENT);
  CHECK(sctpb_count(8) == 1);
  sctpb_pkt(sctpck_tag);
  sctpb_chunk(14, 0);
  sctpb_data(1001, 4, 1, 3, 9);
  sctpb_feed();
  CHECK(sctpb_a.downs == 1 && sctpb_a.nmsg <= 1);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_CLOSED);
}

void test_sctp_cookie(void) {
  test_sctpck_passive_open();
  test_sctpck_tampered();
  test_sctpck_lifetime();
  test_sctpck_key_rotates();
  test_sctpck_duplicate();
  test_sctpck_init_in_cookie_wait();
  test_sctpck_collision_new_peer_tag();
  test_sctpck_abort_in_up();
  test_sctpck_collision_while_up();
  test_sctpck_restart();
  test_sctpck_restart_expired();
  test_sctpck_no_row();
  test_sctpck_row_c();
  test_sctpck_restart_in_shutdown();
  test_sctpck_flood();
  test_sctpck_up_and_down_at_once();
}
