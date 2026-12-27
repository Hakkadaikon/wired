#include "test.h"

/* Path n: fd, 127.0.0.1:(5000 + n). */
static pathsel_key pc_key(i64 fd, u16 n) {
  pathsel_key k = {fd, {0}};
  wired_udp_addr(&k.peer, (u16)(5000 + n), (const u8[4]){127, 0, 0, 1});
  return k;
}

/* A NEW_CONNECTION_ID frame: seq, rpt, a 6-byte ID filled with b. */
static ncid_frame pc_ncid(u64 seq, u64 rpt, u8 b) {
  ncid_frame f = {seq, rpt, 6, {0}, {0}};
  for (usz i = 0; i < 6; i++) {
    f.cid[i] = b;
  }
  return f;
}

static void pc_pool(peercid* p) {
  static const u8 cid0[6] = {0xa0, 0xa0, 0xa0, 0xa0, 0xa0, 0xa0};
  ncid_frame      f1      = pc_ncid(1, 0, 0xb1);
  peercid_init(p, wired_span_of(cid0, 6));
  peercid_add(p, &f1);
}

/* RFC 9000 9.5: each path gets its own ID, kept on later sends; none is
 * left for a third path. */
static void test_peercid_bind_per_path(void) {
  peercid              p;
  pathsel_key          k1 = pc_key(3, 1), k2 = pc_key(3, 2), k3 = pc_key(3, 3);
  const peercid_entry *a, *b;
  pc_pool(&p);
  a = peercid_bind(&p, &k1);
  b = peercid_bind(&p, &k2);
  CHECK(a && b && a != b);
  CHECK(a->seq == 0 && b->seq == 1);
  CHECK(peercid_bind(&p, &k1) == a);
  CHECK(peercid_of(&p, &k2) == b);
  CHECK(peercid_bind(&p, &k3) == 0);
  CHECK(peercid_of(&p, &k3) == 0);
}

/* RFC 9000 9.5 exception: a shared ID serves every path on its socket
 * only. */
static void test_peercid_share_same_socket(void) {
  peercid              p;
  pathsel_key          k1 = pc_key(3, 1), k2 = pc_key(3, 2), k4 = pc_key(4, 2);
  const peercid_entry* a;
  pc_pool(&p);
  a = peercid_bind(&p, &k1);
  CHECK(peercid_share(&p, &k1) == a);
  CHECK(peercid_of(&p, &k2) == a);
  CHECK(peercid_of(&p, &k4) == 0);
  CHECK(peercid_share(&p, &k4) == 0);
}

/* RFC 9000 9.5: a path on a shared ID's socket whose peer changed its DCID
 * binds its own ID, and from then on uses that one. */
static void test_peercid_own_beats_shared(void) {
  peercid              p;
  pathsel_key          k1 = pc_key(3, 1), k2 = pc_key(3, 2);
  const peercid_entry *a, *b;
  pc_pool(&p);
  a = peercid_bind(&p, &k1);
  peercid_share(&p, &k1);
  b = peercid_bind(&p, &k2);
  CHECK(b && b != a);
  CHECK(peercid_of(&p, &k2) == b);
  CHECK(peercid_of(&p, &k1) == a);
}

/* RFC 9000 5.1.2: Retire Prior To drops the lower IDs and owes their
 * retirement; a repeated frame is ignored. */
static void test_peercid_retire_prior_to(void) {
  peercid     p;
  pathsel_key k1 = pc_key(3, 1);
  ncid_frame  f2 = pc_ncid(2, 1, 0xb2);
  u64         seq;
  pc_pool(&p);
  peercid_bind(&p, &k1); /* seq 0 */
  peercid_add(&p, &f2);
  CHECK(peercid_of(&p, &k1) == 0);
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 0);
  CHECK(peercid_take_retire(&p, &seq) == 0);
  peercid_add(&p, &f2); /* retransmitted frame */
  CHECK(peercid_bind(&p, &k1)->seq == 1);
  CHECK(peercid_bind(&p, &(pathsel_key){9, {0}})->seq == 2);
  CHECK(peercid_take_retire(&p, &seq) == 0);
}

/* RFC 9000 5.1.2: an ID arriving below an earlier Retire Prior To is
 * retired at once, never held. */
static void test_peercid_late_below_rpt(void) {
  peercid         p;
  ncid_frame      f2 = pc_ncid(2, 2, 0xb2), late = pc_ncid(1, 0, 0xb1);
  pathsel_key     k1 = pc_key(3, 1), k2 = pc_key(3, 2);
  u64             seq;
  static const u8 cid0[6] = {0xa0, 0xa0, 0xa0, 0xa0, 0xa0, 0xa0};
  peercid_init(&p, wired_span_of(cid0, 6));
  peercid_add(&p, &f2);
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 0);
  peercid_add(&p, &late);
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 1);
  CHECK(peercid_bind(&p, &k1)->seq == 2);
  CHECK(peercid_bind(&p, &k2) == 0);
}

/* RFC 9000 19.15: a below-Retire-Prior-To frame retransmitted again and
 * again is retired once ("unless it has already done so"), never filling
 * the retire queue into CONNECTION_ID_LIMIT_ERROR. */
static void test_peercid_late_repeat_retired_once(void) {
  peercid    p;
  ncid_frame f2 = pc_ncid(2, 2, 0xb2), late = pc_ncid(1, 0, 0xb1);
  u64        seq, n                         = 0;
  pc_pool(&p);
  CHECK(peercid_add(&p, &f2) == 0);
  for (int i = 0; i <= PEERCID_RETIRE; i++) {
    CHECK(peercid_add(&p, &late) == 0);
  }
  while (peercid_take_retire(&p, &seq)) {
    n++;
  }
  CHECK(n == 2); /* seq 0 (dropped by Retire Prior To) and seq 1 */
  CHECK(peercid_add(&p, &late) == 0);
  CHECK(peercid_take_retire(&p, &seq) == 0); /* already sent */
}

/* RFC 9000 5.1.1/18.2: the pool holds the advertised
 * active_connection_id_limit (4) IDs, one per path; one ID past it is a
 * CONNECTION_ID_LIMIT_ERROR; a repeat of a held one is not. */
static void test_peercid_over_limit(void) {
  peercid    p;
  ncid_frame f1 = pc_ncid(1, 0, 0xb1), over = pc_ncid(PEERCID_CAP, 0, 0xbf);
  pc_pool(&p);
  CHECK(PEERCID_CAP == 4);
  CHECK(peercid_add(&p, &f1) == 0);
  for (u64 s = 2; s < PEERCID_CAP; s++) {
    ncid_frame f = pc_ncid(s, 0, (u8)(0xb0 + s));
    CHECK(peercid_add(&p, &f) == 0);
  }
  CHECK(peercid_add(&p, &over) == ERR_CONNECTION_ID_LIMIT_ERROR);
  for (u16 i = 0; i < PEERCID_CAP; i++) {
    pathsel_key k = pc_key(3, i);
    CHECK(peercid_bind(&p, &k) != 0);
  }
  CHECK(peercid_bind(&p, &(pathsel_key){9, {0}}) == 0);
}

/* Owe PEERCID_RETIRE retirements: Retire Prior To 9 drops seq 0 and 1,
 * then late IDs below it are each retired at once. */
static void pc_fill_retire(peercid* p) {
  ncid_frame f9 = pc_ncid(9, 9, 0xb9);
  pc_pool(p);
  CHECK(peercid_add(p, &f9) == 0);
  for (u64 s = 2; s < PEERCID_RETIRE; s++) {
    ncid_frame late = pc_ncid(s, 0, (u8)(0xb0 + s));
    CHECK(peercid_add(p, &late) == 0);
  }
}

/* RFC 9000 5.1.2: an ID is never forgotten without its
 * RETIRE_CONNECTION_ID. The queue holds twice the limit; one owed past it
 * is a CONNECTION_ID_LIMIT_ERROR rather than a silent drop. */
static void test_peercid_retire_full_is_error(void) {
  peercid    p;
  ncid_frame late = pc_ncid(PEERCID_RETIRE, 0, 0xbe);
  u64        seq, n = 0;
  pc_fill_retire(&p);
  CHECK(PEERCID_RETIRE >= 2 * PEERCID_CAP);
  CHECK(peercid_add(&p, &late) == ERR_CONNECTION_ID_LIMIT_ERROR);
  while (peercid_take_retire(&p, &seq)) {
    CHECK(seq == n);
    n++;
  }
  CHECK(n == PEERCID_RETIRE);
}

/* RFC 9000 5.1.2: a Retire Prior To raise whose forced retirement (seq 9)
 * finds the queue full is a CONNECTION_ID_LIMIT_ERROR as well. */
static void test_peercid_rpt_raise_retire_full(void) {
  peercid    p;
  ncid_frame next = pc_ncid(10, 10, 0xba);
  pc_fill_retire(&p);
  CHECK(peercid_add(&p, &next) == ERR_CONNECTION_ID_LIMIT_ERROR);
}

/* RFC 9000 5.1.2: with the queue full, an ID no path uses any more stays
 * held -- its retirement is carried over to the sweep after the queue has
 * room, never dropped. */
static void test_peercid_sweep_carries_over(void) {
  peercid     p;
  pathsel_key k1 = pc_key(3, 1), k2 = pc_key(3, 2);
  u64         seq;
  pc_fill_retire(&p);
  peercid_bind(&p, &k1); /* seq 9 */
  peercid_sweep(&p, &k2, 1);
  CHECK(peercid_of(&p, &k1) != 0); /* kept: no room to owe it */
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 0);
  peercid_sweep(&p, &k2, 1);
  CHECK(peercid_of(&p, &k1) == 0);
  while (peercid_take_retire(&p, &seq)) {
  }
  CHECK(seq == 9);
}

/* RFC 9000 19.15: a held sequence number carrying another ID is a
 * PROTOCOL_VIOLATION. */
static void test_peercid_seq_reuse(void) {
  peercid    p;
  ncid_frame other = pc_ncid(1, 0, 0xc1);
  pc_pool(&p);
  CHECK(peercid_add(&p, &other) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 5.1.2: an ID no tracked path uses is retired and freed; a
 * shared one stays while a tracked path is on its socket. */
static void test_peercid_sweep(void) {
  peercid     p;
  pathsel_key k1 = pc_key(3, 1), k2 = pc_key(3, 2), k5 = pc_key(3, 5);
  pathsel_key k3 = pc_key(4, 3);
  u64         seq;
  pc_pool(&p);
  peercid_bind(&p, &k1);
  peercid_bind(&p, &k2);
  peercid_sweep(&p, &k2, 1);
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 0);
  CHECK(peercid_of(&p, &k2) != 0);
  CHECK(peercid_bind(&p, &k3) == 0); /* the retired ID is not reused */
  peercid_share(&p, &k2);
  peercid_sweep(&p, &k5, 1);
  CHECK(peercid_take_retire(&p, &seq) == 0);
  CHECK(peercid_of(&p, &k5) != 0);
}

/* RFC 9000 9.5/19.16: a zero-length ID serves every path, is never bound,
 * so never retired. */
static void test_peercid_empty_never_retired(void) {
  peercid     p;
  pathsel_key k1 = pc_key(3, 1), k2 = pc_key(3, 2);
  u64         seq;
  peercid_init(&p, wired_span_of(0, 0));
  CHECK(peercid_bind(&p, &k1) == &p.e[0]);
  CHECK(peercid_bind(&p, &k2) == &p.e[0]);
  peercid_sweep(&p, &k2, 1);
  peercid_sweep(&p, 0, 0);
  CHECK(peercid_take_retire(&p, &seq) == 0);
  CHECK(p.e[0].in_use);
}

/* RFC 9000 19.15: NEW_CONNECTION_ID from a peer using a zero-length ID is a
 * PROTOCOL_VIOLATION. */
static void test_peercid_empty_rejects_new(void) {
  peercid    p;
  ncid_frame f1 = pc_ncid(1, 0, 0xb1);
  peercid_init(&p, wired_span_of(0, 0));
  CHECK(peercid_add(&p, &f1) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 19.15: a NEW_CONNECTION_ID repeated after its ID was retired is
 * ignored: not held again, and no limit error with the pool full. */
static void test_peercid_retired_repeat_ignored(void) {
  peercid     p;
  pathsel_key k1 = pc_key(3, 1), k2 = pc_key(3, 2), k3 = pc_key(3, 3);
  ncid_frame  f1 = pc_ncid(1, 0, 0xb1), f2 = pc_ncid(2, 0, 0xb2);
  u64         seq;
  pc_pool(&p);
  peercid_bind(&p, &k1);
  peercid_bind(&p, &k2);
  peercid_sweep(&p, &k1, 1);
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 1);
  CHECK(peercid_add(&p, &f1) == 0);
  CHECK(peercid_add(&p, &f2) == 0);
  CHECK(peercid_add(&p, &f1) == 0);
  CHECK(peercid_bind(&p, &k3)->seq == 2);
  CHECK(peercid_take_retire(&p, &seq) == 0);
}

/* A retired ID stays remembered as Retire Prior To rises past older ones. */
static void test_peercid_retired_kept_past_rpt(void) {
  peercid     p;
  pathsel_key k1 = pc_key(3, 1), k2 = pc_key(3, 2), k3 = pc_key(3, 3);
  ncid_frame  f2 = pc_ncid(2, 0, 0xb2), f3 = pc_ncid(3, 1, 0xb3);
  u64         seq;
  pc_pool(&p);
  peercid_bind(&p, &k1);
  peercid_bind(&p, &k2);
  peercid_sweep(&p, &k1, 1); /* seq 1 */
  peercid_add(&p, &f2);
  peercid_bind(&p, &k3);
  peercid_sweep(&p, &k1, 1); /* seq 2 */
  peercid_add(&p, &f3);      /* drops seq 0 */
  while (peercid_take_retire(&p, &seq)) {
  }
  CHECK(peercid_add(&p, &f2) == 0);
  CHECK(peercid_bind(&p, &k2)->seq == 3);
  CHECK(peercid_bind(&p, &k3) == 0);
}

/* A pool with seq 0 and 63 retired here (gone bits 0 and 63), queue empty. */
static void pc_gone_0_63(peercid* p) {
  u64 seq;
  pc_pool(p);
  CHECK(peercid_owe_err(p, 0) == 0);
  CHECK(peercid_owe_err(p, 63) == 0);
  while (peercid_take_retire(p, &seq)) {
  }
}

/* Retire Prior To jumping by 64 or more moves gone bits into past, and
 * drops those that land below rpt - 64. */
static void test_peercid_slide_far(void) {
  peercid p;
  pc_gone_0_63(&p);
  peercid_slide(&p, 64);
  CHECK(peercid_retired(&p, 0) && peercid_retired(&p, 63));
  CHECK(!peercid_retired(&p, 64) && !peercid_retired(&p, 127));
  pc_gone_0_63(&p);
  peercid_slide(&p, 100);
  CHECK(!peercid_retired(&p, 0) && peercid_retired(&p, 63));
  peercid_slide(&p, 1000); /* >= 128: everything falls off */
  CHECK(!peercid_retired(&p, 63) && p.gone == 0 && p.past == 0);
}

/* RFC 9000 19.15: a repeat of seq == rpt - 64 is still known and ignored;
 * seq == rpt - 65 is past the record (shortcut) and is retired again. */
static void test_peercid_slide_edge(void) {
  peercid    p;
  ncid_frame f0 = pc_ncid(0, 64, 0xc0), g0 = pc_ncid(0, 65, 0xc0);
  u64        seq;
  pc_gone_0_63(&p);
  peercid_slide(&p, 64);
  CHECK(peercid_add(&p, &f0) == 0);
  CHECK(peercid_take_retire(&p, &seq) == 0);
  peercid_slide(&p, 65);
  CHECK(!peercid_retired(&p, 0));
  CHECK(peercid_add(&p, &g0) == 0);
  CHECK(peercid_take_retire(&p, &seq) == 1 && seq == 0);
}

/* 1 if a datagram ending in f's token, whose ID p sends with, is a reset. */
static int pc_resets(peercid* p, const ncid_frame* f) {
  pathsel_key k      = pc_key(3, 1);
  u8          dg[40] = {0x40};
  bytes_memcpy(dg + sizeof dg - NCID_TOKEN, f->token, NCID_TOKEN);
  CHECK(peercid_bind(p, &k) != 0);
  return peercid_reset_match(p, dg, sizeof dg);
}

/* RFC 9000 10.3.1, RFC 10069 4.4: sequence 0 has a reset token when it came
 * in a frame, not when it is the handshake's ID. */
static void test_peercid_mp_token(void) {
  peercid    p = {0};
  ncid_frame f = pc_ncid(0, 0, 0xc0), none = {0};
  bytes_memset(f.token, 0x5a, NCID_TOKEN);
  CHECK(peercid_add(&p, &f) == 0);
  CHECK(pc_resets(&p, &f) == 1);
  CHECK(peercid_has(&p, &f) == 1);
  peercid_init(&p, wired_span_of(f.cid, f.cid_len));
  CHECK(pc_resets(&p, &none) == 0);
  CHECK(peercid_has(&p, &f) == 1 && peercid_has(&p, &none) == 0);
}

void test_peercid(void) {
  test_peercid_mp_token();
  test_peercid_slide_far();
  test_peercid_slide_edge();
  test_peercid_retired_repeat_ignored();
  test_peercid_retired_kept_past_rpt();
  test_peercid_empty_never_retired();
  test_peercid_empty_rejects_new();
  test_peercid_bind_per_path();
  test_peercid_share_same_socket();
  test_peercid_own_beats_shared();
  test_peercid_retire_prior_to();
  test_peercid_late_below_rpt();
  test_peercid_late_repeat_retired_once();
  test_peercid_over_limit();
  test_peercid_retire_full_is_error();
  test_peercid_rpt_raise_retire_full();
  test_peercid_sweep_carries_over();
  test_peercid_seq_reuse();
  test_peercid_sweep();
}
