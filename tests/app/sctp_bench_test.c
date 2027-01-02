#include "app/sctp_bench.h"

#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/crc/crc32.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* The bench (sctp_bench.h), and the tests that it says what is on the
 * wire. */

sctpb_end sctpb_a, sctpb_b;

static u8  sctpb_in[2 * SCTP_MTU];
static u16 sctpb_max_pkt;
static int sctpb_interleave;
static usz sctpb_n;
static usz sctpb_at_chunk;

u32 sctpb_sum(wired_span d) {
  u32 h = 0;
  for (usz i = 0; i < d.n; i++) {
    h = h * 31 + d.p[i];
  }
  return h;
}

static void sctpb_cb_send(void* ctx, wired_span pkt) {
  sctpb_end* e = ctx;
  CHECK(pkt.n <= (sctpb_max_pkt > SCTP_MTU ? sctpb_max_pkt : SCTP_MTU));
  CHECK(pkt.n % 4 == 0);
  if (e->nout < SCTPB_OUT) {
    bytes_memcpy(e->out[e->nout], pkt.p, pkt.n);
    e->outn[e->nout++] = pkt.n;
  }
}

static void sctpb_cb_msg(void* ctx, u16 sid, u32 ppid, wired_span m) {
  sctpb_end* e = ctx;
  sctpb_msg* r = &e->msg[e->nmsg++ % SCTPB_MSGS];
  r->sid       = sid;
  r->ppid      = ppid;
  r->n         = m.n;
  r->sum       = sctpb_sum(m);
  bytes_memcpy(r->head, m.p, m.n < 16 ? m.n : 16);
  if (e->hook) {
    e->hook();
  }
}

static void sctpb_cb_reset(void* ctx, u16 sid) {
  sctpb_end* e               = ctx;
  e->reset[e->nreset++ % 16] = sid;
  if (e->hook) {
    e->hook();
  }
}

static void sctpb_cb_up(void* ctx) {
  sctpb_end* e = ctx;
  e->ups++;
  if (e->hook) {
    e->hook();
  }
}

static void sctpb_cb_down(void* ctx, int why) {
  ((sctpb_end*)ctx)->downs++;
  ((sctpb_end*)ctx)->why = why;
}

static void sctpb_cb_part(
    void* ctx, u16 sid, u32 ppid, u32 off, wired_span m, int state) {
  sctpb_end* e              = ctx;
  e->part[e->nparts++ % 64] = (sctpb_piece){sid, ppid, off, m.n, state};
  for (usz i = 0; i < m.n; i++) {
    e->part_sum = e->part_sum * 31 + m.p[i];
  }
  if (e->hook) {
    e->hook();
  }
}

static void sctpb_cb_ask(void* ctx, u16 sid) {
  sctpb_end* e           = ctx;
  e->ask[e->nask++ % 16] = sid;
  if (e->hook) {
    e->hook();
  }
}

const sctp_io sctpb_ioa = {&sctpb_a,       sctpb_cb_send, sctpb_cb_msg,
                           sctpb_cb_reset, sctpb_cb_up,   sctpb_cb_down,
                           sctpb_cb_part,  sctpb_cb_ask};
const sctp_io sctpb_iob = {&sctpb_b,       sctpb_cb_send, sctpb_cb_msg,
                           sctpb_cb_reset, sctpb_cb_up,   sctpb_cb_down,
                           sctpb_cb_part,  sctpb_cb_ask};

void sctpb_offer(u16 max_pkt, int interleave) {
  sctpb_max_pkt    = max_pkt;
  sctpb_interleave = interleave;
}

void sctpb_plain(void) { sctpb_offer(0, 0); }

void sctpb_init(sctpb_end* e, int zero) {
  const sctp_cfg cfg = {
      .local_port  = 5000,
      .remote_port = 5000,
      .max_msg     = 0,
      .zero_csum   = zero,
      .max_pkt     = sctpb_max_pkt,
      .interleave  = sctpb_interleave};
  /* Nothing may depend on what the memory held. */
  bytes_memset(e, 0xa5, sizeof *e);
  e->now = 1000000;
  sctpb_clear(e);
  e->ups   = 0;
  e->downs = 0;
  e->why   = -1;
  e->hook  = 0;
  e->hb_at = 0;
  CHECK(sctp_init(&e->s, &cfg));
}

void sctpb_clear(sctpb_end* e) {
  e->nout     = 0;
  e->nmsg     = 0;
  e->nreset   = 0;
  e->nparts   = 0;
  e->part_sum = 0;
  e->nask     = 0;
}

/* CRC32c of the packet as if its checksum field were 0. */
u32 sctpb_crc(wired_span pkt) {
  static const u8 zero[4] = {0};
  u32             c       = crc32c_sum(0, wired_span_of(pkt.p, 8));
  c                       = crc32c_sum(c, wired_span_of(zero, 4));
  return crc32c_sum(c, wired_span_of(pkt.p + 12, pkt.n - 12));
}

void sctpb_pkt(u32 tag) {
  sctpb_n = 0;
  sctpb_u16(5000);
  sctpb_u16(5000);
  sctpb_u32(tag);
  sctpb_u32(0);
  sctpb_at_chunk = 0;
}

static void sctpb_close(void) {
  if (sctpb_at_chunk && !sctpb_in[sctpb_at_chunk + 2] &&
      !sctpb_in[sctpb_at_chunk + 3]) {
    be_put_be16(sctpb_in + sctpb_at_chunk + 2, (u16)(sctpb_n - sctpb_at_chunk));
  }
}

void sctpb_chunk(u8 type, u8 flags) {
  sctpb_close();
  while (sctpb_n % 4) {
    sctpb_u8(0);
  }
  sctpb_at_chunk = sctpb_n;
  sctpb_u8(type);
  sctpb_u8(flags);
  sctpb_u16(0);
}

void sctpb_u8(u32 v) { sctpb_in[sctpb_n++] = (u8)v; }

void sctpb_u16(u32 v) {
  be_put_be16(sctpb_in + sctpb_n, (u16)v);
  sctpb_n += 2;
}

void sctpb_u32(u32 v) {
  be_put_be32(sctpb_in + sctpb_n, v);
  sctpb_n += 4;
}

void sctpb_bytes(const void* p, usz n) {
  bytes_memcpy(sctpb_in + sctpb_n, p, n);
  sctpb_n += n;
}

void sctpb_fill(u8 v, usz n) {
  bytes_memset(sctpb_in + sctpb_n, v, n);
  sctpb_n += n;
}

void sctpb_len(u16 len) {
  be_put_be16(sctpb_in + sctpb_at_chunk + 2, len);
  sctpb_at_chunk = 0;
}

wired_span sctpb_done(void) {
  u32 crc;
  sctpb_close();
  sctpb_at_chunk = 0;
  while (sctpb_n % 4) {
    sctpb_u8(0);
  }
  crc = sctpb_crc(wired_span_of(sctpb_in, sctpb_n));
  for (usz i = 0; i < 4; i++) {
    sctpb_in[8 + i] = (u8)(crc >> (8 * i));
  }
  return wired_span_of(sctpb_in, sctpb_n);
}

void sctpb_feed(void) {
  /* An exact heap-like copy: the sanitizer sees reads past the end. */
  static u8  tail[2 * SCTP_MTU];
  wired_span p  = sctpb_done();
  u8*        at = tail + sizeof tail - p.n;
  bytes_memcpy(at, p.p, p.n);
  sctp_on_packet(&sctpb_a.s, sctpb_a.now, wired_span_of(at, p.n), &sctpb_ioa);
}

void sctpb_data(u32 tsn, u16 sid, u16 ssn, u8 fl, usz n) {
  sctpb_chunk(0, fl);
  sctpb_u32(tsn);
  sctpb_u16(sid);
  sctpb_u16(ssn);
  sctpb_u32(53);
  for (usz i = 0; i < n; i++) {
    sctpb_u8((u32)(tsn + i));
  }
}

void sctpb_idata(u32 tsn, u16 sid, u32 mid, u32 word, u8 fl, usz n) {
  sctpb_chunk(64, fl);
  sctpb_u32(tsn);
  sctpb_u16(sid);
  sctpb_u16(0);
  sctpb_u32(mid);
  sctpb_u32(word);
  for (usz i = 0; i < n; i++) {
    sctpb_u8((u32)(tsn + i));
  }
}

void sctpb_sack(u32 cum, u32 rwnd) {
  sctpb_chunk(3, 0);
  sctpb_u32(cum);
  sctpb_u32(rwnd);
  sctpb_u16(0);
  sctpb_u16(0);
}

void sctpb_init_body(u32 tag, u32 rwnd, u16 os, u16 mis, u32 tsn) {
  sctpb_u32(tag);
  sctpb_u32(rwnd);
  sctpb_u16(os);
  sctpb_u16(mis);
  sctpb_u32(tsn);
}

void sctpb_exts(void) {
  sctpb_u32(0xc0000004);
  sctpb_u32(0x80080006);
  sctpb_u32(0x82c00000);
}

void sctpb_exts_idata(void) {
  sctpb_u32(0xc0000004);
  sctpb_u32(0x80080008);
  sctpb_u32(0x82c040c2);
}

void sctpb_tick(u64 ms) {
  for (u64 i = 0; i < ms; i += 10) {
    sctpb_a.now += 10;
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
}

int sctpb_send_opt(const sctp_sendopt* o, usz n) {
  static u8 b[SCTP_MSG_MAX + 1];
  for (usz i = 0; i < n; i++) {
    b[i] = (u8)(i * 7 + n);
  }
  return sctp_send(&sctpb_a.s, sctpb_a.now, o, wired_span_of(b, n), &sctpb_ioa);
}

int sctpb_send(u16 sid, usz n) {
  const sctp_sendopt o = {.sid = sid, .ppid = 51};
  return sctpb_send_opt(&o, n);
}

void sctpb_up_ext(int zero, int exts, u32 rwnd, u32 tsn) {
  wired_span init;
  sctpb_init(&sctpb_a, zero);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  init           = sctpb_sent(1);
  sctpb_a.my_tag = sctpb_word(init, 0);
  sctpb_a.my_tsn = sctpb_word(init, 12);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(2, 0);
  sctpb_init_body(SCTPB_PEER_TAG, rwnd, 65535, 65535, tsn);
  if (exts == 1) {
    sctpb_exts();
  } else if (exts) {
    sctpb_exts_idata();
  }
  if (zero) {
    sctpb_u32(0x80010008);
    sctpb_u32(1);
  }
  sctpb_u32(0x00070008);
  sctpb_u32(0xc00c1e00);
  sctpb_feed();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(11, 0);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED && sctpb_a.ups == 1);
  sctpb_clear(&sctpb_a);
}

void sctpb_up(int zero) { sctpb_up_ext(zero, 1, 1 << 20, SCTPB_PEER_TSN); }

wired_span sctpb_at(usz i, usz k, u8* type) {
  const u8* p   = sctpb_a.out[i];
  usz       off = 12;
  *type         = 0xff;
  while (i < sctpb_a.nout && off + 4 <= sctpb_a.outn[i]) {
    usz n = be_get_be16(p + off + 2);
    if (!k--) {
      *type = p[off];
      return wired_span_of(p + off + 4, n - 4);
    }
    off += (n + 3) & ~(usz)3;
  }
  return wired_span_of(0, 0);
}

/* Walk every chunk sent; stop at the first of type when first is set. */
static usz sctpb_scan(u8 type, int first, wired_span* at) {
  usz n = 0;
  for (usz i = 0; i < sctpb_a.nout; i++) {
    u8 t = 0;
    for (usz k = 0; t != 0xff; k++) {
      wired_span b = sctpb_at(i, k, &t);
      if (t == type && !(first && n)) {
        *at = b;
      }
      n += t == type && t != 0xff;
    }
  }
  return n;
}

wired_span sctpb_sent(u8 type) {
  wired_span at = wired_span_of(0, 0);
  (void)sctpb_scan(type, 1, &at);
  return at;
}

usz sctpb_count(u8 type) {
  wired_span at;
  return sctpb_scan(type, 0, &at);
}

u32 sctpb_word(wired_span d, usz at) {
  CHECK(at + 4 <= d.n);
  return at + 4 <= d.n ? be_get_be32(d.p + at) : 0;
}

/* The association did not change, and said nothing. */
int sctpb_same(const sctpb_end* e, const sctpb_end* before) {
  return bytes_span_eq(
             wired_span_of((const u8*)&e->s, sizeof e->s),
             wired_span_of((const u8*)&before->s, sizeof before->s)) &&
         e->nout == before->nout;
}

static u32 sctpb_lose, sctpb_swap, sctpb_rng;
static u8  sctpb_held[2][SCTP_PKT_MAX];
static usz sctpb_mtu;
static usz sctpb_heldn[2];
static u64 sctpb_flow;

static u32 sctpb_rand(u32 below) {
  sctpb_rng = sctpb_rng * 1103515245u + 12345u;
  return (sctpb_rng >> 8) % below;
}

void sctpb_link(u32 lose, u32 swap, u32 seed) {
  sctpb_lose = lose;
  sctpb_swap = swap;
  sctpb_rng  = seed;
  sctpb_flow = 0;
}

static void sctpb_put(sctpb_end* to, const sctp_io* io, const u8* p, usz n) {
  sctp_on_packet(&to->s, to->now, wired_span_of(p, n), io);
}

/* One packet to an end: lost, held back behind the next one, or given. */
static void sctpb_carry(int dir, const u8* p, usz n) {
  sctpb_end*     to = dir ? &sctpb_b : &sctpb_a;
  const sctp_io* io = dir ? &sctpb_iob : &sctpb_ioa;
  sctpb_flow = (sctpb_flow + n * 2 + (usz)dir + to->now) * 0x100000001b3u;
  if (sctpb_rand(1000) < sctpb_lose || n > sctpb_mtu) {
    return;
  }
  if (!sctpb_heldn[dir] && sctpb_rand(1000) < sctpb_swap) {
    bytes_memcpy(sctpb_held[dir], p, n);
    sctpb_heldn[dir] = n;
    return;
  }
  sctpb_put(to, io, p, n);
  if (sctpb_heldn[dir]) {
    n                = sctpb_heldn[dir];
    sctpb_heldn[dir] = 0;
    sctpb_put(to, io, sctpb_held[dir], n);
  }
}

static usz sctpb_deliver(int dir, sctpb_end* from) {
  static u8  pkt[SCTPB_OUT][SCTP_PKT_MAX];
  static usz len[SCTPB_OUT];
  usz        n = from->nout;
  CHECK(n < SCTPB_OUT);
  for (usz i = 0; i < n; i++) {
    bytes_memcpy(pkt[i], from->out[i], from->outn[i]);
    len[i] = from->outn[i];
  }
  from->nout = 0;
  for (usz i = 0; i < n; i++) {
    sctpb_carry(dir, pkt[i], len[i]);
  }
  return n;
}

void sctpb_path(usz max) { sctpb_mtu = max; }

u64 sctpb_flow_sum(void) { return sctpb_flow; }

/* RFC 9260 8.3 wants HEARTBEATs at random times. Each one takes a number
 * from the link's sequence, so those times would decide which of the later
 * packets are lost, another set in every run. Here they come at the middle
 * of their range; tags, TSNs and keys stay random. */
static void sctpb_steady(sctpb_end* e) {
  if (e->s.tm[SCTP_THB] != e->hb_at) {
    e->hb_at          = e->now + SCTP_HB_INTERVAL + e->s.rto;
    e->s.tm[SCTP_THB] = e->s.tm[SCTP_THB] ? e->hb_at : 0;
    e->hb_at          = e->s.tm[SCTP_THB];
  }
}

/* 10 ms each way. */
void sctpb_run(u64 ms) {
  for (u64 i = 0; i < ms; i += 10) {
    (void)sctpb_deliver(1, &sctpb_a);
    (void)sctpb_deliver(0, &sctpb_b);
    sctpb_a.now += 10;
    sctpb_b.now += 10;
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
    sctp_tick(&sctpb_b.s, sctpb_b.now, &sctpb_iob);
    sctpb_steady(&sctpb_a);
    sctpb_steady(&sctpb_b);
  }
}

static void sctpb_renumber(sctpb_end* e, const sctp_io* io, u32 tag, u32 tsn) {
  sctp_tcb_ours(&e->s, tag, tsn);
  e->nout          = 0;
  e->s.tm[SCTP_T1] = e->now; /* INIT again, with these */
  sctp_tick(&e->s, e->now, io);
}

static void sctpb_empty_link(void) {
  sctpb_link(0, 0, 1);
  sctpb_path(SCTP_PKT_MAX);
  sctpb_heldn[0] = 0;
  sctpb_heldn[1] = 0;
}

static void sctpb_connect_both(int zero) {
  sctpb_empty_link();
  sctpb_init(&sctpb_a, zero);
  sctpb_init(&sctpb_b, zero);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctp_connect(&sctpb_b.s, sctpb_b.now, &sctpb_iob);
}

static void sctpb_joined(void) {
  sctpb_run(50);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED);
  CHECK(sctp_state(&sctpb_b.s) == SCTP_ESTABLISHED);
  CHECK(sctpb_a.ups == 1 && sctpb_b.ups == 1);
}

/* RFC 8841 9.3: both sides send INIT. */
void sctpb_join(int zero) {
  sctpb_connect_both(zero);
  sctpb_joined();
}

void sctpb_join_at(u32 tag, u32 tsn) {
  sctpb_connect_both(0);
  sctpb_renumber(&sctpb_a, &sctpb_ioa, tag, tsn);
  sctpb_renumber(&sctpb_b, &sctpb_iob, ~tag, tsn - 7);
  sctpb_joined();
}

/* The bench reads back what it writes. */
static void test_sctpb_builder(void) {
  wired_span p;
  sctpb_pkt(0x01020304);
  sctpb_chunk(0xaa, 1);
  sctpb_u8(9);
  sctpb_chunk(0xbb, 0);
  p = sctpb_done();
  CHECK(p.n == 24 && p.p[12] == 0xaa && p.p[15] == 5 && p.p[17] == 0);
  CHECK(p.p[20] == 0xbb && p.p[23] == 4);
}

void test_sctp_bench(void) { test_sctpb_builder(); }
