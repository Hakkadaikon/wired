#include "app/webrtc/sctp/sctp_impl.h"

/* RE-CONFIG in: RFC 6525 3.1, 4, 5.2. */

#define SCTP_RP_OUT 13
#define SCTP_RP_IN 14
#define SCTP_RP_TSN 15
#define SCTP_RP_RESP 16
#define SCTP_RP_ADD_OUT 17
#define SCTP_RP_ADD_IN 18

/* The parameters of one chunk, at most two, and the answers to them. */
typedef struct {
  wired_span p[2];
  usz        n;
  usz        nrsp;
  u8         rsp[24];
} sctp_rcfg;

static u16 sctp_rtype(wired_span p) { return be_get_be16(p.p); }

/* 3.1: the combinations of two, as type | type << 8, first <= second. */
static int sctp_pair_ok(u16 a, u16 b) {
  static const u32 pairs[] = {
      SCTP_RP_OUT | SCTP_RP_IN << 8,
      SCTP_RP_OUT | SCTP_RP_RESP << 8,
      SCTP_RP_RESP | SCTP_RP_RESP << 8,
      SCTP_RP_ADD_OUT | SCTP_RP_ADD_IN << 8,
  };
  u32 lo = (u32)u64_min(a, b), hi = (u32)u64_max(a, b);
  return u32_in(lo | hi << 8, pairs, sizeof pairs / sizeof pairs[0]);
}

static int sctp_rcfg_ok(const sctp_rcfg* r) {
  return r->n == 1 ||
         (r->n == 2 && sctp_pair_ok(sctp_rtype(r->p[0]), sctp_rtype(r->p[1])));
}

static int sctp_rtype_known(wired_span p) {
  return sctp_rtype(p) >= SCTP_RP_OUT && sctp_rtype(p) <= SCTP_RP_ADD_IN;
}

/* Parameters up to the first unknown one (4). Returns how many there
 * were, known or not. */
static void sctp_rcfg_keep(sctp_rcfg* r, wired_span p) {
  if (r->n < 2) {
    r->p[r->n] = p;
  }
  r->n++;
}

static usz sctp_rcfg_read(wired_span body, sctp_rcfg* r) {
  wired_span p;
  usz        off = 0, seen = 0;
  while (sctp_next_tlv(body, &off, &p)) {
    seen++;
    if (!sctp_rtype_known(p)) {
      return seen;
    }
    sctp_rcfg_keep(r, p);
  }
  return seen;
}

static void sctp_respond(sctp_rcfg* r, u32 seq, u32 result) {
  u8* p = r->rsp + 12 * r->nrsp++;
  sctp_put_tlv(p, SCTP_RP_RESP, 12);
  be_put_be32(p + 4, seq);
  be_put_be32(p + 8, result);
}

/* Requests by type: shortest length, longest (0xffff: a stream list). */
static const struct {
  u16 min, max;
  u32 (*fn)(sctp_call* c, wired_span p);
} sctp_reqs[] = {
    {16, 0xffff, sctp_req_out},
    {8, 0xffff, sctp_req_in},
    {8, 8, sctp_req_denied},
    {12, 20, 0}, /* the answer to ours: sctp_take_answer */
    {12, 12, sctp_req_denied},
    {12, 12, sctp_req_denied},
};

static int sctp_rlen_ok(wired_span p) {
  usz i = sctp_rtype(p) - SCTP_RP_OUT;
  return p.n >= sctp_reqs[i].min && p.n <= sctp_reqs[i].max && p.n % 2 == 0;
}

static int sctp_req_budget(sctp_call* c) {
  sctp* s = c->s;
  if (c->now - s->rst_from >= SCTP_RST_SPAN) {
    s->rst_from = c->now;
    s->rst_n    = 0;
  }
  return s->rst_n++ < SCTP_RST_BURST;
}

/* An earlier request still waits: for its TSN, or for our data to go. */
static int sctp_req_busy(const sctp* s) { return s->defer | s->ask; }

/* The next request, and its turn has come. */
static int sctp_req_next(sctp_call* c, u32 seq) {
  return seq == c->s->rst_peer && !sctp_req_busy(c->s) && sctp_req_budget(c);
}

/* The next request: run it, and answer unless our own does that. */
static void sctp_run_request(sctp_call* c, sctp_rcfg* r, wired_span p) {
  sctp* s   = c->s;
  u32   seq = s->rst_peer++;
  u32   res = sctp_reqs[sctp_rtype(p) - SCTP_RP_OUT].fn(c, p);
  if (res == SCTP_R_SILENT) {
    s->rst_res[seq % 2] = SCTP_R_DONE;
  } else {
    s->rst_res[seq % 2] = res;
    sctp_respond(r, seq, res);
  }
}

static void sctp_take_request(sctp_call* c, sctp_rcfg* r, wired_span p) {
  u32 seq    = be_get_be32(p.p + 4);
  c->s->sack = SCTP_SACK_NOW;
  if (sctp_req_next(c, seq)) {
    sctp_run_request(c, r, p);
  } else {
    sctp_respond(r, seq, sctp_req_other(c->s, seq));
  }
}

/* 5.2.7. */
static void sctp_take_answer(sctp_call* c, wired_span p) {
  u32 res = be_get_be32(p.p + 8);
  if (!sctp_rst_named(c->s, be_get_be32(p.p + 4))) {
    return;
  }
  if (res == SCTP_R_PROGRESS) {
    c->s->rst_waiting = 1;
    sctp_arm(c, SCTP_TRST, c->s->rto);
  } else {
    sctp_rst_done(c, res);
  }
}

static void sctp_rcfg_one(sctp_call* c, sctp_rcfg* r, wired_span p) {
  if (!sctp_rlen_ok(p)) {
    return;
  }
  if (sctp_rtype(p) == SCTP_RP_RESP) {
    sctp_take_answer(c, p);
  } else {
    sctp_take_request(c, r, p);
  }
}

static void sctp_rcfg_reply(sctp_call* c, const sctp_rcfg* r) {
  u8* p = sctp_add_ctl(c, SCTP_C_RECONFIG, 0, 12 * r->nrsp);
  if (p) {
    bytes_memcpy(p, r->rsp, 12 * r->nrsp);
  }
}

static void sctp_rcfg_all(sctp_call* c, sctp_rcfg* r) {
  for (usz i = 0; i < r->n; i++) {
    sctp_rcfg_one(c, r, r->p[i]);
  }
  if (r->nrsp) {
    sctp_rcfg_reply(c, r);
  }
}

/* Nothing at all, or a combination 3.1 does not allow; an unknown type
 * alone is only passed over. */
static int sctp_rcfg_wrong(const sctp_rcfg* r, usz seen) {
  return r->n || !seen;
}

int sctp_on_reconfig(sctp_call* c, const sctp_chunk* k) {
  sctp_rcfg r    = {0};
  usz       seen = sctp_rcfg_read(k->body, &r);
  if (sctp_rcfg_ok(&r)) {
    sctp_rcfg_all(c, &r);
  } else if (sctp_rcfg_wrong(&r, seen)) {
    sctp_add_error(c, SCTP_E_PROTOCOL, wired_span_of(0, 0));
  }
  return 1;
}
