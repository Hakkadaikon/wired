#include "app/webrtc/sctp/sctp_impl.h"

/* INIT and INIT ACK bodies: RFC 9260 3.3.2, 3.3.3, RFC 3758 3.1, RFC 5061
 * 4.2.7 (Supported Extensions), RFC 8260 2.2.1, RFC 9653 4. */

#define SCTP_P_COOKIE 7
#define SCTP_P_HOST 11
#define SCTP_P_ZERO 0x8001
#define SCTP_P_EXT 0x8008
#define SCTP_P_FWD 0xC000
#define SCTP_EDMID_DTLS 1

static void sctp_p_skip(sctp_peerinit* p, wired_span v) {
  (void)p;
  (void)v;
}

static void sctp_p_cookie(sctp_peerinit* p, wired_span v) { p->cookie = v; }

static void sctp_p_host(sctp_peerinit* p, wired_span v) {
  (void)v;
  p->host = 1;
}

static void sctp_p_fwd(sctp_peerinit* p, wired_span v) {
  (void)v;
  p->fwd = 1;
}

static int sctp_is_edmid(wired_span v) {
  return v.n == 4 && be_get_be32(v.p) == SCTP_EDMID_DTLS;
}

static void sctp_p_zero(sctp_peerinit* p, wired_span v) {
  p->zero = sctp_is_edmid(v);
}

static int sctp_ext_has(wired_span v, u8 type) {
  return bytes_find(v, 0, type) < v.n;
}

/* pion declares FORWARD TSN only here, not with its own parameter. */
static void sctp_p_ext(sctp_peerinit* p, wired_span v) {
  p->rst = sctp_ext_has(v, SCTP_C_RECONFIG);
  p->fwd |= sctp_ext_has(v, SCTP_C_FWD_TSN);
  p->idata = sctp_ext_has(v, SCTP_C_IDATA);
  p->ifwd  = sctp_ext_has(v, SCTP_C_IFWD_TSN);
}

static const struct {
  u16 type;
  void (*fn)(sctp_peerinit* p, wired_span v);
} sctp_params[] = {
    {5, sctp_p_skip}, /* addresses: RFC 8261 6.1, one path */
    {6, sctp_p_skip},           {SCTP_P_COOKIE, sctp_p_cookie},
    {8, sctp_p_skip}, /* Unrecognized Parameter: ours lacks it then */
    {9, sctp_p_skip}, /* Cookie Preservative */
    {SCTP_P_HOST, sctp_p_host}, {12, sctp_p_skip}, /* Supported Address Types */
    {SCTP_P_ZERO, sctp_p_zero}, {SCTP_P_EXT, sctp_p_ext},
    {SCTP_P_FWD, sctp_p_fwd},
};

#define SCTP_NPARAMS (sizeof sctp_params / sizeof sctp_params[0])

static usz sctp_param_row(u16 type) {
  usz i = 0;
  while (i < SCTP_NPARAMS && sctp_params[i].type != type) {
    i++;
  }
  return i;
}

/* Keep what the type's high bits ask to report (3.2.1), while it fits:
 * the INIT ACK stays small (12.4). */
static void sctp_param_report(sctp_peerinit* p, wired_span tlv) {
  wired_mspan unk = wired_mspan_of(p->unk, sizeof p->unk);
  usz         at  = p->nunk;
  if ((tlv.p[0] & 0x40) && bytes_put(unk, &at, tlv)) {
    p->nunk = (u16)sctp_pad4(at);
  }
}

/* One parameter; 0 = stop (an unknown type with the high bit clear). */
static int sctp_param_one(sctp_peerinit* p, wired_span tlv) {
  usz i = sctp_param_row(be_get_be16(tlv.p));
  if (i < SCTP_NPARAMS) {
    sctp_params[i].fn(p, bytes_sub(tlv, 4, tlv.n));
    return 1;
  }
  sctp_param_report(p, tlv);
  return tlv.p[0] >> 7;
}

static void sctp_init_fixed(const u8* b, sctp_peerinit* p) {
  p->tag  = be_get_be32(b);
  p->rwnd = be_get_be32(b + 4);
  p->os   = be_get_be16(b + 8);
  p->mis  = be_get_be16(b + 10);
  p->tsn  = be_get_be32(b + 12);
}

static void sctp_init_params(wired_span body, sctp_peerinit* p) {
  wired_span tlv;
  usz        off = 16;
  int        go  = 1;
  while (go && sctp_next_tlv(body, &off, &tlv)) {
    go = sctp_param_one(p, tlv);
  }
}

int sctp_parse_init(wired_span body, sctp_peerinit* p) {
  bytes_memset(p, 0, sizeof *p);
  if (body.n < 16) {
    return 0;
  }
  sctp_init_fixed(body.p, p);
  sctp_init_params(body, p);
  return 1;
}

/* Supported Extensions, 8 bytes in all: RFC 8260 2.2.1 when we offer
 * it. */
static void sctp_write_exts(const sctp* s, u8* p) {
  static const u8 ext[4] = {
      SCTP_C_RECONFIG, SCTP_C_FWD_TSN, SCTP_C_IDATA, SCTP_C_IFWD_TSN};
  usz n = s->cfg.interleave ? 4 : 2;
  sctp_put_tlv(p, SCTP_P_EXT, 4 + n);
  bytes_memset(p + 4, 0, 4);
  bytes_memcpy(p + 4, ext, n);
}

usz sctp_write_init(const sctp* s, u8* p, u32 tag, u32 tsn, u16 os) {
  be_put_be32(p, tag);
  be_put_be32(p + 4, SCTP_RWND);
  be_put_be16(p + 8, os);
  be_put_be16(p + 10, SCTP_STREAM_MAX);
  be_put_be32(p + 12, tsn);
  sctp_put_tlv(p + 16, SCTP_P_FWD, 4);
  sctp_write_exts(s, p + 20);
  if (!s->cfg.zero_csum) {
    return 28;
  }
  sctp_put_tlv(p + 28, SCTP_P_ZERO, 8);
  be_put_be32(p + 32, SCTP_EDMID_DTLS);
  return SCTP_INIT_LEN;
}
