#include "app/moqt/ver/moqver.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"

/* @file
 * The one table backing moqver_find/moqver_caps/wired_moqt_wt_protocols: row
 * order is the order of the server's subprotocol list. It is not a
 * preference: srvrun_wt_select picks the first member of the CLIENT's
 * wt-available-protocols offer that the list contains
 * (draft-ietf-webtrans-http3 3.4), so the client's order decides. */

/* Widest member first: no interior padding. */
typedef struct {
  u64         caps;
  const char* tok;
  int         ver;
} moqver_row;

/* Every draft-22 behaviour; draft-23 rows add one bit per delta. */
#define MOQVER_CAPS_D22                                          \
  (MOQVER_CAP_LOCFILTER_TYPED | MOQVER_CAP_FETCH_BODY_V22 |      \
   MOQVER_CAP_FILL_FETCH | MOQVER_CAP_PUBLISH_STATE_NOTIFY |     \
   MOQVER_CAP_FETCH_END_INCLUSIVE | MOQVER_CAP_RANGE_FILTERS |   \
   MOQVER_CAP_MAX_REQUEST_UPDATES | MOQVER_CAP_NS_PREFIX_MATCH | \
   MOQVER_CAP_EOR_TIMED_OUT | MOQVER_CAP_UPDATE_STRAY_CLOSE |    \
   MOQVER_CAP_SSTS | MOQVER_CAP_PUB_INIT_PARAMS)

static const moqver_row moqver_table[MOQVER_COUNT] = {
    {.ver = MOQVER_D23,
     .tok = "moqt-23",
     .caps =
         MOQVER_CAPS_D22 | MOQVER_CAP_CTL_LEN_VI | MOQVER_CAP_OPT_MAX_CTL_SIZE |
         MOQVER_CAP_CLOSE_CODES23 | MOQVER_CAP_UNAVAILABLE |
         MOQVER_CAP_ERR_DETAILS | MOQVER_CAP_FETCH_STREAM23 |
         MOQVER_CAP_FETCH_REQUEST_OK | MOQVER_CAP_LATE_FORWARD |
         MOQVER_CAP_PAUSED | MOQVER_CAP_FILL_COUNT | MOQVER_CAP_NS_PARAMS |
         MOQVER_CAP_PUBNS_DUP | MOQVER_CAP_UP_LOSS | MOQVER_CAP_UPD_ERR_ENDS |
         MOQVER_CAP_RELAY_LARGEST | MOQVER_CAP_TRACK_NAME_NONEMPTY |
         MOQVER_CAP_REQ_GOAWAY23 | MOQVER_CAP_PROP_RULES},
    {.ver  = MOQVER_D22,
     .tok  = "moqt-22",
     .caps = MOQVER_CAPS_D22 | MOQVER_CAP_PREFIX_OVERLAP},
    {.ver  = MOQVER_D19,
     .tok  = "moqt-19",
     .caps = MOQVER_CAP_RANGE_FILTERS | MOQVER_CAP_MAX_REQUEST_UPDATES |
             MOQVER_CAP_SUBSCRIPTION_ENDED | MOQVER_CAP_UPDATE_STRAY_CLOSE |
             MOQVER_CAP_PREFIX_OVERLAP},
    {.ver  = MOQVER_D18,
     .tok  = "moqt-18",
     .caps = MOQVER_CAP_GOAWAY_REQID | MOQVER_CAP_DUP_SUBSCRIPTION |
             MOQVER_CAP_FIN_CANCEL_NS | MOQVER_CAP_PUBLISH_OK_ALIAS |
             MOQVER_CAP_SUBSCRIPTION_ENDED | MOQVER_CAP_DG_TIMEOUT_PROP_CLOSE |
             MOQVER_CAP_PREFIX_OVERLAP},
};

static int moqver_tok_eq(wired_span token, const char* tok) {
  usz n = wired_cstr_len(tok);
  if (token.n != n) {
    return 0;
  }
  return ct_diffn(token.p, (const u8*)tok, n) == 0;
}

static int moqver_find_row(wired_span token) {
  for (int i = 0; i < MOQVER_COUNT; i++) {
    if (moqver_tok_eq(token, moqver_table[i].tok)) {
      return moqver_table[i].ver;
    }
  }
  return -1;
}

int moqver_find(wired_span token) {
  if (token.n == 0) {
    return MOQVER_D19;
  }
  return moqver_find_row(token);
}

static int moqver_valid(int ver) { return ver >= 0 && ver < MOQVER_COUNT; }

u64 moqver_caps(int ver) {
  return moqver_valid(ver) ? moqver_table[ver].caps : 0;
}

/* Bytes row i adds to the list: its token, the suffix (sn bytes) and a
 * separating space when it is not the first one (off != 0). */
static usz moqver_offer_add(int i, usz sn, usz off) {
  return wired_cstr_len(moqver_table[i].tok) + sn + (off != 0);
}

static usz moqver_offer_len(usz sn) {
  usz off = 0;
  for (int i = 0; i < MOQVER_COUNT; i++) {
    off += moqver_offer_add(i, sn, off);
  }
  return off;
}

static usz moqver_offer_one(char* out, usz off, int i, wired_span sfx) {
  usz tn   = wired_cstr_len(moqver_table[i].tok);
  out[off] = ' ';
  off += (off != 0);
  bytes_memcpy(out + off, moqver_table[i].tok, tn);
  bytes_memcpy(out + off + tn, sfx.p, sfx.n);
  return off + tn + sfx.n;
}

static void moqver_offer_write(char* out, wired_span sfx) {
  usz off = 0;
  for (int i = 0; i < MOQVER_COUNT; i++) {
    off = moqver_offer_one(out, off, i, sfx);
  }
  out[off] = 0;
}

/* Every row's token plus sfx, space-separated and NUL-terminated. */
static usz moqver_offer(char* out, usz cap, wired_span sfx) {
  usz len = moqver_offer_len(sfx.n);
  if (len + 1 > cap) {
    return 0;
  }
  moqver_offer_write(out, sfx);
  return len;
}

usz wired_moqt_wt_protocols(char* out, usz cap) {
  return moqver_offer(out, cap, wired_span_of(0, 0));
}

/* draft-ietf-quic-qmux-02 8.1: the QMux ALPN is the QUIC ALPN plus "qx". */
usz wired_moqt_qx_alpns(char* out, usz cap) {
  return moqver_offer(out, cap, wired_span_of((const u8*)"qx", 2));
}
