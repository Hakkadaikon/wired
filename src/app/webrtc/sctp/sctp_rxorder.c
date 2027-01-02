#include "app/webrtc/sctp/sctp_impl.h"

/* The order of what is held, in which a message is a run of neighbours from
 * B to E: by TSN, or with I-DATA (RFC 8260 2.2.3) by stream, order, MID and
 * FSN. TSNs lie within a window; MIDs need not, so they and FSNs compare as
 * plain numbers. Only that puts all chunks of a message next to each other
 * whatever MIDs are held; who needs the order of messages asks
 * sctp_mid_cmp. */

/* Stream and order: messages that count on their own (RFC 8260 2.1). */
static u32 sctp_rx_lane(const sctp_rxent* e) {
  return (u32)e->sid << 1 | (e->fl & SCTP_F_UNORD) / SCTP_F_UNORD;
}

static int sctp_num_before(const sctp_rxent* a, const sctp_rxent* b) {
  return a->mid == b->mid ? a->fsn < b->fsn : a->mid < b->mid;
}

static int sctp_idata_before(const sctp_rxent* a, const sctp_rxent* b) {
  return sctp_rx_lane(a) == sctp_rx_lane(b) ? sctp_num_before(a, b)
                                            : sctp_rx_lane(a) < sctp_rx_lane(b);
}

static int sctp_rx_before(
    const sctp* s, const sctp_rxent* a, const sctp_rxent* b) {
  return s->idata ? sctp_idata_before(a, b) : sctp_tsn_lt(a->tsn, b->tsn);
}

usz sctp_rxq_at(const sctp* s, const sctp_rxent* k) {
  usz i = s->rx_n;
  while (i > 0 && !sctp_rx_before(s, &s->rxq[i - 1], k)) {
    i--;
  }
  return i;
}

int sctp_rxq_is(const sctp* s, usz i, const sctp_rxent* k) {
  return i < s->rx_n && !sctp_rx_before(s, k, &s->rxq[i]);
}

static int sctp_follows(
    const sctp* s, const sctp_rxent* a, const sctp_rxent* b) {
  return s->idata ? a->mid == b->mid && b->fsn == a->fsn + 1
                  : b->tsn == a->tsn + 1;
}

/* Whether entry b continues the message of entry a. */
static int sctp_same_run(
    const sctp* s, const sctp_rxent* a, const sctp_rxent* b) {
  return sctp_follows(s, a, b) && sctp_rx_lane(a) == sctp_rx_lane(b) &&
         !((a->fl & SCTP_F_END) | (b->fl & SCTP_F_BEGIN));
}

static int sctp_rxq_joins(const sctp* s, usz i) {
  return i + 1 < s->rx_n && sctp_same_run(s, &s->rxq[i], &s->rxq[i + 1]);
}

static usz sctp_run_first(const sctp* s, usz i) {
  while (i > 0 && sctp_rxq_joins(s, i - 1)) {
    i--;
  }
  return i;
}

static usz sctp_run_last(const sctp* s, usz i) {
  while (sctp_rxq_joins(s, i)) {
    i++;
  }
  return i;
}

int sctp_rxq_run(const sctp* s, usz i, usz* a, usz* b) {
  usz last = sctp_run_last(s, i);
  *a       = sctp_run_first(s, i);
  *b       = last + 1;
  return (s->rxq[*a].fl & SCTP_F_BEGIN) && (s->rxq[last].fl & SCTP_F_END);
}
