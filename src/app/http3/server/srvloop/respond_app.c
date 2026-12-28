#include "app/http3/server/srvloop/respond_impl.h"

/* RFC 9000 13.2.1/13.2.2/19.3: whether an ACK is owed on the App pn space
 * right now (ackpolicy, already latched by srvloop.c's receive path). */
int wired_srvloop_ack_due(const wired_srvloop* l) {
  int due = 0;
  for (int i = 0; i < srvloop_path_n(l); i++) {
    due |= ackpolicy_should_ack(
        &l->path[i].app_ack_policy, l->now_ms, WIRED_SRVLOOP_MAX_ACK_DELAY_MS);
  }
  return due;
}

/* One bit per slot that owes an ACK. */
static u32 app_ack_owing(const wired_srvloop* l) {
  u32 slots = 0;
  for (int i = 0; i < srvloop_path_n(l); i++) {
    slots |= (u32)(l->path[i].app_ack_policy.pending != 0) << i;
  }
  return slots;
}

/* Append slot's ACK to out and note it in ack_slots, unless it does not fit. */
static void app_ack_put(wired_srvloop* l, int slot, wired_obuf* out) {
  usz n = srvloop_ack_encode_ranges(
      l, slot, out->p + out->len, out->cap - out->len);
  out->len += n;
  if (n) {
    l->ackst.ack_slots |= (u8)(1u << slot);
    l->ackst.ack_next = (u8)(slot + 1);
  }
}

/* The ACKs of slots from ack_first on, as many as fit; returns their length. */
static usz app_ack_put_all(wired_srvloop* l, u32 slots, u8* buf, usz cap) {
  wired_obuf out     = obuf_of(buf, cap);
  int        n       = srvloop_path_n(l);
  l->ackst.ack_slots = 0;
  for (int k = 0; k < n; k++) {
    int i = (l->ackst.ack_first + k) % n;
    if (slots >> i & 1) {
      app_ack_put(l, i, &out);
    }
  }
  return out.len;
}

/* RFC 9000 13.2.1: append a multi-range ACK of the App pn space's received
 * packets to a 1-RTT payload that already carries other data (confirmation
 * or a 200 response) -- piggybacking costs nothing extra on the wire, so
 * these paths always attach a pending ACK rather than waiting out the delay
 * window on a packet that's going out anyway. Nothing to append (the App
 * space's window is empty) is the only reason this returns 0. Clears the
 * pending state once encoded (ackpolicy_on_ack_sent) so the next
 * step's due-check starts fresh. */
usz srvloop_app_ack_append(wired_srvloop* l, u8* buf, usz cap) {
  usz n = app_ack_put_all(l, app_ack_owing(l) | 1u << l->rxp, buf, cap);
  wired_srvloop_ack_mark_sent(l);
  return n;
}

/* RFC 9000 13.2.1/13.2.2: append an ACK ONLY when one is actually due
 * (ackpolicy_should_ack) -- for srvloop_emit_ack_only's bare-ACK packet, where
 * sending one costs a whole extra packet on the wire, so the delay window
 * genuinely matters (unlike srvloop_app_ack_append's piggyback callers above).
 * Suppressed while ack_defer is set: the driving loop (srvrun.c) piggybacks
 * or flushes the pending ACK itself this step. */
usz srvloop_app_ack_append_if_due(wired_srvloop* l, u8* buf, usz cap) {
  if (l->ackst.ack_defer) {
    return 0;
  }
  if (!wired_srvloop_ack_due(l)) {
    return 0;
  }
  return srvloop_app_ack_append(l, buf, cap);
}

usz wired_srvloop_ack_peek(wired_srvloop* l, u8* buf, usz cap) {
  u32 others = l->ackst.ack_own & ~(1u << l->txp);
  return app_ack_put_all(l, app_ack_owing(l) & ~others, buf, cap);
}

void wired_srvloop_ack_mark_sent(wired_srvloop* l) {
  for (int i = 0; i < srvloop_path_n(l); i++) {
    if (l->ackst.ack_slots >> i & 1) {
      ackpolicy_on_ack_sent(&l->path[i].app_ack_policy);
    }
  }
  l->ackst.ack_first = l->ackst.ack_next;
}

usz srvloop_ack_ping(const wired_srvloop* l, u8* buf) {
  buf[0] = 0x01; /* PING (RFC 9000 19.2); unused when 0 is returned */
  return l->path[l->txp].nonelicit_n >= WIRED_SRVLOOP_ELICIT_EVERY;
}
