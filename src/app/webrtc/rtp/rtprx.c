#include "app/webrtc/rtp/rtprx.h"

#include "common/bytes/util/num.h"

/* RFC 3550 Appendix A.1. */
#define RTPRX_MOD 0x10000u
#define RTPRX_DROPOUT 3000
#define RTPRX_MISORDER 100

void rtprx_init(rtprx* rx, u32 ssrc, u32 clock) {
  *rx       = (rtprx){0};
  rx->ssrc  = ssrc;
  rx->clock = clock;
}

/* A.1 init_seq: the count starts at seq. SR times stay. */
static void rtprx_restart(rtprx* rx, u16 seq) {
  rx->live           = 1;
  rx->base           = seq;
  rx->max            = seq;
  rx->bad            = RTPRX_MOD + 1;
  rx->received       = 0;
  rx->expected_prior = 0;
  rx->received_prior = 0;
  rx->jitter16       = 0;
}

/* A large jump: 1 when seq follows the last one refused, which means the
 * sender restarted. */
static int rtprx_jump(rtprx* rx, u16 seq) {
  if (seq != rx->bad) {
    rx->bad = (u16)(seq + 1);
    return 0;
  }
  rtprx_restart(rx, seq);
  return 1;
}

/* A.1 update_seq. max carries the cycles in its upper half, so adding the
 * forward distance counts a wrap by itself. */
static int rtprx_seq(rtprx* rx, u16 seq) {
  u16 ahead = (u16)(seq - rx->max);
  if (ahead < RTPRX_DROPOUT) {
    rx->max += ahead;
    return 1;
  }
  return ahead > RTPRX_MOD - RTPRX_MISORDER || rtprx_jump(rx, seq);
}

/* A.8: J += (|D| - J) / 16, held times 16. The first packet has no D. */
static void rtprx_jitter(rtprx* rx, u64 now_ms, u32 ts) {
  u32 transit = (u32)(now_ms * rx->clock / 1000) - ts;
  i32 d       = (i32)(transit - rx->transit);
  rx->transit = transit;
  if (rx->received > 1) {
    rx->jitter16 += (u32)(d < 0 ? -(i64)d : d) - ((rx->jitter16 + 8) >> 4);
  }
}

int rtprx_on_rtp(rtprx* rx, u64 now_ms, u16 seq, u32 ts) {
  if (!rx->live) {
    rtprx_restart(rx, seq);
  }
  if (!rtprx_seq(rx, seq)) {
    return 0;
  }
  rx->received++;
  rtprx_jitter(rx, now_ms, ts);
  return 1;
}

void rtprx_on_sr(rtprx* rx, u64 now_ms, const rtcp_sr* sr) {
  rx->lsr   = (u32)(sr->ntp >> 16);
  rx->sr_ms = now_ms;
}

/* A.3: the share lost since the last report, of 256; 0 when more arrived
 * than were expected. */
static u8 rtprx_fraction(const rtprx* rx, u32 expected) {
  u32 exp  = expected - rx->expected_prior;
  i32 lost = (i32)(exp - (rx->received - rx->received_prior));
  if (exp == 0 || lost <= 0) {
    return 0;
  }
  return (u8)u64_min(((u64)(u32)lost << 8) / exp, 255);
}

/* 1/65536 s since the last SR, 0 when there was none. */
static u32 rtprx_dlsr(const rtprx* rx, u64 now_ms) {
  return rx->lsr ? (u32)((now_ms - rx->sr_ms) * 65536 / 1000) : 0;
}

int rtprx_report(rtprx* rx, u64 now_ms, rtcp_rb* rb) {
  u32 expected = rx->max - rx->base + 1;
  if (rx->received == rx->received_prior) {
    return 0;
  }
  rb->ssrc           = rx->ssrc;
  rb->fraction       = rtprx_fraction(rx, expected);
  rb->lost           = (i32)(expected - rx->received);
  rb->max_seq        = rx->max;
  rb->jitter         = rx->jitter16 >> 4;
  rb->lsr            = rx->lsr;
  rb->dlsr           = rtprx_dlsr(rx, now_ms);
  rx->expected_prior = expected;
  rx->received_prior = rx->received;
  return 1;
}
