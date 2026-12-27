#include "app/moqt/run/moqtrun_impl.h"

static usz  moqtrun_sink_slot(const wired_moqtrun_peer* p, u64 v);
static void moqtrun_sink_set(wired_moqtrun_peer* p, usz at, u64 v);
static int  moqtrun_sink_skip(const wired_moqtrun_peer* p, u64 sid, int fin);
static void moqtrun_sink_stop(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, u64 sid, u32 code);

static int moqtrun_peer_matches_wt(
    const wired_moqtrun_peer* p, const wired_wt_session* s);

/* ===================== peer table ===================== */

static int moqtrun_peer_matches_wt(
    const wired_moqtrun_peer* p, const wired_wt_session* s) {
  return p->in_use && p->wt == s;
}

wired_moqtrun_peer* moqtrun_find_by_wt(
    wired_moqt_hub* hub, wired_wt_session* s) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    if (moqtrun_peer_matches_wt(&hub->peers[i], s)) {
      return &hub->peers[i];
    }
  }
  return 0;
}

wired_moqtrun_peer* moqtrun_alloc(wired_moqt_hub* hub) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    if (!hub->peers[i].in_use) {
      return &hub->peers[i];
    }
  }
  return 0;
}

void moqtrun_peer_clear_relays(wired_moqtrun_peer* p) {
  for (usz t = 0; t < WIRED_MOQTRUN_MAX_TRACKS_PER_PEER; t++) {
    moqtrun_track_clear_relays(&p->tracks[t]);
  }
}

void moqtrun_reqs_clear(wired_moqt_hub* hub) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_REQS; i++) {
    hub->reqs[i].in_use = 0;
  }
}

void moqtrun_rdv_clear(wired_moqt_hub* hub) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_RDV; i++) {
    hub->rdv[i].in_use = 0;
  }
}

void moqtrun_up_clear(wired_moqt_hub* hub) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_UP; i++) {
    hub->ups[i].in_use = 0;
    hub->ups[i].wt     = 0; /* no ended SUBSCRIBE's stream kept (9.5) */
  }
}

/* ===================== sink set (turned-away streams) ===================== */

/* The first sink entry equal to v, WIRED_MOQTRUN_SINKS for none (v 0
 * finds a free one). */
static usz moqtrun_sink_slot(const wired_moqtrun_peer* p, u64 v) {
  usz i = 0;
  while (i < WIRED_MOQTRUN_SINKS && p->sink[i] != v) {
    i++;
  }
  return i;
}

int moqtrun_sink_has(const wired_moqtrun_peer* p, u64 sid) {
  return moqtrun_sink_slot(p, sid | MOQTRUN_SINK_LIVE) < WIRED_MOQTRUN_SINKS;
}

/* Writes v into p's sink entry at, unless at is past the set. */
static void moqtrun_sink_set(wired_moqtrun_peer* p, usz at, u64 v) {
  if (at < WIRED_MOQTRUN_SINKS) {
    p->sink[at] = v;
  }
}

/* sid ended (FIN or RESET_STREAM): its record, if any, is freed. */
void moqtrun_sink_drop(wired_moqtrun_peer* p, u64 sid) {
  moqtrun_sink_set(p, moqtrun_sink_slot(p, sid | MOQTRUN_SINK_LIVE), 0);
}

/* Nothing to record: sid ended with this delivery, or is recorded already
 * (a held stream that keeps overflowing, moqtrun_hold_push). */
static int moqtrun_sink_skip(const wired_moqtrun_peer* p, u64 sid, int fin) {
  return fin || moqtrun_sink_has(p, sid);
}

/* A peer uni stream the hub does not take whose bytes keep coming is
 * recorded, so its later bytes are discarded (moqtrun_sink_more) instead
 * of being read as a fresh head -- mid-Object bytes classify as an
 * unknown Stream Type and would close an honest peer (draft-22 6.4.1) --
 * and, unless code is MOQTRUN_SINK_NO_STOP, asked to stop with code (RFC
 * 9000 3.5), so the record lives until the peer's RESET_STREAM. A full set
 * (unreachable, WIRED_MOQTRUN_SINKS) records nothing but still stops. A
 * client request stream (bidi) is not recorded here but reset
 * EXCESSIVE_LOAD (draft-19 3.3.4); moqtrun_sink_req is for one the hub
 * gives up later. */
void moqtrun_sink_add(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, u64 sid, int fin, u32 code) {
  if ((sid & 3) == 0) {
    hub->io.stream_reset(p->wt, sid, MOQTRUN_RESET_EXCESSIVE_LOAD);
    return;
  }
  if (moqtrun_sink_skip(p, sid, fin)) {
    return;
  }
  moqtrun_sink_set(p, moqtrun_sink_slot(p, 0), sid | MOQTRUN_SINK_LIVE);
  moqtrun_sink_stop(hub, p, sid, code);
}

/* Records q's stream, which the hub gives up: what p sent on it before it
 * learns of that is discarded. Not one p already ended, nor one the hub
 * opened, whose bytes are dropped anyway (moqtrun_rx_hub_bidi). */
void moqtrun_sink_req(wired_moqtrun_peer* p, const wired_moqtrun_req* q) {
  if (!moqtrun_sink_skip(p, q->stream_id, q->fin_in || q->pub_origin_rid)) {
    moqtrun_sink_set(
        p, moqtrun_sink_slot(p, 0), q->stream_id | MOQTRUN_SINK_LIVE);
  }
}

static void moqtrun_sink_stop(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, u64 sid, u32 code) {
  if (code != MOQTRUN_SINK_NO_STOP) {
    moqtrun_stream_stop(hub, p, sid, code);
  }
}

/* A later delivery of a recorded stream is discarded; its FIN frees the
 * record. 1 when sid is recorded. */
int moqtrun_sink_more(wired_moqtrun_peer* p, u64 sid, int fin) {
  if (!moqtrun_sink_has(p, sid)) {
    return 0;
  }
  if (fin) {
    moqtrun_sink_drop(p, sid);
  }
  return 1;
}
