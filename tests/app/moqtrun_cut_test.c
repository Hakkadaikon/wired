/* Relay cut-through (draft-18 5.1: "A publisher SHOULD begin sending
 * incomplete objects when available") and nonexistent Objects on a
 * Subgroup stream (draft-18/19 9.1). Each framing case fails when the
 * reset or the skip is dropped.
 * Shares the recording io stubs and the mtst/mf fixtures of
 * moqtrun_test.c, moqtrun_sub_test.c and moqtrun_fetch_test.c (same
 * unity TU). */

#define MCUT_SID 2002 /* A's keep-open stream (client uni: 2 mod 4) */

/* A's stream of Group g, Subgroup sg (mode 0b10): its header, then
 * Objects ids[0..k) with 4-byte payloads, deltas chained; ends[j] is
 * the offset right after Object j. Returns the header's length. */
static usz mcut_stream(
    u8* buf, u64 g, u64 sg, const u64* ids, usz k, usz* ends) {
  static const u8 pl[4] = {7, 7, 7, 7};
  usz             off   = 0;
  moqdata_subhdr  h     = {0};
  h.type                = 0x34; /* explicit Subgroup ID, default priority */
  h.track_alias         = MF_ALIAS;
  h.group_id            = g;
  h.subgroup_id         = sg;
  moqdata_subhdr_put(wired_mspan_of(buf, MOQTRUN_TEST_MAX_PAYLOAD), &off, &h);
  usz hdr = off;
  for (usz j = 0; j < k; j++) {
    u64 d = j ? ids[j] - ids[j - 1] - 1 : ids[j];
    moqdata_obj_put(
        wired_mspan_of(buf, MOQTRUN_TEST_MAX_PAYLOAD), &off, d,
        wired_span_of(pl, 4));
    ends[j] = off;
  }
  return hdr;
}

static void mcut_send(const u8* p, usz a, usz b, int fin) {
  mt_feed(&mtst_hub, SESS_A, MCUT_SID, wired_span_of(p + a, b - a), fin);
}

/* B subscribes to alice; A's stream (Objects 0, 1, 2 of Group 1) is
 * built into buf. reliable sets the track ring-backed. */
static void mcut_init(u8* buf, usz* ends, int reliable) {
  static const u64 ids[3] = {0, 1, 2};
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_subscribe(0);
  mtst_hub.reliable_alias_limit = reliable ? 100 : 0;
  mcut_stream(buf, 1, 0, ids, 3, ends);
  moqtrun_test_reset();
}

/* B's stream of the relay: the last one opened. */
static u64 mcut_sub_sid(void) { return moqtrun_test_last_kind(5)->stream_id; }

/* A lossy round refused after part of its Object went out
 * cannot be dropped and stay framed -- the stream is reset instead. */
static void test_moqtrun_cut_lossy_refusal_mid_object_resets(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0] + 3, 0); /* Object 1's header + 1 byte */
  u64 sid = mcut_sub_sid();
  CHECK(moqtrun_test_sends_are(buf + ends[0], 3)); /* cut through */
  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  mcut_send(buf, ends[0] + 3, ends[2], 0);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->stream_id == sid);
  for (usz i = 0; i < g_n_calls; i++) { /* nothing more on the torn one */
    CHECK(
        g_calls[i].kind != 3 || g_calls[i].stream_id != sid ||
        g_calls[i].refused);
  }
}

/* A refused cut-through send before any of the Object went out loses
 * nothing: no reset, and the completing round carries it whole. */
static void test_moqtrun_cut_refused_head_resent_whole(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0], 0);
  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  mcut_send(buf, ends[0], ends[0] + 3, 0); /* the push is refused */
  mcut_send(buf, ends[0] + 3, ends[1], 0);
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(moqtrun_test_sends_are(buf + ends[0], ends[1] - ends[0]));
}

/* Until the Object's header is whole, nothing of it goes out. */
static void test_moqtrun_cut_waits_for_header(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0], 0);
  moqtrun_test_reset();
  mcut_send(buf, ends[0], ends[0] + 1, 0); /* the ID Delta alone */
  CHECK(moqtrun_test_count_kind(3) == 0);
  mcut_send(buf, ends[0] + 1, ends[1], 0);
  CHECK(moqtrun_test_sends_are(buf + ends[0], ends[1] - ends[0]));
}

/* Ring-backed: a refused send is retried from the exact byte
 * after the part already sent -- nothing twice, nothing lost. */
static void test_moqtrun_cut_reliable_resumes_at_byte(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 1);
  mcut_send(buf, 0, ends[0], 0);
  moqtrun_test_reset();
  mcut_send(buf, ends[0], ends[0] + 3, 0); /* head cut through */
  g_stream_send_ok_n = 0;
  mcut_send(buf, ends[0] + 3, ends[2], 0); /* rest held in the ring */
  g_stream_send_ok_n = -1;
  wired_moqt_tick(&mtst_hub, 5);
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(moqtrun_test_sends_are(buf + ends[0], ends[2] - ends[0]));
}

/* A FIN inside an Object part of which already went out: the
 * subscriber's stream is reset, never FIN'd torn (draft-19 11.4). */
static void test_moqtrun_cut_torn_fin_resets(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0] + 3, 0);
  u64 sid = mcut_sub_sid();
  moqtrun_test_reset();
  mcut_send(buf, ends[0] + 3, ends[0] + 3, 1);
  CHECK(moqtrun_test_count_kind(6) == 0);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_test_last_kind(7)->stream_id == sid);
}

/* draft-18/19 9.1 on a stream: Group 1 closed with Objects 0, 1, 5
 * cached, A's stream then brings 2 (recorded nonexistent: not
 * forwarded) and 5 (kept): 5 goes out re-chained onto 1 (delta 3). */
static void test_moqtrun_stream_skips_gone_object(void) {
  static const u64 ids[4] = {0, 1, 2, 5}, five[1] = {5};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD], one[MOQTRUN_TEST_MAX_PAYLOAD];
  usz              ends[4], e1[1];
  mcut_init(buf, ends, 0);
  mcut_stream(buf, 1, 0, ids, 4, ends);
  mcut_send(buf, 0, ends[1], 0);
  u64 sid = mcut_sub_sid();
  usz h   = mcut_stream(one, 1, 1, five, 1, e1); /* Subgroup 1: Object 5 */
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 4, wired_span_of(one, e1[0]), 1);
  mf_obj(2, 0, 1); /* Group 1 is closed */
  moqtrun_test_reset();
  mcut_send(buf, ends[1], ends[3], 0);
  u8  want[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = 0;
  moqdata_obj_put(
      wired_mspan_of(want, sizeof want), &n, 3, wired_span_of(one + h + 2, 4));
  CHECK(moqtrun_test_count_kind(3) == 1);
  CHECK(moqtrun_test_last_kind(3)->stream_id == sid);
  CHECK(moqtrun_test_sends_are(want, n));
}

/* A's relay of stream MCUT_SID. */
static const wired_moqtrun_relay* mcut_relay(void) {
  const wired_moqtrun_track* t =
      &moqtrun_find_by_wt(&mtst_hub, SESS_A)->tracks[0];
  for (usz r = 0; r < WIRED_MOQTRUN_MAX_RELAYS; r++) {
    if (t->relays[r].in_use && t->relays[r].pub_stream_id == MCUT_SID) {
      return &t->relays[r];
    }
  }
  return 0;
}

/* The same torn round, but the transport's reset latch is full this
 * step (stream_reset refused): the subscriber's stream is marked expired
 * so the reset is not lost, and nothing more goes on it. */
static void test_moqtrun_cut_reset_refused_expires(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0] + 3, 0);
  moqtrun_test_reset();
  g_stream_send_reject_n = 1;
  g_stream_reset_ret     = 0;
  mcut_send(buf, ends[0] + 3, ends[2], 0);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(mcut_relay() && mcut_relay()->sub_expired != 0);
}

/* draft-18/19 9.1: a fresh keep-open stream whose first Object is
 * recorded nonexistent relays nothing at all (no stream is opened). */
static void test_moqtrun_stream_starts_at_gone_object(void) {
  static const u64 ids[2] = {0, 1}, five[1] = {5}, two[1] = {2};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD], one[MOQTRUN_TEST_MAX_PAYLOAD];
  usz              ends[3], e1[1];
  mcut_init(buf, ends, 0);
  mcut_stream(buf, 1, 0, ids, 2, ends);
  mcut_send(buf, 0, ends[1], 1);
  mcut_stream(one, 1, 1, five, 1, e1);
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 4, wired_span_of(one, e1[0]), 1);
  mf_obj(2, 0, 1); /* Group 1 is closed: Object 2 does not exist */
  mcut_stream(one, 1, 2, two, 1, e1);
  moqtrun_test_reset();
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 8, wired_span_of(one, e1[0]), 0);
  CHECK(moqtrun_test_count_kind(5) == 0 && moqtrun_test_count_kind(4) == 0);
}

/* draft-18/19 9.1 / 11.4.2: A's keep-open stream opened with its header
 * alone (the relay opened B's stream header-only); its first Object is
 * then one recorded nonexistent, so nothing sent can carry the next
 * Object's re-chained delta: B's stream is reset, nothing of the round
 * goes out. */
static void test_moqtrun_stream_header_then_gone_object(void) {
  static const u64 ids[2] = {0, 1}, five[1] = {5}, two[2] = {2, 5};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD], one[MOQTRUN_TEST_MAX_PAYLOAD];
  usz              ends[3], e1[1];
  mcut_init(buf, ends, 0);
  mcut_stream(one, 1, 1, ids, 2, ends);
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 4, wired_span_of(one, ends[1]), 1);
  mcut_stream(one, 1, 2, five, 1, e1);
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 8, wired_span_of(one, e1[0]), 1);
  mf_obj(2, 0, 1); /* Group 1 is closed: Objects 2..4 do not exist */
  usz h = mcut_stream(buf, 1, 0, two, 2, ends);
  mcut_send(buf, 0, h, 0);
  u64 sid = mcut_sub_sid();
  moqtrun_test_reset();
  mcut_send(buf, h, ends[1], 0);
  const moqtrun_test_call* r = moqtrun_test_last_kind(7);
  CHECK(moqtrun_test_count_kind(3) == 0);
  CHECK(moqtrun_test_count_kind(7) == 1 && r && r->stream_id == sid);
}

/* draft-18/19 9.1 / 11.4.2: after the hub cut nonexistent Object 2 from
 * A's stream (Group 1 closed, 0, 1 and 5 cached), its next round is one
 * re-chained Object 5 of 65532 bytes -- a fragment just under
 * WIRED_MOQTRUN_RELAY_FRAG_MAX plus one full WT delivery. The re-chained
 * Delta (3) takes the room it needs (moqtrun_rechain_put) and the
 * scratch holds a whole round past it (WIRED_MOQTRUN_OFILT_SLACK), so it
 * goes out whole on B's stream, not poisoned. (Its payload differs from
 * the cached Object 5, so the track is Malformed, 12.1, and ends.) */
static void test_moqtrun_stream_gone_round_full(void) {
  static const u64 ids[2] = {0, 1}, five[1] = {5};
  static u8 big[WIRED_MOQTRUN_RELAY_FRAG_MAX + WIRED_SRVLOOP_WT_BUF_CAP + 64];
  static u8 pl[sizeof big];
  const usz frag = WIRED_MOQTRUN_RELAY_FRAG_MAX - 4;
  u8        buf[MOQTRUN_TEST_MAX_PAYLOAD], one[MOQTRUN_TEST_MAX_PAYLOAD];
  usz       ends[3], e1[1], n = 0;
  mcut_init(buf, ends, 0);
  mcut_stream(buf, 1, 0, ids, 2, ends);
  mcut_send(buf, 0, ends[1], 0);
  u64 sid = mcut_sub_sid();
  mcut_stream(one, 1, 1, five, 1, e1);
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 4, wired_span_of(one, e1[0]), 1);
  mf_obj(2, 0, 1); /* Group 1 is closed: Objects 2..4 do not exist */
  moqdata_obj_put(wired_mspan_of(big, sizeof big), &n, 0, wired_span_of(pl, 4));
  usz at = n; /* Object 2 (delta 0 after 1), then Object 5 (delta 2) */
  moqdata_obj_put(
      wired_mspan_of(big, sizeof big), &n, 2,
      wired_span_of(pl, frag + WIRED_SRVLOOP_WT_BUF_CAP - 5));
  moqtrun_test_reset();
  mt_feed(&mtst_hub, SESS_A, MCUT_SID, wired_span_of(big, at + frag), 0);
  CHECK(moqtrun_test_count_kind(7) == 0);
  mt_feed(
      &mtst_hub, SESS_A, MCUT_SID,
      wired_span_of(big + at + frag, n - at - frag), 0);
  const moqtrun_test_call* r = moqtrun_test_last_kind(3);
  CHECK(n - at - frag <= WIRED_SRVLOOP_WT_BUF_CAP + 1);
  CHECK(r && r->stream_id == sid && !r->refused && r->wire_len == n - at);
  CHECK(moqtrun_find_by_wt(&mtst_hub, SESS_A)->tracks[0].malformed);
}

/* A mode-0b01 stream (Subgroup ID = its first Object's ID, draft-22
 * 11.4.2) whose first delivery tears inside that Object: no Subgroup ID
 * is known yet, so no header is saved for late joiners. */
static void test_moqtrun_stream_mode1_torn_first_object(void) {
  static const u8 pl[4] = {7, 7, 7, 7};
  u8              buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz             ends[3], off = 0;
  moqdata_subhdr  h = {0};
  mcut_init(buf, ends, 0);
  h.type        = 0x32;
  h.track_alias = MF_ALIAS;
  h.group_id    = 1;
  moqdata_subhdr_put(wired_mspan_of(buf, sizeof buf), &off, &h);
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, 0, wired_span_of(pl, 4));
  mcut_send(buf, 0, off - 2, 0);
  CHECK(mcut_relay() != 0);
  CHECK(mcut_relay() && mcut_relay()->hdr_len == 0);
}

/* The bytes accepted on subscriber stream sid are want[0..n), in order. */
static int mcut_sid_sends_are(u64 sid, const u8* want, usz n) {
  usz off = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    const moqtrun_test_call* c = &g_calls[i];
    if (c->kind != 3 || c->refused || c->stream_id != sid) {
      continue;
    }
    if (c->wire_len > n - off ||
        c->payload_hash !=
            moqtrun_test_fnv1a64(
                MOQTRUN_TEST_FNV1A64_SEED, want + off, c->wire_len)) {
      return 0;
    }
    off += c->wire_len;
  }
  return off == n;
}

/* Objects 1, 2, ... behind mcut_init's Object 0, one per payload length
 * in len[0..k), each byte seeded so no two streams or offsets look alike;
 * returns the wire length. A length of 0 is an empty Object. */
static usz mcut_objs(wired_mspan out, u8 seed, const usz* len, usz k) {
  static u8 pay[WIRED_MOQTRUN_RELAY_FRAG_MAX];
  usz       n = 0;
  for (usz i = 0; i < sizeof pay; i++) {
    pay[i] = (u8)(i * 7 + i / 251 + seed);
  }
  for (usz j = 0; j < k; j++) {
    CHECK(moqdata_obj_put(out, &n, 0, wired_span_of(pay + j, len[j])));
  }
  return n;
}

/* p[0..n) on A's stream sid, step bytes at a time. */
static void mcut_send_steps(u64 sid, const u8* p, usz n, usz step) {
  for (usz at = 0; at < n; at += step) {
    usz k = (usz)u64_min(step, n - at);
    mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(p + at, k), 0);
  }
}

/* A piece in the middle of an Object only joins the held bytes: the round
 * scratch, where held and new bytes meet once the Object completes, stays
 * untouched, so a long Object is not copied again with every piece. */
static void test_moqtrun_cut_middle_piece_not_rejoined(void) {
  static u8        big[2048];
  static const usz len[1] = {2000};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz              ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0], 0);
  usz n = mcut_objs(wired_mspan_of(big, sizeof big), 1, len, 1);
  moqtrun_test_reset();
  mcut_send(big, 0, 500, 0);
  bytes_memset(mtst_hub.relay_scratch, 0xEE, 16);
  mcut_send(big, 500, 1000, 0);
  mcut_send(big, 1000, 1500, 0);
  CHECK(
      mtst_hub.relay_scratch[0] == 0xEE && mtst_hub.relay_scratch[15] == 0xEE);
  CHECK(mcut_relay() && mcut_relay()->frag_len == 1500);
  mcut_send(big, 1500, n, 0);
  CHECK(moqtrun_test_sends_are(big, n));
  CHECK(mcut_relay() && mcut_relay()->frag_len == 0);
}

/* Every piece size from one byte to the whole run goes out byte for byte:
 * heads split at each offset, an empty Object, pieces ending on, before
 * and past an Object's end. */
static void mcut_every_piece_size(int reliable) {
  static const usz len[6] = {70, 0, 1, 63, 64, 20};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD], run[300];
  usz              ends[3];
  usz              n = mcut_objs(wired_mspan_of(run, sizeof run), 1, len, 6);
  for (usz step = 1; step <= n; step++) {
    mcut_init(buf, ends, reliable);
    mcut_send(buf, 0, ends[0], 0);
    moqtrun_test_reset();
    mcut_send_steps(MCUT_SID, run, n, step);
    CHECK(moqtrun_test_sends_are(run, n));
    CHECK(moqtrun_test_frag_free(&mtst_hub) == WIRED_MOQTRUN_FRAG_POOL);
  }
}

static void test_moqtrun_cut_every_piece_size(void) {
  mcut_every_piece_size(0);
  mcut_every_piece_size(1);
}

/* The longest Object that can wait in a buffer, and the pieces around its
 * end: one byte short of it, exactly it, and one byte into the next. */
static void test_moqtrun_cut_longest_object_pieces(void) {
  static u8 run[WIRED_MOQTRUN_RELAY_FRAG_MAX + 16];
  const usz len[2] = {WIRED_MOQTRUN_RELAY_FRAG_MAX - 4, 4};
  u8        buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz       ends[3];
  usz       n   = mcut_objs(wired_mspan_of(run, sizeof run), 1, len, 2);
  const usz end = n - 6; /* Object 2 is Delta, Length and 4 bytes */
  for (usz last = end - 1; last <= end + 1; last++) {
    mcut_init(buf, ends, 0);
    mcut_send(buf, 0, ends[0], 0);
    moqtrun_test_reset();
    mcut_send_steps(MCUT_SID, run, 14400, 1200);
    mcut_send(run, 14400, last, 0);
    mcut_send(run, last, n, 0);
    CHECK(moqtrun_test_sends_are(run, n));
    CHECK(mtst_hub.stat_frag_drop == 0);
  }
}

/* The held Object's age starts where its header completed (draft-23
 * 9.19.4) and later pieces leave it alone. */
static void test_moqtrun_cut_pieces_keep_age(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0], 0);
  wired_moqt_tick(&mtst_hub, 100);
  mcut_send(buf, ends[0], ends[0] + 1, 0); /* the ID Delta alone */
  wired_moqt_tick(&mtst_hub, 200);
  mcut_send(buf, ends[0] + 1, ends[0] + 3, 0); /* the header is whole */
  CHECK(mcut_relay() && mcut_relay()->frag_ms == 200);
  wired_moqt_tick(&mtst_hub, 300);
  mcut_send(buf, ends[0] + 3, ends[0] + 4, 0);
  CHECK(mcut_relay() && mcut_relay()->frag_ms == 200);
}

/* Two streams of the track torn at the same time keep their bytes apart,
 * and a reset of one mid-Object leaves the other whole and gives the
 * buffer back. */
static void mcut_two_streams(int reset) {
  static u8        a[4096], b[4096];
  static const usz len[2] = {2000, 1500};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD], hdr[MOQTRUN_TEST_MAX_PAYLOAD];
  usz              ends[3];
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0], 0);
  u64 sid_a = mcut_sub_sid();
  mcut_stream(hdr, 1, 1, (const u64[1]){10}, 1, ends); /* same Group */
  mt_feed(&mtst_hub, SESS_A, MCUT_SID + 4, wired_span_of(hdr, ends[0]), 0);
  u64 sid_b = mcut_sub_sid();
  usz n     = mcut_objs(wired_mspan_of(a, sizeof a), 1, len, 2);
  mcut_objs(wired_mspan_of(b, sizeof b), 99, len, 2);
  moqtrun_test_reset();
  for (usz at = 0; at < n; at += 700) {
    usz k = (usz)u64_min(700, n - at);
    mcut_send(a, at, at + k, 0);
    if (reset && at == 700) {
      wired_moqt_on_stream_reset(&mtst_hub, SESS_A, MCUT_SID + 4, 1, 0);
      CHECK(moqtrun_test_frag_free(&mtst_hub) == WIRED_MOQTRUN_FRAG_POOL - 1);
    }
    if (!reset) {
      mt_feed(&mtst_hub, SESS_A, MCUT_SID + 4, wired_span_of(b + at, k), 0);
    }
  }
  CHECK(sid_a != sid_b && mcut_sid_sends_are(sid_a, a, n));
  CHECK(reset || mcut_sid_sends_are(sid_b, b, n));
  CHECK(moqtrun_test_frag_free(&mtst_hub) == WIRED_MOQTRUN_FRAG_POOL);
}

static void test_moqtrun_cut_two_streams(void) {
  mcut_two_streams(0);
  mcut_two_streams(1);
}

/* C subscribes while an Object is half in: B's stream goes on unbroken,
 * and C is sent nothing of the Object it has no start of. */
static void test_moqtrun_cut_join_mid_object(void) {
  static u8        a[4096];
  static const usz len[2] = {2000, 4};
  u8               buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz              ends[3];
  moqctl_ftn       f = mf_track();
  mcut_init(buf, ends, 0);
  mcut_send(buf, 0, ends[0], 0);
  u64 sid = mcut_sub_sid();
  usz n   = mcut_objs(wired_mspan_of(a, sizeof a), 1, len, 2);
  mcut_send(a, 0, 700, 0);
  mtst_subscribe(SESS_C, mtst_join(SESS_C), &f);
  moqtrun_test_reset();
  mcut_send(a, 700, 1400, 0);
  for (usz i = 0; i < g_n_calls; i++) {
    CHECK(g_calls[i].s != SESS_C);
  }
  mcut_send(a, 1400, n, 0);
  CHECK(mcut_sid_sends_are(sid, a + 700, n - 700));
}

static void test_moqtrun_cut(void) {
  test_moqtrun_cut_middle_piece_not_rejoined();
  test_moqtrun_cut_every_piece_size();
  test_moqtrun_cut_longest_object_pieces();
  test_moqtrun_cut_pieces_keep_age();
  test_moqtrun_cut_two_streams();
  test_moqtrun_cut_join_mid_object();
  test_moqtrun_stream_gone_round_full();
  test_moqtrun_stream_header_then_gone_object();
  test_moqtrun_stream_mode1_torn_first_object();
  test_moqtrun_cut_reset_refused_expires();
  test_moqtrun_stream_starts_at_gone_object();
  test_moqtrun_cut_lossy_refusal_mid_object_resets();
  test_moqtrun_cut_refused_head_resent_whole();
  test_moqtrun_cut_waits_for_header();
  test_moqtrun_cut_reliable_resumes_at_byte();
  test_moqtrun_cut_torn_fin_resets();
  test_moqtrun_stream_skips_gone_object();
}
