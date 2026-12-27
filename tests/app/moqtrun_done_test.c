/* The hub relays a publisher's PUBLISH_DONE (draft-ietf-moq-transport-18/19
 * 10.11, draft-22 9.9) to each subscriber of the track: the publisher's
 * Status Code in the subscriber's own draft, and the Stream Count of the
 * streams the HUB opened toward that subscriber -- sent only once every
 * stream the publisher counted has reached the hub and been relayed to
 * its end (a sender MUST NOT send PUBLISH_DONE before closing all its
 * streams). Shares the recording io stubs (moqtrun_test.c), subscription
 * fixtures (moqtrun_sub_test.c) and PUBLISH_DONE readers
 * (moqtrun_drain_test.c) of the same unity TU. */

/* A's PUBLISH request stream (client bidi). */
#define MTDN_PUB MTRQ_ID(1)

/* A (draft pv) PUBLISHes alice on MTDN_PUB; B (draft sv) SUBSCRIBEs on
 * MTRQ_S1. */
static moqctl_ftn mtdn_setup_v(int pv, int sv) {
  moqctl_ftn f = mtst_ftn("chat", "room1", "alice");
  mtst_init();
  mtst_join(SESS_A);
  mtst_join(SESS_B);
  moqtrun_find_by_wt(&mtst_hub, SESS_A)->ver = pv;
  moqtrun_find_by_wt(&mtst_hub, SESS_B)->ver = sv;
  mtst_publish(SESS_A, MTDN_PUB, &f, 1);
  mtst_subscribe_p(SESS_B, MTRQ_S1, &f, 2, 0);
  CHECK(mtrq_type_on(12, MTRQ_S1) == MOQCTL_T_SUBSCRIBE_OK);
  return f;
}

static moqctl_ftn mtdn_setup(void) {
  return mtdn_setup_v(g_moqtrun_test_ver, g_moqtrun_test_ver);
}

static int mtdn_enc_done(wired_mspan buf, usz* off, const void* m) {
  return moqctl_publish_done_encode(buf, off, m);
}

/* A's PUBLISH_DONE(status, count) on its PUBLISH stream. */
static void mtdn_done(u64 status, u64 count) {
  moqctl_publish_done d = {0};
  d.status_code         = status;
  d.stream_count        = count;
  mtst_send(SESS_A, MTDN_PUB, MOQCTL_T_PUBLISH_DONE, mtdn_enc_done, &d);
}

/* Group g as one whole SUBGROUP stream sid of A, FINed in one delivery. */
static void mtdn_group(u64 sid, u64 g) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz n = mtst_stream(g, 1, 1, buf);
  mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(buf, n), 1);
}

/* Tracks A still publishes. */
static usz mtdn_published(void) {
  wired_moqtrun_peer* a = moqtrun_find_by_wt(&mtst_hub, SESS_A);
  usz                 n = 0;
  for (usz t = 0; t < WIRED_MOQTRUN_MAX_TRACKS_PER_PEER; t++) {
    n += a->tracks[t].in_use != 0;
  }
  return n;
}

/* One stream relayed, then PUBLISH_DONE: B gets TRACK_ENDED with count 1,
 * its request stream FINed, no relay stream reset; the track is gone and
 * the hub FINs its side of A's PUBLISH stream. */
static void test_moqtrun_pubdone_one_sub(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_group(2002, 1);
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 1);
  CHECK(mtrq_fin_on(MTRQ_S1) == 1);
  CHECK(moqtrun_test_count_kind(7) == 0);
  CHECK(mtdn_published() == 0);
  CHECK(mtrq_fin_on(MTDN_PUB) == 1);
}

/* One stream relayed to B, then the track ends while B's reply queue is
 * full (its transport takes nothing). */
static void mtdn_full_queue(void) {
  wired_moqtrun_req* q;
  mtdn_setup();
  mtdn_group(2002, 1);
  q = moqtrun_req_find(&mtst_hub, SESS_B, MTRQ_S1);
  bytes_memset(q->send_bufs[q->armed_idx ^ 1], 0, sizeof q->send_bufs[0]);
  q->send_lens[q->armed_idx ^ 1] = sizeof q->send_bufs[0];
  g_stream_send_reject_sess      = SESS_B;
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 1);
}

/* B's transport takes the queue: TRACK_ENDED with count 1, then the FIN. */
static void mtdn_full_queue_drains(void) {
  u64 count                 = 0;
  g_stream_send_reject_sess = 0;
  wired_moqt_tick(&mtst_hub, 2);
  wired_moqt_tick(&mtst_hub, 3);
  wired_moqt_tick(&mtst_hub, 4);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 1 && mtrq_fin_on(MTRQ_S1) == 1);
}

/* The PUBLISH_DONE waits for room in the queue, and the FIN for it
 * (draft-23 9.9 "the final message before closing the subscription's bidi
 * stream"). */
static void test_moqtrun_pubdone_full_queue(void) {
  mtdn_full_queue();
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mtdn_published() == 0 && mtrq_fin_on(MTRQ_S1) == 0);
  mtdn_full_queue_drains();
}

/* A PUBLISH_DONE without room is kept for WIRED_MOQTREL_STALL_MS; then its
 * stream is reset and stopped, and the slot is free. */
static void test_moqtrun_pubdone_wait_ends(void) {
  mtdn_full_queue();
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS - 1);
  CHECK(moqtrun_req_find(&mtst_hub, SESS_B, MTRQ_S1) != 0);
  CHECK(mtrq_reset_code(MTRQ_S1) == -1);
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS);
  CHECK(moqtrun_req_find(&mtst_hub, SESS_B, MTRQ_S1) == 0);
  CHECK(mtrq_reset_code(MTRQ_S1) == MOQTRUN_RESET_CANCELLED);
  CHECK(moqtrun_test_count_kind(13) == 1 && moqtrun_test_count_kind(11) == 0);
}

/* B's link stalls past the limit, then all B sent meanwhile arrives on the
 * stream the hub gave up: a REQUEST_UPDATE in two parts, then B's FIN or
 * its RESET_STREAM. Nothing is answered, B's session stays open and its
 * next request is served. */
static void mtdn_given_up_late_bytes(int reset) {
  static const u8     late[] = {0x02, 0x00}; /* no whole message */
  wired_moqtrun_peer* p;
  moqctl_params       none = {0};
  moqctl_ftn          f    = mtst_ftn("chat", "room1", "alice");
  usz                 calls;
  mtdn_full_queue();
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS);
  g_stream_send_reject_sess = 0;
  p                         = moqtrun_find_by_wt(&mtst_hub, SESS_B);
  calls                     = g_n_calls;
  mt_feed(&mtst_hub, SESS_B, MTRQ_S1, wired_span_of(late, sizeof late), 0);
  mtup_update(SESS_B, MTRQ_S1, &none);
  CHECK(moqtrun_req_find(&mtst_hub, SESS_B, MTRQ_S1) == 0);
  if (reset) {
    wired_moqt_on_stream_reset(&mtst_hub, SESS_B, MTRQ_S1, 1, 0);
  } else {
    mt_feed(&mtst_hub, SESS_B, MTRQ_S1, wired_span_of(0, 0), 1);
  }
  CHECK(g_n_calls == calls && !p->closing);
  CHECK(!moqtrun_sink_has(p, MTRQ_S1));
  mtst_subscribe(SESS_B, MTRQ_S2, &f);
  CHECK(!p->closing && moqtrun_req_find(&mtst_hub, SESS_B, MTRQ_S2) != 0);
}

static void test_moqtrun_pubdone_given_up_late_bytes(void) {
  mtdn_given_up_late_bytes(0);
  mtdn_given_up_late_bytes(1);
}

/* Room that comes late, but within the limit, still brings the
 * PUBLISH_DONE and its FIN, and no reset after them. */
static void test_moqtrun_pubdone_wait_late_room(void) {
  u64 count = 0;
  mtdn_full_queue();
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS - 3);
  g_stream_send_reject_sess = 0;
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS - 2);
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS - 1);
  wired_moqt_tick(&mtst_hub, 2 * WIRED_MOQTREL_STALL_MS);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 1 && mtrq_fin_on(MTRQ_S1) == 1);
  CHECK(mtrq_reset_code(MTRQ_S1) == -1);
}

/* A failing REQUEST_UPDATE (the same Range Filter twice) reaches a
 * subscription whose PUBLISH_DONE waits: B is told the end that came
 * first, not UPDATE_FAILED with no streams. */
static void test_moqtrun_pubdone_pending_kept(void) {
  moqctl_params      twice = {0};
  moqctl_rangefilter f     = mtst_rngf1(0, 0, 4, 1);
  mtst_rngf_param(&twice, MOQCTL_PARAM_OBJECTID_FILTER, &f);
  mtst_rngf_param(&twice, MOQCTL_PARAM_OBJECTID_FILTER, &f);
  mtdn_full_queue();
  /* no room for the error reply either would close the session */
  g_stream_send_reject_sess = 0;
  mtup_update(SESS_B, MTRQ_S1, &twice);
  CHECK(moqtrun_test_count_kind(11) == 0);
  mtdn_full_queue_drains();
}

/* Two subscribers each get their own PUBLISH_DONE and count. */
static void test_moqtrun_pubdone_two_subs(void) {
  moqctl_ftn f  = mtdn_setup();
  u64        cb = 0, cc = 0;
  mtst_join(SESS_C);
  mtst_subscribe_p(SESS_C, MTRQ_S2, &f, 2, 0);
  mtdn_group(2002, 1);
  mtdn_group(2006, 2);
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 2);
  CHECK(mtdr_done_on(MTRQ_S1, &cb) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(mtdr_done_on(MTRQ_S2, &cc) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(cb == 2 && cc == 2);
}

/* A newer session C PUBLISHes the same name: B is re-attached to C's
 * track and its Stream Count keeps the stream A's track opened for it. */
static void test_moqtrun_pubdone_count_after_supersede(void) {
  moqctl_ftn          f     = mtdn_setup();
  moqctl_publish_done d     = {0};
  u64                 count = 0;
  u8                  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  mtdn_group(2002, 1);
  mtst_join(SESS_C);
  mtst_publish(SESS_C, MTDN_PUB, &f, 1);
  usz n = mtst_stream(2, 1, 1, buf);
  mt_feed(&mtst_hub, SESS_C, 2002, wired_span_of(buf, n), 1);
  d.status_code  = MOQCTL_DONE_TRACK_ENDED;
  d.stream_count = 1;
  mtst_send(SESS_C, MTDN_PUB, MOQCTL_T_PUBLISH_DONE, mtdn_enc_done, &d);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 2);
}

/* Subgroup-per-group, N groups: Stream Count N. */
static void test_moqtrun_pubdone_n_groups(void) {
  u64 count = 0;
  mtdn_setup();
  for (u64 g = 0; g < 4; g++) {
    mtdn_group(2002 + 4 * g, g);
  }
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 4);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 4);
}

/* Datagram-only track: no stream either side, Stream Count 0. */
static void test_moqtrun_pubdone_datagram_only(void) {
  u64 count = 9;
  mtdn_setup();
  wired_moqt_on_datagram(
      &mtst_hub, SESS_A,
      wired_span_of(MOQTRUN_TEST_DG_CHAT, sizeof MOQTRUN_TEST_DG_CHAT));
  CHECK(moqtrun_test_count_kind(9) == 1);
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 0);
}

/* The publisher's count names a stream that has not reached the hub yet:
 * PUBLISH_DONE waits for it (10.11: it may precede late-opening streams),
 * then goes out counting it. */
static void test_moqtrun_pubdone_waits_late_stream(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_group(2002, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 1);
}

/* A counted stream that carried only its SUBGROUP header and FIN still
 * reached the hub: PUBLISH_DONE goes out without the wait cap. */
static void test_moqtrun_pubdone_counts_header_only(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  u64 count = 0;
  mtdn_setup();
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 1);
  usz n = mtst_stream(1, 0, 1, buf);
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, n), 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
}

/* A keep-open stream still being relayed is not cut: PUBLISH_DONE waits
 * for its FIN to be relayed, and nothing is reset. */
static void test_moqtrun_pubdone_waits_open_stream(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  u64 count = 0;
  mtdn_setup();
  usz n = mtst_stream(1, 1, 1, buf);
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, n), 0);
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 1);
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  n = mtst_stream(1, 1, 0, buf);
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, n), 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 1);
  CHECK(moqtrun_test_count_kind(7) == 0);
}

/* A Stream Count the hub never reaches (2^62-1, "unknown") does not hang
 * the subscriber: past WIRED_MOQTRUN_PUBDONE_WAIT_MS it goes out with
 * the hub's own count. */
static void test_moqtrun_pubdone_wait_bounded(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_group(2002, 1);
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, ((u64)1 << 62) - 1);
  wired_moqt_tick(&mtst_hub, WIRED_MOQTRUN_PUBDONE_WAIT_MS - 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  wired_moqt_tick(&mtst_hub, WIRED_MOQTRUN_PUBDONE_WAIT_MS);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_TRACK_ENDED);
  CHECK(count == 1);
}

/* The publisher's Status Code passes through; SUBSCRIPTION_ENDED (0x3)
 * only where its draft defines it (draft-18/19), else it is unknown:
 * INTERNAL_ERROR (draft-22 13). */
static void test_moqtrun_pubdone_status_passthrough(void) {
  u64 count = 0;
  int ended =
      (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_SUBSCRIPTION_ENDED) != 0;
  mtdn_setup();
  mtdn_done(MOQCTL_DONE_SUBSCRIPTION_ENDED, 0);
  CHECK(
      mtdr_done_on(MTRQ_S1, &count) ==
      (ended ? MOQCTL_DONE_SUBSCRIPTION_ENDED : MOQCTL_DONE_INTERNAL_ERROR));
  mtdn_setup();
  mtdn_done(MOQCTL_DONE_GOING_AWAY, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_GOING_AWAY);
}

/* draft-23 13 (draft-18/19 14, draft-22 13): an unknown PUBLISH_DONE
 * code is INTERNAL_ERROR and does not close the session; registry codes
 * of any supported draft (EXCESSIVE_LOAD, MALFORMED_TRACK) still pass. */
static void test_moqtrun_pubdone_unknown_status_is_internal(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_done(0x3f00, 0);
  CHECK(moqtrun_test_close_code() == ~(u64)0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_INTERNAL_ERROR);
  CHECK(mtrq_fin_on(MTRQ_S1) == 1);
  mtdn_setup();
  mtdn_done(MOQCTL_DONE_EXCESSIVE_LOAD, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_EXCESSIVE_LOAD);
}

/* Group g of A on stream sid, FINed: n Normal Objects (IDs 0..n-1), then
 * one with status (ID n) when status is not Normal. */
static void mtdn_status_group(u64 sid, u64 g, usz n, u64 status) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz off = mtst_stream(g, n, 1, buf);
  if (status != MOQDATA_STATUS_NORMAL) {
    moqdata_obj_put_status(wired_mspan_of(buf, sizeof buf), &off, 0, status);
  }
  mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(buf, off), 1);
}

/* 1 iff the hub did io op kind (7 reset, 13 stop) on A's stream sid. */
static int mtdn_op_on(int kind, u64 sid) {
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == kind && g_calls[i].s == SESS_A &&
        g_calls[i].stream_id == sid) {
      return 1;
    }
  }
  return 0;
}

/* d22 12.1 #5: an Object past the track's END_OF_TRACK makes it a
 * Malformed Track: B's subscription ends PUBLISH_DONE MALFORMED_TRACK at
 * once, the hub cancels A's PUBLISH (RESET + STOP_SENDING) and the track
 * is gone. */
static void test_moqtrun_pubdone_malformed_after_end_of_track(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_status_group(2002, 1, 1, MOQDATA_STATUS_END_OF_TRACK);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_status_group(2006, 2, 1, MOQDATA_STATUS_NORMAL);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
  CHECK(mtdn_op_on(7, MTDN_PUB) && mtdn_op_on(13, MTDN_PUB));
  CHECK(mtdn_published() == 0);
}

/* d22 12.1 #4: an Object of a Group past that Group's END_OF_GROUP is a
 * Malformed Track; the next Group is not. */
static void test_moqtrun_pubdone_malformed_after_end_of_group(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_status_group(2002, 1, 1, MOQDATA_STATUS_END_OF_GROUP);
  mtdn_status_group(2006, 2, 1, MOQDATA_STATUS_NORMAL);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_status_group(2010, 2, 1, MOQDATA_STATUS_END_OF_GROUP);
  mtdn_status_group(2014, 2, 3, MOQDATA_STATUS_NORMAL);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
}

/* A's Object 0 of Group 1 carrying Object Properties props, on subgroup
 * stream 2002 (FINed) or, when dg, as an OBJECT_DATAGRAM. */
static void mtdn_obj_props(wired_span props, int dg) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  wired_mspan    out = wired_mspan_of(buf, sizeof buf);
  usz            off = 0;
  u8             b   = 0x5a;
  moqdata_subhdr h   = {0};
  moqdg_obj      o   = {0};
  if (dg) {
    o.type        = 0x01; /* PROPERTIES */
    o.track_alias = 1;
    o.group_id    = 1;
    o.props       = props;
    o.payload     = wired_span_of(&b, 1);
    CHECK(moqdg_put(out, &off, &o));
    wired_moqt_on_datagram(&mtst_hub, SESS_A, wired_span_of(buf, off));
    return;
  }
  h.type        = 0x31; /* 0x30 with PROPERTIES */
  h.track_alias = 1;
  h.group_id    = 1;
  moqdata_subhdr_put(out, &off, &h);
  moqvi_put(out, &off, 0);       /* Object ID Delta */
  moqvi_put(out, &off, props.n); /* Properties Length */
  bytes_put(out, &off, props);
  moqvi_put(out, &off, 1); /* Payload Length */
  bytes_put(out, &off, wired_span_of(&b, 1));
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, off), 1);
}

/* One even-Type Object Property list: type = num. */
static wired_span mtdn_prop1(u8* buf, usz cap, u64 type) {
  usz    n    = 0;
  u64    prev = 0;
  moqkvp kv   = {0};
  kv.type     = type;
  kv.num      = 1;
  CHECK(moqkvp_put(wired_mspan_of(buf, cap), &n, &prev, &kv));
  return wired_span_of(buf, n);
}

/* An OBJECT_DATAGRAM with an odd application Property (0x79: a byte
 * string) reaches B byte for byte, between any two drafts. */
static void test_moqtrun_dg_app_prop_relayed_whole(void) {
  static const u8 dg[] = {0x09, 0x01, 0x00, 0x05, 0x04, 0x79,
                          0x02, 0xaa, 0xbb, 0x00, 0x05, 0xcc};
  for (int v = 0; v < 16; v++) {
    mtdn_setup_v(v / 4, v % 4); /* MOQVER_D23 .. MOQVER_D18 */
    wired_moqt_on_datagram(&mtst_hub, SESS_A, wired_span_of(dg, sizeof dg));
    CHECK(moqtrun_test_count_kind(9) == 1);
    const moqtrun_test_call* c = moqtrun_test_last_kind(9);
    CHECK(c && c->s == SESS_B && c->payload_len == sizeof dg);
    for (usz i = 0; c && i < sizeof dg; i++) {
      CHECK(c->payload[i] == dg[i]);
    }
  }
}

/* draft-19 2.5.1 (draft-18 2.5.1, draft-22 3.7): "An Object received with
 * a Mandatory Track Property as an Object Property is malformed" -- on a
 * subgroup stream or a datagram, B's subscription ends PUBLISH_DONE
 * MALFORMED_TRACK (12.1); an ordinary Object Property does not. */
static void test_moqtrun_pubdone_malformed_mandatory_obj_prop(void) {
  u8 mand[16], app[16];
  for (int dg = 0; dg < 2; dg++) {
    u64 count = 0;
    mtdn_setup();
    mtdn_obj_props(mtdn_prop1(app, sizeof app, 0x3800), dg);
    wired_moqt_tick(&mtst_hub, 0);
    CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
    mtdn_setup();
    mtdn_obj_props(mtdn_prop1(mand, sizeof mand, 0x4000), dg);
    wired_moqt_tick(&mtst_hub, 0);
    CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
  }
}

/* A's FINed stream sid of Group g, header Type type (explicit Subgroup ID
 * sg; Publisher Priority prio unless DEFAULT_PRIORITY), carrying the one
 * Normal Object obj. */
static void mtdn_sg_hdr(u64 sid, u64 type, u64 g, u64 sg, u8 prio, u64 obj) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  wired_mspan    out = wired_mspan_of(buf, sizeof buf);
  usz            off = 0;
  u8             b   = 0x5a;
  moqdata_subhdr h   = {0};
  h.type             = type;
  h.track_alias      = 1;
  h.group_id         = g;
  h.subgroup_id      = sg;
  h.priority         = prio;
  moqdata_subhdr_put(out, &off, &h);
  moqdata_obj_put(out, &off, obj, wired_span_of(&b, 1));
  mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(buf, off), 1);
}

/* mtdn_sg_hdr with an explicit Subgroup ID and priority (Type 0x14). */
static void mtdn_sg_prio(u64 sid, u64 g, u64 sg, u8 prio, u64 obj) {
  mtdn_sg_hdr(sid, 0x14, g, sg, prio, obj);
}

static int mtdn_is_open_b(const moqtrun_test_call* c) {
  return c->s == SESS_B && (c->kind == 4 || c->kind == 5);
}

/* Streams the hub opened toward B (send_uni / open_uni). */
static usz mtdn_opens_b(void) {
  usz n = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    n += (usz)mtdn_is_open_b(&g_calls[i]);
  }
  return n;
}

/* d22 12.1 #1 (d18/d19 2.4.2 #1): an Object whose Publisher Priority
 * differs from the previous Object of its Subgroup ID makes a Malformed
 * Track, and its stream is not relayed; another Subgroup at another
 * priority does not. */
static void test_moqtrun_pubdone_malformed_prio_mismatch(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_prio(2002, 1, 0, 5, 0);
  mtdn_sg_prio(2006, 1, 1, 9, 1);
  mtdn_sg_prio(2010, 1, 1, 9, 2);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  usz opens = mtdn_opens_b();
  CHECK(opens == 3);
  mtdn_sg_prio(2014, 1, 1, 7, 3);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
  CHECK(mtdn_opens_b() == opens);
}

/* The same Subgroup ID in another Group is another Subgroup: its own
 * priority is no mismatch. */
static void test_moqtrun_pubdone_prio_cross_group(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_prio(2002, 1, 1, 9, 0);
  mtdn_sg_prio(2006, 2, 1, 7, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
}

/* Subgroup 1 reopened after another Subgroup, at its old priority: no
 * mismatch. */
static void test_moqtrun_pubdone_prio_reopen(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_prio(2002, 1, 1, 9, 0);
  mtdn_sg_prio(2006, 1, 0, 5, 1);
  mtdn_sg_prio(2010, 1, 1, 9, 2);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
}

/* A DEFAULT_PRIORITY header (Type 0x34) takes the track's default (128,
 * no DEFAULT_PUBLISHER_PRIORITY property): the same value spelled out is
 * no mismatch, another value is. */
static void test_moqtrun_pubdone_prio_default(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_hdr(2002, 0x34, 1, 1, 0, 0);
  mtdn_sg_prio(2006, 1, 1, 128, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_sg_hdr(2010, 0x34, 1, 1, 0, 2);
  mtdn_sg_prio(2014, 1, 1, 127, 3);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
}

/* ========== SUBGROUP_HEADER Type bits (d18/d19 11.4.2, d22/d23 11.3.1) */

/* Group g as objects 0..n-1 on one SUBGROUP stream sid whose Type
 * carries the END_OF_GROUP bit (0x08), delivered with or without FIN. */
static void mtdn_eog_stream(u64 sid, u64 g, usz n, int fin) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz off = mtst_stream(g, n, 1, buf);
  buf[0] |= 0x08;
  mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(buf, off), fin);
}

/* A's track slot 0. */
static const wired_moqtrun_track* mtdn_track_a(void) {
  return &moqtrun_find_by_wt(&mtst_hub, SESS_A)->tracks[0];
}

/* One Object (ID obj, 1-byte Payload pl) of Group g on stream sid of
 * Type type, with or without FIN. */
static void mtdn_sg_obj(u64 sid, u64 type, u64 g, u64 obj, u8 pl, int fin) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  wired_mspan    out = wired_mspan_of(buf, sizeof buf);
  usz            off = 0;
  moqdata_subhdr h   = {0};
  h.type             = type;
  h.track_alias      = 1;
  h.group_id         = g;
  moqdata_subhdr_put(out, &off, &h);
  moqdata_obj_put(out, &off, obj, wired_span_of(&pl, 1));
  mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(buf, off), fin);
}

/* 11.4.2: a FIN on a stream whose Type has the END_OF_GROUP bit means no
 * larger Object ID exists in the Group: the hub records the Group's end
 * at the last Object received -- on a one-shot stream, and at the FIN of
 * a kept-open one. */
static void test_moqtrun_eog_bit_fin_sets_group_end(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz off = 0;
  u8  b   = 7;
  mtdn_setup();
  mtdn_eog_stream(2002, 1, 2, 1);
  const wired_moqtrun_track* t = mtdn_track_a();
  CHECK((t->end_flags & 2) && t->group_end.group == 1);
  CHECK(t->group_end.object == 1);
  mtdn_eog_stream(2006, 2, 2, 0);
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, 0, wired_span_of(&b, 1));
  mt_feed(&mtst_hub, SESS_A, 2006, wired_span_of(buf, off), 1);
  CHECK(t->group_end.group == 2 && t->group_end.object == 2);
}

/* ... and a later Object of that Group with a larger ID is a Malformed
 * Track (d22 12.1 #4): PUBLISH_DONE MALFORMED_TRACK, the track gone. */
static void test_moqtrun_eog_bit_then_larger_object_malformed(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_eog_stream(2002, 1, 2, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_status_group(2006, 1, 3, MOQDATA_STATUS_NORMAL);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
  CHECK(mtdn_published() == 0);
}

/* Without the bit, or when the stream is reset instead of FINed
 * (11.4.2: "does not apply when the data stream is reset"), no Group
 * end is recorded and later larger IDs pass. */
static void test_moqtrun_eog_bit_negative(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_group(2002, 1);
  CHECK((mtdn_track_a()->end_flags & 2) == 0);
  mtdn_eog_stream(2006, 1, 1, 0);
  wired_moqt_on_stream_reset(&mtst_hub, SESS_A, 2006, 0, 0);
  CHECK((mtdn_track_a()->end_flags & 2) == 0);
  mtdn_status_group(2010, 1, 3, MOQDATA_STATUS_NORMAL);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
}

/* d22 12.1 #2 (d18/19 2.4.2 #2): a FIRST_OBJECT (0x40) stream carries
 * its Subgroup from the start, so its FIN fixes the Subgroup's final
 * Object; a later Object of that Subgroup with a larger ID is a
 * Malformed Track even while its own stream stays open. */
static void test_moqtrun_sg_object_past_fin_malformed(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_obj(2002, 0x70, 1, 1, 9, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_sg_obj(2006, 0x30, 1, 2, 9, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
}

/* d22 12.1 #3: a Subgroup received over two FIN-terminated FIRST_OBJECT
 * streams with the same final Object is sound; different final Objects
 * make a Malformed Track. */
static void test_moqtrun_sg_two_fins_differ_malformed(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_obj(2002, 0x70, 1, 1, 9, 1);
  mtdn_sg_obj(2006, 0x70, 1, 1, 9, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_sg_obj(2010, 0x70, 1, 0, 9, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
}

/* A mode-0b01 stream whose head tore inside its first Object saves no
 * header (hdr_len 0, its Subgroup ID unknown -- moqtrun_relay_save_hdr):
 * its Objects and FIN must not be read against Subgroup 0's recorded
 * final (12.1 #2 names the Subgroup). */
static void test_moqtrun_sg_torn_head_unknown_subgroup_passes(void) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  wired_mspan    out   = wired_mspan_of(buf, sizeof buf);
  usz            off   = 0;
  u64            count = 0;
  u8             pl    = 9;
  moqdata_subhdr h     = {0};
  mtdn_setup();
  mtdn_sg_obj(2002, 0x70, 1, 4, 9, 1); /* Subgroup 0, final 4, FIN */
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  h.type        = 0x32; /* mode 0b01: Subgroup ID = first Object ID */
  h.track_alias = 1;
  h.group_id    = 1;
  moqdata_subhdr_put(out, &off, &h);
  usz hdr_end = off;
  moqdata_obj_put(out, &off, 5, wired_span_of(&pl, 1)); /* Object 5 */
  moqdata_obj_put(out, &off, 0, wired_span_of(&pl, 1)); /* Object 6 */
  mt_feed(&mtst_hub, SESS_A, 2006, wired_span_of(buf, hdr_end + 1), 0);
  mt_feed(
      &mtst_hub, SESS_A, 2006,
      wired_span_of(buf + hdr_end + 1, off - hdr_end - 1), 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
}

/* An oversized torn tail poisons the relay inside the very delivery that
 * carries the FIN (the dropped Object never arrived whole, 11.4.2's
 * "last Object received" did not): no Group end is recorded from it. */
static void test_moqtrun_eog_bit_poisoned_tail_no_group_end(void) {
  static u8 chunk[4096];
  u8        buf[MOQTRUN_TEST_MAX_PAYLOAD];
  mtdn_setup();
  usz off = mtst_stream(2, 1, 1, buf);
  buf[0] |= 0x08;    /* END_OF_GROUP */
  buf[off++] = 0;    /* next Object: ID Delta 0 */
  buf[off++] = 0x80; /* Payload Length 20000 as a 4-byte varint */
  buf[off++] = 0x00;
  buf[off++] = 0x4E;
  buf[off++] = 0x20;
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, off), 0);
  for (int i = 0; i < 3; i++) {
    mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(chunk, sizeof chunk), 0);
  }
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(chunk, sizeof chunk), 1);
  CHECK((mtdn_track_a()->end_flags & 2) == 0);
}

/* 12.1 #2 applies only against a final a FIRST_OBJECT stream fixed: a
 * FIN without the bit records nothing, and a FIRST_OBJECT stream that is
 * reset instead of FINed records nothing either. */
static void test_moqtrun_sg_no_first_object_fin_passes(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_sg_obj(2002, 0x30, 1, 1, 9, 1); /* no FIRST_OBJECT, FIN */
  mtdn_sg_obj(2006, 0x30, 1, 2, 9, 1); /* larger Object: sound */
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_sg_obj(2010, 0x70, 1, 3, 9, 0); /* FIRST_OBJECT, reset */
  wired_moqt_on_stream_reset(&mtst_hub, SESS_A, 2010, 0, 0);
  mtdn_sg_obj(2014, 0x30, 1, 4, 9, 1); /* past the reset one: sound */
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
}

/* 12.1 #2 on the kept-open path: the Subgroup final comes from the FIN
 * of a FIRST_OBJECT stream relayed over several deliveries. */
static void test_moqtrun_sg_kept_open_fin_records_final(void) {
  u8  buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz off   = 0;
  u64 count = 0;
  u8  pl    = 9;
  mtdn_setup();
  mtdn_sg_obj(2002, 0x70, 1, 0, 9, 0); /* FIRST_OBJECT, kept open */
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, 0, wired_span_of(&pl, 1));
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, off), 1); /* final 1 */
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_sg_obj(2006, 0x30, 1, 2, 9, 0); /* 2 > 1: 12.1 #2 */
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
}

/* A new PUBLISH restarts the track: the old incarnation's Subgroup final
 * does not outlive it (moqtrun_track_claim). */
static void test_moqtrun_sg_final_cleared_on_republish(void) {
  u64        count = 0;
  moqctl_ftn f     = mtst_ftn("chat", "room1", "alice");
  mtdn_setup();
  mtdn_sg_obj(2002, 0x70, 1, 1, 9, 1); /* final 1 */
  mtst_publish(SESS_A, MTRQ_ID(5), &f, 1);
  mtdn_sg_obj(2006, 0x30, 1, 5, 9, 1); /* 5 > 1, but a new incarnation */
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
}

/* d22 12.1 #6: the same Object received again with a different Payload
 * is a Malformed Track; the same Payload again is not. */
static void test_moqtrun_sg_dup_object_payload_malformed(void) {
  u64 count = 0;
  mtdn_setup();
  wired_moqt_cache_attach(&mtst_hub, mf_arena, sizeof mf_arena);
  mtdn_sg_obj(2002, 0x30, 1, 0, 9, 1);
  mtdn_sg_obj(2006, 0x30, 1, 0, 9, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  mtdn_sg_obj(2010, 0x30, 1, 0, 8, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
}

/* A's OBJECT_DATAGRAM for Object obj of Group g (no tick: the track ends
 * within the call when it does). */
static void mtdn_dg(u64 g, u64 obj) {
  u8        buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz       off = 0;
  u8        b   = 0x5a;
  moqdg_obj o   = {0};
  o.track_alias = 1;
  o.group_id    = g;
  o.object_id   = obj;
  o.payload     = wired_span_of(&b, 1);
  CHECK(moqdg_put(wired_mspan_of(buf, sizeof buf), &off, &o));
  wired_moqt_on_datagram(&mtst_hub, SESS_A, wired_span_of(buf, off));
}

/* d22 12.1 #7 (d18/d19 2.4.2 #7, "Forwarding Preference"): an Object
 * received as a datagram after it came on a Subgroup stream makes a
 * Malformed Track at once, that datagram not relayed; a datagram for
 * another Object of that Group does not (a Track may mix both since d17,
 * d22 A.6). After detection, no datagram of the track is relayed. */
static void test_moqtrun_pubdone_malformed_mode_change(void) {
  u64 count = 0;
  mtdn_setup();
  wired_moqt_cache_attach(&mtst_hub, mf_arena, sizeof mf_arena);
  mtdn_status_group(2002, 1, 1, MOQDATA_STATUS_NORMAL);
  mtdn_dg(1, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == ~(u64)0);
  CHECK(moqtrun_test_count_kind(9) == 1);
  u64 bad = mtst_hub.stat_dg_bad;
  mtdn_dg(1, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_MALFORMED_TRACK);
  CHECK(moqtrun_test_count_kind(9) == 1);
  CHECK(mtst_hub.stat_dg_bad == bad + 1);
  mtdn_dg(1, 2);
  CHECK(moqtrun_test_count_kind(9) == 1);
}

/* d22 12.1: a relay that detects a Malformed Track resets its fetch
 * streams of the track MALFORMED_TRACK. */
static void test_moqtrun_pubdone_malformed_resets_fetch(void) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  usz            off = 0;
  moqdata_subhdr h   = {0};
  u64            sid = mf_stuck_fetch();
  h.type             = 0x30;
  h.track_alias      = MF_ALIAS;
  h.group_id         = 1;
  moqdata_subhdr_put(wired_mspan_of(buf, sizeof buf), &off, &h);
  moqdata_obj_put_status(
      wired_mspan_of(buf, sizeof buf), &off, 0, MOQDATA_STATUS_END_OF_TRACK);
  mt_feed(&mtst_hub, SESS_A, 9002, wired_span_of(buf, off), 1);
  mf_obj(2, 0, 1);
  CHECK(mfill_reset_code(sid) == MOQTRUN_RESET_MALFORMED_TRACK);
  CHECK(mf_no_fetch());
  g_stream_send_ok_n = -1;
}

/* The publisher's session closes with the PUBLISH_DONE still waiting:
 * it goes out at once with the publisher's status, not TRACK_ENDED. */
static void test_moqtrun_pubdone_session_close_pending(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_group(2002, 1);
  mtdn_done(MOQCTL_DONE_GOING_AWAY, 3);
  wired_moqt_on_session_close(&mtst_hub, SESS_A);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_GOING_AWAY);
  CHECK(count == 1);
}

/* The publisher resets its PUBLISH stream with the PUBLISH_DONE still
 * waiting: it goes out at once, the publisher's status kept. */
static void test_moqtrun_pubdone_reset_pending(void) {
  u64 count = 0;
  mtdn_setup();
  mtdn_done(MOQCTL_DONE_GOING_AWAY, 3);
  wired_moqt_on_stream_reset(&mtst_hub, SESS_A, MTDN_PUB, 1, 0);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == MOQCTL_DONE_GOING_AWAY);
  CHECK(count == 0);
  CHECK(mtdn_published() == 0);
}

/* After PUBLISH_DONE the publisher FINs its PUBLISH stream (3.3.2): both
 * sides ended, the request slot is freed; a new SUBSCRIBE finds no track. */
static void test_moqtrun_pubdone_fin_after(void) {
  moqctl_ftn f    = mtdn_setup();
  usz        used = mtrq_used();
  mtdn_done(MOQCTL_DONE_TRACK_ENDED, 0);
  mt_feed(&mtst_hub, SESS_A, MTDN_PUB, wired_span_of(0, 0), 1);
  CHECK(mtrq_used() == used - 1); /* A's PUBLISH slot */
  mtst_subscribe_p(SESS_B, MTRQ_S2, &f, 4, 0);
  CHECK(mtrq_type_on(12, MTRQ_S2) != MOQCTL_T_SUBSCRIBE_OK);
}

/* PUBLISH_DONE on the control stream names no PUBLISH: ignored. */
static void test_moqtrun_pubdone_ctl_ignored(void) {
  moqctl_publish_done d = {0};
  mtdn_setup();
  mtst_send(SESS_A, mtdr_ctl(SESS_A), MOQCTL_T_PUBLISH_DONE, mtdn_enc_done, &d);
  CHECK(mtdn_published() == 1);
  CHECK(mtrq_closes() == 0);
}

static void mtall_pubdone(void) {
  test_moqtrun_pubdone_one_sub();
  test_moqtrun_pubdone_full_queue();
  test_moqtrun_pubdone_wait_ends();
  test_moqtrun_pubdone_given_up_late_bytes();
  test_moqtrun_pubdone_wait_late_room();
  test_moqtrun_pubdone_two_subs();
  test_moqtrun_pubdone_count_after_supersede();
  test_moqtrun_pubdone_n_groups();
  test_moqtrun_pubdone_datagram_only();
  test_moqtrun_pubdone_waits_late_stream();
  test_moqtrun_pubdone_counts_header_only();
  test_moqtrun_pubdone_waits_open_stream();
  test_moqtrun_pubdone_wait_bounded();
  test_moqtrun_pubdone_status_passthrough();
  test_moqtrun_pubdone_unknown_status_is_internal();
  test_moqtrun_pubdone_malformed_after_end_of_track();
  test_moqtrun_pubdone_malformed_after_end_of_group();
  test_moqtrun_pubdone_malformed_mandatory_obj_prop();
  test_moqtrun_dg_app_prop_relayed_whole();
  test_moqtrun_pubdone_malformed_prio_mismatch();
  test_moqtrun_pubdone_prio_cross_group();
  test_moqtrun_pubdone_prio_reopen();
  test_moqtrun_pubdone_prio_default();
  test_moqtrun_pubdone_malformed_mode_change();
  test_moqtrun_eog_bit_fin_sets_group_end();
  test_moqtrun_eog_bit_then_larger_object_malformed();
  test_moqtrun_eog_bit_negative();
  test_moqtrun_sg_object_past_fin_malformed();
  test_moqtrun_sg_two_fins_differ_malformed();
  test_moqtrun_sg_torn_head_unknown_subgroup_passes();
  test_moqtrun_eog_bit_poisoned_tail_no_group_end();
  test_moqtrun_sg_no_first_object_fin_passes();
  test_moqtrun_sg_kept_open_fin_records_final();
  test_moqtrun_sg_final_cleared_on_republish();
  test_moqtrun_sg_dup_object_payload_malformed();
  test_moqtrun_pubdone_session_close_pending();
  test_moqtrun_pubdone_reset_pending();
  test_moqtrun_pubdone_fin_after();
  test_moqtrun_pubdone_ctl_ignored();
}

/* Publisher and subscriber on different drafts: B's PUBLISH_DONE decodes
 * in B's draft, its status spelled for B; SUBSCRIPTION_ENDED from a
 * publisher whose draft lacks it is unknown: INTERNAL_ERROR. */
static void test_moqtrun_pubdone_xver(void) {
  for (int pv = 0; pv < MOQVER_COUNT; pv++) {
    for (int sv = 0; sv < MOQVER_COUNT; sv++) {
      u64 count = 0;
      int ended = (moqver_caps(pv) & MOQVER_CAP_SUBSCRIPTION_ENDED) != 0;
      mtdn_setup_v(pv, sv);
      mtdn_group(2002, 1);
      mtdn_done(MOQCTL_DONE_SUBSCRIPTION_ENDED, 1);
      CHECK(
          mtdr_done_on(MTRQ_S1, &count) ==
          (ended ? moqctl_publish_done_for(sv, MOQCTL_DONE_SUBSCRIPTION_ENDED)
                 : MOQCTL_DONE_INTERNAL_ERROR));
      CHECK(count == 1);
    }
  }
}

/* B SUBSCRIBEd on its control stream, so no request stream carries the
 * PUBLISH_DONE; A's session closing still ends the subscription (10.11):
 * B's open relay stream is reset and its slot no longer holds B, so a
 * later client in B's peer slot is never reset through it. */
static void test_moqtrun_ended_track_stops_ctl_sub(void) {
  moqctl_ftn f = mtst_ftn("chat", "room1", "alice");
  u8         buf[MOQTRUN_TEST_MAX_PAYLOAD];
  mtst_init();
  mtst_join(SESS_A);
  u64 cb = mtst_join(SESS_B);
  mtst_publish(SESS_A, MTDN_PUB, &f, 1);
  mtst_subscribe(SESS_B, cb, &f);
  wired_moqtrun_track* t = &moqtrun_find_by_wt(&mtst_hub, SESS_A)->tracks[0];
  usz                  b = mtst_idx(SESS_B);
  usz                  n = mtst_stream(1, 1, 1, buf);
  mt_feed(&mtst_hub, SESS_A, 2002, wired_span_of(buf, n), 0);
  CHECK(moqtrun_track_sub_of_peer(t, b) != 0);
  CHECK(moqtrun_test_count_kind(7) == 0);
  wired_moqt_on_session_close(&mtst_hub, SESS_A);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(moqtrun_track_sub_of_peer(t, b) == 0);
}

/* draft-23 9.9 / 12.4: a publisher ending the subscription because its
 * token expired sends EXPIRED_AUTH_TOKEN (0x7, Table 22); the hub relays
 * it to a draft-23 subscriber as received, not as INTERNAL_ERROR. */
static void test_moqtrun_pubdone_expired_auth_d23(void) {
  u64 count = 0;
  mtdn_setup_v(MOQVER_D23, MOQVER_D23);
  mtdn_group(2002, 1);
  mtdn_done(MOQCTL_DONE_EXPIRED_AUTH_TOKEN, 1);
  CHECK(mtdr_done_on(MTRQ_S1, &count) == 0x7);
  CHECK(count == 1);
}

void test_moqtrun_done(void) {
  test_moqtrun_ended_track_stops_ctl_sub();
  test_moqtrun_pubdone_expired_auth_d23();
  moqtrun_test_allver(mtall_pubdone);
  moqtrun_test_vers(
      MOQVER_CAP_RANGE_FILTERS, 0, test_moqtrun_pubdone_pending_kept);
  /* mf_stuck_fetch parks a draft-18/19-layout FETCH */
  moqtrun_test_vers(
      0, MOQVER_CAP_FETCH_BODY_V22,
      test_moqtrun_pubdone_malformed_resets_fetch);
  test_moqtrun_pubdone_xver();
}
