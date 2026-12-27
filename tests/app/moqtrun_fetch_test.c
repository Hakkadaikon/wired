/* Hub Object cache and FETCH (draft-ietf-moq-transport-19 10.12,
 * 10.13, 11.4.4). Real FETCH / SUBGROUP bytes go through the hub's
 * stream entry points; replies and fetch streams are read back from the
 * recording io stubs of moqtrun_test.c (same unity TU), reusing the
 * fixtures of moqtrun_sub_test.c. A "budget" of B bytes is an arena of B
 * payload bytes plus one MOQCACHE_HDR per record that has to fit. */

#define MF_ALIAS 1
#define MF_REQ 400 /* client bidi streams are 0 mod 4 (RFC 9000 2.1) */

static u8  mf_arena[64 * (MOQCACHE_HDR + 16)];
static u64 mf_pub_sid;
static u64 mf_ctrl_a;
static u64 mf_ctrl_b;

static moqctl_ftn mf_track(void) { return mtst_ftn("chat", "room1", "alice"); }

/* A publishes alice; B joins. cap 0 leaves the cache unattached. */
static void mf_init(usz cap) {
  moqctl_ftn f = mf_track();
  mtst_init();
  if (cap) {
    wired_moqt_cache_attach(&mtst_hub, mf_arena, cap);
  }
  mf_pub_sid = 2; /* client uni streams are 2 mod 4 */
  mf_ctrl_a  = mtst_join(SESS_A);
  mf_ctrl_b  = mtst_join(SESS_B);
  mtst_publish(SESS_A, mf_ctrl_a, &f, MF_ALIAS);
}

/* A opens a new stream carrying Object {g, o} of n bytes (each 16*g+o),
 * with FIN when fin; returns the stream id. */
static u64 mf_obj_on(u64 g, u64 o, usz n, int fin) {
  u8             buf[MOQTRUN_TEST_MAX_PAYLOAD];
  u8             pl[MOQTRUN_TEST_MAX_PAYLOAD];
  usz            off = 0;
  moqdata_subhdr h   = {0};
  h.type             = 0x30; /* mode 0b00, no properties, default priority */
  h.track_alias      = MF_ALIAS;
  h.group_id         = g;
  moqdata_subhdr_put(wired_mspan_of(buf, sizeof buf), &off, &h);
  for (usz i = 0; i < n; i++) {
    pl[i] = (u8)(16 * g + o);
  }
  moqdata_obj_put(
      wired_mspan_of(buf, sizeof buf), &off, o, wired_span_of(pl, n));
  mf_pub_sid += 4;
  mt_feed(&mtst_hub, SESS_A, mf_pub_sid, wired_span_of(buf, off), fin);
  return mf_pub_sid;
}

/* A sends Object {g, o} of n bytes on its own one-shot stream. */
static void mf_obj(u64 g, u64 o, usz n) { mf_obj_on(g, o, n, 1); }

/* ===================== cache attach ===================== */

/* draft-18/19 9.1: once Group 2 began, the cache serves Group 1's
 * uncached Object 1 as nonexistent; arriving late it is not cached
 * ("SHOULD NOT cache or forward"), while a new Object is. On draft-23
 * it was only Unknown (2.1.2) and is forwarded, so Group 1's two
 * Objects give way to its tombstone. */
static void test_moqtrun_fetch_late_nonexistent_not_cached(void) {
  usz fwd = (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_LATE_FORWARD) != 0;
  usz used;
  mf_init(sizeof mf_arena);
  mf_obj(1, 0, 1);
  mf_obj(1, 2, 1);
  mf_obj(2, 0, 1);
  used = mtst_hub.cache.used;
  mf_obj(1, 1, 1);
  CHECK(mtst_hub.cache.used == used);
  CHECK(mtst_hub.cache.waste == fwd * (MOQCACHE_HDR + 2));
  mf_obj(2, 1, 1);
  CHECK(mtst_hub.cache.used == used + MOQCACHE_HDR + 1);
}

/* Whole Objects a publisher sends land in the attached arena. */
static void test_moqtrun_fetch_cache_attach(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 2);
  CHECK(mtst_hub.cache.used == MOQCACHE_HDR + 2);
}

/* Default: nothing attached, nothing cached. */
static void test_moqtrun_fetch_cache_default_off(void) {
  mf_init(0);
  mf_obj(0, 0, 2);
  CHECK(mtst_hub.cache.used == 0);
}

/* The publisher leaving releases its track's Objects. */
static void test_moqtrun_fetch_cache_released_on_leave(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 2);
  wired_moqt_on_session_close(&mtst_hub, SESS_A);
  CHECK(mtst_hub.cache.used == 0);
}

/* A new PUBLISH of the name starts a new incarnation: the old Objects
 * go. */
static void test_moqtrun_fetch_cache_released_on_republish(void) {
  moqctl_ftn f = mf_track();
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 2);
  mtst_publish(SESS_A, mf_ctrl_a, &f, MF_ALIAS);
  CHECK(mtst_hub.cache.used == 0);
}

/* ===================== FETCH plumbing ===================== */

static u64 mf_req_sid; /* last request stream used */
static u64 mf_req_rid; /* its FETCH's Request ID (mtst_rid) */

static int mf_enc_fetch(wired_mspan buf, usz* off, const void* m) {
  return moqfetch_fetch_encode(buf, off, m);
}

/* B sends m on a fresh request stream. */
static void mf_send_fetch(moqfetch_fetch* m) {
  u8  buf[MTST_MSG_MAX];
  usz n;
  mf_req_sid    = mf_req_sid < MF_REQ ? MF_REQ : mf_req_sid + 4;
  m->request_id = mf_req_rid = mtst_rid += 4;
  n                          = moqtrun_envelope_put(
      MOQVER_D22, wired_mspan_of(buf, sizeof buf), MOQFETCH_T_FETCH,
      mf_enc_fetch, m);
  CHECK(n != 0);
  mt_feed(&mtst_hub, SESS_B, mf_req_sid, wired_span_of(buf, n), 0);
}

static void mf_standalone(moqctl_loc start, moqctl_loc end) {
  static moqfetch_fetch m;
  m.fetch_type = MOQFETCH_STANDALONE;
  m.track      = mf_track();
  m.start      = start;
  m.end        = end;
  m.params.n   = 0;
  mf_send_fetch(&m);
}

/* The reply on the last request stream: its Type; *code the
 * REQUEST_ERROR code, *end the FETCH_OK End Location. */
static u64 mf_reply(u64* code, moqctl_loc* end) {
  for (usz i = g_n_calls; i-- > 0;) {
    const moqtrun_test_call* c   = &g_calls[i];
    usz                      off = 0, boff = 0;
    u64                      type = 0;
    wired_span               body;
    moqfetch_ok              ok;
    moqctl_request_error     e;
    if (c->kind != 12 || c->stream_id != mf_req_sid) {
      continue;
    }
    mt_peek_type(wired_span_of(c->payload, c->payload_len), &off, &type, &body);
    if (type == MOQFETCH_T_FETCH_OK &&
        moqfetch_ok_take(mtst_ver(c->s), body, &ok) == MOQCTL_OK) {
      *end = ok.end;
    }
    if (type == MOQCTL_T_REQUEST_ERROR &&
        moqctl_request_error_take(body, &boff, &e) == MOQCTL_OK) {
      *code = e.error_code;
    }
    return type;
  }
  return 0;
}

/* The Track Properties of the FETCH_OK on the last request stream. */
static wired_span mf_ok_props(void) {
  for (usz i = g_n_calls; i-- > 0;) {
    const moqtrun_test_call* c   = &g_calls[i];
    usz                      off = 0;
    u64                      type;
    wired_span               body;
    static moqfetch_ok       ok;
    if (c->kind != 12 || c->stream_id != mf_req_sid) {
      continue;
    }
    mt_peek_type(wired_span_of(c->payload, c->payload_len), &off, &type, &body);
    if (type == MOQFETCH_T_FETCH_OK &&
        moqfetch_ok_take(mtst_ver(c->s), body, &ok) == MOQCTL_OK) {
      return ok.track_properties;
    }
  }
  return wired_span_of(0, 0);
}

/* draft-18 9.6 / 10.14 (MQ18-220): a FETCH_OK the hub answers from its
 * cache carries the track's Track Properties (driven with the draft-18/19
 * FETCH body; the FETCH_OK encoder is shared by every draft). */
static void test_moqtrun_fetch_ok_props(void) {
  u8         buf[256];
  moqctl_ftn f = mf_track();
  wired_span p = mtst_props_raw(buf, sizeof buf, 60);
  mtst_init();
  wired_moqt_cache_attach(&mtst_hub, mf_arena, sizeof mf_arena);
  mf_pub_sid = 2;
  mf_ctrl_a  = mtst_join(SESS_A);
  mf_ctrl_b  = mtst_join(SESS_B);
  mtst_publish_props(SESS_A, mf_ctrl_a, &f, MF_ALIAS, p);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_standalone(moqctl_loc_of(0, 0), moqctl_loc_of(2, 0));
  CHECK(mtst_props_eq(mf_ok_props(), p));
}

static u64 mf_error(void) {
  u64        code = ~(u64)0;
  moqctl_loc end;
  CHECK(mf_reply(&code, &end) == MOQCTL_T_REQUEST_ERROR);
  return code;
}

static moqctl_loc mf_ok_end(void) {
  u64        code;
  moqctl_loc end = {~(u64)0, 0};
  CHECK(mf_reply(&code, &end) == MOQFETCH_T_FETCH_OK);
  return end;
}

/* One decoded fetch-stream item. */
typedef struct {
  u64 flags;
  u64 group;
  u64 object;
  usz n;
  u8  first;
} mf_item;

static mf_item mf_items[32];
static usz     mf_n;
static int     mf_fin;
static u64     mf_hdr_rid;

static void mf_append(u8* buf, usz* len, const moqtrun_test_call* c) {
  for (usz i = 0; i < c->payload_len; i++) {
    buf[(*len)++] = c->payload[i];
  }
}

/* 1 iff c opens a fetch stream (FETCH_HEADER Type 0x5) to SESS_B. */
static int mf_opens(const moqtrun_test_call* c) {
  return c->s == SESS_B && (c->kind == 5 || c->kind == 4) && c->payload_len &&
         c->payload[0] == MOQDATA_TYPE_FETCH_HEADER;
}

/* Reassembles the accepted rounds of B's last fetch stream. */
static usz mf_gather(u8* buf) {
  usz len = 0;
  u64 sid = ~(u64)0;
  mf_fin  = 0;
  for (usz i = 0; i < g_n_calls; i++) {
    const moqtrun_test_call* c = &g_calls[i];
    if (mf_opens(c)) {
      sid = c->stream_id;
      len = 0;
      mf_append(buf, &len, c);
      mf_fin = c->kind == 4;
    } else if (c->kind == 3 && c->stream_id == sid && !c->refused) {
      mf_append(buf, &len, c);
      mf_fin = c->fin;
    }
  }
  return len;
}

/* Decodes B's last fetch stream into mf_items under seq's rules; 0 on a
 * decode error. */
static int mf_read_seq(moqfetch_seq seq) {
  static u8 buf[4096];
  usz       len = mf_gather(buf), off = 0;
  mf_n = 0;
  seq  = mtst_fseq(SESS_B, seq);
  if (moqfetch_hdr_take(wired_span_of(buf, len), &off, &mf_hdr_rid) !=
      MOQCTL_OK) {
    return 0;
  }
  while (off < len && mf_n < 32) {
    moqfetch_obj o;
    if (moqfetch_obj_take(wired_span_of(buf, len), &off, &seq, &o) !=
        MOQCTL_OK) {
      return 0;
    }
    mf_items[mf_n].flags  = o.flags;
    mf_items[mf_n].group  = o.group;
    mf_items[mf_n].object = o.object;
    mf_items[mf_n].n      = o.payload.n;
    mf_items[mf_n].first  = o.payload.n ? o.payload.p[0] : 0;
    mf_n++;
  }
  return 1;
}

static int mf_read(void) { return mf_read_seq((moqfetch_seq){0}); }

static int mf_is_obj(usz i, u64 g, u64 o, usz n) {
  return i < mf_n && mf_items[i].flags < 0x80 && mf_items[i].group == g &&
         mf_items[i].object == o && mf_items[i].n == n &&
         mf_items[i].first == (u8)(16 * g + o);
}

static int mf_is_unknown(usz i, u64 g, u64 o) {
  return i < mf_n && mf_items[i].flags == MOQFETCH_EOR_UNKNOWN &&
         mf_items[i].group == g && mf_items[i].object == o;
}

static moqctl_loc mf_loc(u64 g, u64 o) {
  moqctl_loc l = {g, o};
  return l;
}

static int mf_loc_eq(moqctl_loc a, u64 g, u64 o) {
  return a.group == g && a.object == o;
}

/* mf_standalone with a GROUP_ORDER parameter (10.2.8). */
static void mf_standalone_order(moqctl_loc start, moqctl_loc end, u64 order) {
  static moqfetch_fetch m;
  m.fetch_type           = MOQFETCH_STANDALONE;
  m.track                = mf_track();
  m.start                = start;
  m.end                  = end;
  m.params               = (moqctl_params){0};
  m.params.n             = 1;
  m.params.items[0].type = MOQCTL_PARAM_GROUP_ORDER;
  m.params.items[0].enc  = MOQCTL_PENC_UINT8;
  m.params.items[0].u8v  = order;
  mf_send_fetch(&m);
}

/* ===================== standalone FETCH ===================== */

/* GROUP_ORDER 0x2 (10.2.8): the fetch serves groups newest first,
 * Objects within a group still ascending (11.4.4.1). */
static void test_moqtrun_fetch_descending_group_order(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_obj(1, 0, 1);
  mf_standalone_order(mf_loc(0, 0), mf_loc(1, 0), 0x2);
  {
    moqfetch_seq seq = {0};
    seq.descending   = 1;
    CHECK(mf_read_seq(seq));
  }
  CHECK(mf_n == 3);
  CHECK(mf_is_obj(0, 1, 0, 1));
  CHECK(mf_is_obj(1, 0, 0, 1) && mf_is_obj(2, 0, 1, 1));
  CHECK(mf_fin);
}

static int mf_read_desc(void) {
  moqfetch_seq seq = {0};
  seq.descending   = 1;
  return mf_read_seq(seq);
}

/* Descending gaps (d22 3.2.2): evicted Groups 1 and 0 below the cached
 * 3 and 2 are one End of Unknown Range, ending at the last expected
 * Location {Start.Group, max} -- the range runs from the previous item
 * through "all skipped groups". (No request stream opens toward the
 * publisher, so nothing is fetched upstream.) */
static void test_moqtrun_fetch_descending_unknown_groups(void) {
  mf_init(2 * (MOQCACHE_HDR + 1));
  for (u64 g = 0; g < 4; g++) {
    mf_obj(g, 0, 1);
  }
  g_open_bidi_fail_n = 1;
  mf_standalone_order(mf_loc(0, 0), mf_loc(3, 0), 0x2);
  CHECK(mf_read_desc());
  CHECK(mf_n == 3);
  CHECK(mf_is_obj(0, 3, 0, 1) && mf_is_obj(1, 2, 0, 1));
  CHECK(mf_is_unknown(2, 0, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_fin);
}

/* draft-23 2.1.2: a Group never received (1, between cached 2 and 0)
 * is Unknown, never an unmarked (nonexistent) gap: with no upstream
 * reachable it is one End of Unknown Range ending at {1, max}. */
static void test_moqtrun_fetch_descending_missing_group_unknown(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(2, 0, 1);
  mf_obj(2, 1, 1);
  g_open_bidi_fail_n = 1;
  mf_standalone_order(mf_loc(0, 0), mf_loc(2, 0), 0x2);
  CHECK(mf_read_desc());
  CHECK(mf_n == 4);
  CHECK(mf_is_obj(0, 2, 0, 1) && mf_is_obj(1, 2, 1, 1));
  CHECK(mf_is_unknown(2, 1, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(3, 0, 0, 1));
  CHECK(mf_fin);
}

/* The Start Group is served from the Start Object: {0,0} is never sent,
 * though the literal gap {0,0}..{0,1} reads as nonexistent -- it lies
 * outside the requested range. */
static void test_moqtrun_fetch_descending_start_object(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_obj(1, 0, 1);
  mf_standalone_order(mf_loc(0, 1), mf_loc(1, 0), 0x2);
  CHECK(mf_read_desc());
  CHECK(mf_n == 2);
  CHECK(mf_is_obj(0, 1, 0, 1) && mf_is_obj(1, 0, 1, 1));
  CHECK(mf_fin);
}

/* GROUP_ORDER 0x1 keeps the ascending default. */
static void test_moqtrun_fetch_ascending_group_order(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(1, 0, 1);
  mf_standalone_order(mf_loc(0, 0), mf_loc(1, 0), 0x1);
  CHECK(mf_read());
  CHECK(mf_n == 2);
  CHECK(mf_is_obj(0, 0, 0, 1) && mf_is_obj(1, 1, 0, 1));
  CHECK(mf_fin);
}

/* A FETCH body that fails to decode (unknown Fetch Type) is malformed:
 * the session closes with PROTOCOL_VIOLATION, like a malformed
 * REQUEST_UPDATE (10.12). */
static void test_moqtrun_fetch_malformed_closes(void) {
  /* Type 0x16 + Length 2 + body {Request ID 0, Fetch Type 0x09} */
  static const u8 bad[] = {0x16, 0x00, 0x02, 0x00, 0x09};
  mf_init(sizeof mf_arena);
  mt_feed(&mtst_hub, SESS_B, MF_REQ, wired_span_of(bad, sizeof bad), 0);
  CHECK(mtrq_closes() == 1);
}

/* FETCH Range Filters are vetted like SUBSCRIBE's: a total past the
 * advertised MAX_FILTER_RANGES is INVALID_FILTER (10.2.10, 10.4). */
static void test_moqtrun_fetch_rngf_limit(void) {
  static moqfetch_fetch m;
  moqctl_rangefilter    four = mtst_rngf1(0, 0, 4, 1);
  moqctl_rangefilter    one  = mtst_rngf1(1, 9, 9, 1);
  four.n                     = 4;
  for (usz i = 1; i < 4; i++) {
    four.r[i].start   = 10 * i;
    four.r[i].end     = 10 * i + 1;
    four.r[i].has_end = 1;
  }
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 2);
  m            = (moqfetch_fetch){0};
  m.fetch_type = MOQFETCH_STANDALONE;
  m.track      = mf_track();
  m.start      = mf_loc(0, 0);
  m.end        = mf_loc(0, 1);
  mtst_rngf_param(&m.params, MOQCTL_PARAM_SUBGROUP_FILTER, &one);
  mtst_rngf_param(&m.params, MOQCTL_PARAM_OBJECTID_FILTER, &four);
  mf_send_fetch(&m);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_FILTER);
}

/* Nothing published -> INVALID_RANGE (10.12.3). */
static void test_moqtrun_fetch_nothing_published(void) {
  mf_init(sizeof mf_arena);
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
}

/* Start past Largest -> INVALID_RANGE; End past Largest is cut
 * to {Largest.Group, Largest.Object + 1} in FETCH_OK (10.13). */
static void test_moqtrun_fetch_range_against_largest(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_standalone(mf_loc(1, 0), mf_loc(1, 1));
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
  mf_standalone(mf_loc(0, 0), mf_loc(2, 0));
  CHECK(mf_loc_eq(mf_ok_end(), 0, 2));
}

/* End not past Start (10.12.3: End MUST be >= Start) -> INVALID_RANGE;
 * End {g, 0} is the whole group g, so it is past Start {g, 0}. */
static void test_moqtrun_fetch_end_before_start(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_standalone(mf_loc(0, 1), mf_loc(0, 1));
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
  mf_standalone(mf_loc(0, 0), mf_loc(0, 0));
  CHECK(mf_loc_eq(mf_ok_end(), 0, 2));
}

/* A track nobody publishes -> DOES_NOT_EXIST. */
static void test_moqtrun_fetch_unknown_track(void) {
  static moqfetch_fetch m;
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  m.fetch_type = MOQFETCH_STANDALONE;
  m.track      = mtst_ftn("chat", "room1", "nobody");
  m.end        = mf_loc(0, 1);
  mf_send_fetch(&m);
  CHECK(mf_error() == MOQCTL_ERR_DOES_NOT_EXIST);
}

/* Cached Objects arrive with their payload on a FETCH_HEADER
 * stream naming the request, the last one carrying FIN. */
static void test_moqtrun_fetch_serves_cached(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 3);
  mf_obj(0, 1, 2);
  mf_standalone(mf_loc(0, 0), mf_loc(0, 2));
  CHECK(mf_loc_eq(mf_ok_end(), 0, 2));
  CHECK(mf_read());
  CHECK(mf_hdr_rid == mf_req_rid);
  CHECK(mf_n == 2);
  CHECK(mf_is_obj(0, 0, 0, 3) && mf_is_obj(1, 0, 1, 2));
  CHECK(mf_fin);
}

/* draft-18 12.3: with MAX_CACHE_DURATION the relay "MUST NOT start
 * forwarding any individual Object ... after the specified number of
 * milliseconds has elapsed"; "Once Objects have expired from cache,
 * their state becomes unknown". A 100 ms track's cached Object is served
 * 99 ms after it came, and is an unknown range from 100 ms on. */
static void test_moqtrun_fetch_max_cache_duration(void) {
  u8         buf[16];
  usz        n    = 0;
  u64        prev = 0;
  moqkvp     kv   = {0};
  moqctl_ftn f    = mf_track();
  kv.type         = 0x04; /* MAX_CACHE_DURATION */
  kv.num          = 100;
  CHECK(moqkvp_put(wired_mspan_of(buf, sizeof buf), &n, &prev, &kv));
  mtst_init();
  wired_moqt_cache_attach(&mtst_hub, mf_arena, sizeof mf_arena);
  mf_pub_sid = 2;
  mf_ctrl_a  = mtst_join(SESS_A);
  mf_ctrl_b  = mtst_join(SESS_B);
  mtst_publish_props(SESS_A, mf_ctrl_a, &f, MF_ALIAS, wired_span_of(buf, n));
  wired_moqt_tick(&mtst_hub, 1000);
  mf_obj(0, 0, 3);
  wired_moqt_tick(&mtst_hub, 1099);
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  CHECK(mf_read());
  CHECK(mf_n == 1 && mf_is_obj(0, 0, 0, 3));
  wired_moqt_tick(&mtst_hub, 1100);
  g_open_bidi_fail_n = 1;
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  CHECK(mf_read());
  CHECK(mf_n == 1 && mf_is_unknown(0, 0, 0));
}

/* No arena and no way upstream (no request stream opens): the whole
 * range is one unknown range, then FIN. */
static void test_moqtrun_fetch_no_cache_unknown(void) {
  mf_init(0);
  mf_obj(0, 0, 1);
  g_open_bidi_fail_n = 1;
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  CHECK(mf_read());
  CHECK(mf_n == 1 && mf_is_unknown(0, 0, 0));
  CHECK(mf_fin);
}

/* An evicted group 0 nobody upstream can be asked for (no request
 * stream opens) is one unknown range, then group 1's Objects once each,
 * ascending, FIN last. */
static void test_moqtrun_fetch_evicted_group_unknown(void) {
  mf_init(2 * (MOQCACHE_HDR + 1));
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_obj(1, 0, 1);
  mf_obj(1, 1, 1);
  g_open_bidi_fail_n = 1;
  mf_standalone(mf_loc(0, 0), mf_loc(2, 0));
  CHECK(mf_loc_eq(mf_ok_end(), 1, 2));
  CHECK(mf_read());
  CHECK(mf_n == 3);
  CHECK(mf_is_unknown(0, 0, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(1, 1, 0, 1) && mf_is_obj(2, 1, 1, 1));
  CHECK(mf_fin);
}

/* A refused round keeps the cursor on (0,1); group 0 evicted
 * meanwhile turns it into an unknown range, never stale bytes, and group
 * 1 follows. */
static void test_moqtrun_fetch_eviction_under_cursor(void) {
  mf_init(4 * (MOQCACHE_HDR + 1));
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_obj(1, 0, 1);
  mf_obj(1, 1, 1);
  g_stream_send_ok_n = 1;
  mf_standalone(mf_loc(0, 0), mf_loc(1, 2));
  mf_obj(2, 0, 1); /* evicts group 0 */
  g_stream_send_ok_n = -1;
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mf_read());
  CHECK(mf_n == 4);
  CHECK(mf_is_obj(0, 0, 0, 1));
  CHECK(mf_is_unknown(1, 0, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(2, 1, 0, 1) && mf_is_obj(3, 1, 1, 1));
  CHECK(mf_fin);
}

/* The open group dropped for overflowing the budget under the
 * cursor reads as unknown. */
static void test_moqtrun_fetch_oversize_under_cursor(void) {
  mf_init(2 * MOQCACHE_HDR + 3);
  mf_obj(1, 0, 2);
  g_stream_send_ok_n = 0;
  mf_standalone(mf_loc(1, 0), mf_loc(1, 1));
  mf_obj(1, 1, 2);
  g_stream_send_ok_n = -1;
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mf_read());
  CHECK(mf_n == 1 && mf_is_unknown(0, 1, 0));
  CHECK(mf_fin);
}

/* The publisher leaving mid-FETCH releases the cache; the rest
 * is unknown and the stream still FINs. */
static void test_moqtrun_fetch_publisher_leaves(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  g_stream_send_ok_n = 1;
  mf_standalone(mf_loc(0, 0), mf_loc(0, 2));
  wired_moqt_on_session_close(&mtst_hub, SESS_A);
  CHECK(mtst_hub.cache.used == 0);
  g_stream_send_ok_n = -1;
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mf_read());
  CHECK(mf_n == 2);
  CHECK(mf_is_obj(0, 0, 0, 1) && mf_is_unknown(1, 0, 1));
  CHECK(mf_fin);
}

/* The requester's session closing ends its fetches: nothing more is
 * sent for them. */
static void test_moqtrun_fetch_requester_leaves(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  g_stream_send_ok_n = 0;
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  wired_moqt_on_session_close(&mtst_hub, SESS_B);
  g_stream_send_ok_n = -1;
  usz before         = g_n_calls;
  wired_moqt_tick(&mtst_hub, 1);
  for (usz i = before; i < g_n_calls; i++) {
    CHECK(g_calls[i].s != SESS_B);
  }
}

/* 1 iff no fetch slot is in use. */
static int mf_no_fetch(void) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_FETCHES; i++) {
    if (mtst_hub.fetches[i].in_use) {
      return 0;
    }
  }
  return 1;
}

/* B's fetch data stream id (its FETCH_HEADER open). */
static u64 mf_data_sid(void) {
  for (usz i = g_n_calls; i-- > 0;) {
    if (mf_opens(&g_calls[i])) {
      return g_calls[i].stream_id;
    }
  }
  return ~(u64)0;
}

/* 1 iff the hub reset stream sid toward B. */
static int mf_reset_sent(u64 sid) {
  for (usz i = 0; i < g_n_calls; i++) {
    if (g_calls[i].kind == 7 && g_calls[i].stream_id == sid) {
      return 1;
    }
  }
  return 0;
}

/* Starts a FETCH whose rounds the transport refuses. */
static u64 mf_stuck_fetch(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  g_stream_send_ok_n = 0;
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  CHECK(!mf_no_fetch());
  return mf_data_sid();
}

/* A re-PUBLISH of alice (a new incarnation, its own cache tag) while a
 * FETCH of the old one is stuck: the old incarnation's cache is released
 * and no held track carries its tag any more, so once the transport takes
 * writes again the FETCH reports what it can no longer serve as an End of
 * Unknown Range (draft-22 11.4.2) and ends. */
static void test_moqtrun_fetch_old_incarnation(void) {
  moqctl_ftn f = mf_track();
  mf_stuck_fetch();
  mtst_publish(SESS_A, mf_ctrl_a, &f, MF_ALIAS + 1);
  g_stream_send_ok_n = -1;
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mf_read() && mf_n == 1 && mf_fin && mf_is_unknown(0, 0, 0));
  CHECK(mf_no_fetch());
}

/* Every fetch slot (WIRED_MOQTRUN_MAX_FETCHES) busy with a stuck FETCH:
 * one more is refused INTERNAL_ERROR at once, never left unanswered. */
static void test_moqtrun_fetch_table_full_refused(void) {
  mf_stuck_fetch();
  for (usz i = 1; i < WIRED_MOQTRUN_MAX_FETCHES; i++) {
    mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  }
  mf_standalone(mf_loc(0, 0), mf_loc(0, 1));
  CHECK(mf_error() == MOQCTL_ERR_INTERNAL_ERROR);
  g_stream_send_ok_n = -1;
}

/* Resetting the FETCH request stream cancels the fetch (3.3.3): its data
 * stream is reset and its slot freed, nothing more is sent. */
static void test_moqtrun_fetch_cancelled_by_request_reset(void) {
  u64 sid = mf_stuck_fetch();
  wired_moqt_on_stream_reset(&mtst_hub, SESS_B, mf_req_sid, 0, 0);
  CHECK(mf_reset_sent(sid));
  CHECK(mf_no_fetch());
  g_stream_send_ok_n = -1;
  usz before         = g_n_calls;
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(g_n_calls == before);
}

/* STOP_SENDING on the fetch data stream frees the slot. */
static void test_moqtrun_fetch_data_stream_stopped(void) {
  u64 sid = mf_stuck_fetch();
  wired_moqt_on_stream_reset(&mtst_hub, SESS_B, sid, 0, 0);
  CHECK(mf_no_fetch());
}

/* A fetch refused for longer than WIRED_MOQTREL_STALL_MS is given up:
 * its data stream is reset and its slot freed. */
static void test_moqtrun_fetch_stall_gives_up(void) {
  u64 sid = mf_stuck_fetch();
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS);
  CHECK(!mf_no_fetch());
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_STALL_MS + 1);
  CHECK(mf_reset_sent(sid));
  CHECK(mf_no_fetch());
}

/* A refused fetch whose connection takes other streams' bytes waits its
 * turn: kept for WIRED_MOQTREL_WAIT_MAX_MS, or until WIRED_MOQTREL_STALL_MS
 * after the connection's last byte when that comes first. */
static void test_moqtrun_fetch_waits_its_turn(void) {
  mf_stuck_fetch();
  moqtrun_test_count_bytes(&mtst_hub, 0);
  moqtrun_test_busy_seconds(
      &mtst_hub, SESS_B, 0, WIRED_MOQTREL_WAIT_MAX_MS / 1000);
  CHECK(!mf_no_fetch());
  g_bytes_sent_val++;
  wired_moqt_tick(&mtst_hub, WIRED_MOQTREL_WAIT_MAX_MS + 1);
  CHECK(moqtrun_test_count_kind(7) == 1);
  CHECK(mf_no_fetch());

  mf_stuck_fetch();
  moqtrun_test_count_bytes(&mtst_hub, 0);
  moqtrun_test_busy_seconds(&mtst_hub, SESS_B, 0, 5);
  wired_moqt_tick(&mtst_hub, 5000 + WIRED_MOQTREL_STALL_MS);
  CHECK(!mf_no_fetch());
  wired_moqt_tick(&mtst_hub, 5001 + WIRED_MOQTREL_STALL_MS);
  CHECK(mf_no_fetch());
  moqtrun_test_reset();
}

/* ===================== joining FETCH ===================== */

static u64 mf_sub_rid;

/* B SUBSCRIBEs to alice (filter Largest Object unless params says
 * otherwise); returns the SUBSCRIBE's Request ID. */
static u64 mf_subscribe(const moqctl_params* params) {
  moqctl_ftn    f  = mf_track();
  moqctl_params lo = mtst_params_filter(MOQCTL_FILTER_LARGEST);
  mf_sub_rid += 2;
  mtst_subscribe_p(SESS_B, mf_ctrl_b, &f, mf_sub_rid, params ? params : &lo);
  return mf_sub_rid;
}

static void mf_joining(u64 type, u64 joining_rid, u64 joining_start) {
  static moqfetch_fetch m;
  m.fetch_type         = type;
  m.joining_request_id = joining_rid;
  m.joining_start      = joining_start;
  m.params.n           = 0;
  mf_send_fetch(&m);
}

/* The Location of the last Object relayed to B on a SUBGROUP stream. */
static int mf_relayed(u64 g, u64 o) {
  const moqtrun_test_call* c   = moqtrun_test_last_kind(4);
  usz                      off = 0;
  moqdata_subhdr           h;
  moqdata_obj              obj;
  if (!c || c->s != SESS_B) {
    return 0;
  }
  wired_span w = wired_span_of(c->payload, c->payload_len);
  if (moqdata_subhdr_take(w, &off, &h) != MOQDATA_OK) {
    return 0;
  }
  moqdata_objseq seq = moqdata_objseq_of(h.type);
  if (moqdata_obj_take(w, &off, &seq, &obj) != MOQDATA_OK) {
    return 0;
  }
  return h.group_id == g && obj.object_id == o;
}

/* SUBSCRIBE (Largest Object) at Largest {1,0} starts at (1,1);
 * the relative joining FETCH covers (0,0)..(1,0) and FINs; the next
 * Object reaches B through the subscription -- each Location once. */
static void test_moqtrun_fetch_relative_join_no_gap(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_obj(1, 0, 1);
  u64 rid = mf_subscribe(0);
  CHECK(mf_loc_eq(mtst_largest()->loc, 1, 0));
  CHECK(mf_loc_eq(mtst_sub(SESS_A, SESS_B)->start, 1, 1));
  mf_joining(MOQFETCH_RELATIVE_JOINING, rid, 1);
  CHECK(mf_loc_eq(mf_ok_end(), 1, 1));
  CHECK(mf_read());
  CHECK(mf_n == 3);
  CHECK(mf_is_obj(0, 0, 0, 1) && mf_is_obj(1, 0, 1, 1));
  CHECK(mf_is_obj(2, 1, 0, 1));
  CHECK(mf_fin);
  mf_obj(1, 1, 1);
  CHECK(mf_relayed(1, 1));
}

/* A relative Joining Start past group 0 starts at {0,0}. */
static void test_moqtrun_fetch_relative_join_clamped(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_joining(MOQFETCH_RELATIVE_JOINING, mf_subscribe(0), 2);
  CHECK(mf_loc_eq(mf_ok_end(), 0, 2));
  CHECK(mf_read());
  CHECK(mf_n == 2 && mf_is_obj(0, 0, 0, 1) && mf_is_obj(1, 0, 1, 1));
}

/* A subscription made before any Object has no Joining Location;
 * an absolute start past its group is out of range (10.12.2). */
static void test_moqtrun_fetch_join_invalid_range(void) {
  mf_init(sizeof mf_arena);
  u64 early = mf_subscribe(0);
  mf_obj(0, 0, 1);
  mf_joining(MOQFETCH_RELATIVE_JOINING, early, 0);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_joining(MOQFETCH_ABSOLUTE_JOINING, mf_subscribe(0), 1);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
}

/* A Joining Request ID naming no subscription of this session. */
static void test_moqtrun_fetch_join_unknown_request(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  u64 rid = mf_subscribe(0);
  mf_joining(MOQFETCH_RELATIVE_JOINING, rid + 2, 0);
  CHECK(mf_error() == MOQFETCH_ERR_INVALID_JOINING_REQUEST_ID);
}

/* draft-22 FETCH (SS9.11) body without Parameters: no LOCATION_FILTER. */
static int mf_enc_fetch22_bare(wired_mspan buf, usz* off, const void* v) {
  const moqfetch_req* m = v;
  if (!moqvi_put(buf, off, m->request_id)) {
    return 0;
  }
  if (!moqctl_ns_put(buf, off, &m->track.ns)) {
    return 0;
  }
  if (!moqctl_name_put(buf, off, m->track.name)) {
    return 0;
  }
  return moqvi_put(buf, off, 0);
}

static int mf_enc_fetch22(wired_mspan buf, usz* off, const void* m) {
  return moqfetch_req22_encode(buf, off, m);
}

/* B (draft-22) FETCHes alice on a fresh request stream with LOCATION_FILTER
 * rl, or with no Parameters at all when rl is 0. */
/* B, now on draft ver, sends a draft-22-layout FETCH of rl with a
 * GROUP_ORDER parameter (0: none), or with no Parameters when rl is 0. */
static void mf_fetch_order_v(int ver, const moqctl_rangeloc* rl, u8 order) {
  static moqfetch_req m;
  u8                  buf[MTST_MSG_MAX];
  usz                 n;
  moqtrun_find_by_wt(&mtst_hub, SESS_B)->ver = ver;
  mf_req_sid   = mf_req_sid < MF_REQ ? MF_REQ : mf_req_sid + 4;
  m.request_id = mf_req_rid = mtst_rid += 4;
  m.track                   = mf_track();
  m.params.n                = order != 0;
  m.params.items[0].type    = MOQCTL_PARAM_GROUP_ORDER;
  m.params.items[0].enc     = MOQCTL_PENC_UINT8;
  m.params.items[0].u8v     = order;
  if (rl) {
    m.range = *rl;
  }
  n = moqtrun_envelope_put(
      ver, wired_mspan_of(buf, sizeof buf), MOQFETCH_T_FETCH,
      rl ? mf_enc_fetch22 : mf_enc_fetch22_bare, &m);
  CHECK(n != 0);
  mt_feed(&mtst_hub, SESS_B, mf_req_sid, wired_span_of(buf, n), 0);
}

static void mf_fetch_v(int ver, const moqctl_rangeloc* rl) {
  mf_fetch_order_v(ver, rl, 0);
}

static void mf_fetch22(const moqctl_rangeloc* rl) {
  mf_fetch_v(MOQVER_D22, rl);
}

static moqctl_rangeloc mf_rl(
    moqctl_rsk sk, u64 sg, u64 so, moqctl_rek ek, u64 eg, u64 eo) {
  moqctl_rangeloc r = {sk, sg, so, ek, eg, eo};
  return r;
}

/* draft-22 SS9.11/SS9.12: a FETCH is decoded in the draft-22 layout and
 * answered with an inclusive End Location -- the Largest Object when the
 * range reaches it (no filter: the whole track), the explicit End Object,
 * and for a range ending at a whole group the last Object returned. */
static void test_moqtrun_fetch_d22_served(void) {
  moqctl_rangeloc group0 = mf_rl(MOQCTL_RSK_ABS, 0, 0, MOQCTL_REK_GROUP, 0, 0);
  moqctl_rangeloc obj00  = mf_rl(MOQCTL_RSK_ABS, 0, 0, MOQCTL_REK_OBJ, 0, 0);
  moqctl_rangeloc cur =
      mf_rl(MOQCTL_RSK_REL_GROUP, 1, 0, MOQCTL_REK_UNBOUNDED, 0, 0);
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_obj(1, 0, 1);
  mf_fetch22(0);
  CHECK(mf_loc_eq(mf_ok_end(), 1, 0));
  CHECK(mf_read() && mf_n == 3);
  CHECK(mf_is_obj(0, 0, 0, 1) && mf_is_obj(2, 1, 0, 1));
  CHECK(mtst_hub.fetches[0].seq.eor_timed_out == 1);
  mf_fetch22(&group0);
  CHECK(mf_loc_eq(mf_ok_end(), 0, 1));
  CHECK(mf_read() && mf_n == 2);
  mf_fetch22(&obj00);
  CHECK(mf_loc_eq(mf_ok_end(), 0, 0));
  CHECK(mf_read() && mf_n == 1);
  mf_fetch22(&cur);
  CHECK(mf_loc_eq(mf_ok_end(), 1, 0));
  CHECK(mf_read() && mf_n == 1 && mf_is_obj(0, 1, 0, 1));
  moqtrun_find_by_wt(&mtst_hub, SESS_B)->ver = MOQVER_D19;
  mf_standalone(mf_loc(0, 0), mf_loc(0, 0));
  CHECK(mf_loc_eq(mf_ok_end(), 0, 0));
  /* 11.4.4: draft-19 has no End of Timed-Out Range, so 0x20C on its
   * fetch stream is a VIOLATION, not an End of Range. */
  CHECK(mtst_hub.fetches[0].seq.eor_timed_out == 0);
}

/* INVALID_RANGE (draft-22 SS9.20.9, SS9.11): a Next Object start is always
 * past Largest (nothing to fetch), a start past Largest, and an Absolute
 * Range whose End Object precedes its Start Object in the same group. */
static void test_moqtrun_fetch_d22_invalid_range(void) {
  moqctl_rangeloc next =
      mf_rl(MOQCTL_RSK_NEXT_OBJ, 0, 0, MOQCTL_REK_UNBOUNDED, 0, 0);
  moqctl_rangeloc past =
      mf_rl(MOQCTL_RSK_ABS, 5, 0, MOQCTL_REK_UNBOUNDED, 0, 0);
  moqctl_rangeloc inverted = mf_rl(MOQCTL_RSK_ABS, 0, 1, MOQCTL_REK_OBJ, 0, 0);
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(0, 1, 1);
  mf_fetch22(&next);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
  mf_fetch22(&past);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
  mf_fetch22(&inverted);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
}

/* An absolute Joining Start n starts at {n,0} and ends at the
 * Joining Location. */
static void test_moqtrun_fetch_absolute_join(void) {
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_obj(1, 0, 1);
  mf_obj(2, 0, 1);
  u64 rid = mf_subscribe(0);
  CHECK(mf_loc_eq(mtst_sub(SESS_A, SESS_B)->start, 2, 1));
  mf_joining(MOQFETCH_ABSOLUTE_JOINING, rid, 1);
  CHECK(mf_loc_eq(mf_ok_end(), 2, 1));
  CHECK(mf_read());
  CHECK(mf_n == 2 && mf_is_obj(0, 1, 0, 1) && mf_is_obj(1, 2, 0, 1));
}

/* 10.12.2: a Joining Fetch needs Forward State 1. */
static void test_moqtrun_fetch_join_forward_off(void) {
  moqctl_params p0 = mtst_params_u8(MOQCTL_PARAM_FORWARD, 0);
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  mf_joining(MOQFETCH_RELATIVE_JOINING, mf_subscribe(&p0), 0);
  CHECK(mf_error() == MOQCTL_ERR_INVALID_RANGE);
}

/* draft-22 dropped the Joining Fetch (SS9.11 has no Fetch Type): a
 * draft-22 session presenting the Joining structure is a protocol
 * violation, and the session closes. The draft-22 wire body cannot even
 * encode one, so the routed request is built directly. */
static void test_moqtrun_fetch_d22_joining_violation(void) {
  static moqfetch_req m;
  mf_init(sizeof mf_arena);
  mf_obj(0, 0, 1);
  u64                 rid = mf_subscribe(0);
  wired_moqtrun_peer* p   = moqtrun_find_by_wt(&mtst_hub, SESS_B);
  p->ver                  = MOQVER_D22;
  m.request_id            = MF_REQ + 100;
  m.fetch_type            = MOQFETCH_RELATIVE_JOINING;
  m.is_joining            = 1;
  m.joining_request_id    = rid;
  moqtrun_fetch_route(&mtst_hub, p, mtst_idx(SESS_B), &m);
  const moqtrun_test_call* c = moqtrun_test_last_kind(11);
  CHECK(c != 0);
  CHECK(c && c->s == SESS_B);
  CHECK(c && c->stream_id == WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION);
}

/* ===================== publisher rejoin ===================== */

/* A rejoined publisher re-attaches B's Largest Object subscription; its
 * start and Joining Location are resolved against the new incarnation's
 * Largest (seeded by PUBLISH, 10.2.16), not kept from the old one. */
static void test_moqtrun_fetch_rejoin_reresolves_start(void) {
  moqctl_ftn    f    = mf_track();
  moqctl_params seed = {0};
  mf_init(sizeof mf_arena);
  mf_obj(5, 0, 1);
  mf_subscribe(0);
  CHECK(mf_loc_eq(mtst_sub(SESS_A, SESS_B)->start, 5, 1));
  wired_moqt_on_session_close(&mtst_hub, SESS_A);
  seed.items[0].type = MOQCTL_PARAM_LARGEST_OBJECT;
  seed.items[0].enc  = MOQCTL_PENC_LOCATION;
  seed.items[0].loc  = mf_loc(2, 3);
  seed.n             = 1;
  mtst_publish_p(SESS_C, mtst_join(SESS_C), &f, MF_ALIAS, &seed);
  wired_moqtrun_sub* s = mtst_sub(SESS_C, SESS_B);
  CHECK(s != 0);
  CHECK(s && mf_loc_eq(s->start, 2, 4));
  CHECK(s && s->has_jl && mf_loc_eq(s->jl, 2, 3));
}

/* A reliable stream that began before B's subscription start carries
 * only Objects a Joining Fetch already covers: B is not replayed onto
 * it, while an unfiltered subscriber C still is. */
static void test_moqtrun_fetch_no_replay_before_start(void) {
  moqctl_ftn f = mf_track();
  mf_init(sizeof mf_arena);
  mtst_hub.reliable_alias_limit = 100; /* alias 1: reliable */
  u64 sid                       = mf_obj_on(1, 0, 1, 0);
  mf_subscribe(0); /* start (1,1) */
  mtst_subscribe(SESS_C, mtst_join(SESS_C), &f);
  moqtrun_test_reset();
  mt_feed(&mtst_hub, SESS_A, sid, wired_span_of(0, 0), 1);
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(moqtrun_test_count_kind(5) == 1);
  CHECK(moqtrun_test_last_kind(5)->s == SESS_C);
}

/* ===== descending over a range far wider than the cache ===== */

#define MF_FAR 1700000000000ULL /* 0x18BCFE56800 */

/* B FETCHes start..{MF_FAR, 0}, newest Group first, in its draft's layout;
 * no request stream opens toward the publisher. */
static void mf_fetch_far(moqctl_loc start) {
  moqctl_rangeloc rl = mf_rl(
      MOQCTL_RSK_ABS, start.group, start.object, MOQCTL_REK_UNBOUNDED, 0, 0);
  g_open_bidi_fail_n = 1;
  if (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_FETCH_BODY_V22) {
    mf_fetch_order_v(g_moqtrun_test_ver, &rl, 0x2);
    return;
  }
  mf_standalone_order(start, mf_loc(MF_FAR, 1), 0x2);
}

/* The bytes after FETCH_HEADER on B's last fetch stream start with want. */
static int mf_wire_is(const u8* want, usz n) {
  static u8 buf[4096];
  usz       len = mf_gather(buf), off = 0, same = 0;
  u64       rid;
  CHECK(moqfetch_hdr_take(wired_span_of(buf, len), &off, &rid) == MOQCTL_OK);
  while (same < n && off + same < len && buf[off + same] == want[same]) {
    same++;
  }
  return same == n;
}

/* Groups 5, 1000 and MF_FAR cached: each uncached stretch is one End of
 * Unknown Range naming its lowest Group ("all skipped groups", d22/d23
 * 3.2.2), so the FETCH is six items. The first marker is refused once
 * and goes out whole on the retry. Bytes by hand: Objects are flags 0x1C
 * (Group, Object, Priority), 0x10C is 81 0C, 1001 is 83 E9; draft-23
 * 11.4.2.1 sends the Group as MF_FAR - 1001 = 0x18BCFE56417. */
static void test_moqtrun_fetch_far_descending(void) {
  static const u8 abs[] = {0x1C, 0xF9, 0x8B, 0xCF, 0xE5, 0x68, 0x00, 0x00,
                           0x80, 0x01, 0x00, 0x81, 0x0C, 0x83, 0xE9, 0xFF,
                           0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                           0x1C, 0x00, 0x00, 0x80, 0x01, 0x80};
  static const u8 rel[] = {0x1C, 0xF9, 0x8B, 0xCF, 0xE5, 0x68, 0x00, 0x00, 0x80,
                           0x01, 0x00, 0x81, 0x0C, 0xF9, 0x8B, 0xCF, 0xE5, 0x64,
                           0x17, 0xFF, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                           0xFF, 0x1C, 0x00, 0x00, 0x80, 0x01, 0x80};
  int d23 = (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_FETCH_STREAM23) != 0;
  mf_init(sizeof mf_arena);
  mf_obj(5, 0, 1);
  mf_obj(1000, 0, 1);
  mf_obj(MF_FAR, 0, 1);
  g_stream_send_ok_n = 1;
  mf_fetch_far(mf_loc(0, 0));
  g_stream_send_ok_n = 40; /* ends a serve that steps Group by Group */
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mf_read_desc() && mf_n == 6 && mf_fin);
  CHECK(mf_is_obj(0, MF_FAR, 0, 1));
  CHECK(mf_is_unknown(1, 1001, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(2, 1000, 0, 1));
  CHECK(mf_is_unknown(3, 6, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(4, 5, 0, 1));
  CHECK(mf_is_unknown(5, 0, MOQCACHE_OBJ_ID_MAX));
  CHECK(d23 ? mf_wire_is(rel, sizeof rel) : mf_wire_is(abs, sizeof abs));
}

/* Nothing cached: one marker ending at {Start.Group, 2^62-1}, the first
 * entry and so absolute in every draft. */
static void test_moqtrun_fetch_far_descending_uncached(void) {
  static const u8 want[] = {0x81, 0x0C, 0x02, 0xFF, 0x3F, 0xFF,
                            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  mf_init(0);
  mf_obj(MF_FAR, 0, 1);
  g_stream_send_ok_n = 40;
  mf_fetch_far(mf_loc(2, 3));
  CHECK(mf_read_desc() && mf_n == 1 && mf_fin);
  CHECK(mf_is_unknown(0, 2, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_wire_is(want, sizeof want));
}

/* Item i is the End of Gone Range at {g, o}; End of Unknown Range in a
 * draft without it (draft-23 11.4.1). */
static int mf_is_gone(usz i, u64 g, u64 o) {
  int d23 = (moqver_caps(g_moqtrun_test_ver) & MOQVER_CAP_FETCH_STREAM23) != 0;
  return i < mf_n && mf_items[i].group == g && mf_items[i].object == o &&
         mf_items[i].flags == (d23 ? MOQFETCH_EOR_GONE : MOQFETCH_EOR_UNKNOWN);
}

/* A Gone range {100, 3}..{10^12, 4} is never folded into the Unknown
 * around it: its whole Groups are one marker, its two partial Groups
 * split in Object order. */
static void test_moqtrun_fetch_far_descending_gone(void) {
  u64 hi = 1000000000000ULL;
  mf_init(sizeof mf_arena);
  mf_obj(MF_FAR, 0, 1);
  moqcache_gone_add(
      &mtst_hub.cache,
      moqtrun_find_by_wt(&mtst_hub, SESS_A)->tracks[0].cache_tag,
      mf_loc(100, 3), mf_loc(hi, 4), ~(u64)0);
  g_stream_send_ok_n = 40;
  mf_fetch_far(mf_loc(0, 0));
  CHECK(mf_read_desc() && mf_n == 8 && mf_fin);
  CHECK(mf_is_obj(0, MF_FAR, 0, 1));
  CHECK(mf_is_unknown(1, hi + 1, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_gone(2, hi, 4));
  CHECK(mf_is_unknown(3, hi, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_gone(4, 101, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_unknown(5, 100, 2));
  CHECK(mf_is_gone(6, 100, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_unknown(7, 0, MOQCACHE_OBJ_ID_MAX));
}

static void mf_kill(u64 g) {
  moqcache_kill(
      &mtst_hub.cache,
      moqtrun_find_by_wt(&mtst_hub, SESS_A)->tracks[0].cache_tag, g);
}

/* Dropped Groups read Unknown like uncached ones: one marker covers both,
 * also when its first send is refused. */
static void test_moqtrun_fetch_far_descending_dead(void) {
  mf_init(sizeof mf_arena);
  for (u64 g = 10; g < 50; g++) {
    mf_obj(g, 0, 1);
  }
  mf_obj(MF_FAR, 0, 1);
  for (u64 g = 10; g < 50; g++) {
    mf_kill(g);
  }
  g_stream_send_ok_n = 1;
  mf_fetch_far(mf_loc(0, 0));
  wired_moqt_tick(&mtst_hub, 1);
  g_stream_send_ok_n = 40;
  wired_moqt_tick(&mtst_hub, 2);
  CHECK(mf_read_desc() && mf_n == 2 && mf_fin);
  CHECK(mf_is_obj(0, MF_FAR, 0, 1));
  CHECK(mf_is_unknown(1, 0, MOQCACHE_OBJ_ID_MAX));
}

/* Group 1000 is dropped between a refused marker and its retry: the retry
 * covers it too. */
static void test_moqtrun_fetch_far_descending_changed(void) {
  mf_init(sizeof mf_arena);
  mf_obj(5, 0, 1);
  mf_obj(1000, 0, 1);
  mf_obj(MF_FAR, 0, 1);
  g_stream_send_ok_n = 1;
  mf_fetch_far(mf_loc(0, 0));
  mf_kill(1000);
  g_stream_send_ok_n = 40;
  wired_moqt_tick(&mtst_hub, 1);
  CHECK(mf_read_desc() && mf_n == 4 && mf_fin);
  CHECK(mf_is_obj(0, MF_FAR, 0, 1));
  CHECK(mf_is_unknown(1, 6, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(2, 5, 0, 1));
  CHECK(mf_is_unknown(3, 0, MOQCACHE_OBJ_ID_MAX));
}

/* An OBJECTID_FILTER of Object 1 (draft-19 3.3.3): Object 0 of each cached
 * Group is left out, the uncached stretches stay one marker each. */
static void test_moqtrun_fetch_far_descending_filtered(void) {
  static moqfetch_fetch m;
  moqctl_rangefilter    one = mtst_rngf1(0, 1, 1, 1);
  mf_init(sizeof mf_arena);
  mf_obj(5, 0, 1);
  mf_obj(5, 1, 1);
  mf_obj(MF_FAR, 0, 1);
  mf_obj(MF_FAR, 1, 1);
  m                      = (moqfetch_fetch){0};
  m.fetch_type           = MOQFETCH_STANDALONE;
  m.track                = mf_track();
  m.end                  = mf_loc(MF_FAR, 2);
  m.params.n             = 1;
  m.params.items[0].type = MOQCTL_PARAM_GROUP_ORDER;
  m.params.items[0].enc  = MOQCTL_PENC_UINT8;
  m.params.items[0].u8v  = 0x2;
  mtst_rngf_param(&m.params, MOQCTL_PARAM_OBJECTID_FILTER, &one);
  g_open_bidi_fail_n = 1;
  g_stream_send_ok_n = 40;
  mf_send_fetch(&m);
  CHECK(mf_read_desc() && mf_n == 4 && mf_fin);
  CHECK(mf_is_obj(0, MF_FAR, 1, 1));
  CHECK(mf_is_unknown(1, 6, MOQCACHE_OBJ_ID_MAX));
  CHECK(mf_is_obj(2, 5, 1, 1));
  CHECK(mf_is_unknown(3, 0, MOQCACHE_OBJ_ID_MAX));
}

/* The Object IDs the cache walk stops at are those moqtrun_fsel_pass passes
 * for an Object known by its ID alone, over random rows of two SetIDs. */
static void test_moqtrun_fetch_pick_matches_pass(void) {
  static const u64 types[] = {
      MOQCTL_PARAM_OBJECTID_FILTER, MOQCTL_PARAM_OBJECTID_FILTER,
      MOQCTL_PARAM_OBJECTID_FILTER, MOQCTL_PARAM_PRIORITY_FILTER};
  u32 rng = 0x7069636b;
  int bad = 0;
  for (usz i = 0; i < 4000; i++) {
    wired_moqtrun_rngrow rows[WIRED_MOQTRUN_MAX_FILTER_RANGES] = {0};
    moqcache_pick        k;
    usz                  n = 1 + i % WIRED_MOQTRUN_MAX_FILTER_RANGES;
    for (usz r = 0; r < n; r++) {
      rng             = rng * 1664525u + 1013904223u;
      rows[r].ptype   = types[(rng >> 28) % 4];
      rows[r].set_id  = (rng >> 24) % 2;
      rows[r].start   = (rng >> 20) % 8;
      rows[r].end     = rows[r].start + (rng >> 16) % 3;
      rows[r].has_end = (rng >> 12) % 4 != 0;
    }
    moqtrun_fsel_pick(&k, rows, n);
    for (u64 id = 0; id < 12; id++) {
      moqtrun_fsel_obj o = {{0, id, 0}, {0, 0}, 2, 0};
      bad += moqcache_picks(&k, id) != moqtrun_fsel_pass(rows, n, &o);
    }
  }
  CHECK(bad == 0);
}

/* Version-invariant scenarios: every supported draft. */
static void mtall_fetch(void) {
  test_moqtrun_fetch_pick_matches_pass();
  test_moqtrun_fetch_far_descending();
  test_moqtrun_fetch_far_descending_uncached();
  test_moqtrun_fetch_far_descending_gone();
  test_moqtrun_fetch_far_descending_dead();
  test_moqtrun_fetch_far_descending_changed();
  test_moqtrun_fetch_cache_attach();
  test_moqtrun_fetch_late_nonexistent_not_cached();
  test_moqtrun_fetch_cache_default_off();
  test_moqtrun_fetch_cache_released_on_leave();
  test_moqtrun_fetch_cache_released_on_republish();
  test_moqtrun_fetch_d22_invalid_range();
}

/* Scenarios that send the draft-18/19 FETCH body (mf_send_fetch) and
 * expect its exclusive End: every draft without the draft-22 layout. */
static void mtall_fetch19(void) {
  test_moqtrun_fetch_ok_props();
  test_moqtrun_fetch_max_cache_duration();
  test_moqtrun_fetch_descending_group_order();
  test_moqtrun_fetch_descending_unknown_groups();
  test_moqtrun_fetch_descending_missing_group_unknown();
  test_moqtrun_fetch_descending_start_object();
  test_moqtrun_fetch_ascending_group_order();
  test_moqtrun_fetch_malformed_closes();
  test_moqtrun_fetch_nothing_published();
  test_moqtrun_fetch_range_against_largest();
  test_moqtrun_fetch_end_before_start();
  test_moqtrun_fetch_unknown_track();
  test_moqtrun_fetch_serves_cached();
  test_moqtrun_fetch_no_cache_unknown();
  test_moqtrun_fetch_evicted_group_unknown();
  test_moqtrun_fetch_eviction_under_cursor();
  test_moqtrun_fetch_oversize_under_cursor();
  test_moqtrun_fetch_publisher_leaves();
  test_moqtrun_fetch_requester_leaves();
  test_moqtrun_fetch_cancelled_by_request_reset();
  test_moqtrun_fetch_table_full_refused();
  test_moqtrun_fetch_old_incarnation();
  test_moqtrun_fetch_data_stream_stopped();
  test_moqtrun_fetch_stall_gives_up();
  test_moqtrun_fetch_waits_its_turn();
  test_moqtrun_fetch_relative_join_no_gap();
  test_moqtrun_fetch_relative_join_clamped();
  test_moqtrun_fetch_join_invalid_range();
  test_moqtrun_fetch_join_unknown_request();
  test_moqtrun_fetch_absolute_join();
  test_moqtrun_fetch_join_forward_off();
  test_moqtrun_fetch_rejoin_reresolves_start();
  test_moqtrun_fetch_no_replay_before_start();
}

/* Range Filters on a draft-18/19-layout FETCH: draft-19 only. */
static void mtall_fetch_rngf(void) {
  test_moqtrun_fetch_rngf_limit();
  test_moqtrun_fetch_far_descending_filtered();
}

void test_moqtrun_fetch(void) {
  test_moqtrun_fetch_d22_served();
  test_moqtrun_fetch_d22_joining_violation();
  moqtrun_test_allver(mtall_fetch);
  moqtrun_test_vers(0, MOQVER_CAP_FETCH_BODY_V22, mtall_fetch19);
  moqtrun_test_vers(
      MOQVER_CAP_RANGE_FILTERS, MOQVER_CAP_FETCH_BODY_V22, mtall_fetch_rngf);
}
