/* The bridge's requests (rtc/chatrtc.h): draft-23 control messages as the
 * frontend's moqtClient.ts sends them. Each opens its own bidi stream
 * (draft-23 3.3), and its state is stored before it is sent: the hub answers
 * inside the call. */
#include "app/moqt/ns/moqns.h"
#include "common/bytes/text/text.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* "user1/camera" */
#define CHATRTC_NAME_MAX 16
/* Track Property DYNAMIC_GROUPS (draft-23 10.6) with value 1, as a KVP. */
static const u8 chatrtc_dyn_prop[] = {0x30, 0x01};
/* moqtClient.ts CHAT_FILL_GROUPS + 1: the 64 messages before the newest. */
#define CHATRTC_FILL_START 65

static u64 chatrtc_bidi_next(chatrtc_sess* s) {
  u64 sid = s->bidi;
  s->bidi += 4;
  return sid;
}

/* wired / moqt_chat / <room>. */
static moqctl_ns chatrtc_room_ns(const chatrtc_sess* s) {
  moqctl_ns ns = {0};
  ns.fields[0] = wired_span_cstr("wired");
  ns.fields[1] = wired_span_cstr("moqt_chat");
  ns.fields[2] = wired_span_of(s->room, sizeof s->room);
  ns.n         = 3;
  return ns;
}

/* "user<id + 1>" and the kind's suffix, into b. */
static wired_span chatrtc_name(u8* b, u8 id, usz kind) {
  wired_span suffix = wired_span_cstr(chatrtc_tracks[kind].suffix);
  bytes_memcpy(b, "user", 4);
  b[4] = (u8)('1' + id);
  bytes_memcpy(b + 5, suffix.p, suffix.n);
  return wired_span_of(b, 5 + suffix.n);
}

static void chatrtc_ctl_request(
    chatrtc* c, chatrtc_sess* s, u64 type, u64* sid, wired_obuf* body) {
  *sid = chatrtc_bidi_next(s);
  chatrtc_ctl_send(c, s, *sid, type, wired_span_of(body->p, body->len));
}

void chatrtc_ctl_publish(chatrtc* c, chatrtc_sess* s, usz kind) {
  u8             name[CHATRTC_NAME_MAX], b[CHATRTC_CTL_MAX];
  wired_obuf     o = obuf_of(b, sizeof b);
  moqctl_publish m = {0};
  m.request_id     = chatrtc_rid_next(s);
  m.name.ns        = chatrtc_room_ns(s);
  m.name.name      = chatrtc_name(name, s->me, kind);
  m.track_alias    = (u64)chatrtc_tracks[kind].alias + s->me;
  if (chatrtc_is_video(kind)) {
    m.track_properties =
        wired_span_of(chatrtc_dyn_prop, sizeof chatrtc_dyn_prop);
  }
  moqctl_publish_encode(wired_mspan_of(b, sizeof b), &o.len, &m);
  chatrtc_ctl_request(c, s, MOQCTL_T_PUBLISH, &s->pub[kind].sid, &o);
}

/* PUBLISH_NAMESPACE / SUBSCRIBE_NAMESPACE on ns. */
static void chatrtc_ctl_ns(
    chatrtc* c, chatrtc_sess* s, u64 type, u64* sid, moqns_req* m) {
  u8         b[CHATRTC_CTL_MAX];
  wired_obuf o  = obuf_of(b, sizeof b);
  m->request_id = chatrtc_rid_next(s);
  moqns_req_encode(wired_mspan_of(b, sizeof b), &o.len, m);
  chatrtc_ctl_request(c, s, type, sid, &o);
}

void chatrtc_ctl_announce(chatrtc* c, chatrtc_sess* s, usz kind, u64* sid) {
  u8         name[CHATRTC_NAME_MAX];
  wired_span full = chatrtc_name(name, s->me, kind);
  moqns_req  m    = {0};
  m.ns            = chatrtc_room_ns(s);
  m.ns.fields[3]  = wired_span_of(name, 5);
  m.ns.n          = 4;
  if (kind != CHATRTC_CHAT) { /* "<id>", then "camera" without its slash */
    m.ns.fields[4] = bytes_sub(full, 6, full.n);
    m.ns.n         = 5;
  }
  chatrtc_ctl_ns(c, s, MOQNS_T_PUBLISH_NAMESPACE, sid, &m);
}

void chatrtc_ctl_discover(chatrtc* c, chatrtc_sess* s) {
  moqns_req m = {0};
  m.ns        = chatrtc_room_ns(s);
  chatrtc_ctl_ns(c, s, MOQNS_T_SUBSCRIBE_NAMESPACE, &s->subns_sid, &m);
}

/* Live from the next Object on, and a fill up to the newest one: every
 * Object once (draft-23 3.4). */
static void chatrtc_history(moqctl_params* p, u8* b, usz cap) {
  moqfetch_fill f        = {0};
  usz           n        = 0;
  f.has_filter           = 1;
  f.range.sk             = MOQCTL_RSK_REL_GROUP;
  f.range.start_group    = CHATRTC_FILL_START;
  p->items[0].type       = MOQCTL_PARAM_LOCATION_FILTER;
  p->items[0].enc        = MOQCTL_PENC_RANGELOC22;
  p->items[0].has_filter = 1;
  p->items[0].rl.sk      = MOQCTL_RSK_NEXT_OBJ;
  moqfetch_fill_put(wired_mspan_of(b, cap), &n, &f);
  p->items[1].type  = MOQCTL_PARAM_FILL_PARAMETERS;
  p->items[1].enc   = MOQCTL_PENC_FILL23;
  p->items[1].bytes = wired_span_of(b, n);
  p->n              = 2;
}

/* b as a subscription to mate j's track, before it is sent. */
static void chatrtc_sub_start(chatrtc_sess* s, usz j, usz kind) {
  chatrtc_sub* b = &s->mate[j].sub[kind];
  b->rid         = chatrtc_rid_next(s);
  b->alias       = (u64)chatrtc_tracks[kind].alias + chatrtc_mate_id(s, j);
  b->st          = CHATRTC_SUB_SENT;
  b->upd = b->dyn = b->ask = 0;
}

void chatrtc_ctl_subscribe(chatrtc* c, chatrtc_sess* s, usz j, usz kind) {
  u8               name[CHATRTC_NAME_MAX], fill[16], b[CHATRTC_CTL_MAX];
  wired_obuf       o   = obuf_of(b, sizeof b);
  chatrtc_sub*     sub = &s->mate[j].sub[kind];
  moqctl_subscribe m   = {0};
  chatrtc_sub_start(s, j, kind);
  m.request_id = sub->rid;
  m.name.ns    = chatrtc_room_ns(s);
  m.name.name  = chatrtc_name(name, chatrtc_mate_id(s, j), kind);
  if (kind == CHATRTC_CHAT && !sub->nofill) {
    chatrtc_history(&m.params, fill, sizeof fill);
  }
  moqctl_subscribe_encode(wired_mspan_of(b, sizeof b), &o.len, &m);
  chatrtc_ctl_request(c, s, MOQCTL_T_SUBSCRIBE, &sub->sid, &o);
}
