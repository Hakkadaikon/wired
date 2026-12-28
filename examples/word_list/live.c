/* word_list's live source (--live-log), for bench/sched only: a stand-in for a
 * media sender. Each track is a row of streams, one per group of 2 s, and each
 * stream a row of objects that appear 33 ms after each other. */

#include "word_list.h"

#define LIVE_GROUP_MS 2000
#define LIVE_GROUP_OBJECTS 60
#define LIVE_LEAD_MS 300 /* the requests are there before the first object */

/* Bytes of a group's first object and of the others: 2.5 Mbit/s together. */
typedef struct {
  u32 first, rest;
} live_track;

static const live_track g_live_tracks[] = {
    {60000, 7900}, /* video, with a key frame */
    {1500, 1500},  /* small video */
    {120, 120},    /* audio */
};

/* One stream's request, decoded. */
typedef struct {
  live_track size;
  u64        start_ms;
} live_group;

static u64 g_live_t0;

/* "/live/<track>/<group>", one digit each. */
static live_group live_group_of(wired_span path) {
  usz track = (usz)(path.p[6] - '0');
  if (!g_live_t0) {
    g_live_t0 = clock_mono_ms() + LIVE_LEAD_MS;
  }
  return (live_group){
      g_live_tracks[track % 3],
      g_live_t0 + (u64)(path.p[8] - '0') * LIVE_GROUP_MS};
}

/* The object that starts at offset at of the stream. */
static u64 live_object_at(const live_track* t, u64 at) {
  return at < t->first ? 0 : 1 + (at - t->first) / t->rest;
}

static void live_log(const char* log, wired_span path, u64 end, u64 now) {
  char line[96];
  usz  n = wired_cstr_append(line, sizeof line, 0, path);
  n += (usz)wired_snprintf(line + n, sizeof line - n, " %llu %llu\n", end, now);
  wired_fio_append(log, wired_span_of((const u8*)line, n));
}

/* Object k of g exists by now and fits into body. */
static int live_ready(
    const live_group* g, u64 k, usz size, const wired_obuf* body, u64 now) {
  return k < LIVE_GROUP_OBJECTS &&
         now >= g->start_ms + k * LIVE_GROUP_MS / LIVE_GROUP_OBJECTS &&
         size <= body->cap - body->len;
}

int wl_is_live(const app_config* cfg, wired_span path) {
  return cfg->live_log && path.n == 9 && path.p[1] == 'l';
}

/* The objects that are due. Byte 0 of a stream belongs to none: it starts the
 * response before there are any. */
u64 wl_serve_live(
    const app_config* cfg,
    wired_span        path,
    u64               offset,
    wired_obuf*       body,
    int*              more) {
  live_group g   = live_group_of(path);
  u64        now = clock_mono_ms();
  u64        k   = offset ? live_object_at(&g.size, offset - 1) : 0;
  usz        size;
  body->len = offset == 0;
  while (size = k ? g.size.rest : g.size.first,
         live_ready(&g, k, size, body, now)) {
    body->len += size;
    live_log(cfg->live_log, path, offset + body->len, now);
    k++;
  }
  *more = k < LIVE_GROUP_OBJECTS;
  return 200;
}
