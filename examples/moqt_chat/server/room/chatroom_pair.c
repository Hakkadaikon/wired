/* moqt_chat rooms: a key's two sessions -- the overlap seat of a
 * transport switch or crash-rejoin, its retired member and the "replaced"
 * close (room/chatroom.h). */

#include "moqt_chat/server/room/chatroom_impl.h"

static int chatroom_key_is(const chatroom_member* m, wired_span pk) {
  return m->has_pk &&
         bytes_span_eq(wired_span_of(m->pk, CHATROOM_HOST_LEN), pk);
}

usz chatroom_key_count(const chatroom* r, wired_span pk) {
  usz k = 0;
  for (usz i = 0; i < r->n; i++) {
    k += (usz)chatroom_key_is(&r->m[i], pk);
  }
  return k;
}

static int chatroom_twin_is(
    const chatroom_member* o, const chatroom_member* m) {
  return o != m && m->has_pk &&
         chatroom_key_is(o, wired_span_of(m->pk, CHATROOM_HOST_LEN));
}

chatroom_member* chatroom_twin(chatroom* r, const chatroom_member* m) {
  for (usz i = 0; i < r->n; i++) {
    if (chatroom_twin_is(&r->m[i], m)) {
      return &r->m[i];
    }
  }
  return 0;
}

static int chatroom_retired_is(const chatroom_member* m, wired_span pk) {
  return m->claim == CHATROOM_RETIRED && chatroom_key_is(m, pk);
}

usz chatroom_retired_index(const chatroom* r, wired_span pk) {
  usz i = 0;
  while (i < r->n && !chatroom_retired_is(&r->m[i], pk)) {
    i++;
  }
  return i;
}

u32 chatroom_people(const chatroom* r) { return (u32)(r->n - r->dup); }

/* A seated key's second session (a transport switch, or a rejoin while
 * its crashed session holds the seat until the idle timeout) takes the
 * overlap seat, full room or not. A third replaces the pair's retired one
 * (quick reloads) and is refused while neither is (a switch in progress). */
static int chatroom_overlap_ok(const chatroom* r, usz k, wired_span pk) {
  return k == 1 ? r->n <= CHATROOM_PEOPLE
                : chatroom_retired_index(r, pk) < r->n;
}

chatroom_reason chatroom_overlap(const chatroom* r, usz k, wired_span pk) {
  return chatroom_overlap_ok(r, k, pk) ? CHATROOM_R_NONE : CHATROOM_R_ROOM_FULL;
}

/* Detaches s and closes it "replaced": its key's newer session holds the
 * id, and its client reconnects. */
static void chatroom_replace(chatroom_table* t, wired_wt_session* s) {
  chatroom_detach(t, s);
  chatroom_refuse(t, s, CHATROOM_R_REPLACED);
}

void chatroom_evict_retired(chatroom_table* t, chatroom* r, wired_span pk) {
  usz i = chatroom_retired_index(r, pk);
  if (i < r->n) {
    chatroom_replace(t, r->m[i].s);
  }
}

/* A retired twin left alone could never publish again, so it goes too. */
void chatroom_leave_pair(
    chatroom_table* t, chatroom* r, chatroom_member* m, chatroom_member* o) {
  wired_wt_session* os = o->claim == CHATROOM_RETIRED ? o->s : 0;
  chatroom_drop(r, m);
  r->dup--;
  if (os) {
    chatroom_replace(t, os);
  }
}
