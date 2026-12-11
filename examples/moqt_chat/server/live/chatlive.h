/* moqt_chat's live layer (live/chatlive.c): the per-session staging ring
 * behind the hub's send_uni2. The ring is the one state outside the
 * chatsrv context, because wired_moqt_io.send_uni2 has no ctx. Depends on
 * the SDK only. */
#ifndef MOQT_CHAT_LIVE_H
#define MOQT_CHAT_LIVE_H

#include "wired.h"

/* wired_moqt_io.send_uni2: one live fragment staged in the session's
 * ring, opened as a uni stream; -1 when no slot is free or it does not
 * fit. */
i64 chatlive_send_uni2(wired_wt_session* s, wired_span head, wired_span body);
/* The bytes a uni stream starts with before the hub's own: nothing on raw
 * QUIC (draft-ietf-moq-transport-22 6.3), the WebTransport stream signal
 * otherwise. 1 and *n set on success (*n is 0 for raw), 0 when the signal
 * does not fit cap. */
int chatlive_prefix(int raw, u64 connect_stream_id, u8* buf, usz cap, usz* n);
/* Frees every ring slot of s (its views died with the session). */
void chatlive_release(wired_wt_session* s);

#endif
