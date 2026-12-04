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
/* Frees every ring slot of s (its views died with the session). */
void chatlive_release(wired_wt_session* s);

#endif
