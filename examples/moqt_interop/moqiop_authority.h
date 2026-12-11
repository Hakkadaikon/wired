/* moqt_interop's --authority flag (moqiop_authority.c), split from
 * wired_server.c so the tests can drive it. */
#ifndef MOQT_INTEROP_AUTHORITY_H
#define MOQT_INTEROP_AUTHORITY_H

#include "app/moqt/run/moqtrun.h"
#include "wired.h"

/* --authority moqt://host[:port]: hub's raw-QUIC policy accepts only that
 * canonical AUTHORITY. Absent leaves hub untouched; a value that is not a
 * moqt:// URI dies at startup, so the setting is never silently dead. */
void moqiop_authority_policy(wired_moqt_hub* hub, int argc, char** argv);

#endif
