/* moqt_interop's --authority flag (moqiop_authority.h). */

#include "moqt_interop/moqiop_authority.h"

#include "app/moqt/uri/moquri.h"

static wired_moquri_authority g_moqiop_authority;

void moqiop_authority_policy(wired_moqt_hub* hub, int argc, char** argv) {
  const char* uri = wired_cliargs_str(argc, argv, "--authority", 0);
  if (!uri) {
    return;
  }
  if (!wired_moquri_authority_set(
          &g_moqiop_authority,
          wired_span_of((const u8*)uri, wired_cstr_len(uri)))) {
    wired_die("--authority: not a moqt:// URI\n");
  }
  hub->raw_policy.accept_authority = wired_moquri_accept_authority;
  hub->raw_policy.ctx              = &g_moqiop_authority;
}
