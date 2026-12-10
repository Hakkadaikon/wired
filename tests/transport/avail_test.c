#include "transport/version/versmgr/avail.h"

#include "test.h"
#include "transport/version/version/version.h"

void test_avail(void) {
  vers_set s;
  vers_init_mask(&s, 0);

  /* supports v1 and v2, not unknown */
  CHECK(vers_supports(&s, VERSION_1) == 1);
  CHECK(vers_supports(&s, VERSION_2) == 1);
  CHECK(vers_supports(&s, 0x00000005u) == 0);

  /* RFC 9368 2.3: the versions a compatible negotiation may move to are the
   * preferred ones that are also accepted; none by default. */
  vers_init_prefer(&s, 0, 0);
  CHECK(s.n == 0);
  vers_init_prefer(&s, 0, WIRED_VERSIONS_V2);
  CHECK(s.n == 1 && s.versions[0] == VERSION_2);
  vers_init_prefer(&s, 0, WIRED_VERSIONS_V1 | WIRED_VERSIONS_V2);
  CHECK(s.n == 2 && s.versions[0] == VERSION_2 && s.versions[1] == VERSION_1);
  vers_init_prefer(&s, WIRED_VERSIONS_V1, WIRED_VERSIONS_V2);
  CHECK(s.n == 0);
  vers_init_prefer(&s, WIRED_VERSIONS_V2, WIRED_VERSIONS_V2);
  CHECK(s.n == 1 && s.versions[0] == VERSION_2);
}
