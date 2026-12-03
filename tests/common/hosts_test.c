#include "common/platform/hosts/hosts.h"

#include "test.h"
#include "test_sys.h"

/* hosts(5) lookup for --bind/WIRED_BIND hostnames. Test list:
 * - name on an IPv4 line -> that address
 * - several names on one line, name not first -> match
 * - no line names it -> 0
 * - commented-out line / trailing comment -> skipped
 * - IPv6 line naming it -> skipped, the later IPv4 line wins
 * - first matching IPv4 line wins over a later one
 * - name a substring/prefix of a listed name -> no match
 * - file wrapper: fixture file -> match; missing file -> 0 */

#define HOSTST_AT_FDCWD (-100)
#define HOSTST_O_CREATE_WR 0x241u /* O_WRONLY|O_CREAT|O_TRUNC */

static const char hostst_path[] = "build/hosts_test.tmp";

static wired_span hostst_text(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

static int hostst_find(const char* text, const char* name, u8 out[4]) {
  return hosts_find_v4(hostst_text(text), name, out);
}

static void test_hosts_match(void) {
  u8 ip[4] = {0};
  CHECK(hostst_find("127.0.0.1 localhost\n10.0.0.7\tfly\n", "fly", ip) == 1);
  CHECK(ip[0] == 10 && ip[1] == 0 && ip[2] == 0 && ip[3] == 7);
  CHECK(hostst_find("10.0.0.8 fly\r\n", "fly", ip) == 1); /* CRLF file */
  CHECK(ip[3] == 8);
}

static void test_hosts_multi_names(void) {
  u8 ip[4] = {0};
  CHECK(hostst_find("172.19.0.3  a  b fly-global-services c", "c", ip) == 1);
  CHECK(ip[0] == 172 && ip[3] == 3);
  CHECK(
      hostst_find(
          "172.19.0.3 a fly-global-services\n", "fly-global-services", ip) ==
      1);
}

static void test_hosts_no_match(void) {
  u8 ip[4] = {9, 9, 9, 9};
  CHECK(hostst_find("127.0.0.1 localhost\n", "fly", ip) == 0);
  CHECK(hostst_find("", "fly", ip) == 0);
  CHECK(ip[0] == 9); /* untouched on a miss */
}

static void test_hosts_comments(void) {
  u8 ip[4] = {0};
  CHECK(hostst_find("# 10.0.0.1 fly\n10.0.0.2 x # fly\n", "fly", ip) == 0);
  CHECK(hostst_find("#10.0.0.1 fly\n10.0.0.3 fly # old\n", "fly", ip) == 1);
  CHECK(ip[3] == 3);
}

static void test_hosts_ipv6_skipped(void) {
  u8 ip[4] = {0};
  CHECK(hostst_find("fdaa::1 fly\n10.0.0.4 fly\n", "fly", ip) == 1);
  CHECK(ip[3] == 4);
}

static void test_hosts_first_wins(void) {
  u8 ip[4] = {0};
  CHECK(hostst_find("10.0.0.5 fly\n10.0.0.6 fly\n", "fly", ip) == 1);
  CHECK(ip[3] == 5);
}

static void test_hosts_substring(void) {
  u8 ip[4] = {0};
  CHECK(hostst_find("10.0.0.1 fly-global-services\n", "fly", ip) == 0);
  CHECK(hostst_find("10.0.0.1 fly\n", "fly-global-services", ip) == 0);
  CHECK(hostst_find("10.0.0.1 xfly\n", "fly", ip) == 0);
}

static void test_hosts_file(void) {
  static const char text[] = "127.0.0.1 localhost\n10.9.8.7 fly\n";
  u8                ip[4]  = {0};
  i64               fd     = syscall6(
      SYS_openat, HOSTST_AT_FDCWD, (i64)hostst_path, HOSTST_O_CREATE_WR, 0600,
      0, 0);
  CHECK(fd >= 0);
  CHECK(
      syscall3(SYS_write, fd, text, sizeof text - 1) == (i64)(sizeof text - 1));
  syscall1(SYS_close, fd);
  CHECK(hosts_file_v4(hostst_path, "fly", ip) == 1);
  CHECK(ip[0] == 10 && ip[3] == 7);
  syscall3(TEST_SYS_unlinkat, HOSTST_AT_FDCWD, hostst_path, 0);
  CHECK(hosts_file_v4(hostst_path, "fly", ip) == 0);
}

void test_hosts(void) {
  test_hosts_match();
  test_hosts_multi_names();
  test_hosts_no_match();
  test_hosts_comments();
  test_hosts_ipv6_skipped();
  test_hosts_first_wins();
  test_hosts_substring();
  test_hosts_file();
}
