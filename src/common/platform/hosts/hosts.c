#include "common/platform/hosts/hosts.h"

#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/fio/fio.h"

/* shortcut: a larger hosts file reads as a miss; raise if a host needs it.
 * Container hosts files are a handful of lines. */
#define HOSTS_FILE_CAP 4096

static int hosts_ws(u8 c) { return c == ' ' || c == '\t' || c == '\r'; }

static int hosts_more(wired_span l, usz i) { return i < l.n; }

static usz hosts_skip(wired_span l, usz i) {
  while (hosts_more(l, i) && hosts_ws(l.p[i])) {
    i++;
  }
  return i;
}

static usz hosts_tok_end(wired_span l, usz i) {
  while (hosts_more(l, i) && !hosts_ws(l.p[i])) {
    i++;
  }
  return i;
}

/* Some whitespace-separated token of l from i on equals name. */
static int hosts_names_have(wired_span l, usz i, wired_span name) {
  while ((i = hosts_skip(l, i)) < l.n) {
    usz e = hosts_tok_end(l, i);
    if (bytes_span_eq(wired_span_of(l.p + i, e - i), name)) {
      return 1;
    }
    i = e;
  }
  return 0;
}

/* One comment-stripped line: "addr name...", addr an IPv4 literal. */
static int hosts_line(wired_span l, wired_span name, u8 out[4]) {
  usz s = hosts_skip(l, 0);
  usz e = hosts_tok_end(l, s);
  u8  ip[4];
  if (!iptext_v4_parse(wired_span_of(l.p + s, e - s), ip)) {
    return 0;
  }
  if (!hosts_names_have(l, e, name)) {
    return 0;
  }
  bytes_memcpy(out, ip, sizeof ip);
  return 1;
}

int hosts_find_v4(wired_span text, const char* name, u8 out[4]) {
  wired_span n = wired_span_of((const u8*)name, wired_cstr_len(name));
  usz        i = 0;
  while (i < text.n) {
    usz        e = bytes_find(text, i, '\n');
    wired_span l = wired_span_of(text.p + i, e - i);
    l.n          = bytes_find(l, 0, '#');
    if (hosts_line(l, n, out)) {
      return 1;
    }
    i = e + 1;
  }
  return 0;
}

int hosts_file_v4(const char* path, const char* name, u8 out[4]) {
  u8         buf[HOSTS_FILE_CAP];
  wired_span t = wired_fio_read_span(path, wired_mspan_of(buf, sizeof buf));
  return hosts_find_v4(t, name, out);
}
