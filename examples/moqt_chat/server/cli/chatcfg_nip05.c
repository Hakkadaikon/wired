/* moqt_chat rooms: the NIP-05 lookup flags (room/chatroom.h).
 *
 *   --nip05-ca <pem>                 trust bundle (default
 *                                    /etc/ssl/certs/ca-certificates.crt)
 *   --nip05-resolver a.b.c.d:port    IPv4 DNS server (default: the first
 *                                    nameserver of /etc/resolv.conf)
 *   --nip05-e2e-pin 127.x.x.x:port   e2e tests only: every lookup connects
 *                                    here (the host must resolve to it) */

#include "common/fmt/fmt.h"
#include "common/platform/cliargs/cliargs.h"
#include "common/platform/debug/debug.h"
#include "common/platform/exit/exit.h"
#include "common/platform/fio/fio.h"
#include "moqt_chat/server/room/chatroom.h"

/* One decimal digit more of a port; past 65535 it stays out of range. */
static u32 chat_port_step(u32 p, u8 c) {
  int d = ascii_dec(c);
  return d < 0 || p > 65535 ? 1u << 20 : p * 10 + (u32)d;
}

/* s as a port 1..65535, else 0. */
static u16 chat_port_of(const char* s) {
  u32 p = 0;
  for (; *s; s++) {
    p = chat_port_step(p, (u8)*s);
  }
  return p <= 65535 ? (u16)p : 0;
}

static int chat_addr_ok(const char* ip, u8 out[4], u16 port) {
  return port && wired_cliargs_ipv4(ip, out);
}

/* "a.b.c.d:port" into ip and port; 0 when malformed. */
static int chat_ipv4_port(const char* v, u8 ip[4], u16* port) {
  char s[16];
  ssz  colon = wired_span_find(wired_span_cstr(v), ':');
  if (colon < 0 || colon >= (ssz)sizeof s) {
    return 0;
  }
  wired_span_to_cstr(s, sizeof s, wired_span_of((const u8*)v, (usz)colon));
  *port = chat_port_of(v + colon + 1);
  return chat_addr_ok(s, ip, *port);
}

/* Why a wired_fio_read failed (n < 0). */
static const char* chat_fio_why(ssz n) {
  return n == WIRED_FIO_ETOOBIG ? "larger than the buffer" : "unreadable";
}

/* A bundle that gave no root: re-read it once to say why, then die. */
static void chat_nip05_ca_die(const char* path, wired_mspan pem) {
  char msg[384];
  ssz  n = wired_fio_read(path, pem);
  wired_snprintf(
      msg, sizeof msg, "--nip05-ca %s: %s\n", path,
      n < 0 ? chat_fio_why(n) : "no usable root certificate");
  wired_die(msg);
}

/* The trust bundle; a bundle with no usable root is fatal. */
static void chat_nip05_ca(chatroom_nip05* c, int argc, char** argv) {
  static u8            pem[WIRED_HTTPS_TRUST_PEM_MAX];
  static u8            der[WIRED_HTTPS_TRUST_DER_MAX];
  static castore_entry roots[WIRED_HTTPS_TRUST_ROOTS];
  static castore       store;
  char                 line[96];
  usz                  skipped = 0, n;
  const char*          path    = wired_cliargs_str(
      argc, argv, "--nip05-ca", "/etc/ssl/certs/ca-certificates.crt");
  castore_init(&store, roots, WIRED_HTTPS_TRUST_ROOTS);
  n = wired_https_load_trust(
      path, wired_mspan_of(pem, sizeof pem), wired_mspan_of(der, sizeof der),
      &store, &skipped);
  if (!n) {
    chat_nip05_ca_die(path, wired_mspan_of(pem, sizeof pem));
  }
  wired_snprintf(
      line, sizeof line, "moqt rooms: nip05 roots=%llu skipped=%llu\n", (u64)n,
      (u64)skipped);
  wired_log_str(line);
  c->opt.trust = &store;
}

static int chat_ns_of(ssz n, const u8* text, dnsstub_ns* ns) {
  return n >= 0 &&
         wired_dnsstub_resolvconf_first_ns(wired_span_of(text, (usz)n), ns);
}

/* The first nameserver of /etc/resolv.conf (IPv4 or IPv6); 8 KiB is far
 * more than a resolv.conf holds, a larger one is refused by name. */
static void chat_nip05_resolvconf(dnsstub_ns* ns) {
  static u8 buf[8192];
  char      msg[128];
  ssz n = wired_fio_read("/etc/resolv.conf", wired_mspan_of(buf, sizeof buf));
  if (chat_ns_of(n, buf, ns)) {
    return;
  }
  wired_snprintf(
      msg, sizeof msg, "/etc/resolv.conf: %s; give --nip05-resolver\n",
      n < 0 ? chat_fio_why(n) : "no usable nameserver line");
  wired_die(msg);
}

static void chat_nip05_resolver(chatroom_nip05* c, int argc, char** argv) {
  const char* v  = wired_cliargs_str(argc, argv, "--nip05-resolver", 0);
  dnsstub_ns* ns = &c->opt.ns;
  if (!v) {
    chat_nip05_resolvconf(ns);
    return;
  }
  ns->family = WIRED_AF_INET;
  if (!chat_ipv4_port(v, ns->ip, &ns->port)) {
    wired_die("--nip05-resolver: expected a.b.c.d:port\n");
  }
}

/* D7 of tasks/https-client-plan.md: the pin is loopback only. */
static int chat_pin_ok(const char* v, wired_https_opt* o) {
  return chat_ipv4_port(v, o->pin_ip, &o->pin_port) && o->pin_ip[0] == 127;
}

static void chat_nip05_pin(chatroom_nip05* c, int argc, char** argv) {
  const char* v = wired_cliargs_str(argc, argv, "--nip05-e2e-pin", 0);
  if (!v) {
    return;
  }
  if (!chat_pin_ok(v, &c->opt)) {
    wired_die("--nip05-e2e-pin: expected 127.x.x.x:port (loopback only)\n");
  }
  wired_log_str(
      "moqt rooms: WARNING --nip05-e2e-pin: NIP-05 lookups connect to the "
      "pin (e2e tests only)\n");
}

void chatroom_nip05_flags(chatroom_nip05* c, int argc, char** argv) {
  c->opt.timeout_ms = CHATROOM_NIP05_TIMEOUT_MS;
  chat_nip05_ca(c, argc, argv);
  chat_nip05_resolver(c, argc, argv);
  chat_nip05_pin(c, argc, argv);
}
