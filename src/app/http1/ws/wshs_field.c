#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"

/* RFC 9112 5.1 field lines and the RFC 6455 4.2.1 / 11.3 fields. */

typedef wshs_verdict (*wshs_fn)(wshs_st* st, wired_span v);

/* RFC 6455 11.3.1 / 11.3.5 (and RFC 9110 7.2 for Host): at most once. */
static wshs_verdict wshs_once(wired_span* slot, wired_span v) {
  if (slot->p) {
    return WSHS_400;
  }
  *slot = v;
  return WSHS_OK;
}

static wshs_verdict wshs_f_host(wshs_st* st, wired_span v) {
  return wshs_once(&st->r->host, v);
}

static wshs_verdict wshs_f_origin(wshs_st* st, wired_span v) {
  return wshs_once(&st->r->origin, v);
}

static wshs_verdict wshs_f_key(wshs_st* st, wired_span v) {
  return wshs_once(&st->r->key, v);
}

static wshs_verdict wshs_f_version(wshs_st* st, wired_span v) {
  return wshs_once(&st->ver, v);
}

static wshs_verdict wshs_f_upgrade(wshs_st* st, wired_span v) {
  st->upgrade |= wshs_list_has(v, "websocket");
  return WSHS_OK;
}

static wshs_verdict wshs_f_connection(wshs_st* st, wired_span v) {
  st->conn |= wshs_list_has(v, "upgrade");
  return WSHS_OK;
}

static wshs_verdict wshs_f_protocol(wshs_st* st, wired_span v) {
  return wshs_protos(st->r, v) ? WSHS_OK : WSHS_400;
}

/* May repeat (11.3.2); every line is checked, the first one kept. No
 * extension is negotiated, so the value is only validated. */
static wshs_verdict wshs_f_extensions(wshs_st* st, wired_span v) {
  if (!wshs_ext_ok(v)) {
    return WSHS_400;
  }
  st->r->ext = st->r->ext.p ? st->r->ext : v;
  return WSHS_OK;
}

static const struct {
  const char* name;
  wshs_fn     fn;
} wshs_ftab[] = {
    {"host", wshs_f_host},
    {"origin", wshs_f_origin},
    {"sec-websocket-key", wshs_f_key},
    {"sec-websocket-version", wshs_f_version},
    {"upgrade", wshs_f_upgrade},
    {"connection", wshs_f_connection},
    {"sec-websocket-protocol", wshs_f_protocol},
    {"sec-websocket-extensions", wshs_f_extensions},
};

/* Unknown fields are ignored (RFC 6455 4.2.1 item 10). */
static wshs_verdict wshs_dispatch(wshs_st* st, wired_span name, wired_span v) {
  for (usz i = 0; i < sizeof wshs_ftab / sizeof wshs_ftab[0]; i++) {
    if (ascii_dns_eq(name, wired_span_cstr(wshs_ftab[i].name))) {
      return wshs_ftab[i].fn(st, v);
    }
  }
  return WSHS_OK;
}

/* RFC 9112 5.1: field-name ":" OWS field-value OWS, the name a token with
 * no whitespace before the colon (so obs-fold lines fail as well). */
static int wshs_name_ok(wired_span line, usz c) {
  return c < line.n && wshs_token_ok(bytes_sub(line, 0, c));
}

wshs_verdict wshs_field(wshs_st* st, wired_span line) {
  usz c = bytes_find(line, 0, ':');
  if (!wshs_name_ok(line, c)) {
    return WSHS_400;
  }
  if (++st->nfields > WSHS_FIELDS_MAX) {
    return WSHS_431;
  }
  return wshs_dispatch(
      st, bytes_sub(line, 0, c), wshs_trim(bytes_sub(line, c + 1, line.n)));
}
