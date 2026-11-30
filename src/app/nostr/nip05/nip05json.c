/* NIP-05 nostr.json `names` lookup on the nostrev lexer (nip05json.h). */

#include "app/nostr/nip05/nip05json.h"

/* The cursor and string lexer are nostrev's internal API: reused rather
 * than a second JSON string decoder (escapes, surrogates, UTF-8 checks). */
#include "app/nostr/event/nostrev_impl.h"

/* The lexer plus the lookup state; lx comes first, so the nostrev_item
 * callbacks, which get &lx, cast back to the whole. */
typedef struct {
  nostrev_lx  lx;
  wired_span  name;
  nostrev_str val;
  int         found;
} nip05json_lx;

/* ----- skipping a value nip05json does not need -----
 * Like nostrev_skip, but a number may be any RFC 8259 6 number (sign,
 * fraction, exponent): other members of a real nostr.json are not
 * NIP-01 event fields. Nesting stays capped at NOSTREV_MAX_DEPTH. */

static int nip05json_skip(nostrev_lx* lx);

static int nip05json_digit(int c) { return (u32)(c - '0') < 10; }

static int nip05json_numch(int c) {
  static const char set[] = "0123456789+-.eE";
  wired_span        s     = wired_span_of((const u8*)set, sizeof set - 1);
  return c > 0 && bytes_find(s, 0, (u8)c) < s.n;
}

/* Lenient: a '-' or digit, then number characters, ending in a digit
 * (so "-", "1." and "1e" fail; shortcut: "1-2" passes, it is skipped). */
static int nip05json_numhead(int c) { return c == '-' || nip05json_digit(c); }

static int nip05json_num(nostrev_lx* lx) {
  if (!nip05json_numhead(nostrev_peek(lx))) {
    return 0;
  }
  while (nip05json_numch(nostrev_peek(lx))) {
    lx->i++;
  }
  return nip05json_digit(lx->s[lx->i - 1]);
}

static int nip05json_str(nostrev_lx* lx) {
  nostrev_str s;
  usz         mark = lx->olen;
  int         ok   = nostrev_lex_str(lx, &s);
  lx->olen         = mark;
  return ok;
}

static int nip05json_nest(nostrev_lx* lx, int close, nostrev_item item) {
  int ok;
  if (++lx->depth > NOSTREV_MAX_DEPTH) {
    return 0;
  }
  lx->i++; /* the opening bracket */
  ok = nostrev_list(lx, close, item);
  lx->depth--;
  return ok;
}

static int nip05json_arr(nostrev_lx* lx) {
  return nip05json_nest(lx, ']', nip05json_skip);
}

static int nip05json_pair(nostrev_lx* lx) {
  return nip05json_str(lx) && nostrev_colon(lx) && nip05json_skip(lx);
}

static int nip05json_obj(nostrev_lx* lx) {
  return nip05json_nest(lx, '}', nip05json_pair);
}

static int nip05json_true(nostrev_lx* lx) { return nostrev_lit(lx, "true", 4); }

static int nip05json_false(nostrev_lx* lx) {
  return nostrev_lit(lx, "false", 5);
}

static int nip05json_null(nostrev_lx* lx) { return nostrev_lit(lx, "null", 4); }

/* Dispatch on the first byte; anything else must be a number. */
static int nip05json_skip(nostrev_lx* lx) {
  static const struct {
    int          c;
    nostrev_item fn;
  } kinds[] = {
      {'"', nip05json_str},  {'[', nip05json_arr},   {'{', nip05json_obj},
      {'t', nip05json_true}, {'f', nip05json_false}, {'n', nip05json_null},
  };
  int c = nostrev_peek(lx);
  for (usz k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
    if (kinds[k].c == c) {
      return kinds[k].fn(lx);
    }
  }
  return nip05json_num(lx);
}

/* ----- the lookup ----- */

static int nip05json_key(nostrev_lx* lx, nostrev_str* k) {
  return nostrev_lex_str(lx, k) && nostrev_colon(lx);
}

static int nip05json_is(const nostrev_lx* lx, nostrev_str k, wired_span s) {
  return bytes_span_eq(wired_span_of(lx->out + k.off, k.len), s);
}

/* names[name] must be a string; its decoded bytes stay in the buffer. */
static int nip05json_hit(nip05json_lx* j) {
  j->found = 1;
  return nostrev_lex_str(&j->lx, &j->val);
}

/* One member of names. */
static int nip05json_name(nostrev_lx* lx) {
  nip05json_lx* j = (nip05json_lx*)lx;
  nostrev_str   k;
  usz           mark = lx->olen;
  int           hit;
  if (!nip05json_key(lx, &k)) {
    return 0;
  }
  hit      = nip05json_is(lx, k, j->name);
  lx->olen = mark;
  return hit ? nip05json_hit(j) : nip05json_skip(lx);
}

/* The names object; a later "names" replaces an earlier one. */
static int nip05json_names(nostrev_lx* lx) {
  ((nip05json_lx*)lx)->found = 0;
  return nostrev_take(lx) == '{' && nostrev_list(lx, '}', nip05json_name);
}

/* One top-level member: names, or anything else validated and skipped. */
static int nip05json_member(nostrev_lx* lx) {
  nostrev_str k;
  usz         mark = lx->olen;
  int         is_names;
  if (!nip05json_key(lx, &k)) {
    return 0;
  }
  is_names = nip05json_is(lx, k, wired_span_of((const u8*)"names", 5));
  lx->olen = mark;
  return is_names ? nip05json_names(lx) : nip05json_skip(lx);
}

static int nip05json_doc(nostrev_lx* lx) {
  nostrev_ws(lx);
  if (nostrev_take(lx) != '{' || !nostrev_list(lx, '}', nip05json_member)) {
    return 0;
  }
  nostrev_ws(lx);
  return lx->i == lx->n;
}

int nip05json_lookup(
    wired_span json, wired_span name, u8* buf, usz cap, wired_span* value) {
  nip05json_lx j = {
      .lx = {.s = json.p, .n = json.n, .out = buf, .cap = cap}, .name = name};
  if (!nip05json_doc(&j.lx)) {
    return -1;
  }
  *value = wired_span_of(buf + j.val.off, j.val.len);
  return j.found;
}
