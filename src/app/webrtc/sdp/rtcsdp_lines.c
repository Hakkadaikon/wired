#include "app/webrtc/sdp/rtcsdp_impl.h"

/* The lines of RFC 8866 5: their order, and the grammar of those whose value
 * is not used (RFC 9429 5.8.1). */

static int rtcsdp_take_v(rtcsdp_parse* p, wired_span v) {
  (void)p;
  return wired_span_eq_cstr(v, "0");
}

static int rtcsdp_take_o(rtcsdp_parse* p, wired_span v) {
  usz        off = 0;
  wired_span id, ver;
  (void)rtcsdp_word(v, &off);
  id  = rtcsdp_word(v, &off);
  ver = rtcsdp_word(v, &off);
  return rtcsdp_words(v) == 6 && rtcsdp_num(id, (u64)-1, &p->o->sess_id) &&
         rtcsdp_num(ver, (u64)-1, &p->o->sess_ver);
}

static int rtcsdp_take_c(rtcsdp_parse* p, wired_span v) {
  (void)p;
  return rtcsdp_words(v) == 3;
}

static int rtcsdp_take_b(rtcsdp_parse* p, wired_span v) {
  u64 n;
  (void)p;
  return rtcsdp_token(rtcsdp_before(v, ':')) &&
         rtcsdp_num(rtcsdp_after(v, ':'), (u64)-1, &n);
}

/* Kept for the answer, which repeats it (RFC 3264 6). */
static int rtcsdp_take_t(rtcsdp_parse* p, wired_span v) {
  u64        a, b;
  wired_span stop;
  p->o->timing = v;
  return rtcsdp_lead_num(v, (u64)-1, &a, &stop) &&
         rtcsdp_num(stop, (u64)-1, &b);
}

static int rtcsdp_take_text(rtcsdp_parse* p, wired_span v) {
  (void)p;
  return v.n != 0;
}

/* Place of a line type within the session and within a section, 0 = not
 * allowed there; a repeatable one may follow itself. */
typedef struct {
  char        type;
  u8          session, media, repeats;
  rtcsdp_take take;
} rtcsdp_line_rule;

static const rtcsdp_line_rule rtcsdp_line_rules[] = {
    {'v', 1, 0, 0, rtcsdp_take_v},     {'o', 2, 0, 0, rtcsdp_take_o},
    {'s', 3, 0, 0, rtcsdp_take_text},  {'i', 4, 2, 0, rtcsdp_take_text},
    {'u', 5, 0, 0, rtcsdp_take_text},  {'e', 6, 0, 1, rtcsdp_take_text},
    {'p', 7, 0, 1, rtcsdp_take_text},  {'c', 8, 3, 1, rtcsdp_take_c},
    {'b', 9, 4, 1, rtcsdp_take_b},     {'t', 10, 0, 1, rtcsdp_take_t},
    {'r', 10, 0, 1, rtcsdp_take_text}, {'z', 11, 0, 0, rtcsdp_take_text},
    {'k', 12, 5, 0, rtcsdp_take_text}, {'a', 13, 6, 1, rtcsdp_take_a},
    {'m', 14, 7, 1, rtcsdp_take_m},
};
#define RTCSDP_LINE_RULES (sizeof rtcsdp_line_rules / sizeof *rtcsdp_line_rules)
#define RTCSDP_LINES_NEEDED 0x207u /* v, o, s, t: bits of the table above */

static int rtcsdp_has(wired_span l, u8 c) { return bytes_find(l, 0, c) < l.n; }

static int rtcsdp_line_shaped(wired_span l) {
  int stray = rtcsdp_has(l, 0) | rtcsdp_has(l, '\r');
  return l.n >= 2 && l.p[1] == '=' && !stray;
}

/* The rule of a line type, RTCSDP_LINE_RULES without one. */
static usz rtcsdp_rule_of(u8 type) {
  usz i = 0;
  while (i < RTCSDP_LINE_RULES && (u8)rtcsdp_line_rules[i].type != type) {
    i++;
  }
  return i;
}

/* The rule's place comes after the last line's, or repeats it. */
static int rtcsdp_rank_ok(const rtcsdp_parse* p, const rtcsdp_line_rule* r) {
  u8 rank = p->cur ? r->media : r->session;
  return rank && rank + r->repeats > p->rank;
}

static int rtcsdp_placed(rtcsdp_parse* p, const rtcsdp_line_rule* r) {
  if (!rtcsdp_rank_ok(p, r)) {
    return 0;
  }
  p->rank = p->cur ? r->media : r->session;
  return 1;
}

/* Its place in the line order as well; RTCSDP_LINE_RULES when it has none. */
static usz rtcsdp_rule_for(rtcsdp_parse* p, u8 type) {
  usz i = rtcsdp_rule_of(type);
  if (i < RTCSDP_LINE_RULES && !rtcsdp_placed(p, &rtcsdp_line_rules[i])) {
    return RTCSDP_LINE_RULES;
  }
  return i;
}

/* An unknown type refuses the whole description (RFC 8866 5). */
static int rtcsdp_take_line(rtcsdp_parse* p, wired_span l) {
  usz i =
      rtcsdp_line_shaped(l) ? rtcsdp_rule_for(p, l.p[0]) : RTCSDP_LINE_RULES;
  if (i >= RTCSDP_LINE_RULES) {
    return 0;
  }
  p->seen |= 1u << i;
  return rtcsdp_line_rules[i].take(p, bytes_sub(l, 2, l.n));
}

int rtcsdp_lines(rtcsdp_parse* p) {
  usz off        = 0;
  p->lvl[0].body = p->sdp;
  while (off < p->sdp.n) {
    rtcsdp_lvl* l;
    if (!rtcsdp_take_line(p, rtcsdp_line(p->sdp, &off))) {
      return 0;
    }
    l         = rtcsdp_cur_lvl(p); /* the one an m= line just opened */
    l->body.n = (usz)(p->sdp.p + u64_min(off, p->sdp.n) - l->body.p);
  }
  return (p->seen & RTCSDP_LINES_NEEDED) == RTCSDP_LINES_NEEDED;
}
