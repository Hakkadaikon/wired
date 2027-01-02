#ifndef WEBRTC_RTCSDP_IMPL_H
#define WEBRTC_RTCSDP_IMPL_H

/* Internal to the rtcsdp*.c pieces of this directory. */

#include "app/webrtc/sdp/rtcsdp.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"

#define RTCSDP_MID_URI "urn:ietf:params:rtp-hdrext:sdes:mid"

/* Its ID only matters on the way out and for the section it is in, so one
 * that is not in 1 to 14 is not remapped: the offer does without. */
#define RTCSDP_TCC_URI                         \
  "http://www.ietf.org/id/draft-holmer-rmcat-" \
  "transport-wide-cc-extensions-01"
#define RTCSDP_FB_ALL 63u /* every RTCSDP_FB_* */

#define RTCSDP_SETUP_NONE 0
#define RTCSDP_SETUP_OK 1  /* actpass or active: we can be passive */
#define RTCSDP_SETUP_BAD 2 /* passive or holdconn */

/* The bandwidth types that are read (RFC 8866 5.8, RFC 3890 6, RFC 3556 2),
 * by place in rtcsdp_lvl.bw. */
enum {
  RTCSDP_BW_CT,
  RTCSDP_BW_AS,
  RTCSDP_BW_TIAS,
  RTCSDP_BW_RS,
  RTCSDP_BW_RR,
  RTCSDP_BW_TYPES
};

/* mid_ext while the extension waits for a free ID (RFC 8285 7). */
#define RTCSDP_EXT_REMAP 255

/* Attributes of one level: the session's, or one section's (the transport
 * ones are the BUNDLE address's, RFC 9143 7.1.3).
 * views: ufrag=caller, pwd=caller, tls_id=caller, ice_options=caller,
 * body=caller */
typedef struct {
  wired_span ufrag, pwd, tls_id, ice_options;
  wired_span body; /* the section's lines, from the value of m= on */
  u8         fp[32];
  u8         has_fp, setup, mux, mux_only, rsize, bundle_only;
  u8         has_sctp; /* a=sctp-port seen */
  u8         pt_at;    /* rtcsdp_fmt_at of media.pt; 255 = none */
  u16        port;
  u16        sctp_port;
  u32        max_msg;
  u8         bw_has;              /* bit per entry of bw that is set */
  u32        bw[RTCSDP_BW_TYPES]; /* as written, at most 2^32 - 2 */
} rtcsdp_lvl;

/* The parser. Index 0 of lvl is the session, i + 1 is o->m[i]; cur is the
 * level being read, and def takes the session's media attributes.
 * views: sdp=caller, group=caller */
typedef struct {
  rtcsdp_offer* o;
  wired_span    sdp;
  wired_span    group; /* the first BUNDLE group's mids */
  u8            has_group;
  u8            cur, rank; /* rank: place of the last line in its level */
  u32           seen;      /* bit per session line type */
  u16           ext_used;  /* bit per extension ID 1 to 14 of the offer */
  u8            fmt_at[128], fmt_n; /* see rtcsdp_fmt_at */
  rtcsdp_media  def;
  rtcsdp_lvl    lvl[RTCSDP_MEDIA_MAX + 1];
} rtcsdp_parse;

/* An answer being written; full once something did not fit. */
typedef struct {
  const rtcsdp_offer* o;
  const rtcsdp_local* l;
  wired_obuf*         out;
  int                 full;
} rtcsdp_w;

static inline int rtcsdp_is_rtp(const rtcsdp_media* m) {
  return m->kind == RTCSDP_AUDIO || m->kind == RTCSDP_VIDEO;
}

/* A line or attribute value; 0 = malformed. */
typedef int (*rtcsdp_take)(rtcsdp_parse* p, wired_span v);

/* The word at *off (up to the next space), *off past it. An empty word means
 * the end, or a doubled space. */
wired_span rtcsdp_word(wired_span s, usz* off);
/* How many words s has; 0 when empty, or when one of them is. */
usz rtcsdp_words(wired_span s);
/* ok holds for every byte of s. */
int rtcsdp_all(wired_span s, int (*ok)(u8 c));
/* Digits only, at least one. */
int rtcsdp_digits(wired_span s);
/* All digits, value at most max. */
int rtcsdp_num(wired_span s, u64 max, u64* out);
/* A token of RFC 8866 9, not empty. */
int rtcsdp_token(wired_span s);
/* No byte outside 0x21-0x7e; empty is fine. */
int rtcsdp_visible(wired_span s);
/* rtcsdp_words(), 0 as well when a word has a byte outside 0x21-0x7e. */
usz rtcsdp_visible_words(wired_span s);
/* s up to the first c (all of s without one). */
wired_span rtcsdp_before(wired_span s, u8 c);
/* s after the first c, empty without one. */
wired_span rtcsdp_after(wired_span s, u8 c);
/* The next line of s without its CRLF or LF. */
wired_span rtcsdp_line(wired_span s, usz* off);
/* The number before a space ("111 minptime=10"), *rest what follows it. */
int rtcsdp_lead_num(wired_span v, u64 max, u64* out, wired_span* rest);

/* The level and media being read. */
rtcsdp_lvl*   rtcsdp_cur_lvl(rtcsdp_parse* p);
rtcsdp_media* rtcsdp_cur_media(rtcsdp_parse* p);

/* rtcsdp_lines.c: every line, in order, into p. */
int rtcsdp_lines(rtcsdp_parse* p);
/* Place of payload type pt among the formats of the section being read, 1 the
 * first; 0 = not one of them. In rtcsdp_mline.c. */
int rtcsdp_fmt_at(const rtcsdp_parse* p, u64 pt);
/* rtcsdp_mline.c: m=, which opens the next section. */
int rtcsdp_take_m(rtcsdp_parse* p, wired_span v);
/* rtcsdp_attr.c: the value of a=. */
int rtcsdp_take_a(rtcsdp_parse* p, wired_span v);
/* rtcsdp_bw.c: b=, and the limits of section i and of the session. */
int  rtcsdp_take_b(rtcsdp_parse* p, wired_span v);
void rtcsdp_limits(rtcsdp_parse* p, usz i);
void rtcsdp_total(rtcsdp_parse* p);
/* b=AS for a b=TIAS of bps: what RFC 9429 5.10 turns into it again. */
u64 rtcsdp_as_of(u32 bps);
/* rtcsdp_param.c: the numbers among the parameters of m's format. */
void rtcsdp_params(rtcsdp_media* m);
int  rtcsdp_take_ptime(rtcsdp_parse* p, wired_span v);
/* The next of params, which ";" separates, without the spaces before it. */
wired_span rtcsdp_next_param(wired_span* params);
/* rtcsdp_ext.c: a=extmap, and an ID for the MID extension that came with one
 * of the extended range. */
int  rtcsdp_take_extmap(rtcsdp_parse* p, wired_span v);
void rtcsdp_ext_settle(rtcsdp_parse* p);
/* The extension and a=rtcp-fb only count together. */
void rtcsdp_ext_pair(rtcsdp_media* m);
/* rtcsdp_rtp.c: the attributes of RTP sections. */
int rtcsdp_take_rtpmap(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_fmtp(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_fb(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_ssrc(rtcsdp_parse* p, wired_span v);
/* m's fmtp and fb, known only once its payload type is. */
void rtcsdp_rescan(rtcsdp_media* m, wired_span body);
/* The text of a=rtcp-fb for bit i of RTCSDP_FB_*, 0 past the last. */
const char* rtcsdp_fb_text(usz i);
/* rtcsdp_transport.c: the attributes of a BUNDLE transport. */
int rtcsdp_take_ufrag(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_pwd(rtcsdp_parse* p, wired_span v);
/* A tls-id of 20-255 characters (RFC 8842 4). */
int rtcsdp_tls_id(wired_span v);
int rtcsdp_take_tls_id(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_setup(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_fp(rtcsdp_parse* p, wired_span v);
int rtcsdp_take_cand(rtcsdp_parse* p, wired_span v);
/* The transport of section i, session values filled in, into o; 0 when it
 * cannot be used. */
int rtcsdp_transport(rtcsdp_parse* p, usz i);
/* rtcsdp_settle.c: drop the usable sections that cannot join the tagged one,
 * and take over the rest's values. */
void rtcsdp_settle_all(rtcsdp_parse* p);

/* rtcsdp_put.c: bytes, text, a number; "head" value CRLF; the lines of a
 * fingerprint and of our candidates; an address. */
void rtcsdp_put(rtcsdp_w* w, wired_span s);
void rtcsdp_puts(rtcsdp_w* w, const char* s);
void rtcsdp_putn(rtcsdp_w* w, u64 v);
void rtcsdp_put_attr(rtcsdp_w* w, const char* head, wired_span v);
void rtcsdp_put_num(rtcsdp_w* w, const char* head, u64 v);
void rtcsdp_put_fp(rtcsdp_w* w, const u8 fp[32]);
void rtcsdp_put_ip(rtcsdp_w* w, const rtcaddr* a);
void rtcsdp_put_cands(rtcsdp_w* w);
/* The sections whose mid is one of the words of group, a bit each. In
 * rtcsdp_offer.c. */
u32 rtcsdp_members(const rtcsdp_offer* o, wired_span group);
/* rtcsdp_ls.c: a=group, and the lip sync groups of the answer. */
int  rtcsdp_take_group(rtcsdp_parse* p, wired_span v);
void rtcsdp_put_ls(rtcsdp_w* w);
/* rtcsdp_section.c: all of section i. */
void rtcsdp_put_section(rtcsdp_w* w, usz i);
/* rtcsdp_answer.c: taken, and an RTP section. */
int rtcsdp_has_media(const rtcsdp_media* m);

#endif
