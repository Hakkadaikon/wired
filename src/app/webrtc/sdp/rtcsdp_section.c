#include "app/webrtc/sdp/rtcsdp_impl.h"

/* One section of the answer (RFC 9429 5.3.1). ICE and DTLS attributes are in
 * the tagged one only (RFC 9143 7.1.3), with two exceptions browsers need.
 * Chrome 159 and Firefox 152 both refuse an answer with an RTP section that
 * lacks a=rtcp-mux, so every RTP section has it and a=rtcp-rsize. Firefox
 * 152 refuses the answer to an ICE restart unless the credentials change in
 * every section ("partial ICE restart"), so every accepted one has them. */

static void rtcsdp_put_cred(rtcsdp_w* w) {
  rtcsdp_put_attr(w, "a=ice-ufrag:", w->l->ufrag);
  rtcsdp_put_attr(w, "a=ice-pwd:", w->l->pwd);
}

/* RFC 9143 9.3.1.2 wants a=rtcp-mux-only repeated in the tagged section;
 * the older RFC 8858 4.3 has none in an answer. */
static void rtcsdp_put_transport(rtcsdp_w* w) {
  rtcsdp_put_fp(w, w->l->fp);
  rtcsdp_puts(w, "a=setup:passive\r\n");
  if (w->o->tls_id.n) { /* RFC 8842 5.3: only then */
    rtcsdp_put_attr(w, "a=tls-id:", w->l->tls_id);
  }
  rtcsdp_put_cands(w);
  rtcsdp_puts(w, w->o->mux_only ? "a=rtcp-mux-only\r\n" : "");
}

/* A payload type, or the one format of anything else. */
static void rtcsdp_put_fmt(rtcsdp_w* w, const rtcsdp_media* m) {
  usz off = 0;
  if (rtcsdp_has_media(m)) {
    rtcsdp_putn(w, m->pt);
  } else {
    rtcsdp_put(w, rtcsdp_word(m->fmts, &off));
  }
}

static void rtcsdp_put_c(rtcsdp_w* w) {
  const rtcaddr* cand = &w->l->cand[w->l->cand_def];
  rtcsdp_puts(w, cand->v6 ? "\r\nc=IN IP6 " : "\r\nc=IN IP4 ");
  rtcsdp_put_ip(w, cand);
  rtcsdp_puts(w, "\r\n");
}

/* What we take in the section (RFC 8834 7.1). A browser that knows only one
 * of the two reads the same limit. */
static void rtcsdp_put_bw(rtcsdp_w* w, usz i) {
  u32 bps = w->l->recv_bps[i];
  if (bps && (rtcsdp_dir(w->o, w->l, i) & RTCSDP_RECV)) {
    rtcsdp_put_num(w, "b=AS:", rtcsdp_as_of(bps));
    rtcsdp_put_num(w, "b=TIAS:", bps);
  }
}

/* m= and c=: our default candidate (RFC 8839 4.2.1.2), or port 0 with one of
 * the offered formats (RFC 3264 6), then a=mid. */
static void rtcsdp_put_m(rtcsdp_w* w, usz i) {
  const rtcsdp_media* m = &w->o->m[i];
  rtcsdp_puts(w, "m=");
  rtcsdp_put(w, m->media);
  rtcsdp_puts(w, " ");
  rtcsdp_putn(w, m->ok ? w->l->cand[w->l->cand_def].port : 0);
  rtcsdp_puts(w, " ");
  rtcsdp_put(w, m->proto);
  rtcsdp_puts(w, " ");
  rtcsdp_put_fmt(w, m);
  rtcsdp_put_c(w);
  rtcsdp_put_bw(w, i);
  if (m->mid.n) {
    rtcsdp_put_attr(w, "a=mid:", m->mid);
  }
}

/* RFC 9143 9.3.1.2: a tagged data section carries a=rtcp-mux as well. */
static void rtcsdp_put_data(rtcsdp_w* w, int tagged) {
  rtcsdp_puts(w, w->o->mux & tagged ? "a=rtcp-mux\r\n" : "");
  rtcsdp_put_num(w, "a=sctp-port:", w->l->sctp_port);
  rtcsdp_put_num(w, "a=max-message-size:", w->l->max_msg);
}

static void rtcsdp_put_fb_line(rtcsdp_w* w, u8 pt, usz i) {
  rtcsdp_puts(w, "a=rtcp-fb:");
  if (1u << i == RTCSDP_FB_CCFB) {
    rtcsdp_puts(w, "*");
  } else {
    rtcsdp_putn(w, pt);
  }
  rtcsdp_puts(w, " ");
  rtcsdp_put_attr(w, rtcsdp_fb_text(i), wired_span_of(0, 0));
}

u8 rtcsdp_fb_agreed(const rtcsdp_media* m, u8 fb) {
  u32 both = m->fb & fb;
  u32 less = both & RTCSDP_FB_CCFB ? RTCSDP_FB_REMB | RTCSDP_FB_TCC : 0;
  return (u8)(both & ~less);
}

/* "a=rtcp-fb:96 nack": what both sides have (RFC 4585 4.2). ccfb is for every
 * payload type (RFC 8888 6). */
static void rtcsdp_put_fb(rtcsdp_w* w, const rtcsdp_media* m) {
  u32 fb = rtcsdp_fb_agreed(m, w->l->fb);
  for (usz i = 0; rtcsdp_fb_text(i); i++) {
    if (fb >> i & 1) {
      rtcsdp_put_fb_line(w, m->pt, i);
    }
  }
}

/* Opus: what this side wants to receive, not what was offered (RFC 7587
 * 7.1): in-band FEC, no DTX, one 20 ms frame per packet. */
static void rtcsdp_put_codec(rtcsdp_w* w, const rtcsdp_media* m) {
  int audio = m->kind == RTCSDP_AUDIO;
  rtcsdp_puts(w, "a=rtpmap:");
  rtcsdp_putn(w, m->pt);
  rtcsdp_puts(w, audio ? " opus/48000/2\r\na=fmtp:" : " VP8/90000\r\n");
  if (audio) {
    rtcsdp_putn(w, m->pt);
    rtcsdp_puts(
        w, " useinbandfec=1;usedtx=0\r\na=ptime:20\r\na=maxptime:20\r\n");
  }
}

static void rtcsdp_put_source(rtcsdp_w* w, usz i) {
  wired_span msid = w->l->msid[i];
  rtcsdp_put_attr(w, "a=msid:", msid.n ? msid : wired_span_cstr("-"));
  rtcsdp_puts(w, "a=ssrc:");
  rtcsdp_putn(w, w->l->ssrc[i]);
  rtcsdp_put_attr(w, " cname:", w->l->cname);
}

static void rtcsdp_put_ext(rtcsdp_w* w, u8 id, const char* uri) {
  if (id) {
    rtcsdp_puts(w, "a=extmap:");
    rtcsdp_putn(w, id);
    rtcsdp_put_attr(w, " ", wired_span_cstr(uri));
  }
}

static void rtcsdp_put_exts(rtcsdp_w* w, const rtcsdp_media* m) {
  u32 tcc = rtcsdp_fb_agreed(m, w->l->fb) / RTCSDP_FB_TCC;
  rtcsdp_put_ext(w, m->mid_ext, RTCSDP_MID_URI);
  rtcsdp_put_ext(w, (u8)(m->tcc_ext * tcc), RTCSDP_TCC_URI);
}

static void rtcsdp_put_rtp(rtcsdp_w* w, usz i) {
  static const char* const dirs[] = {
      "a=inactive\r\n", "a=sendonly\r\n", "a=recvonly\r\n", "a=sendrecv\r\n"};
  const rtcsdp_media* m   = &w->o->m[i];
  u8                  dir = rtcsdp_dir(w->o, w->l, i);
  rtcsdp_puts(w, "a=rtcp-mux\r\n");
  rtcsdp_puts(w, m->rsize ? "a=rtcp-rsize\r\n" : "");
  rtcsdp_puts(w, dirs[dir]);
  rtcsdp_put_exts(w, m);
  rtcsdp_put_codec(w, m);
  rtcsdp_put_fb(w, m);
  if (dir & RTCSDP_SEND) {
    rtcsdp_put_source(w, i);
  }
}

static void rtcsdp_put_body(rtcsdp_w* w, usz i) {
  rtcsdp_put_cred(w);
  if (i == w->o->tag) {
    rtcsdp_put_transport(w);
  }
  if (w->o->m[i].kind == RTCSDP_DATA) {
    rtcsdp_put_data(w, i == w->o->tag);
  } else {
    rtcsdp_put_rtp(w, i);
  }
}

void rtcsdp_put_section(rtcsdp_w* w, usz i) {
  const rtcsdp_media* m = &w->o->m[i];
  rtcsdp_put_m(w, i);
  if (m->ok) {
    rtcsdp_put_body(w, i);
  }
}
