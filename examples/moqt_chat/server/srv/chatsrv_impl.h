/* moqt_chat's srv layer, between its own files: the prototypes main.c
 * never calls. Included only by the srv layer's own .c files (and the
 * tests) -- the public surface is srv/chatsrv.h. */
#ifndef MOQT_CHAT_SRV_IMPL_H
#define MOQT_CHAT_SRV_IMPL_H

#include "app/webrtc/peer/wired_rtc.h"
#include "moqt_chat/server/rtc/chatrtc.h"
#include "moqt_chat/server/srv/chatsrv.h"

/* --- srv/chatsrv_session.c, srv/chatsrv_step.c (ctx = the chatsrv) --- */
void chatsrv_on_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol);
/* wired_rawq_on_session-shaped (ctx = the chatsrv). */
void chatsrv_on_session_raw(void* ctx, wired_wt_session* s, wired_span alpn);
void chatsrv_on_session_close(void* ctx, wired_wt_session* s);
void chatsrv_on_step(void* ctx, u64 now_ms);

/* --- srv/chatsrv_rooms.c --- */
/* The gate (rooms inside) and NIP-05 client configured from cfg; the
 * room ports' adapters, ctx = the chatsrv. */
void chatsrv_rooms_setup(chatsrv* v, const chatcfg* cfg);

/* --- srv/chatsrv_goaway.c --- */
/* cfg->goaway_uri as the GOAWAY New Session URI; dies when too long. */
void chatsrv_goaway_init(chatsrv* v, const char* uri);
/* Sends GOAWAY once, at the first step after a shutdown was requested. */
void chatsrv_goaway_step(chatsrv* v);

/* --- srv/chatsrv_stats.c --- */
/* The 10 s stats pair (relay line, then rooms line) when due and moved. */
void chatsrv_stats_step(chatsrv* v, u64 now_ms);

/* --- srv/chatsrv_lobby.c --- */
/* port (when set) into run's aux listener with CHATLOBBY_CONNS. */
void chatsrv_lobby_setup(wired_srvrun_opt* run, u16 port);
/* Re-publishes the lobby status event when the counts changed. */
void chatsrv_lobby_publish(chatsrv* v, u64 now_s);

/* --- srv/chatsrv_origin.c --- */
/* origins (cli's WIRED_ALLOWED_ORIGINS) set: CONNECTs whose Origin is
 * not listed get 403. */
void chatsrv_origin_setup(wired_srvrun_opt* run, const char* origins);
/* 1 when a request with this Origin may be served; empty: it had none. */
int chatsrv_origin_ok(const chatsrv* v, wired_span origin);

/* --- srv/chatsrv_rtc.c --- */
#define CHATSRV_RTC_PATH "/rtc"
/* wired_post_fn-shaped: one browser's offer (ctx unused). Only while
 * chatsrv_rtc_on. */
u16 chatsrv_rtc_post(
    void* ctx, const wired_post_req* rq, wired_obuf* out, const char** ctype);
/* 1 once chatsrv_rtc_setup turned --webrtc on. */
int chatsrv_rtc_on(void);

/* --- srv/chatsrv_rtcaddr.c --- */
/* The candidates cfg's answers have, into out; returns how many. */
usz chatsrv_rtcaddr_list(const chatcfg* cfg, rtcaddr out[2]);
/* Logs them, as "moqt rtc: POST /rtc, udp ...". */
void chatsrv_rtcaddr_say(const chatcfg* cfg);

/* --- srv/chatsrv_rtclog.c --- */
/* One line each for the audio and the video of a peer that ended, where
 * anything was asked for again or lost. */
void chatsrv_rtclog_gone(const wired_rtc* r, usz peer);

/* --- srv/chatsrv_rtcport.c --- */
/* The bridge's way into v's hub and gate, and to r's browsers. */
chatrtc_hub   chatsrv_rtcport_hub(chatsrv* v);
chatrtc_media chatsrv_rtcport_media(wired_rtc* r);
/* wired_rtc_cfg.send-shaped (ctx unused): out of the run's UDP port. */
void chatsrv_rtcport_send(void* ctx, const rtcaddr* to, u8 dscp, wired_span dg);

/* --- srv/chatsrv_rtcio.c --- */
/* From now on io's ops on c's sessions go to c. One table per process. */
void chatsrv_rtcio_wrap(wired_moqt_io* io, chatrtc* c);

#endif
