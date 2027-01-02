#ifndef APP_WEBRTC_SRTP_SRTP_IMPL_H
#define APP_WEBRTC_SRTP_SRTP_IMPL_H

/* Internal to the srtp*.c pieces of this directory. Not public API. */

#include "app/webrtc/srtp/srtp.h"

#define SRTP_CM_TAG 10                 /* RFC 3711 5.2: n_tag = 80 bits */
#define SRTCP_HDR 8                    /* octets of SRTCP left in clear */
#define SRTCP_E 0x80000000u            /* RFC 3711 3.4: E flag */
#define SRTP_IDX_MAX 0xffffffffffffull /* RFC 3711 3.3.1: 48 bits */
#define SRTCP_IDX_MAX 0x7fffffffull    /* RFC 3711 3.4: 31 bits */

/* Not an index: the packet has none that could be valid. */
#define SRTP_IDX_NONE ((u64) - 1)

/* One packet on its way through a transform.
 * views: p=caller (the packet buffer, for the call only) */
typedef struct {
  u8* p;     /* the packet */
  usz n;     /* octets of the plain RTP / RTCP packet */
  usz hdr;   /* cleartext octets in front */
  u32 ssrc;  /* from the cleartext header */
  u64 idx;   /* 48-bit SRTP or 31-bit SRTCP index */
  u32 eflag; /* SRTCP_E when the SRTCP payload is encrypted, else 0 */
} srtp_job;

/* What differs between the protection profiles. */
typedef struct {
  u16 profile;
  usz salt_n;   /* master and session salt octets */
  usz tag_n;    /* tag octets */
  usz word_off; /* the SRTCP index word, counted from the packet's end */
  void (*seal)(const srtp_keys* k, const srtp_job* j);
  int (*open)(const srtp_keys* k, const srtp_job* j);
  void (*seal_rtcp)(const srtp_keys* k, const srtp_job* j);
  int (*open_rtcp)(const srtp_keys* k, const srtp_job* j);
} srtp_xf;

/* The profile's transform, or 0. */
const srtp_xf* srtp_xf_of(u16 profile);

/* XOR p[0..n) with the AES-CM keystream that starts at iv (RFC 3711 4.1.1).
 * n must need at most 2^16 blocks. */
void srtp_cm_xor(const gcm_key* k, const u8 iv[16], u8* p, usz n);

/* The session keys for labels label..label+2 (RFC 3711 4.3). */
void srtp_derive(
    srtp_keys* k, const gcm_key* master, const u8 msalt[14], u8 label);

/* salt XOR (SSRC || 48-bit index) placed at octet off: 4 gives the AES-CM
 * IV (RFC 3711 4.1.1, its last two octets the block counter), 2 the 12
 * octets of the GCM IV (RFC 7714 8.1, 9.1). */
void srtp_iv(const srtp_keys* k, const srtp_job* j, usz off, u8 iv[16]);

/* srtp_cm.c: srtp_xf's functions for AES-CM with HMAC-SHA1. */
void srtp_cm_seal(const srtp_keys* k, const srtp_job* j);
int  srtp_cm_open(const srtp_keys* k, const srtp_job* j);
void srtcp_cm_seal(const srtp_keys* k, const srtp_job* j);
int  srtcp_cm_open(const srtp_keys* k, const srtp_job* j);

/* srtp_gcm.c: the same for AEAD_AES_128_GCM. */
void srtp_gcm_seal(const srtp_keys* k, const srtp_job* j);
int  srtp_gcm_open(const srtp_keys* k, const srtp_job* j);
void srtcp_gcm_seal(const srtp_keys* k, const srtp_job* j);
int  srtcp_gcm_open(const srtp_keys* k, const srtp_job* j);

/* The stream of ssrc, or 0. */
srtp_stream* srtp_find(srtp* s, u32 ssrc);

/* 1 when st exists or can still be added. */
int srtp_has_room(const srtp* s, const srtp_stream* st);

/* The stream of ssrc, added when new. Called once the packet is known to be
 * good and srtp_has_room held. */
srtp_stream* srtp_store(srtp* s, srtp_stream* st, u32 ssrc);

/* The index of the packet with seq, or SRTP_IDX_NONE. The first packet of a
 * stream has ROC 0 (RFC 3711 3.3.1). */
u64 srtp_index(const srtp_win* w, u16 seq);

/* idx is above every index seen. */
int srtp_win_ahead(const srtp_win* w, u64 idx);

/* idx is above the window, or in it and not seen yet (RFC 3711 3.3.2). */
int srtp_win_fresh(const srtp_win* w, u64 idx);

/* Note idx as seen. */
void srtp_win_add(srtp_win* w, u64 idx);

/* The stream's replay lists, or an empty one before it exists. */
const srtp_win* srtp_win_rtp(const srtp_stream* st);
const srtp_win* srtp_win_rtcp(const srtp_stream* st);

#endif
