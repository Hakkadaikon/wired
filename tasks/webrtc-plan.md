# WebRTC implementation plan

Scope: `TODO.md`. Authority for behaviour: the spec texts in `tasks/specs/` and the ledgers `docs/features/rfc*.md`.
Coders edit files, never commit. The coordinator wires `tests/run.c`, runs the gate, commits.

## Findings that settle TODO's open questions (spike, Chrome 159 and Firefox 152, 2027-01-02)

Captured from real browsers against a scripted ICE-lite peer (offer SDP, STUN request, ClientHello):

| Question | Finding | Decision |
|---|---|---|
| DTLS version | both offer `supported_versions` DTLS 1.3 and 1.2 (Firefox lists TLS 1.2's 0x0303 too) | 1.3 first. 1.2 as well: RFC 8827 6.5 makes it a MUST |
| Cipher suites | 1.3: both offer 0x1301 first. 1.2: both offer 0xc02b | TLS_AES_128_GCM_SHA256; ECDHE_ECDSA_WITH_AES_128_GCM_SHA256. Nothing else |
| Key shares | both send X25519MLKEM768 and X25519 | X25519 taken, no HelloRetryRequest. A ClientHello without an X25519 share fails |
| ClientHello size | 1413 / 1461 bytes, two handshake fragments in two datagrams (MTU 1200 / 1408) | reassembly of the ClientHello is mandatory, before any state is trusted |
| Groups in 1.2 | 11ec, 001d, 0017, 0018 | X25519 in 1.2 |
| SRTP | Chrome 0001 0008 0007; Firefox 0007 0008 0001 0002 | AEAD_AES_128_GCM (0x0007) preferred, AES_CM_128_HMAC_SHA1_80 (0x0001) is mandatory to implement |
| extended_master_secret | both send it | required in 1.2 (RFC 7627): a 1.2 hello without it is refused |
| DTLS cookie | the source address was proven by an authenticated STUN check before the first DTLS byte is accepted | no cookie, no HelloVerifyRequest; DTLS is ignored from any address but the ICE-selected one |
| MTU | | our DTLS and SCTP datagrams stay <= 1200 bytes |
| Codecs | both offer opus/48000/2 and VP8/90000 | Opus + VP8 only |
| ICE | server has a public address; RFC 8445 2.5 allows lite | ICE-lite, one host candidate, no outgoing checks: the server never sends to an address that did not authenticate first |
| Port | RFC 7983 + RFC 9443: first byte 0-3 STUN, 20-63 DTLS, 64-127 and 192-255 QUIC, 128-191 RTP | the QUIC UDP port is shared; Fly needs no new port |

Note on RFC 9443: QUIC packets with the fixed bit cleared (RFC 9287 grease) would collide with 128-191 and 0-63.
With the hook installed the run must not advertise grease_quic_bit (check `src`), and STUN is taken only with its magic cookie.

## Constraints for every file

All of `.claude/rules/`. In short: no libc, CCN <= 3, nesting <= 2, cognitive <= 4, <= 7 parameters, <= 4 exits, file Halstead
volume <= 8000 (split into `<stem>_<topic>.c` + `<stem>_impl.h`), every symbol (also `static`, macros, typedef tags, enum names) unique
in the whole repo: prefix EVERYTHING with your module token and grep first. Use `common/bytes/util/*.h`, do not re-roll.
Sans-I/O: no syscalls, no clock; time is `u64 now_ms` passed in, randomness through `rng_bytes`. Every struct member that is a view needs
the `views:` comment (see build-and-verify.md "Stored views").
Secrets: compare MACs with `ct.h`; wipe keys with `bytes_wipe` on close.
All length arithmetic on received data is checked before use; a malformed packet is dropped without changing state.

## Modules and the API between them

`typedef void (*rtcio_send)(void* ctx, wired_span dg);` lives in `src/app/webrtc/rtcio.h`... each lower module declares its own io struct instead,
so nothing under `src/tls/` includes `src/app/`.

### M1 `src/crypto/symmetric/hash/hash/hmac_sha1.{h,c}`, `src/common/bytes/crc/crc32.{h,c}`
```c
void hmac_sha1(wired_span key, wired_span msg, u8 out[20]);
/* precomputed pads, for SRTP: one message in two parts (packet, ROC) */
typedef struct { sha1_ctx in, out; } hmac_sha1_key;
void hmac_sha1_key_init(hmac_sha1_key* k, wired_span key);
void hmac_sha1_mac2(const hmac_sha1_key* k, wired_span a, wired_span b, u8 out[20]);
u32 crc32_ieee(wired_span d);   /* STUN FINGERPRINT before the XOR */
u32 crc32c_sum(u32 state, wired_span d); /* SCTP; streaming so the checksum field can be fed as zeros */
```
`sha1.{h,c}` gains a streaming `sha1_ctx` (init/update/final); the one-shot stays and uses it.

### M2 `src/app/webrtc/stun/` (`stun_`) and `src/app/webrtc/ice/` (`icelite_`)
```c
typedef struct { u8 addr[16]; u16 port; u8 v6; } rtcaddr;          /* src/app/webrtc/ice/rtcaddr.h */
int  rtcaddr_eq(const rtcaddr* a, const rtcaddr* b);
/* 1 when dg is a Binding request whose USERNAME is "<ours>:<theirs>"; *ours views it. Unauthenticated: lookup only. */
int  stun_peek_ufrag(wired_span dg, wired_span* ours);
typedef struct { ... } icelite;
void icelite_init(icelite* a);                                      /* random ufrag, pwd (RFC 8445 5.3 entropy) */
int  icelite_set_remote(icelite* a, wired_span ufrag, wired_span pwd); /* 0 = lengths outside the ABNF */
wired_span icelite_ufrag(const icelite* a); wired_span icelite_pwd(const icelite* a);
#define ICELITE_REPLY 1u     /* out holds a datagram for `from` */
#define ICELITE_SELECTED 2u  /* the selected remote address is new */
unsigned icelite_on_stun(icelite* a, u64 now_ms, const rtcaddr* from, wired_span dg, wired_obuf* out);
int  icelite_selected(const icelite* a, rtcaddr* out);              /* 0 = none yet */
int  icelite_consent(const icelite* a, u64 now_ms);                 /* 0 = no valid check for 30 s: stop sending */
```
A reply is never larger than 3x the request and only ever answers a request with a valid MESSAGE-INTEGRITY, except 400/401 errors
(decide from RFC 8489 9.1.3; silent drop is preferred for anything unauthenticated if the RFC lets us).

### M3 `src/tls/dtls/` (`dtls_`, sub-tokens `dtlsrec_`, `dtlsmsg_`, `dtlsfl_`, `dtls13_`, `dtls12_`)
```c
#define DTLS_SRTP_CM80 0x0001
#define DTLS_SRTP_GCM128 0x0007
typedef struct { const u8* priv; wired_span cert; const u8* peer_fp; } dtls_cfg; /* P-256 key, DER cert, SHA-256 of the client's cert (32) */
typedef struct { void* ctx; void (*send)(void* ctx, wired_span dg); void (*on_data)(void* ctx, wired_span app); } dtls_io;
typedef struct { u16 profile; u8 client_key[16], server_key[16], client_salt[14], server_salt[14]; } dtls_srtp; /* 0x0007: 12 salt bytes */
enum { DTLS_HANDSHAKE, DTLS_UP, DTLS_CLOSED, DTLS_FAILED };
void dtls_init(dtls* d, const dtls_cfg* cfg);
void dtls_on_dgram(dtls* d, u64 now_ms, wired_mspan dg, const dtls_io* io); /* decrypts in place */
void dtls_tick(dtls* d, u64 now_ms, const dtls_io* io);  /* retransmission */
int  dtls_state(const dtls* d);
int  dtls_send(dtls* d, wired_span app, const dtls_io* io); /* app <= DTLS_APP_MAX (1200 minus overhead); 0 = not up */
int  dtls_srtp_keys(const dtls* d, dtls_srtp* out);       /* 1 once UP and a profile was negotiated */
void dtls_close(dtls* d, const dtls_io* io);              /* close_notify, wipe */
```
Server role only. The client certificate is requested and mandatory; UP only after its fingerprint (constant-time) and CertificateVerify hold.

### M4 `src/app/webrtc/srtp/` (`srtp_`)
```c
typedef struct { ... } srtp;  /* one direction, one master key; a table of SSRC contexts (SRTP_SSRC_MAX) */
int srtp_init(srtp* s, u16 profile, const u8* key, const u8* salt);
int srtp_protect(srtp* s, u8* pkt, usz* len, usz cap);     int srtp_unprotect(srtp* s, u8* pkt, usz* len);
int srtcp_protect(srtp* s, u8* pkt, usz* len, usz cap);    int srtcp_unprotect(srtp* s, u8* pkt, usz* len);
```
A new SSRC context on the receive side is stored only after the packet authenticated.

### M5 `src/app/webrtc/rtp/` (`rtp_`, `rtcp_`, `rtprx_` receive statistics + NACK, `rtptx_` send state + SR + resend buffer, `rtpjb_` reorder buffer, `vp8pl_`, `opuspl_`)
```c
typedef struct { u8 pt, marker; u16 seq; u32 ts, ssrc; wired_span ext; u16 ext_profile; wired_span payload; } rtp_hdr;
int rtp_parse(wired_span pkt, rtp_hdr* h);  usz rtp_write(const rtp_hdr* h, wired_obuf* out);
```
Receive: `rtpjb` reorders by extended sequence number and hands packets on in order, waiting a bounded time for a gap. `vp8pl` joins packets into one
frame (`on_frame(ctx, span frame, u32 ts, int key)`), and splits a frame into payloads <= max bytes. RTCP: SR, RR, SDES CNAME, BYE, generic NACK, PLI,
FIR (parsed), RFC 8888 CCFB (both), transport-cc parse is out of scope (no RFC). Compound rules of RFC 3550 6.1 and RFC 5506 reduced size on receive.

### M6 `src/app/webrtc/sctp/` (`sctp_`) and `src/app/webrtc/dcep/` (`rtcdc_`)
```c
typedef struct { void* ctx; void (*send)(void* ctx, wired_span pkt);
  void (*on_msg)(void* ctx, u16 sid, u32 ppid, wired_span msg); void (*on_reset)(void* ctx, u16 sid); void (*on_up)(void* ctx); } sctp_io;
typedef struct { u16 local_port, remote_port; u32 max_msg; int zero_csum; } sctp_cfg;
void sctp_init(sctp* s, const sctp_cfg* cfg);
void sctp_on_packet(sctp* s, u64 now_ms, wired_span pkt, const sctp_io* io);
void sctp_tick(sctp* s, u64 now_ms, const sctp_io* io);
typedef struct { u16 sid; u32 ppid; int unordered; u16 pr_kind; u32 pr_value; } sctp_sendopt;
int  sctp_send(sctp* s, u64 now_ms, const sctp_sendopt* o, wired_span msg, const sctp_io* io); /* 0 = no room */
int  sctp_reset_out(sctp* s, u64 now_ms, u16 sid, const sctp_io* io);
int  sctp_state(const sctp* s); void sctp_shutdown(...); void sctp_abort(...);
```
`rtcdc_` sits on top: DCEP OPEN/ACK, channel table, labels, string/binary PPIDs incl. the empty-message PPIDs, close by stream reset.
```c
typedef struct { void* ctx; void (*on_open)(void* ctx, u16 sid, wired_span label, wired_span protocol);
  void (*on_msg)(void* ctx, u16 sid, int text, wired_span msg); void (*on_close)(void* ctx, u16 sid); } rtcdc_io;
```

### M7 `src/app/webrtc/sdp/` (`rtcsdp_`), `src/app/webrtc/demux/rtcdemux.h`
```c
enum { RTCDEMUX_DROP, RTCDEMUX_STUN, RTCDEMUX_DTLS, RTCDEMUX_QUIC, RTCDEMUX_RTP }; int rtcdemux_class(wired_span dg);
typedef struct { u8 kind; /* audio, video, data, other */ u8 dir; wired_span mid; u8 pt; u32 ssrc; ... nack/pli bits } rtcsdp_media;
typedef struct { wired_span ufrag, pwd; u8 fp[32]; rtcsdp_media m[RTCSDP_MEDIA_MAX]; usz n; u16 sctp_port; u32 max_msg; } rtcsdp_offer;
int rtcsdp_parse_offer(wired_span sdp, rtcsdp_offer* o);            /* views point into sdp */
typedef struct { wired_span ufrag, pwd; u8 fp[32]; rtcaddr cand; u32 audio_ssrc, video_ssrc; wired_span cname; u64 sess_id; ... } rtcsdp_local;
int rtcsdp_write_answer(const rtcsdp_offer* o, const rtcsdp_local* l, wired_obuf* out);
```

### M8 srvrun hook: `wired_srvrun_opt.on_udp` + `wired_server_udp_send` (datagrams that are not QUIC's, RFC 9443)

### M9 `src/app/webrtc/peer/` (`wired_rtc_*` public, `rtcpeer_` internal): one table of peers over M2-M7 (after M2-M8)

### M10 `examples/moqt_chat/server/rtc/`: the room bridge. M11 frontend P2P. M12 fuzz harnesses. M13 e2e against Chrome and Firefox.
