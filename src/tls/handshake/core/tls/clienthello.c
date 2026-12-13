#include "tls/handshake/core/tls/clienthello.h"

#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/alpn.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/ext_block.h"
#include "tls/handshake/core/tls/ext_keyshare.h"
#include "tls/handshake/core/tls/ext_versions.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/sni.h"
#include "tls/handshake/core/tls/tpext.h"

/* Every append_* argument set beyond the shared out cursor and pub key:
 * tcp 1 drops quic_transport_parameters and offers the TCP signature
 * algorithms. */
typedef struct {
  wired_span sni;
  wired_span tp;
  wired_span alpn;
  u16        group;
  usz        pub_len;
  int        tcp;
} clienthello_exts_in;

/* RFC 7301 3.1 protocol ids: h3 (RFC 9114 3.1, a raw name for
 * append_alpn's QUIC path), http/1.1 (IANA, already name-length-prefixed:
 * the TCP ClientHello's default ProtocolNameList body). */
#define CH_ALPN_H3 wired_span_of((const u8*)"h3", 2)
static const u8 CH_ALPN_HTTP11_BODY[] = {8,   'h', 't', 't', 'p',
                                         '/', '1', '.', '1'};
#define CH_ALPN_HTTP11 \
  wired_span_of(CH_ALPN_HTTP11_BODY, sizeof(CH_ALPN_HTTP11_BODY))

/* legacy_version(2) random(32) session_id_len(1)=0 cipher_suites(2+2)
 * compression(1+1). RFC 9846 4.2.2. */
static usz put_prefix(u8* out, usz off, const u8 random[32]) {
  be_put_be16(out + off, 0x0303);
  for (usz i = 0; i < 32; i++) {
    out[off + 2 + i] = random[i];
  }
  out[off + 34] = 0;
  be_put_be16(out + off + 35, 2);
  be_put_be16(out + off + 37, TLS_AES128_GCM_SHA256);
  out[off + 39] = 1;
  out[off + 40] = 0;
  return off + 41;
}

/* Wrap body in extension_type + extension_data length and append. */
static int append_wrapped(wired_obuf* out, u16 type, wired_span body) {
  u8 hdr[4];
  be_put_be16(hdr, type);
  be_put_be16(hdr + 2, (u16)body.n);
  if (!tls_ext_append(out, wired_span_of(hdr, 4))) {
    return 0;
  }
  return tls_ext_append(out, body);
}

/* Encode an extension into scratch then append it whole; ANDs the room flag. */
typedef usz (*ext_enc)(u8*, usz);
static int append_self(wired_obuf* out, ext_enc enc) {
  u8  scratch[16];
  usz w = enc(scratch, sizeof(scratch));
  return (w != 0) & tls_ext_append(out, wired_span_of(scratch, w));
}

/* The mandatory extensions: supported_versions, supported_groups,
 * signature_algorithms, key_share. ks[75] fits the widest supported group
 * (secp256r1: 4 + 2 + 4 + 65). */
static int append_core(
    wired_obuf* out, const u8* pub, const clienthello_exts_in* in) {
  static const ext_enc sig_algs[2] = {tls_ext_sig_algs, tls_ext_sig_algs_tcp};
  u8                   ks[75], gr[8];
  usz kw = tls_ext_key_share(ks, sizeof(ks), in->group, pub, in->pub_len);
  usz gw = tls_ext_supported_group(gr, sizeof(gr), in->group);
  int ok = append_self(out, tls_ext_supported_versions);
  ok &= (gw != 0) & tls_ext_append(out, wired_span_of(gr, gw));
  ok &= append_self(out, sig_algs[in->tcp]);
  return ok & (kw != 0) & tls_ext_append(out, wired_span_of(ks, kw));
}

/* server_name (RFC 6066) wrapped as ServerNameList length(2) + entry. */
static int append_sni(wired_obuf* out, wired_span sni) {
  u8         body[260];
  wired_obuf bob = obuf_of(body + 2, sizeof(body) - 2);
  usz        e;
  if (sni.n == 0) {
    return 1;
  }
  e = tls_sni_encode(&bob, sni);
  be_put_be16(body, (u16)e);
  return (e != 0) & append_wrapped(out, SNI_TYPE, wired_span_of(body, e + 2));
}

/* ALPN (RFC 7301): a raw single name over QUIC (tcp 0, CH_ALPN_H3), or
 * the caller's already-prefixed ProtocolNameList body over TCP (tcp 1,
 * tlsc_cfg.alpn or the default). */
static int append_alpn(wired_obuf* out, wired_span alpn, int tcp) {
  u8         body[2 + TLS_ALPN_LIST_MAX];
  wired_obuf bob = obuf_of(body, sizeof(body));
  usz a = tcp ? tls_alpn_encode_list(&bob, alpn) : tls_alpn_encode(&bob, alpn);
  return (a != 0) & append_wrapped(out, ALPN_TYPE, wired_span_of(body, a));
}

/* quic_transport_parameters (RFC 9001 8.2); none over TCP (tcp 1). */
static int append_tp(wired_obuf* out, wired_span tp, int tcp) {
  u8         ext[2048];
  wired_obuf eob = obuf_of(ext, sizeof(ext));
  usz        w;
  if (tcp) {
    return 1;
  }
  w = tpext_encode(&eob, tp);
  return (w != 0) & tls_ext_append(out, wired_span_of(ext, w));
}

/* Append every extension and return the body end offset, or 0 on overflow. */
static usz append_exts(
    wired_obuf* out, const u8* pub, const clienthello_exts_in* in) {
  int ok = append_core(out, pub, in);
  ok &= append_sni(out, in->sni);
  ok &= append_alpn(out, in->alpn, in->tcp);
  ok &= append_tp(out, in->tp, in->tcp);
  return ok ? out->len : 0;
}

/* Finish the extensions block at block_start and patch the handshake length. */
static usz ch_finish(u8* buf, usz off, usz block_start) {
  usz end;
  if (off == 0) {
    return 0;
  }
  end = tls_ext_block_finish(buf, off, block_start);
  if (end != 0) {
    hs_finish(buf, end);
  }
  return end;
}

/* Shared body for both entry points: build the ClientHello for random/pub
 * and the extension set in exts. */
static usz build_client_hello(
    const u8*                  random,
    const u8*                  pub,
    const clienthello_exts_in* exts,
    wired_obuf*                out) {
  usz off = hs_begin(out->p, out->cap, HS_CLIENT_HELLO);
  usz block_start;
  if (off == 0 || off + 41 + 2 > out->cap) {
    return 0; /* header + prefix + ext_len */
  }
  off         = put_prefix(out->p, off, random);
  block_start = off;
  out->len    = off + 2;
  off         = append_exts(out, pub, exts);
  return ch_finish(out->p, off, block_start);
}

usz tls_client_hello(const clienthello_in* in, wired_obuf* out) {
  clienthello_exts_in exts = {in->sni, in->tp, CH_ALPN_H3, GROUP_X25519, 32, 0};
  return build_client_hello(in->random, in->pub, &exts, out);
}

usz tls_client_hello_group(const clienthello_group_in* in, wired_obuf* out) {
  clienthello_exts_in exts = {in->sni,   in->tp,      CH_ALPN_H3,
                              in->group, in->pub_len, 0};
  return build_client_hello(in->random, in->pub, &exts, out);
}

usz tls_client_hello_tcp(const clienthello_tcp_in* in, wired_obuf* out) {
  wired_span          alpn = in->alpn.n ? in->alpn : CH_ALPN_HTTP11;
  clienthello_exts_in exts = {
      in->sni, wired_span_of(0, 0), alpn, GROUP_X25519, 32, 1};
  return build_client_hello(in->random, in->pub, &exts, out);
}
