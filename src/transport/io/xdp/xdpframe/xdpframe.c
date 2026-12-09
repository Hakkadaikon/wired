#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "transport/io/socket/net/checksum.h"
#include "transport/io/xdp/xdpframe/xdpframe_impl.h"

/* RFC 4291 2.5.5.2: the ::ffff:0:0/96 prefix of a v4-mapped address. */
static const u8 xdpf_v4_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

int xdpframe_is_v4(const u8 a[16]) {
  return wired_span_eq(wired_span_of(a, 12), wired_span_of(xdpf_v4_prefix, 12));
}

/* a as v4-mapped: the prefix, then the four IPv4 bytes. */
static void xdpf_map4(u8 out[16], const u8* v4) {
  bytes_memcpy(out, xdpf_v4_prefix, 12);
  bytes_memcpy(out + 12, v4, 4);
}

/* Record both MACs from the eth header; returns its EtherType (0 when the
 * frame is too short). */
static u16 xdpf_eth(wired_span frame, xdpframe_rx* out) {
  eth_head eh;
  if (!eth_parse(frame, &eh)) {
    return 0;
  }
  bytes_memcpy(out->peer_mac, eh.src, 6);
  bytes_memcpy(out->our_mac, eh.dst, 6);
  return eh.ethertype;
}

/* RFC 791 3.1/3.2: IHL is the header length in 32-bit words, minimum 5; a
 * sender is conservative (this SDK always builds IHL=5, see
 * ipv4_build) but a receiver is liberal and does not reject a technically
 * valid larger IHL (options present) it merely does not interpret -- only
 * version 4 with IHL below the minimum is malformed. */
static usz ip_hlen(const u8* ip) { return (usz)(ip[0] & 0x0f) * 4; }

/* Version 4 and IHL no smaller than the RFC 791 minimum of 5 words. */
static int xdpf_ver_ihl_ok(const u8* ip) {
  return (ip[0] & 0xf0) == 0x40 && (ip[0] & 0x0f) >= 5;
}

/* Not a fragment: MF and the 13-bit fragment offset both zero. */
static int xdpf_unfragmented(const u8* ip) {
  return (be_get_be16(ip + 6) & 0x3fffu) == 0;
}

/* Version 4, IHL >= 5 words, protocol UDP, and not a fragment. */
static int xdpf_ip_ok(const u8* ip) {
  return xdpf_ver_ihl_ok(ip) && ip[9] == IP_PROTO_UDP && xdpf_unfragmented(ip);
}

/* The IP total length covers at least the (possibly option-extended) IP
 * header plus a UDP header and fits within the rem bytes from ip to the
 * frame end; anything past it is ethernet minimum-frame padding and is
 * ignored. */
static int xdpf_ip_len_ok(const u8* ip, usz hlen, usz rem) {
  u16 total = be_get_be16(ip + 2);
  return total >= hlen + UDP_HDR && (usz)total <= rem;
}

/* RFC 791 3.1: TTL non-zero, and the header checksum over all hlen bytes
 * (options included) sums to zero. */
static int xdpf_ip_sane(const u8* ip, usz hlen) {
  return ip[8] != 0 && cksum(ip, hlen) == 0;
}

/* RFC 9868 7: 8 <= UDP Length <= the IP payload (Total Length - hlen); a
 * shorter Length leaves a surplus area, which is not an error. */
static int xdpf_udp_len_ok(const u8* ip, usz hlen) {
  usz ulen = be_get_be16(ip + hlen + 4);
  return ulen >= UDP_HDR && ulen <= (usz)be_get_be16(ip + 2) - hlen;
}

/* RFC 768 / RFC 9868 9: the checksum (zero = none sent) covers the UDP
 * Length bytes only, UDP Length in the pseudo-header, or the caller opted
 * out (XDPFRAME_SKIP_UDP_CSUM). */
static int xdpf_udp_csum_ok(const u8* ip, usz hlen, usz ulen, u32 flags) {
  ipv4addrs a = {be_get_be32(ip + 12), be_get_be32(ip + 16)};
  return (flags & XDPFRAME_SKIP_UDP_CSUM) ||
         udp4_check(wired_span_of(ip + hlen, ulen), a);
}

/* Decode the UDP header (starting hlen bytes into ip, past any IP options)
 * into out, after checking its length and checksum. The length check runs
 * first: it bounds the bytes the checksum reads. RFC 9868 18: only UDP
 * Length - 8 bytes are delivered, the surplus area is never read. */
static int xdpf_udp(const u8* ip, usz hlen, u32 flags, xdpframe_rx* out) {
  const u8* udp  = ip + hlen;
  usz       ulen = be_get_be16(udp + 4);
  if (!xdpf_udp_len_ok(ip, hlen) || !xdpf_udp_csum_ok(ip, hlen, ulen, flags)) {
    return 0;
  }
  wired_udp_addr(&out->src, be_get_be16(udp), ip + 12);
  xdpf_map4(out->our_ip, ip + 16);
  out->dport       = be_get_be16(udp + 2);
  out->payload     = udp + UDP_HDR;
  out->payload_len = ulen - UDP_HDR;
  return 1;
}

/* The IPv4 header is well-formed, fits in rem bytes, and passes the TTL and
 * checksum checks (only read once the length check proved hlen <= rem). */
static int xdpf_ip_valid(const u8* ip, usz hlen, usz rem) {
  return xdpf_ip_ok(ip) && xdpf_ip_len_ok(ip, hlen, rem) &&
         xdpf_ip_sane(ip, hlen);
}

/* Validate and decode the IPv4 + UDP part starting at ip (rem bytes). */
static int xdpf_ip(const u8* ip, usz rem, u32 flags, xdpframe_rx* out) {
  usz hlen = ip_hlen(ip);
  if (!xdpf_ip_valid(ip, hlen, rem)) {
    return 0;
  }
  return xdpf_udp(ip, hlen, flags, out);
}

/* Dispatch on the EtherType: IPv6, IPv4, or neither (rejected). */
static int xdpf_l3(u16 et, const u8* ip, usz rem, u32 flags, xdpframe_rx* out) {
  if (et == ETH_TYPE_IPV6) {
    return xdpframe_parse6(ip, rem, flags, out);
  }
  return et == ETH_TYPE_IPV4 && xdpf_ip(ip, rem, flags, out);
}

int xdpframe_parse(wired_span frame, u32 flags, xdpframe_rx* out) {
  if (frame.n < XDPFRAME_HDRS) {
    return 0;
  }
  return xdpf_l3(
      xdpf_eth(frame, out), frame.p + ETH_HDR, frame.n - ETH_HDR, flags, out);
}

/* Write the eth header at the frame start. */
void xdpframe_put_eth(u8* p, const xdpframe_tx* m, u16 ethertype) {
  eth_head eh;
  bytes_memcpy(eh.dst, m->dst_mac, 6);
  bytes_memcpy(eh.src, m->src_mac, 6);
  eh.ethertype = ethertype;
  eth_build(p, &eh);
}

/* eth + IPv4 + UDP around payload, or 0 if frame.n is too small. */
static usz xdpf_build4(
    wired_mspan frame, const xdpframe_tx* m, wired_span payload) {
  if (frame.n < XDPFRAME_HDRS + payload.n) {
    return 0;
  }
  udp4meta meta = {
      m->ports, {be_get_be32(m->src + 12), be_get_be32(m->dst + 12)}};
  ipv4_head ih = {
      (u16)(IPV4_HDR + UDP_HDR + payload.n), meta.addrs.src, meta.addrs.dst,
      IP_PROTO_UDP, m->ip_id};
  wired_obuf ob =
      obuf_of(frame.p + ETH_HDR + IPV4_HDR, frame.n - ETH_HDR - IPV4_HDR);
  xdpframe_put_eth(frame.p, m, ETH_TYPE_IPV4);
  ipv4_build(frame.p + ETH_HDR, &ih);
  udp4_build(&ob, &meta, payload);
  return XDPFRAME_HDRS + payload.n;
}

usz xdpframe_build(
    wired_mspan frame, const xdpframe_tx* m, wired_span payload) {
  if (xdpframe_is_v4(m->dst)) {
    return xdpf_build4(frame, m, payload);
  }
  return xdpframe_build6(frame, m, payload);
}
