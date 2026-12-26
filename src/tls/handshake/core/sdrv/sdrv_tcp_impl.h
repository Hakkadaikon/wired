#ifndef TLS_HANDSHAKE_CORE_SDRV_SDRV_TCP_IMPL_H
#define TLS_HANDSHAKE_CORE_SDRV_SDRV_TCP_IMPL_H

/* Internal to this directory: the TLS-over-TCP pieces (sdrv_tcp.c) the
 * other sdrv*.c files call. Not public API. */

#include "tls/handshake/core/sdrv/sdrv_impl.h"

/* Run gates[0..n) in order; 0 at the first that rejects (sdrv_hrr.c).
 * Declared here rather than in sdrv_impl.h, as sdrv_ch_check_max_path_id
 * (sdrv_ch_tp.c) is, only to keep that header under the Halstead file-volume
 * limit (8000). */
int sdrv_ch_run_table(
    const sdrv_ch_gate* gates, usz n, sdrv* s, const u8* ch_msg, usz ch_len);

int      sdrv_ch_check_max_path_id(sdrv* s, const u8* ch_msg, usz ch_len);
int      sdrv_ch_quic_tp(sdrv* s, const u8* ch_msg, usz ch_len);
int      sdrv_tcp_suite_ok(sdrv* s);
void     sdrv_alpn_absent(sdrv* s);
unsigned sdrv_tcp_ee_flags(const sdrv* s);
extern const salpn_choice SDRV_ALPN_BY_MODE[2][4];

#endif
