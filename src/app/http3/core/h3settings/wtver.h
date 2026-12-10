#ifndef H3SETTINGS_WTVER_H
#define H3SETTINGS_WTVER_H

#include "common/platform/sys/syscall.h"

/** Client SETTINGS not yet received. */
#define WTVER_UNSET 0
/** draft-02/07-era settings only, no SETTINGS_WT_ENABLED. */
#define WTVER_D07 1
/** SETTINGS_WT_ENABLED 0x2c7cf000 (-15 and -16 share it). */
#define WTVER_D16 2
/** draft-ietf-webtrans-http3-17. */
#define WTVER_D17 3

/** wtver_seen_bit result: the -17 codepoint 0x20b8933b. */
#define WTVER_SEEN_D17 1u
/** wtver_seen_bit result: the -15/-16 codepoint 0x2c7cf000. */
#define WTVER_SEEN_D16 2u
/** wtver_seen_bit result: a draft-02/07-era id. */
#define WTVER_SEEN_D07 4u

/* draft-ietf-webtrans-http3-17 7.1: the WTVER_SEEN_* bit one client SETTINGS
 * id announces, 0 when the id names no WebTransport draft. */
u8 wtver_seen_bit(u64 id);

/* draft-ietf-webtrans-http3-17 7.1: the WTVER_D* version a server selects
 * from the OR of every seen bit -- -17 if its codepoint was sent, otherwise
 * the highest draft seen, otherwise -17. */
u8 wtver_select(u8 seen);

/* draft-ietf-webtrans-http3-17 4.3 (H3_FRAME_UNEXPECTED) / -16 4.3
 * (H3_FRAME_ERROR): the H3 error code for a misplaced WT_STREAM type under
 * the selected draft. */
u16 wtver_signal_error(u8 draft);

#endif
