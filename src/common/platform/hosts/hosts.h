#ifndef HOSTS_H
#define HOSTS_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/**
 * @file
 * hosts(5) lookup of one name to an IPv4 address, for --bind/WIRED_BIND
 * values that are not an address literal (Fly's fly-global-services).
 */

/**
 * First IPv4 line of hosts-file text that lists name (exact, whole-token
 * match). '#' starts a comment; IPv6 lines are skipped.
 * @param text hosts-file contents
 * @param name NUL-terminated host name
 * @param out  receives the address; untouched on a miss
 * @return 1 on a match, 0 otherwise
 */
int hosts_find_v4(wired_span text, const char* name, u8 out[4]);

/**
 * hosts_find_v4 over the file at path (e.g. "/etc/hosts").
 * @param path NUL-terminated file path
 * @param name NUL-terminated host name
 * @param out  receives the address; untouched on a miss
 * @return 1 on a match, 0 on a miss or an unreadable/oversized file
 */
int hosts_file_v4(const char* path, const char* name, u8 out[4]);

#endif
