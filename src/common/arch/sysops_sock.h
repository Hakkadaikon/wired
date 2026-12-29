#ifndef WIRED_ARCH_SYSOPS_SOCK_H
#define WIRED_ARCH_SYSOPS_SOCK_H

/**
 * @file
 * Socket-family typed wrappers split out of sysops.h (same contract: thin
 * `wired_arch_*` names over the raw syscall layer, kernel argument order,
 * pointers as `void*`) once sysops.h neared the per-file Halstead volume
 * limit (just halstead-check).
 */

#include "common/arch/raw.h"

/** socket(2). */
static inline i64 wired_arch_socket(i64 domain, i64 type, i64 protocol) {
  return syscall3(SYS_socket, domain, type, protocol);
}

/** bind(2): @p addr is a kernel sockaddr of @p len bytes. */
static inline i64 wired_arch_bind(i64 fd, const void* addr, i64 len) {
  return syscall3(SYS_bind, fd, addr, len);
}

/** connect(2): @p addr is a kernel sockaddr of @p len bytes. */
static inline i64 wired_arch_connect(i64 fd, const void* addr, i64 len) {
  return syscall3(SYS_connect, fd, addr, len);
}

/** listen(2). */
static inline i64 wired_arch_listen(i64 fd, i64 backlog) {
  return syscall2(SYS_listen, fd, backlog);
}

/** accept4(2): @p addr/@p addrlen are a kernel sockaddr and its in/out
 * length (as wired_arch_bind/connect take them). */
static inline i64 wired_arch_accept4(
    i64 fd, void* addr, void* addrlen, i64 flags) {
  return syscall4(SYS_accept4, fd, addr, addrlen, flags);
}

/** shutdown(2). */
static inline i64 wired_arch_shutdown(i64 fd, i64 how) {
  return syscall2(SYS_shutdown, fd, how);
}

/** setsockopt(2). */
static inline i64 wired_arch_setsockopt(
    i64 fd, i64 level, i64 opt, const void* val, i64 len) {
  return syscall5(SYS_setsockopt, fd, level, opt, val, len);
}

/** getsockopt(2): @p len is an in/out i32*. */
static inline i64 wired_arch_getsockopt(
    i64 fd, i64 level, i64 opt, void* val, void* len) {
  return syscall5(SYS_getsockopt, fd, level, opt, val, len);
}

/** sendto(2): @p addr may be 0/len 0 for connected-style sends. */
static inline i64 wired_arch_sendto(
    i64 fd, const void* buf, usz n, i64 flags, const void* addr, i64 alen) {
  return syscall6(SYS_sendto, fd, (i64)buf, (i64)n, flags, (i64)addr, alen);
}

/** recvfrom(2): @p addr/@p alen may be 0 when the sender is not needed. */
static inline i64 wired_arch_recvfrom(
    i64 fd, void* buf, usz n, i64 flags, void* addr, void* alen) {
  return syscall6(
      SYS_recvfrom, fd, (i64)buf, (i64)n, flags, (i64)addr, (i64)alen);
}

/** sendmsg(2): @p msg is a kernel struct msghdr. */
static inline i64 wired_arch_sendmsg(i64 fd, const void* msg, i64 flags) {
  return syscall3(SYS_sendmsg, fd, msg, flags);
}

/** recvmmsg(2): @p vec is a kernel struct mmsghdr array of @p n entries. */
static inline i64 wired_arch_recvmmsg(
    i64 fd, void* vec, usz n, i64 flags, void* timeout) {
  return syscall5(SYS_recvmmsg, fd, vec, (i64)n, flags, timeout);
}

/** ppoll(2), the call every Linux ISA has (aarch64 has no poll), without a
 * signal mask: @p fds is a kernel struct pollfd array, a negative
 * @p timeout_us waits forever. */
static inline i64 wired_arch_poll_us(void* fds, i64 nfds, i64 timeout_us) {
  i64 ts[2] = {timeout_us / 1000000, timeout_us % 1000000 * 1000};
  return syscall5(SYS_ppoll, fds, nfds, timeout_us < 0 ? 0 : ts, 0, 0);
}

/** poll(2) semantics: wired_arch_poll_us with a timeout in ms. */
static inline i64 wired_arch_poll(void* fds, i64 nfds, i64 timeout_ms) {
  return wired_arch_poll_us(fds, nfds, timeout_ms * 1000);
}

/** fcntl(2). */
static inline i64 wired_arch_fcntl(i64 fd, i64 cmd, i64 arg) {
  return syscall3(SYS_fcntl, fd, cmd, arg);
}

#endif
