#ifndef TEST_CAPTURE_H
#define TEST_CAPTURE_H

/* fn's stderr output (up to cap-1 bytes, NUL-terminated) via a pipe on
 * fd 2. Hosted test build only. */
#include <unistd.h>

#include "test.h"

static ssize_t capture_stderr(
    void (*fn)(void*), void* arg, char* buf, usz cap) {
  int     saved = dup(2), pipefd[2];
  ssize_t n;
  CHECK(pipe(pipefd) == 0);
  dup2(pipefd[1], 2);
  close(pipefd[1]);
  fn(arg);
  dup2(saved, 2);
  close(saved);
  n = read(pipefd[0], buf, cap - 1);
  close(pipefd[0]);
  buf[n > 0 ? n : 0] = 0;
  return n;
}

#endif
