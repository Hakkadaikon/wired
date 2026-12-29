#include "app/http3/server/srvthreads/srvthreads.h"

#include "test.h"

/* @file
 * Exercises wired_srvthreads_run's control/worker lifecycle with a
 * substituted worker body (srvthreads_test_set_worker_fn, same seam as
 * srvworkers_test.c's g_srvworkers_child_fn) so no real socket/AF_XDP queue
 * is ever opened and the run is bounded -- a test worker just observes the
 * shared shutdown word and returns once it is set. */

/** How many test workers actually ran (indexes 0..n-1 all touched it,
 * proving all N threads were spawned and dispatched through the hook). */
static int g_seen_index_mask;
static int g_seen_count;

/* Test worker body: record which index this thread was given (the unity
 * build includes srvthreads.c ahead of this file, so srvthreads_worker_arg
 * is directly visible here, no lookalike struct needed), then spin on the
 * shared shutdown word (same word wired_srvthreads_run's control thread
 * waits on) until it reads non-zero, and return -- exercising the same
 * loop-head shutdown poll a real worker must implement, without binding a
 * socket. */
static void srvthreads_test_worker(void* argp) {
  int index = ((srvthreads_worker_arg*)argp)->index;
  __atomic_fetch_or(&g_seen_index_mask, 1 << index, __ATOMIC_RELAXED);
  __atomic_fetch_add(&g_seen_count, 1, __ATOMIC_RELAXED);
  while (__atomic_load_n(wired_srvrun_shutdown_word(), __ATOMIC_ACQUIRE) == 0);
}

/* Flips the shared shutdown word 1 after a short spin, from a second
 * "requester" thread -- standing in for a real SIGTERM delivered to the
 * control thread, without depending on real signal delivery timing in a
 * test. */
static void srvthreads_test_request_shutdown(void* argp) {
  (void)argp;
  for (volatile int i = 0; i < 200000; i++);
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
}

/* N=2 test workers spawn, the shutdown word flips, wired_srvthreads_run
 * joins both and returns 1 -- the loop-head poll, full join before cleanup,
 * timed futex wait, and monotonic word are exercised end-to-end without
 * any real socket. */
static void test_srvthreads_run_joins_all_workers_on_shutdown(void) {
  wired_thread         requester;
  wired_srvthreads_opt opt = {0};
  wired_srvboot_id     id  = {.scid_len = 8};
  wired_srvrun_handler h   = {0};
  wired_srvrun_obs     obs = {0};

  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  g_seen_index_mask = 0;
  g_seen_count      = 0;

  opt.n_cores      = 2;
  opt.control_core = -1;
  opt.cores[0]     = 0;
  opt.cores[1]     = 1;

  srvthreads_test_set_worker_fn(srvthreads_test_worker);
  wired_thread_start(&requester, srvthreads_test_request_shutdown, 0);

  CHECK(wired_srvthreads_run(4433, &id, h, obs, &opt) == 1);

  wired_thread_join(&requester);
  CHECK(g_seen_count == 2);
  CHECK(g_seen_index_mask == 0x3); /* both index 0 and index 1 dispatched */
  CHECK(__atomic_load_n(wired_srvrun_shutdown_word(), __ATOMIC_ACQUIRE) == 1);

  srvthreads_test_set_worker_fn(0);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
}

/* --cores 5,9 must pin worker 0 to CPU 5 and worker 1 to CPU 9. It did not:
 * the parsed cores[] list was written and never read, every worker pinned to
 * its own array index (CPU 0..n-1) instead. The mesh/queue index stays i;
 * only the pin target comes from cores[i]. */
static void test_srvthreads_fill_arg_maps_cores_to_pin_target(void) {
  wired_srvthreads_opt  opt = {0};
  srvthreads_worker_arg a, common;
  __builtin_memset(&a, 0, sizeof a); /* deterministic pre-fill state */
  wired_srvboot_id     id = {0};
  wired_srvrun_handler h  = {0};
  wired_srvrun_obs     obs;
  u8                   envs[1]; /* address arithmetic only, never written */
  wired_srvinbox_ring  mesh[4];

  obs          = (wired_srvrun_obs){0};
  opt.n_cores  = 2;
  opt.cores[0] = 5;
  opt.cores[1] = 9;
  srvthreads_fill_common(&common, 4433, &id, h, obs, &opt, 0);
  srvthreads_fill_arg(&a, &common, 1, envs, mesh, 2, opt.cores);
  CHECK(a.index == 1); /* mesh row/column and XDP queue id stay the index */
  CHECK(a.core == 9);  /* the CPU to pin to comes from cores[i] */
  CHECK(a.run.core_id == 1); /* salts the worker's stateless-reset key */
}

/* TEST: srvthreads_alloc_envs reserves exactly n_cores * env_size() bytes --
 * proven indirectly via srvthreads_env_at's stride (each worker's env
 * pointer is base + i*env_size(), and the two pointers used by a real N=2
 * run above are exactly one env_size() apart). */
static void test_srvthreads_env_at_strides_by_env_size(void) {
  u8*               base = srvthreads_alloc_envs(2);
  wired_srvrun_env* e0   = srvthreads_env_at(base, 0);
  wired_srvrun_env* e1   = srvthreads_env_at(base, 1);
  CHECK(base != 0);
  CHECK((u8*)e0 == base);
  CHECK((usz)((u8*)e1 - (u8*)e0) == wired_srvrun_env_size());
  srvthreads_free_envs(base, 2);
}

/* TEST LIST for wired_srvthreads_parse_cores (example servers each
 * reimplemented this comma-list parser; this pulls it into the SDK):
 * 1. single core "0" -> ok, n_cores=1, cores[0]=0
 * 2. multi core "2,3,4,5" -> ok, n_cores=4, cores=[2,3,4,5]
 * 3. empty string "" -> fail (no fields at all is malformed, not "0 cores")
 * 4. exactly WIRED_SRVTHREADS_MAX (16) entries -> ok
 * 5. WIRED_SRVTHREADS_MAX+1 (17) entries -> fail (exceeds cap)
 * 6. non-digit mixed in "2,x,4" -> fail
 * 7. trailing comma "2,3," -> fail (empty trailing field rejected)
 * 8. leading comma ",2,3" -> fail (empty leading field rejected)
 */

static void test_srvthreads_parse_cores_single(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(wired_srvthreads_parse_cores("0", &opt) == 1);
  CHECK(opt.n_cores == 1);
  CHECK(opt.cores[0] == 0);
}

static void test_srvthreads_parse_cores_multi(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(wired_srvthreads_parse_cores("2,3,4,5", &opt) == 1);
  CHECK(opt.n_cores == 4);
  CHECK(opt.cores[0] == 2);
  CHECK(opt.cores[1] == 3);
  CHECK(opt.cores[2] == 4);
  CHECK(opt.cores[3] == 5);
}

static void test_srvthreads_parse_cores_empty(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(wired_srvthreads_parse_cores("", &opt) == 0);
}

static void test_srvthreads_parse_cores_max(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(
      wired_srvthreads_parse_cores(
          "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15", &opt) == 1);
  CHECK(opt.n_cores == (int)WIRED_SRVTHREADS_MAX);
  CHECK(opt.cores[15] == 15);
}

static void test_srvthreads_parse_cores_over_max(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(
      wired_srvthreads_parse_cores(
          "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16", &opt) == 0);
}

static void test_srvthreads_parse_cores_non_digit(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(wired_srvthreads_parse_cores("2,x,4", &opt) == 0);
}

static void test_srvthreads_parse_cores_trailing_comma(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(wired_srvthreads_parse_cores("2,3,", &opt) == 0);
}

static void test_srvthreads_parse_cores_leading_comma(void) {
  wired_srvthreads_opt opt = {0};
  CHECK(wired_srvthreads_parse_cores(",2,3", &opt) == 0);
}

/* AF_XDP CORE ROUTING: each worker passes its own index (== queue id) into
 * the srvrun opt that drives its CID issuance, once its queue is armed, and
 * joins the run's forwarding mesh (RFC 9000 9, srvxdp_fwd.c). */
static void test_srvthreads_xdp_worker_passes_own_core_id_to_cid_issuance(
    void) {
  srvthreads_worker_arg a = {0};
  wired_srvxdp          x = {0};
  static srvfwd_ring    mesh[1];
  a.index   = 5;
  a.n_total = 6;
  a.fwd     = mesh;
  srvthreads_arm_xdp_run(&a, &x);
  CHECK(a.run.xdp == &x);
  CHECK(a.run.core_id == 5);
  CHECK(x.fwd == mesh && x.fwd_n == 6);
}

static int         g_sth_fwd_allocs;
static srvfwd_ring g_sth_fwd_ring[4];

static srvfwd_ring* sth_fwd_alloc_fails(int n_cores) {
  (void)n_cores;
  g_sth_fwd_allocs++;
  return 0;
}

static srvfwd_ring* sth_fwd_alloc_ok(int n_cores) {
  (void)n_cores;
  g_sth_fwd_allocs++;
  return g_sth_fwd_ring;
}

/* srvthreads_fwd_ready with the allocation seam set to fn: its result,
 * with *fwd and the allocation count checked against want_fwd/allocs. */
static int sth_fwd_ready(
    srvthreads_fwd_alloc_fn fn,
    const wired_srvxdp_cfg* xdp,
    int                     n,
    u8                      scid_len,
    srvfwd_ring*            want_fwd,
    int                     allocs) {
  wired_srvthreads_opt opt = {0};
  srvfwd_ring*         fwd = (srvfwd_ring*)1;
  int                  r;
  opt.n_cores      = n;
  opt.xdp          = xdp;
  g_sth_fwd_allocs = 0;
  srvthreads_test_set_fwd_alloc(fn);
  r = srvthreads_fwd_ready(&fwd, &opt, scid_len);
  srvthreads_test_set_fwd_alloc(0);
  CHECK(fwd == want_fwd);
  CHECK(g_sth_fwd_allocs == allocs);
  return r;
}

/* RFC 9000 9 on AF_XDP: 2+ workers whose CIDs carry the owner (scid_len >=
 * NCID_ROUTE_MIN_LEN) get the forwarding mesh, and a failed allocation
 * stops the run (a worker would serve another queue's migrated short
 * header with no connection for it and the connection would stall). One
 * worker, the UDP driver, or CIDs too short to carry an owner (decoding
 * one would send short headers to a random worker) need none. */
static void test_srvthreads_fwd_ready(void) {
  wired_srvxdp_cfg xdp = {0};
  CHECK(sth_fwd_ready(sth_fwd_alloc_fails, &xdp, 2, 8, 0, 1) == 0);
  CHECK(sth_fwd_ready(sth_fwd_alloc_ok, &xdp, 2, 8, g_sth_fwd_ring, 1) == 1);
  CHECK(sth_fwd_ready(sth_fwd_alloc_fails, &xdp, 1, 8, 0, 0) == 1);
  CHECK(sth_fwd_ready(sth_fwd_alloc_fails, 0, 2, 8, 0, 0) == 1);
  CHECK(
      sth_fwd_ready(
          sth_fwd_alloc_fails, &xdp, 2, NCID_ROUTE_MIN_LEN - 1, 0, 0) == 1);
  CHECK(
      sth_fwd_ready(
          sth_fwd_alloc_ok, &xdp, 2, NCID_ROUTE_MIN_LEN, g_sth_fwd_ring, 1) ==
      1);
}

/* A configuration every worker would refuse starts none: the run returns 0
 * before it allocates anything. The last one is refused for AF_XDP alone
 * (qmux_port needs the poll(2) driver). */
static void test_srvthreads_refuses_before_setup(void) {
  static const struct {
    u32 paths;
    u8  cid;
    int xdp;
    u16 qmux;
  } t[] = {
      {WIRED_PATH_SLOTS + 1, 8, 0, 0},
      {WIRED_PATH_SLOTS + 1, 8, 1, 0},
      {2, NCID_ROUTE_MIN_LEN - 1, 1, 0},
      {0, 0, 0, 0},
      {1, 8, 1, 4434}};
  wired_srvxdp_cfg xdp = {0};
  g_seen_count = g_sth_fwd_allocs = 0;
  srvthreads_test_set_worker_fn(srvthreads_test_worker);
  srvthreads_test_set_fwd_alloc(sth_fwd_alloc_fails);
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    wired_srvthreads_opt opt = {.n_cores = 2, .control_core = -1};
    wired_srvboot_id     id  = {.max_paths = t[i].paths, .scid_len = t[i].cid};
    opt.xdp                  = t[i].xdp ? &xdp : 0;
    opt.run.qmux_port        = t[i].qmux;
    CHECK(
        wired_srvthreads_run(
            4433, &id, (wired_srvrun_handler){0}, (wired_srvrun_obs){0},
            &opt) == 0);
  }
  CHECK(g_seen_count == 0 && g_sth_fwd_allocs == 0);
  srvthreads_test_set_worker_fn(0);
  srvthreads_test_set_fwd_alloc(0);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
}

static void sth_worker_ends(void* argp) {
  (void)argp;
  __atomic_fetch_add(&g_seen_count, 1, __ATOMIC_RELAXED);
}

/* Worker 0 ends at once, the others serve until shutdown. */
static void sth_worker_first_ends(void* argp) {
  if (((srvthreads_worker_arg*)argp)->index) {
    srvthreads_test_worker(argp);
  }
}

/* When every worker has ended without a shutdown request, the run returns 0.
 * While one is left, it waits for the request and returns 1. */
static void test_srvthreads_run_ends_with_last_worker(void) {
  wired_thread         requester;
  wired_srvthreads_opt opt = {.n_cores = 3, .control_core = -1};
  wired_srvboot_id     id  = {.scid_len = 8};
  wired_srvrun_handler h   = {0};
  wired_srvrun_obs     obs = {0};
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  g_seen_count = 0;
  srvthreads_test_set_worker_fn(sth_worker_ends);
  CHECK(wired_srvthreads_run(4433, &id, h, obs, &opt) == 0);
  CHECK(g_seen_count == 3);
  g_seen_count = 0;
  srvthreads_test_set_worker_fn(sth_worker_first_ends);
  wired_thread_start(&requester, srvthreads_test_request_shutdown, 0);
  CHECK(wired_srvthreads_run(4433, &id, h, obs, &opt) == 1);
  wired_thread_join(&requester);
  CHECK(g_seen_count == 2);
  srvthreads_test_set_worker_fn(0);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
}

/* The wait status of a process that starts a run with sig pending and exits
 * with what the run returned. */
static i64 sth_run_with_pending(int sig) {
  wired_srvthreads_opt opt    = {.n_cores = 2, .control_core = -1};
  wired_srvboot_id     id     = {.scid_len = 8};
  i64                  status = -1;
  i64                  pid    = wired_arch_fork();
  if (pid == 0) {
    wired_sigterm_install(0); /* SIG_DFL, whatever ran before this test */
    wired_sighup_install(0);
    wired_sigmask_block_shutdown();
    wired_arch_kill(wired_arch_getpid(), sig);
    wired_arch_exit_group(wired_srvthreads_run(
        4433, &id, (wired_srvrun_handler){0}, (wired_srvrun_obs){0}, &opt));
  }
  wired_arch_wait4(pid, &status, 0, 0);
  return status & 0xffff;
}

/* A SIGTERM or SIGHUP that arrives while the workers start is a shutdown
 * request like a later one: the run ends with 1. */
static void test_srvthreads_signal_during_start(void) {
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  srvthreads_test_set_worker_fn(srvthreads_test_worker);
  CHECK(sth_run_with_pending(SIGTERM) == 1 << 8);
  CHECK(sth_run_with_pending(1 /* SIGHUP */) == 1 << 8);
  srvthreads_test_set_worker_fn(0);
}

/* A worker whose AF_XDP queue does not open (there is no interface 0) reports
 * it and does not touch its env. */
static void test_srvthreads_xdp_worker_reports_failed_open(void) {
  wired_srvxdp_cfg      xdp = {0};
  wired_srvxdpbpf       bpf = {-1, -1, -1, {{0, 0, 0}}};
  srvthreads_worker_arg a   = {.xdp_cfg = &xdp, .bpf = &bpf, .n_total = 1};
  CHECK(srvthreads_worker_serve_xdp(&a) == 0);
}

void test_srvthreads(void) {
  test_srvthreads_run_joins_all_workers_on_shutdown();
  test_srvthreads_refuses_before_setup();
  test_srvthreads_run_ends_with_last_worker();
  test_srvthreads_signal_during_start();
  test_srvthreads_xdp_worker_reports_failed_open();
  test_srvthreads_fill_arg_maps_cores_to_pin_target();
  test_srvthreads_env_at_strides_by_env_size();
  test_srvthreads_parse_cores_single();
  test_srvthreads_parse_cores_multi();
  test_srvthreads_parse_cores_empty();
  test_srvthreads_parse_cores_max();
  test_srvthreads_parse_cores_over_max();
  test_srvthreads_parse_cores_non_digit();
  test_srvthreads_parse_cores_trailing_comma();
  test_srvthreads_parse_cores_leading_comma();
  test_srvthreads_xdp_worker_passes_own_core_id_to_cid_issuance();
  test_srvthreads_fwd_ready();
}
