#include "app/http3/server/srvdriver/srvdriver_impl.h"

static int srvdriver_run_plain(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt);
static int srvdriver_run_workers(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt);
static int srvdriver_run_xdp(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt);

/* --bind, else WIRED_BIND: an IPv4 literal, or a name looked up in
 * /etc/hosts (Fly's fly-global-services). Absent leaves out all zero, the
 * :: wildcard; anything unresolvable is a usage error, not a wildcard. */
static int srvdriver_load_bind(int argc, char** argv, u8 out[4]) {
  const char* s = wired_cliargs_str(
      argc, argv, "--bind", wired_envp_get(argc, argv, "WIRED_BIND"));
  return !s || wired_cliargs_ipv4(s, out) ||
         hosts_file_v4("/etc/hosts", s, out);
}

/* "1" on, "0" off, anything else malformed. */
static int srvdriver_env_bit(const char* e, int* on) {
  *on = e[0] == '1';
  return (*on || e[0] == '0') && e[1] == 0;
}

/* --no-df, else WIRED_NO_DF (srvdriver_env_bit), else off. */
static int srvdriver_load_no_df(int argc, char** argv, int* no_df) {
  const char* e = wired_envp_get(argc, argv, "WIRED_NO_DF");
  *no_df        = wired_cliargs_flag(argc, argv, "--no-df");
  if (*no_df || !e) {
    return 1;
  }
  return srvdriver_env_bit(e, no_df);
}

/* --no-df cannot combine with --ifindex: AF_XDP writes its own IPv4 header
 * with DF fixed (ipv4.c), so the flag would only half-apply. */
static int srvdriver_no_df_ok(int argc, char** argv, int no_df) {
  return !no_df || wired_cliargs_int(argc, argv, "--ifindex", -1) < 0;
}

/* The wired_srvrun_opt flags: --force-retry, --no-df, --bind. */
static int srvdriver_load_run(int argc, char** argv, wired_srvrun_opt* run) {
  run->force_retry = wired_cliargs_flag(argc, argv, "--force-retry");
  return srvdriver_load_no_df(argc, argv, &run->no_df) &&
         srvdriver_load_bind(argc, argv, run->bind_ipv4) &&
         srvdriver_no_df_ok(argc, argv, run->no_df);
}

int wired_srvdriver_parse(int argc, char** argv, wired_srvdriver_opt* opt) {
  if (!srvdriver_parse_head(argc, argv, opt)) {
    return 0;
  }
  if (!srvdriver_load_kind(argc, argv, opt)) {
    return 0;
  }
  return srvdriver_load_run(argc, argv, &opt->run);
}

static int srvdriver_run_plain(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt) {
  if (opt->pin_core >= 0 && wired_srvpin_bind_self(opt->pin_core) < 0) {
    wired_die("--pin-core: pinning failed (bad CPU index?)\n");
  }
  return wired_server_run_opt(opt->port, id, h, obs, &opt->run);
}

/* opt->run copied at run time, same rule as srvdriver_run_threads/_xdp. */
static int srvdriver_run_workers(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt) {
  wired_srvrun_obs     wobs = {0, 0, obs.cert_path, obs.key_path, obs.cc_algo};
  wired_srvworkers_opt w    = opt->workers;
  w.run                     = opt->run;
  return wired_srvworkers_run(opt->port, id, h, wobs, &w) >= 0;
}

static int srvdriver_run_xdp(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt) {
  /* static: its size grows with WIRED_CONNTABLE_CAP, past any stack */
  static wired_srvxdp xdp;
  wired_srvrun_opt    run;
  int                 ok;
  if (wired_srvxdp_open(&xdp, &opt->xdp) < 0) {
    wired_die("AF_XDP open failed\n");
  }
  run     = opt->run;
  run.xdp = &xdp;
  ok      = wired_server_run_opt(opt->port, id, h, obs, &run);
  wired_srvxdp_print_stats(xdp.xsk.fd);
  wired_srvxdp_close(&xdp);
  return ok;
}

/* opt->run is copied in at RUN time, not parse time (same rule as
 * srvdriver_run_xdp's `run = opt->run`): every example sets its app-facing
 * run options (wt_on_datagram etc.) on opt.run AFTER wired_srvdriver_parse,
 * and a parse-time copy would hand every worker a stale zeroed run -- a
 * --cores chat server dropped every received datagram exactly this way. */
int srvdriver_run_threads(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt) {
  wired_srvthreads_opt t = opt->threads;
  t.run                  = opt->run;
  return wired_srvthreads_run(opt->port, id, h, obs, &t);
}

static const srvdriver_run_fn SRVDRIVER_RUN_BY_KIND[4] = {
    srvdriver_run_plain,   /* WIRED_SRVDRIVER_PLAIN */
    srvdriver_run_workers, /* WIRED_SRVDRIVER_WORKERS */
    srvdriver_run_xdp,     /* WIRED_SRVDRIVER_XDP */
    srvdriver_run_threads, /* WIRED_SRVDRIVER_THREADS */
};

int wired_srvdriver_run(
    wired_srvboot_id*          id,
    wired_srvrun_handler       h,
    wired_srvrun_obs           obs,
    const wired_srvdriver_opt* opt) {
  return SRVDRIVER_RUN_BY_KIND[opt->kind](id, h, obs, opt);
}
