closed (2026-12-01), successor: none (#348 tracks the guide page)

# Native outbound HTTPS client (#341) — plan + ledger

Legend: [ ] open, [~] partial (needs evidence), [x] done (commit + test name).
Every phase lands as a few micro-commits with all gates green: `just test`,
`just ninja`, `just ccn`, `just wire-check`, `just lint`, `just fmt-check`,
`just halstead-check`, `just py-check` (view-check), `just fuzz-smoke` when a
phase adds or changes a harness, `just docs` when a header changes.
Before each new name: `grep -rn '<token>_' src/`. Tokens grepped free on
2026-11-30: dnsmsg_ dnsstub_ tcpc_ tlsrec_ tlsc_ h1resp_ h1req_
ssrf_ https_ wired_https nip05json_.

Planner: Opus 5.5 (2026-11-30). Decisions are the planner's recommended
options, taken without asking per the user's standing instruction; see
tasks/issue-loop-decisions.md.

Note: shared helpers live in `src/common/bytes/util/` (there is no
`src/util/`). No new SYS_* numbers and no new wired_arch_* wrappers: the
tcpc test's listening side is hosted and uses libc listen/accept.

## Decisions

Review 2026-11-30 (Fable): clienthello keeps every existing caller (new
tls_client_hello_tcp entry); TLS offers 0x1301 only; tlsrec pinned to RFC
8448 3 records, tlsc pinned by an `openssl s_server` trace replay; chain
prefixes tried k=n..1; handshake reassembly buffer sized from the chain
max; request copies host/path; tcpc folded into P3 (no listen/accept
wrappers, CHATROOM_SOCK_* moved to tcpc); one err enum, no result cache;
DNS takes the first A/AAAA with no pointer following, no retransmit; pin
is IPv4 loopback only; IPv6 kept; trust bundle uses two buffers (in-place
decode unsafe); P-384 CertificateVerify added; TLS 1.2-only hosts fail
(accepted); moqt_chat docs/justfile moved into P6; fuzz_tlsrec dropped.

D1 Domain layout (one domain = one dir, own module token; planned files
  listed for the Halstead per-file limits, split further if a file nears
  volume 8000):
  - src/app/dns/dnsmsg/            dnsmsg_*   DNS query build + response parse (RFC 1035)
      dnsmsg.c (query build), dnsmsg_parse.c (header + question checks),
      dnsmsg_rr.c (answer walk), dnsmsg_impl.h
  - src/app/dns/dnsstub/           dnsstub_*  non-blocking UDP stub resolver + resolv.conf
      dnsstub.c (state machine), dnsstub_resolvconf.c
  - src/transport/io/socket/tcp/   tcpc_*     non-blocking TCP client
      tcpc.c, tcpc.h (also the SOCK_STREAM/SOCK_NONBLOCK/EINPROGRESS
      constants moved from room_nip05.c's CHATROOM_SOCK_* / CHATROOM_EINPROGRESS)
  - src/tls/record/                tlsrec_*   TLS 1.3 record layer over a byte stream (RFC 8446 5)
      tlsrec.c (seal/open), tlsrec_keys.c ("key"/"iv" derivation)
  - src/tls/handshake/roles/tcpclient/ tlsc_* TLS 1.3 client handshake over tlsrec
      tlsc.c (stage table), tlsc_flight.c (EE/Cert/CV/Fin), tlsc_cert.c
      (chain prefix + SAN), tlsc_msgbuf.c (reassembly), tlsc_impl.h
  - src/app/http1/h1/              h1req_* / h1resp_* HTTP/1.1 GET + response parser (RFC 9112)
      h1req.c, h1resp.c (byte driver + body), h1resp_head.c (status line,
      1xx, framing), h1resp_field.c (field lines), h1resp_chunk.c, h1resp_impl.h
  - src/app/https/ssrf/            ssrf_*     address and URL policy
      ssrf_url.c, ssrf_addr.c
  - src/app/https/client/          https_* internal, wired_https_* public: request state machine
      https.c (entry, end), https_stage.c (DNS, CONNECT, stage table),
      https_io.c (TLS, HTTP), https_trust.c, https_impl.h
  - src/app/nostr/nip05/           nip05json_* nostr.json `names` lookup (nostrev lexer)
      nip05json.c

D2 Public API: caller-owned storage (no heap), non-blocking, polled.
    typedef struct { const castore* trust; u8 ns_ip[16]; u8 ns_family; u16 ns_port;
                     u32 timeout_ms; wired_mspan body; /* e2e only: */ u8 pin_ip[4];
                     u16 pin_port; } wired_https_opt;
    int  wired_https_get(wired_https_req* r, const wired_https_opt* o,
                         wired_span url, u64 now_ms);   /* 0: URL refused (no I/O) */
    int  wired_https_step(wired_https_req* r, u64 now_ms); /* PENDING / DONE / ERR */
    void wired_https_abort(wired_https_req* r);          /* closes any fd */
    r->status, r->err, r->body (view into o->body; views: body=caller)
  wired_https_get copies host (<= 253 bytes) and path into the request; it
  keeps no view of url. One err enum (DNS, CONNECT, TLS, CERT, POLICY,
  HTTP_FRAMING, TOO_LARGE, TIMEOUT, STATUS) for logs only; no
  transient/definitive split, the caller maps any error to "fail". No
  result cache (accepted: each room create does one outbound fetch).
  Table of stage handlers (DNS_A -> DNS_AAAA? -> CONNECT -> TLS -> SEND ->
  RECV -> DONE), one non-blocking attempt per step.

D3 Event loop: the request owns its fd until DONE/ERR/abort; the app calls
  wired_https_step from on_step (room_nip05.c pattern). No srvrun change.

D4 Trust store: system bundle read libc-free (wired_fio_read into a PEM
  buffer; wired_pem_next/pem_b64_decode into a separate DER buffer),
  castore_add per root into a caller castore_entry array; rejected roots
  skipped and counted; zero roots fatal; WIRED_FIO_ETOOBIG fatal. In-place
  decode is not used: pem_b64_decode writes der->p[der->len] after every
  quad and wired_pem_next returns the label as a view into the text, so
  with der->p == text.p the first block's DER overwrites its own label
  (the bundle starts with the BEGIN line at offset 0). Capacities, sized
  from the host bundle measured 2026-11-30 (/etc/ssl/certs/ca-certificates.crt
  180744 B, 120 roots, DER total 128549 B, max 2007 B): PEM 256 KiB, DER
  192 KiB, 256 castore entries (~2x headroom each). Default
  /etc/ssl/certs/ca-certificates.crt, `--nip05-ca <pem>` override. Scratch
  Dockerfile copies the builder's bundle.

D5 Resolver: first `nameserver` line of /etc/resolv.conf (v4 or v6);
  `--nip05-resolver ip:port` override. Loopback nameserver allowed (SSRF
  applies to the HTTPS target only). RNG TXID, fresh connect()ed UDP socket
  per query, response checks (QR, opcode, TXID, QDCOUNT 1, RCODE 0). The
  question is compared uncompressed byte for byte (ASCII case-insensitive);
  a compressed question name is rejected. Answer section: skip each RR's
  name without following pointers (a 2-byte pointer terminates it), take
  the first RR whose type is the asked A/AAAA (so an A after a CNAME is
  picked). TC=1 fails (shortcut: no TCP fallback, add if a real
  nostr.json host needs it). No retransmit: a lost datagram fails at the
  request deadline.

D6 IPv6: kept (issue scope requires A/AAAA). A first, AAAA only if no A.
  No Happy Eyeballs. IPv6 allowlist 2000::/3 minus 2001::/32,
  2001:db8::/32, 2002::/16 (nip05d rule).

D7 SSRF: https only; no port, userinfo, IP literal; LDH host 1..253, labels
  <= 63, TLD not starting with a digit; path/query octets 0x21..0x7e (SP
  excluded) checked in ssrf_url_ok, and again in h1req_build_get (0x21..0x7e,
  non-empty host, path starting with '/'), so CR/LF can never inject a
  second request. Check on the sockaddr passed
  to connect() (stops rebinding). Multiple A records: the first one only;
  forbidden -> fail (no fallback to the next). IPv4 deny: 0/8, 10/8,
  100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.168/16,
  198.18/15, 224/4, 240/4. E2e pin: IPv4 loopback only (u8 pin_ip[4]),
  enforced in the SDK as the single SSRF exception — a pin outside 127/8 is
  refused by wired_https_get; accepted only if DNS returned exactly pin_ip;
  `--nip05-e2e-pin 127.0.0.1:port`, warning logged.

D8 TLS client: TLS_AES_128_GCM_SHA256 (0x1301) only (shortcut: one suite,
  every TLS 1.3 server must support it per RFC 8446 9.1; add suites if a
  host refuses). x25519 only, HRR fails (shortcut); sig algs 0x0403,
  0x0503, 0x0804, 0x0807 (0x0503 via p384/ecdsa_verify.h). SNI, ALPN
  http/1.1, no quic tp: clienthello_exts_in gains alpn + a "no tp" flag
  and a third entry tls_client_hello_tcp is added; tls_client_hello and
  tls_client_hello_group keep h3 + tp, so their 36 call sites do not
  change (sdrv_ch_require_tp_ext, sdrv_p256.c, requires the tp ext for
  QUIC). A server with no ALPN in EE is accepted. TLS 1.2 ServerHello (no
  supported_versions 0x0304) is an error, never a hang. TLS 1.3 "key"/"iv"
  labels are derived in tlsrec (new: schedule.c only builds the "quic "
  prefixed labels). hsdriver order/gate. Handshake messages are reassembled
  in tlsc's buffer TLSC_MSGBUF_CAP (rationale next to the constant:
  TLS_CERT_CHAIN_MAX (10) certs x max DER + framing). Cert: tls_cert_chain,
  then castore_validate_chain(now=clock_ymdhms()) on prefixes k=n..1 of
  the server's list (servers may append extra cross-signs), first pass
  wins; x509_san_matches, tls_verify_cert_signature. NST ignored, KeyUpdate
  fails (shortcut), CCS 0x01 before Finished dropped, close_notify ends
  stream, other alerts error.

D9 HTTP/1.1: GET, Host, User-Agent: wired (RFC 9110 10.1.5; some CDNs 403
  without it), Accept: application/json, Connection: close. 3xx is a
  failure. Incremental parser; header block <= 16 KiB; 1xx skipped; single
  CL; TE exactly `chunked`; TE+CL fails (RFC 9112 6.3); chunk size overflow
  fails; chunk ext skipped, chunk-size line <= 256 B; trailers skipped and
  counted in the 16 KiB; HTTP/1.0 + TE fails (RFC 9112 6.1); close-delimited body only
  with TLS close_notify; body cap = opt.body.n.

D10 Verification: TDD only (linear single-threaded machine; hsdriver already
  covered). Pins: tlsrec against the four RFC 8448 3 records, extracted by
  script into tests/rfc8448_golden.h (key/iv included); tlsc by replaying a
  captured `openssl s_server` trace with the client random and x25519
  private key injected through a test seam (production draws them from
  wired_arch_getrandom via rng_bytes). The RFC 8448 server cert is RSA-1024,
  which rsa_pubkey.h rejects (< 2048 bits), so it is never a trust anchor.
  The P6 e2e against Node/OpenSSL is the second pin. Loopback alone never
  flips a wire row to [x].

D11 Fuzz: fuzz_dnsmsg, fuzz_h1resp, fuzz_nip05json (+ corpus).

D12 CI/docs: syscall-docs skill for new call sites; examples.yml loses the
  nip05d job in P6; three run.c edits per domain; docs in Japanese.

## Phases

### P1 DNS message codec + stub resolver — src/app/dns/{dnsmsg,dnsstub}
- [x] dnsmsg_build_query (RD=1, one question, A/AAAA only: other qtypes refused). Commit: 908154297. Tests: test_dnsmsg_query_bytes (hand-derived RFC 1035 4.1.1/4.1.2 bytes), test_dnsmsg_query_name_bounds, test_dnsmsg_class_and_rdlength (qtype guard)
- [x] dnsmsg_parse_answer + dnsmsg_for_query (dnsmsg_rr.c answer walk, split for Halstead file bugs). Commit: 908154297. Pinned: test_dnsmsg_systemd_resolved_vector (systemd-resolved response to this codec's query for www.github.com A, captured 2026-11-30: CNAME then A). Tests: test_dnsmsg_a, _aaaa, _a_after_cname_picked, _txid_mismatch, _question_mismatch, _question_compressed_rejected, _case_insensitive, _rcode_nxdomain, _truncated_tc, _short_rdata, _trailing_garbage (bytes after the chosen answer are accepted unread: authority/additional/OPT may follow; garbage in place of a promised RR fails), _owner_labels, _short_message, _class_and_rdlength. Mutation-checked (skip-name loop, length guard, RDLENGTH, class, qtype guard, stub spoof drop: each killed)
- [x] dnsstub_resolvconf_first_ns (first nameserver line, v4 or v6; IP text via the hoisted common/bytes/iptext, shared with x509 SAN). Commit: 908154297. Tests: test_dnsstub_resolvconf_v4, _v6, _rejects
- [x] dnsstub state machine (dnsstub_start/step/close, dnsstub_ns; a datagram not for our query is dropped and the wait goes on; DNSSTUB_NOADDR (answered, no address: D6 A->AAAA fallback) vs DNSSTUB_ERR (deadline/socket)). Commit: 908154297. Tests: test_dnsstub_loopback, _loopback_v6 (::1), _noaddr, _spoof_ignored, _timeout. Loopback only (own responder); independent-peer pin: P6 e2e s29-room-nip05 PASS 2026-12-01, the hub resolves k<n>.e2e.test through a Node dgram responder (examples/moqt_chat/e2e/lib/roomsE2e.mjs dnsReply; hub log `nip05 ... ok=1 err=0 status=200`)
- [x] fuzz/fuzz_dnsmsg.c + corpus (6 seeds incl. label-form owner and the systemd-resolved capture; response in an exact-size heap block for ASan); docs/verification/coverage.md 12 -> 13 harnesses. Commit: 6371c789a. just fuzz-smoke green
- [x] refactor: IP text parsers moved from x509 san_ipv4.c/san_ipv6.c/san_ipv6_list.c to src/common/bytes/iptext (iptext_v4_parse, iptext_v6_parse, iptext_v6_shaped); x509 behavior unchanged (tests/crypto/san_ipv6_test.c green). Commit: dbd4576b1
- [x] run.c wiring; syscall-docs (socket/connect/sendto/recvfrom/close/getrandom rows). Commit: 908154297, a3c37656e

### P2 (merged into P3)
tcpc lands with P3 as its first rows; see P3.

### P3 TCP client + TLS 1.3 record layer + client over TCP — src/transport/io/socket/tcp, src/tls/record, src/tls/handshake/roles/tcpclient
- [x] tcpc_open/ready/send/recv/close (transport/io/socket/tcp/tcpc.{h,c}; ready = poll(POLLOUT, 0) + SO_ERROR, connected only when getsockopt and SO_ERROR are both 0); CHATROOM_SOCK_* / CHATROOM_EINPROGRESS / CHATROOM_EAGAIN / CHATROOM_MSG_NOSIGNAL replaced in room_nip05.c and tests/app/chatroom_test.c by TCPC_SOCK_STREAM, TCPC_MSG_NOSIGNAL, TCPC_EINPROGRESS and the shared udp.h WIRED_SOCK_NONBLOCK / WIRED_EAGAIN (DNSSTUB_EAGAIN deduped into it; WIRED_SOL_SOCKET moved from udp_impl.h to udp.h, POLLOUT added beside POLLIN in wait.h). Commit: c76ee4492. Tests (hosted listener via libc listen/accept): test_tcpc_loopback_echo, test_tcpc_refused, test_tcpc_eagain. Independent-peer pin: P6 e2e s29-room-nip05 PASS 2026-12-01 (TCP + TLS 1.3 + HTTP/1.1 to a Node 24 https server, OpenSSL, test-CA leaf with SAN *.e2e.test). Mutation: the poll "still connecting" branch survives (loopback connects at once)
- [x] machine-extract the RFC 8448 3 records (4: server handshake 679 B, client Finished 58 B, client/server application data 72 B each) and the four write key/iv pairs into tests/rfc8448_golden.h (extractor kept as tasks/i341-tls/rfc8448_rec.py; lengths hand-checked: 0x2a2 = 657+1+16, 0x35 = 36+1+16, 0x43 = 50+1+16; every record authenticates under the extracted key). Commit: 6096ee87c.
- [x] clienthello: clienthello_exts_in gains alpn + tcp flag (no tp, signature_algorithms adds 0x0503 via tls_ext_sig_algs_tcp), new tls_client_hello_tcp; tls_client_hello / tls_client_hello_group bytes unchanged. Commit: 0881da9ef. Tests: test_clienthello_tcp_no_tp, test_clienthello_tcp_alpn_http11, test_clienthello_tcp_suite_1301_only (OpenSSL 3.0.13 accepted this ClientHello in the tlsc traces)
- [x] tlsrec (tls/record/tlsrec.{h,c}, tlsrec_keys.c; nonce via protect_nonce). Commit: 6096ee87c. Tests: test_tlsrec_rfc8448_server_hs_record, _client_fin_record (seal is byte-exact), _app_records (server record at seq 1 after the NST record), _oversize (also an unprotected body over 2^14), _inner_limits (2^14+1 inner, seq wrap), _all_zero_inner, _bad_tag, _ccs_passthrough. 14 mutations, all killed
- [x] tlsc handshake (tls/handshake/roles/tcpclient: tlsc.c record layer + state, tlsc_msgbuf.c stage table + reassembly, tlsc_flight.c SH/CV/Fin + key schedule, tlsc_ee.c EncryptedExtensions (server_name/supported_groups/ALPN only, each once), tlsc_cert.c chain prefixes + SAN; a prefix is validated only when castore_names_issuer finds its tail's issuer in the store; non-handshake records only between messages; CV scheme checked against the offered list and its length exact; secrets wiped after Finished; tlsc_start_seeded lives in tlsc_impl.h), CertificateVerify 0x0503 added to certverify.c (scheme table), pinned by `openssl s_server` traces (tests/tlsc_openssl_golden.h: p256, p384, noalpn, extra; harness tasks/i341-tls/README.md). Commit: 3bdada7ab (with 118a4fcfc, bb9244b3d). Tests: test_tlsc_openssl_trace (ClientHello and client Finished byte-exact, whole and one byte per take; client app record opens under the test-derived key), _bad_finished, _cv_wrong_key, _cv_p384, _hrr_fails, _tls12_serverhello, _no_alpn_accepted, _untrusted_root, _extra_cross_cert_tail, _hostname_mismatch, _expired, _out_of_order, _alert, _keyupdate_fails, _nst_ignored (OpenSSL's NSTs + response + close_notify), _msgs_coalesced_one_record, _cert_split_across_records (both use TLSC_MSGBUF_CAP; an oversized declared message fails at its header), _sh_checks, _ee_checks, _malformed, _ee_allowed_only, _split_msg_interleave, _missing_msgs (Finished after Certificate / after EE, empty certificate_list, CV trailing bytes, unoffered scheme, header over CT_MAX), _rx_full_take, _unanchored_prefixes_skipped (chain_tries 0 for a 10-cert unanchored chain, 1 for the extra tail). ~57 mutations; survivors: the EE 4-byte header guard (prevents an out-of-bounds read, same outcome) and the offered-scheme check (equivalent while certverify verifies exactly the offered schemes)
- [x] measure one handshake's verify CPU time: tlsc_take over the whole server flight (x25519, chain ECDSA verifies, CertificateVerify) costs 4.5-6.8 ms (P-256 leaf), 14-16 ms (P-384 leaf), 8-12 ms (extra cert) of thread CPU on this host (tasks/i341-tls/run.sh). Decision: no split across steps (one handshake per room create; < 20 ms in one on_step)
- [x] run.c wiring; syscall-docs (socket/connect/sendto/recvfrom/close/getsockopt/ppoll/getrandom rows gain the tcpc / tlsc call sites). Commit: 3bdada7ab, 499689cb3
- [x] fuzz/fuzz_tlsc.c (fixed-seed client, input as the server stream) + 5 seeds from the OpenSSL traces; docs/verification/coverage.md 13 -> 14 harnesses. Commit: a3012ae6f.

### P4 HTTP/1.1 GET — src/app/http1/h1
- [x] h1req_build_get (src/app/http1/h1/h1req.{h,c}; GET, Host, User-Agent: wired, Accept: application/json, Connection: close; rechecks its input: octets 0x21..0x7e, non-empty host, path starting with '/'). Commit: 808504623. Tests: test_h1req_bytes (byte-exact request; one byte short of the exact fit -> 0), test_h1req_rejects (CRLF injection, SP, DEL, 0x80, empty host, path without '/')
- [x] h1resp (h1resp.c byte-driven state table + body, h1resp_head.c status line / 1xx / RFC 9112 6.3 framing, h1resp_field.c field lines (Content-Length as a same-value list, Transfer-Encoding exactly `chunked`), h1resp_chunk.c chunked + chunk-size number reader, h1resp_impl.h; header block + 1xx blocks + trailers <= H1RESP_HDR_MAX 16 KiB together, also the line buffer; strict CRLF; field names must be tokens (so obs-fold and whitespace before the colon fail; shortcut: obs-fold not unfolded); status line without the SP + reason accepted; chunk-size lines <= H1RESP_CHUNK_LINE_MAX 256 B; HTTP/1.0 + Transfer-Encoding fails (RFC 9112 6.1); 204/304 bodiless; close-delimited body DONE only via h1resp_eof(r, close_notify=1), RFC 9112 9.8; `ascii_hex` hoisted to common/bytes/util/bytes.h, iptext's copy removed). Commit: 808504623. Tests: test_h1resp_cl, _chunked, _chunk_ext_trailers, _chunk_size_overflow, _1xx_skipped, _cl_and_te_rejected, _dup_cl_conflict, _te_gzip_rejected, _body_at_cap, _body_over_cap, _header_block_cap (exactly 16384 ok, 16385 fails; with a 1xx in front too), _split_every_byte (every response is also run one byte per take and must agree; corpus cut in two at every offset), _close_delimited_needs_close_notify, _bad_status_line. Pinned: test_h1resp_peer_captures (Node 24.21 node:http chunked and Python 3.13 http.server HTTP/1.0 Content-Length responses to this module's own request, captured 2026-11-30; both servers also accepted the h1req bytes, re-run after User-Agent was added; commands in tasks/i341-h1/README.md). 55 mutations, all killed
- [x] fuzz/fuzz_h1resp.c (whole vs 1..7-byte pieces must agree; end with no close, close_notify or an unclean close; a final result must not move on more bytes; else abort; stream in an exact-size heap block) + 9 seeds in fuzz/corpus/fuzz_h1resp/ (incl. the two peer captures); docs/verification/coverage.md 14 -> 15 harnesses; .gitignore. Commit: c0991c55b. just fuzz-smoke green; 60 s local run (1.5M execs) clean
- [x] run.c wiring (h1req.c, h1resp.c, h1resp_head.c, h1resp_field.c, h1resp_chunk.c, app/h1_test.c, test_h1()). Commit: 808504623

### P5 SSRF + public API + trust bundle — src/app/https/{ssrf,client}
- [x] ssrf_url_ok / ssrf_host_ok (src/app/https/ssrf/ssrf_url.c; every nip05d TestHandle bad-domain row and TestDomain253Accepted ported; host must be lower case (the caller lower-cases, as nip05d did); path octets 0x21..0x7e minus '#' (RFC 9112 3.2 origin-form), missing path = "/"). Commit: 931adab2c. Tests: test_ssrf_url_split, _scheme, _authority (IP literals, port, userinfo, non-ASCII), _path_octets (SP, CRLF, DEL, 0x80, '#'), _host_rows, _lengths (253 ok / 254, label 63 ok / 64). Mutation: 17 mutants, 1 survivor (the url.n >= 8 guard: memory safety only, same verdict)
- [x] ssrf_addr_ok (src/app/https/ssrf/ssrf_addr.c; prefix tables: IPv4 deny = D7 list, IPv6 2000::/3 minus 2001::/32, 2001:db8::/32, 2002::/16; checked on the sockaddr + family handed to tcpc_open). Commit: 931adab2c. Tests: test_ssrf_v4_table (nip05d TestForbidden rows + both edges of every deny prefix), test_ssrf_v6_table (TestForbidden rows + edges), test_ssrf_addr_zone_family. Mutation: 24 mutants, 1 survivor (224/4 -> 224/3, equivalent: 240/4 covers the rest)
- [x] wired_https_load_trust (https_trust.c; wired_fio_read into pem, wired_pem_next into a separate der buffer, castore_add per CERTIFICATE block (other labels ignored); a block that does not decode ends the walk (fail closed: later roots are not loaded); refuses der < 3/4 pem (base64 bound, so the DER buffer never overflows); certificates castore_add refuses (malformed or store full) counted in *skipped; zero roots, unreadable and WIRED_FIO_ETOOBIG fatal; WIRED_HTTPS_TRUST_PEM_MAX 256 KiB / _DER_MAX 192 KiB / _ROOTS 256 with sizing notes in https.h). Commit: 1ab9c904e. Tests: test_https_trust_bundle (i341-root + junk CERTIFICATE block + PRIVATE KEY block + i341-root2: 2 roots, 1 skipped, DER byte-equal to the golden roots; junk only -> 0; missing file -> 0), test_https_trust_too_big (pem one byte short -> 0; der 3/4 - 1 -> 0, 3/4 -> 2), test_https_trust_host_bundle (logs the host count)
- [x] wired_https_get/step/abort (https.c entry + end/fail, https_stage.c DNS_A -> DNS_AAAA -> CONNECT + stage table, https_io.c TLS/HTTP: one send attempt of the append-only tx (partial send keeps the rest; a send error is left to the receive), one receive through tlsc into h1resp, close_notify ends a close-delimited body; first address only; pin = IPv4 127/8 only, accepted only when DNS returned exactly pin_ip; err enum NONE/DNS/CONNECT/TLS/CERT/POLICY/HTTP/TOO_LARGE/TIMEOUT/STATUS; DONE only for 2xx; end closes both sockets and wipes the tlsc state; stage 0 = IDLE: a zeroed request is idle, step returns ERR and abort does nothing on IDLE/END (fd 0 is never closed); abort on a live request wipes it; get aborts a live request first). Test seam (no production branch): https_tls_started, the tx/stage half of https_tls_begin; the e2e starts tlsc itself with tlsc_start_seeded and a fixed now (20270101000000, the trace's). Commit: 1ab9c904e. Tests: test_https_refuses_before_io (bad URL, path 513 vs 512), _pin_non_loopback_refused, _copies_host_path, _dns_answer_forbidden, _first_a_only, _pin_requires_dns_match, _noaddr_then_aaaa (::1 refused), _aaaa_noaddr_fails (and pinned ::7f00:1 refused), _dns_error_no_aaaa, _connect_refused (no ClientHello queued), _tls_start_queues_hello (production tlsc_start), _deadline, _abort_closes_fd, _zeroed_is_idle (a pipe dup'ed onto fd 0 survives abort + step), _get_aborts_live, _done_status (204/200 DONE, 302/404 E_STATUS), _status_ok. Pinned end to end: test_https_e2e_openssl_replay (in-test DNS responder + TCP listener replaying the OpenSSL s_server p256 trace; ClientHello and client Finished byte-exact against tests/tlsc_openssl_golden.h, HTTP/1.0 close-delimited 200 body, one GET queued, tlsc state wiped, a further step changes nothing), _e2e_body_too_large, _e2e_untrusted_root (E_CERT), _e2e_fin_without_close_notify (E_CONNECT). Mutation: 52 applicable mutants; survivors: v6 = n != 4 (equivalent), tcpc_ready "still connecting" (loopback connects at once), partial send / EAGAIN on send (unreachable on loopback with ~1 KiB), the empty-tx send guard (saves a syscall only). E_TOO_LARGE is inferred from a failure with the body buffer exactly full (h1resp reports no reason; shortcut commented). Callers needing one exact status (NIP-05: 200) check r->status
- [x] wired.h export (app/https/client/https.h) + doxygen; wired_dnsstub_resolvconf_first_ns inline alias (P6 calls it); host[] sized SSRF_HOST_MAX, _Static_assert(TLSC_HOST_MAX >= SSRF_HOST_MAX); doxygen comments added to the dnsstub/h1resp/tlsc/tlsrec structs (wired.h now reaches them); views comments (wired_https_opt: trust, body = caller; wired_https_req: body, trust = caller; not yet reachable from a view-check root, P6 adds the slots). Commit: 1bcd0b472, 1ab9c904e
- [x] run.c wiring (ssrf_url.c, ssrf_addr.c, https.c, https_stage.c, https_io.c, https_trust.c, app/ssrf_test.c, app/https_test.c, test_ssrf(), test_https()); docs/syscalls.md openat row gains wired_https_load_trust. Commit: 931adab2c, 1ab9c904e, 505876542

### P6 moqt_chat switch + nip05d deletion
- [x] nip05json_lookup (src/app/nostr/nip05/nip05json.{h,c} on the nostrev lexer: nip05json_lx wraps nostrev_lx as its first member, no nostrev change; -1 malformed / 0 absent / 1 found, last key wins (as encoding/json), a later "names" replaces an earlier one; members it does not need are skipped by its own skipper, which takes any RFC 8259 number (lenient: '-' or digit first, digit last); strings stay strict (valid UTF-8, no raw control byte) and nesting stays <= NOSTREV_MAX_DEPTH 8, as in nostrev; the include of nostrev_impl.h is commented). Commit: 7b815f623, 84b5f672d. Tests: tests/app/nip05json_test.c test_nip05json_found (duplicate-key row), _other_values (1.5, 1e3, -2, 0.25E-7, nested; 4 of 5 fail under nostrev_skip: Red), _value_kept_verbatim, _malformed (-, 1., 1e, +1, .5, invalid UTF-8, raw LF, nesting 9), _buf_cap (Red: 14 failures against a stub). fuzz/fuzz_nip05json.c (name length byte + name + body, exact-size heap blocks) + 5 seeds; coverage.md 15 -> 16 harnesses; 30 s local run (3.2M execs) clean; just fuzz-smoke green
- [x] room_nip05.c rewrite on wired_https_req slots (timeout 2500 ms): one chatroom_lookup per room slot (not a CHATROOM_ASK_MAX queue: each verifying room asks once, so slots = WIRED_MOQT_CHAT_MAX_ROOMS, no queue-full case); the ask only queues (a verdict from inside chatroom_create would end the room mid-enter), the poll starts, steps and hands DONE + status 200 + names[local] == host key to chatroom_verdict; a lookup whose room no longer awaits (chatroom_awaits, now public) is aborted; one `moqt room: nip05 <id> slot=<i> ok= why= err= status=` log line (why: fetch / bad-json / no-name / mismatch / ok from chatroom_nip05_rank; err: the wired_https_err name, table _Static_assert'ed against WIRED_HTTPS_E_STATUS). Commit: b7f59cbc5. Tests: test_chatroom_nip05_chars (URL), _verdicts (200 ok / 204 / 302 / ERR / ERR+200 / wrong key / other name / bad json), _refused_url (E_POLICY, no I/O), _abort_on_end (silent UDP name server; DNS fd closed after the room times out), _reask_live_slot (a new ask on a slot with a live lookup: the old DNS socket is closed before the new one opens), _ranks (bad-json / no-name / mismatch apart; uppercase hex key = mismatch, exact compare as nip05d). Mutation: 10 mutants, survivors: ask-side abort (equivalent, get aborts first: removed), `== 1` vs `>= 0` (equivalent)
- [x] room_server.c flags: drop `--nip05`; add `--nip05-ca`, `--nip05-resolver`, `--nip05-e2e-pin` (in room_nip05_flags.c, split off for the Halstead file volume: chatroom_nip05_flags; CA load failure (message names the path and unreadable / larger than the buffer / no usable root, re-reading once on the fatal path), a resolv.conf that is unreadable, over 8 KiB or without a nameserver, a bad resolver or a non-127/8 pin are fatal; the pin logs a WARNING; --nip05-resolver takes IPv4 only, the resolv.conf default may be IPv6). Commit: b7f59cbc5. Tests: test_chatroom_port_parse (chat_ipv4_port, chat_pin_ok). Host: 120 roots loaded, 0 skipped
- [x] tests/app/chatroom_test.c updated (line-protocol tests removed: nip05_lines, nip05_fail_table, nip05_queue_full; new rows above). Commit: b7f59cbc5
- [x] e2e: test CA + leaf SAN *.e2e.test, Node dgram DNS responder, s29 green (+ wrong-pubkey / 302 case). Second independent-peer pin for P3. s29-room-nip05 PASS 2026-12-01 (WIRED_E2E_PORT=14833 ./e2e/run-stability.sh s29-room-nip05, headless Chrome): ok -> live (`ok=1 why=ok err=none status=200`), wrong key (`why=mismatch err=none status=200`), 302 (`why=fetch err=status status=302`), hang (`why=fetch err=timeout`, ended 2499 ms after create, before the room's 3 s), untrusted CA and a trusted leaf for *.other.test (both `why=fetch err=cert`; the fixture picks the certificate by SNI); room 1 stayed connected and a message crossed; re-run PASS after the review fixes. The scratch image (docker build, then removed) boots with 118 roots from the pinned alpine bundle. Evidence: tasks/voice-stability/s29-room-nip05/ (copy: scratchpad p6/s29b-server.log). Commit: b7f59cbc5
- [x] delete examples/moqt_chat/nip05d/ (.gitignore, README.md, main.go, Dockerfile, go.mod), and in the same change update every nip05d reference (grep 2026-11-30, `--exclude-dir=node_modules`; none under guide/):
      .github/workflows/examples.yml (job), flake.nix, docs/syscalls.md,
      examples/moqt_chat/justfile, examples/moqt_chat/{README,server,e2e,wire,frontend}.md,
      examples/moqt_chat/server/{docker-compose.yml,moqt_chat.h,room.h,room_nip05.c,room_server.c,room_rules.c},
      examples/moqt_chat/e2e/{run.sh,run-stability.sh,run-voice.sh,run-scenario.mjs,lib/roomsE2e.mjs,scenarios/s29-room-nip05.mjs},
      tests/app/chatroom_test.c. Dockerfile copies the CA bundle (alpine:3.24@sha256:f59abe65... stage -> scratch; its ca-certificates-bundle has 118 roots, all loaded by wired_https_load_trust, 0 skipped). flake.nix keeps pkgs.go (the guide's quic-go probe). The moqt_chat md rows of P7 moved here (server.md 5.4 NIP-05 の確認, flags table, e2e.md 2.5). Commit: dbd8e0969
- [x] syscall-docs: read/close/socket/connect/sendto rows lose the nip05d client; read/openat/socket rows name the moqt_chat call sites (room_nip05_flags.c: CA bundle + resolv.conf, re-read once on failure for the error message; room_nip05.c through wired_https_get). Commit: aaa9f16e7

### P7 Docs + ledgers
- [x] docs/ https client page (Japanese): API, SSRF, trust bundle, limits. Commit: 43c9c7bef (docs/design/https-client.md, docs/security/limitations/https-client.md; scope.md and the limitations index updated). guide/ page tracked in #348
- [x] tasks/moqt-chat-rooms.md: OD1 B done; P4 rows point here (done in P6). Commit: b7f59cbc5..aaa9f16e7
- [x] close #341; close this document (2026-12-01)

## Risks
- TLS 1.2-only hosts fail (a regression vs the Go nip05d, which spoke 1.2; accepted).
- Hosts that refuse 0x1301 or x25519 fail.
- castore_add may reject some system roots: checked in P5 (2026-12-01), the host bundle /etc/ssl/certs/ca-certificates.crt gave 120 roots accepted, 0 skipped (test_https_trust_host_bundle).
- No result cache: every room create costs one DNS + TLS fetch.
