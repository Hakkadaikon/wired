/* Unity build: every production .c MUST be included before the *_test.c that
 * uses its symbols, or the test sees an undeclared identifier. clang-format
 * SortIncludes (default on) would re-sort these alphabetically and interleave
 * each test with its source, breaking the build — keep it off for this block.
 */
// clang-format off
#include "test.h"
#include "app/datagram/dgdeliver/dg_send.c"
#include "app/datagram/dgdeliver/dg_recv.c"
#include "transport/conn/pnspace/pnspaces/recv_spaces.c"
#include "transport/version/versmgr/avail.c"
#include "crypto/pki/cert/certreq/certreq.c"
#include "tls/handshake/core/hrr/hrr_build.c"
#include "tls/handshake/core/hrr/hrr_detect.c"
#include "tls/ext/legacy/legacy_fields.c"
#include "transport/stream/data/maxstreams/maxstreams.c"
#include "transport/io/socket/poll/nonblock.c"
#include "transport/io/socket/poll/wait.c"
#include "app/qpack/qpackdyn/insert_encode.c"
#include "app/qpack/qpackdyn/field_encode.c"
#include "app/qpack/qpackdyn/field_decode.c"
#include "app/qpack/qpackdyn/enc_stream.c"
#include "app/qpack/qpackdyn/enc_stream_qdyn_enc.c"
#include "app/qpack/qpackdyn/enc_stream_qdyn.c"
#include "app/qpack/qpackdyn/enc_stream_rx.c"
#include "app/qpack/qpackdyn/dec_stream.c"
#include "tls/ext/tlsext/pskmodes.c"
#include "tls/ext/tlsext/preshared.c"
#include "tls/ext/tlsext/earlydata.c"
#include "tls/handshake/roles/shbuild/shbuild.c"
#include "tls/handshake/roles/sflight/certmsg.c"
#include "tls/handshake/roles/sflight/finished_build.c"
#include "transport/packet/build/initpkt/initkeys.c"
#include "transport/packet/build/initpkt/initpkt.c"
#include "transport/packet/build/initpkt/initopen.c"
#include "transport/conn/lifecycle/idledrive/idlenego.c"
#include "transport/conn/cid/sresetdrive/detect.c"
#include "app/http3/request/h3req/reqorder.c"
#include "app/http3/request/h3req/reqbuild.c"
#include "app/http3/request/h3req/respparse.c"
#include "tls/ext/tpverify/odcid.c"
#include "tls/ext/tpverify/iscid.c"
#include "tls/ext/tpverify/rscid.c"
#include "tls/handshake/core/tlsdriver/tlsdriver.c"
#include "tls/handshake/core/tlsdriver/tlsdriver_ch.c"
#include "tls/handshake/core/tlsdriver/tlsdriver_derive.c"
#include "transport/conn/pnspace/crypto_stream/crypto_tx.c"
#include "transport/conn/pnspace/crypto_stream/crypto_rx.c"
#include "transport/conn/pnspace/crypto_stream/ecdhe.c"
#include "app/http3/core/h3run/settings_seq.c"
#include "transport/packet/protect/protect_suite/aead_suite.c"
#include "transport/packet/protect/protect_suite/hp_suite.c"
#include "tls/keys/schedule_drive/keyschedule.c"
#include "crypto/kdf/keys/keyset.c"
#include "transport/packet/frame/pipeline/framewalk.c"
#include "transport/packet/frame/pipeline/framewalk_kinds.c"
#include "transport/packet/frame/pipeline/rxpacket.c"
#include "transport/packet/frame/pipeline/txpacket.c"
#include "tls/handshake/core/tls/hsdriver.c"
#include "tls/handshake/core/tls/certverify.c"
#include "crypto/pki/encoding/x509/ec_pubkey.c"
#include "crypto/pki/encoding/x509/ec_pubkey_p384.c"
#include "crypto/pki/encoding/x509/rsa_pubkey.c"
#include "crypto/asymmetric/rsa/rsa_pss_verify.c"
#include "crypto/asymmetric/rsa/pss.c"
#include "crypto/asymmetric/rsa/mgf1.c"
#include "tls/handshake/core/tls/serverhello.c"
#include "tls/handshake/core/tls/serverhello_ext.c"
#include "tls/handshake/core/tls/serverhello_ver.c"
#include "tls/handshake/core/tls/clienthello.c"
#include "tls/handshake/core/tls/ext_keyshare.c"
#include "crypto/pki/encoding/x509/validity.c"
#include "crypto/pki/encoding/x509/spki.c"
#include "crypto/pki/encoding/x509/x509.c"
#include "crypto/pki/encoding/x509/x509_cursor.c"
#include "crypto/pki/encoding/x509/x509_ext.c"
#include "crypto/pki/encoding/x509/x509_ext_crit.c"
#include "crypto/pki/encoding/x509/keyusage.c"
#include "crypto/pki/encoding/x509/eku.c"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.c"
#include "crypto/asymmetric/ecc/p256/p256_point.c"
#include "crypto/asymmetric/ecc/p256/p256_point_add.c"
#include "crypto/asymmetric/ecc/p256/p256_point_ec.c"
#include "crypto/asymmetric/ecc/p256/p256_point_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_point_jac.c"
#include "crypto/asymmetric/ecc/p256/p256_field.c"
#include "crypto/asymmetric/ecc/p256/p256_field_fe.c"
#include "crypto/asymmetric/ecc/p256/p256_field_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_field_mont.c"
#include "crypto/asymmetric/ecc/p256/p256_field_p256.c"
#include "crypto/asymmetric/ecc/p256/p256_field_p256_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.c"
#include "crypto/asymmetric/ecc/p384/p384_field.c"
#include "crypto/asymmetric/ecc/p384/p384_field_cios6.c"
#include "crypto/asymmetric/ecc/p384/p384_field_fe6.c"
#include "crypto/asymmetric/ecc/p384/p384_field_fp384.c"
#include "crypto/asymmetric/ecc/p384/p384_field_mont6.c"
#include "crypto/asymmetric/ecc/p384/p384_field_reduce384.c"
#include "crypto/asymmetric/ecc/p384/p384_field_wide6.c"
#include "crypto/asymmetric/ecc/p384/p384_point.c"
#include "crypto/asymmetric/ecc/p384/p384_point_mul.c"
#include "crypto/asymmetric/ecc/p384/p384_point_p384pt.c"
#include "crypto/asymmetric/ecc/p384/ecdsa_verify.c"
#include "crypto/asymmetric/ecc/p521/p521_field.c"
#include "crypto/asymmetric/ecc/p521/p521_field_fe9.c"
#include "crypto/asymmetric/ecc/p521/p521_field_fp521.c"
#include "crypto/asymmetric/ecc/p521/p521_point.c"
#include "crypto/asymmetric/ecc/p521/p521_point_p521pt.c"
#include "crypto/asymmetric/ecc/p521/ecdsa_verify.c"
#include "crypto/asymmetric/rsa/rsa_verify.c"
#include "crypto/asymmetric/bignum/modexp.c"
#include "crypto/asymmetric/bignum/bignum.c"
#include "tls/handshake/core/tls/hs_message.c"
#include "tls/handshake/core/tls/transcript.c"
#include "tls/handshake/core/tls/ext_block.c"
#include "tls/handshake/core/tls/ext_algs.c"
#include "tls/handshake/core/tls/ext_versions.c"
#include "tls/handshake/core/tls/hp_select.c"
#include "tls/handshake/core/tls/exporter.c"
#include "tls/handshake/core/tls/aead_params.c"
#include "tls/handshake/core/tls/cipher.c"
#include "common/platform/clock/clock.c"
#include "common/platform/clock/mono.c"
#include "common/platform/debug/debug.c"
#include "common/fmt/fmt.c"
#include "common/fmt/fmt_emit.c"
#include "common/fmt/fmt_h.c"
#include "common/fmt/fmt_hex.c"
#include "common/fmt/fmt_idx.c"
#include "common/fmt/fmt_split.c"
#include "common/fmt/fmt_vsnprintf.c"
#include "common/bytes/text/text.c"
#include "common/platform/fio/fio.c"
#include "common/platform/qlog/qlog.c"
#include "common/platform/qlog/qlogevent.c"
#include "common/platform/keylog/keylog.c"
#include "common/platform/cliargs/cliargs.c"
#include "common/platform/envp/envp.c"
#include "common/platform/hosts/hosts.c"
#include "common/platform/exit/exit.c"
#include "common/platform/rng/challenge.c"
#include "common/platform/rng/cidgen.c"
#include "common/platform/rng/rng.c"
#include "common/arch/x8664/clone.c"
#include "common/arch/aarch64/clone.c"
#include "common/arch/aarch64/cpu.c"
#include "common/arch/aarch64/sigret.c"
#include "common/arch/x8664/sigret.c"
#include "common/platform/thread/thread.c"
#include "crypto/pki/encoding/asn1/derval.c"
#include "crypto/pki/encoding/asn1/derseq.c"
#include "crypto/pki/encoding/asn1/der.c"
#include "crypto/pki/encoding/pem/pem.c"
#include "crypto/pki/encoding/pem/pem_emit.c"
#include "crypto/pki/encoding/eckey/eckey.c"
#include "app/datagram/datagram/zerortt_dgram.c"
#include "tls/handshake/core/tls/ticketversion.c"
#include "tls/handshake/core/tls/alpn_match.c"
#include "tls/handshake/core/tls/alpn.c"
#include "tls/handshake/core/tls/sni.c"
#include "app/http3/core/h3/priority.c"
#include "app/http3/core/h3/priupdate.c"
#include "crypto/symmetric/hash/hash/sha512.c"
#include "crypto/symmetric/hash/hash/sha512_put.c"
#include "crypto/symmetric/hash/hash/sha384.c"
#include "crypto/pki/encoding/x509/sigalgoid.c"
#include "crypto/pki/encoding/x509/sigalgoid_pss.c"
#include "app/qpack/qpack/base.c"
#include "app/qpack/qpack/fieldline.c"
#include "app/qpack/qpack/insertcount.c"
#include "app/qpack/qpack/literal.c"
#include "app/qpack/qpack/relindex.c"
#include "crypto/symmetric/aead/aes/aes.c"
#include "crypto/symmetric/aead/aes/aes_shift.c"
#include "crypto/symmetric/aead/aes/aes_sbox.c"
#include "transport/recovery/congestion/cc/cc.c"
#include "transport/recovery/congestion/cc/bbr.c"
#include "transport/recovery/congestion/cc/cubic.c"
#include "transport/recovery/congestion/cc/hystart.c"
#include "transport/recovery/congestion/cc/ccloss.c"
#include "transport/recovery/congestion/cc/ecn.c"
#include "transport/recovery/congestion/cc/pacing.c"
#include "transport/recovery/congestion/cc/persistent.c"
#include "transport/recovery/congestion/drate/drate.c"
#include "transport/recovery/congestion/bbr3/bbr3_model.c"
#include "transport/recovery/congestion/bbr3/bbr3_ctl.c"
#include "transport/recovery/congestion/bbr3/bbr3_loss.c"
#include "transport/recovery/congestion/bbr3/bbr3_state.c"
#include "transport/recovery/congestion/bbr3/bbr3_probe.c"
#include "transport/recovery/congestion/bbr3/bbr3_wait.c"
#include "transport/recovery/congestion/bbr3/bbr3_undo.c"
#include "crypto/symmetric/aead/chacha/aead.c"
#include "crypto/symmetric/aead/chacha/chacha20.c"
#include "crypto/symmetric/aead/chacha/poly1305.c"
#include "crypto/symmetric/aead/chacha/poly1305_full.c"
#include "crypto/symmetric/aead/chacha/poly1305_poly.c"
#include "transport/conn/lifecycle/closelife/idlefloor.c"
#include "transport/conn/lifecycle/conn/demux.c"
#include "transport/conn/lifecycle/conntable/conntable.c"
#include "transport/conn/lifecycle/conntable/conntable_hash.c"
#include "app/datagram/datagram/datagram.c"
#include "app/datagram/datagram/dgcheck.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_carry.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_ed.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_fe.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_ge.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_sign.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_sign_sc.c"
#include "crypto/asymmetric/ecc/secp256k1/secp256k1_field.c"
#include "crypto/asymmetric/ecc/secp256k1/secp256k1_point.c"
#include "crypto/asymmetric/ecc/secp256k1/secp256k1_mul.c"
#include "crypto/asymmetric/ecc/bip340/bip340.c"
#include "app/nostr/event/nostrev_lex.c"
#include "app/nostr/event/nostrev_utf8.c"
#include "app/nostr/event/nostrev_esc.c"
#include "app/nostr/event/nostrev_list.c"
#include "app/nostr/event/nostrev_obj.c"
#include "app/nostr/event/nostrev_tags.c"
#include "app/nostr/event/nostrev_ser.c"
#include "app/nostr/nip05/nip05json.c"
#include "app/nostr/nip98/nip98_replay.c"
#include "app/nostr/nip98/nip98.c"
#include "app/nostr/nip98/nip98_tag.c"
#include "app/dns/dnsmsg/dnsmsg.c"
#include "app/dns/dnsmsg/dnsmsg_parse.c"
#include "app/dns/dnsmsg/dnsmsg_rr.c"
#include "app/dns/dnsstub/dnsstub.c"
#include "app/dns/dnsstub/dnsstub_resolvconf.c"
#include "transport/io/socket/tcp/tcpc.c"
#include "transport/io/socket/tcp/tcpl.c"
#include "transport/qmux/frame/qxfr.c"
#include "transport/qmux/frame/qxping.c"
#include "transport/qmux/rec/qxrec.c"
#include "transport/qmux/tp/qxtp.c"
#include "transport/qmux/tp/qxtp_put.c"
#include "transport/qmux/mon/qxmon.c"
#include "transport/qmux/conn/qxconn.c"
#include "transport/qmux/conn/qxconn_close.c"
#include "transport/qmux/conn/qxconn_ping.c"
#include "transport/qmux/conn/qxconn_tp.c"
#include "transport/qmux/conn/qxconn_stream.c"
#include "transport/qmux/conn/qxconn_stream_rx.c"
#include "transport/qmux/conn/qxconn_stream_tx.c"
#include "transport/qmux/conn/qxconn_stop.c"
#include "transport/qmux/conn/qxconn_fc.c"
#include "transport/qmux/conn/qxconn_fc_rx.c"
#include "transport/qmux/conn/qxconn_dg.c"
#include "transport/qmux/conn/qxconn_rsa.c"
#include "tls/record/tlsrec.c"
#include "tls/record/tlsrec_keys.c"
#include "tls/record/tlsrec_ku.c"
#include "tls/record/tlsrec_open.c"
#include "tls/handshake/roles/tcpclient/tlsc.c"
#include "tls/handshake/roles/tcpclient/tlsc_alpn.c"
#include "tls/handshake/roles/tcpclient/tlsc_msgbuf.c"
#include "tls/handshake/roles/tcpclient/tlsc_flight.c"
#include "tls/handshake/roles/tcpclient/tlsc_cert.c"
#include "tls/handshake/roles/tcpclient/tlsc_ee.c"
#include "tls/handshake/roles/tcpclient/tlsc_record.c"
#include "tls/handshake/roles/tcpclient/tlsc_fin.c"
#include "tls/handshake/roles/tcpclient/tlsc_alert.c"
#include "tls/handshake/roles/tcpclient/tlsc_post.c"
#include "tls/handshake/roles/tcpserver/tlss.c"
#include "tls/handshake/roles/tcpserver/tlss_rec.c"
#include "tls/handshake/roles/tcpserver/tlss_hs.c"
#include "tls/handshake/roles/tcpserver/tlss_msg.c"
#include "tls/handshake/roles/tcpserver/tlss_fin.c"
#include "tls/handshake/roles/tcpserver/tlss_post.c"
#include "app/http1/h1/h1req.c"
#include "app/http1/h1/h1resp.c"
#include "app/http1/h1/h1resp_head.c"
#include "app/http1/h1/h1resp_field.c"
#include "app/http1/h1/h1resp_chunk.c"
#include "app/http1/ws/wshs.c"
#include "app/http1/ws/wshs_field.c"
#include "app/http1/ws/wshs_list.c"
#include "app/http1/ws/wshs_origin.c"
#include "app/http1/ws/wshs_pick.c"
#include "app/http1/ws/wshs_resp.c"
#include "app/http1/ws/wsfr.c"
#include "app/http1/ws/wsconn.c"
#include "app/http1/ws/wsconn_ctl.c"
#include "app/https/ssrf/ssrf_url.c"
#include "app/https/ssrf/ssrf_addr.c"
#include "app/https/client/https.c"
#include "app/https/client/https_stage.c"
#include "app/https/client/https_io.c"
#include "app/https/client/https_trust.c"
#include "common/diag/error/error.c"
#include "transport/stream/flow/flow/finalsize.c"
#include "transport/stream/flow/flow/reassemble.c"
#include "transport/packet/frame/frame/ack.c"
#include "transport/packet/frame/frame/ack_take.c"
#include "transport/packet/frame/frame/connctl.c"
#include "transport/packet/frame/frame/dispatch.c"
#include "transport/packet/frame/frame/flowctl.c"
#include "transport/packet/frame/frame/frame.c"
#include "transport/packet/frame/frame/frame_take.c"
#include "transport/packet/frame/frame/mpfr.c"
#include "transport/packet/frame/frame/mpfr_ack.c"
#include "transport/packet/frame/frame/ncid.c"
#include "transport/packet/frame/frame/ncid_check.c"
#include "transport/packet/frame/frame/ncid_worker.c"
#include "transport/packet/frame/frame/permit.c"
#include "transport/packet/frame/frame/stream_bounds.c"
#include "transport/packet/frame/frame/stream_ctl.c"
#include "crypto/symmetric/aead/gcm/gcm.c"
#include "crypto/symmetric/aead/gcm/gcm_ctr.c"
#include "crypto/symmetric/aead/gcm/gcm_gcm256.c"
#include "crypto/symmetric/aead/gcm/gcm_gcm256x86.c"
#include "crypto/symmetric/aead/gcm/gcm_open.c"
#include "crypto/symmetric/aead/gcm/gcm_key.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_aes.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ctr.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ghash.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_load.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_seal.c"
#include "tls/ext/grease/bitset.c"
#include "tls/ext/grease/grease.c"
#include "app/http3/core/h3/connect.c"
#include "app/http3/core/h3/contentlen.c"
#include "app/http3/core/h3/control.c"
#include "app/http3/core/h3/critical.c"
#include "app/http3/core/h3/errclass.c"
#include "app/http3/core/h3/fieldsize.c"
#include "app/http3/core/h3/frame.c"
#include "app/http3/core/h3/frame_put.c"
#include "app/http3/core/h3/frame_permit.c"
#include "app/http3/core/h3/grease.c"
#include "app/http3/core/h3/headercase.c"
#include "app/http3/core/h3/method.c"
#include "app/http3/core/h3/pseudoheader.c"
#include "app/http3/core/h3/pushid.c"
#include "app/http3/core/h3/settings_check.c"
#include "app/http3/core/h3/settings_dup.c"
#include "app/http3/core/h3/stream_type.c"
#include "crypto/symmetric/hash/hash/hmac.c"
#include "crypto/symmetric/hash/hash/sha256.c"
#include "crypto/symmetric/hash/hash/sha1.c"
#include "crypto/kdf/hkdf/hkdf.c"
#include "crypto/kdf/hkdf/hkdf_expand.c"
#include "transport/packet/protect/hp/hp.c"
#include "transport/packet/protect/hp/hp_chacha.c"
#include "transport/packet/protect/hp/hpapply.c"
#include "transport/packet/protect/hp/hpsample.c"
#include "transport/io/socket/io/udp.c"
#include "transport/io/socket/io/udp_cmsg.c"
#include "transport/io/socket/io/udp_tos.c"
#include "transport/io/socket/io/udp_recvmmsg.c"
#include "transport/io/socket/rpsteer/rpsteer.c"
#include "transport/io/socket/rpsteer/rpsteer_mix.c"
#include "tls/keys/keyupdate/aeadlimit.c"
#include "tls/keys/keyupdate/aeadintegrity.c"
#include "tls/keys/keyupdate/keyphase.c"
#include "tls/keys/keyupdate/kuderive.c"
#include "tls/keys/ticket/ticket.c"
#include "tls/keys/keyring/keyring.c"
#include "transport/conn/loop/manage/middlebox.c"
#include "transport/conn/loop/manage/zerortt_policy.c"
#include "transport/conn/loop/manage/zerortt_seen.c"
#include "transport/io/socket/net/checksum.c"
#include "transport/io/socket/net/eth.c"
#include "transport/io/socket/net/ipv4.c"
#include "transport/io/socket/net/udp4.c"
#include "transport/io/socket/net/ipv6.c"
#include "transport/io/socket/net/udp6.c"
#include "transport/io/xdp/xdpmac/xdpmac.c"
#include "transport/io/xdp/xdpbpf/xdpbpf.c"
#include "transport/io/xdp/xdpbpf/xdpbpf_bpf.c"
#include "transport/io/xdp/xskring/xskring.c"
#include "transport/io/xdp/xskumem/xskumem.c"
#include "transport/io/xdp/xsksetup/xsksetup.c"
#include "transport/io/xdp/xsksetup/xsksetup_build.c"
#include "transport/io/xdp/xdpframe/xdpframe.c"
#include "transport/io/xdp/xdpframe/xdpframe_v6.c"
#include "app/http3/server/srvxdpbpf/srvxdpbpf.c"
#include "app/http3/server/srvxdp/srvxdp.c"
#include "app/http3/server/srvxdp/srvxdp_rx.c"
#include "app/http3/server/srvxdp/srvxdp_tx.c"
#include "app/http3/server/srvfwd/srvfwd.c"
#include "app/http3/server/srvxdp/srvxdp_fwd.c"
#include "app/http3/server/srvbigbuf/srvbigbuf.c"
#include "transport/packet/header/packet/coalesce.c"
#include "transport/packet/header/packet/header.c"
#include "transport/packet/header/dcidresolve/dcidresolve.c"
#include "transport/packet/header/packet/inittoken.c"
#include "transport/packet/header/packet/pnum.c"
#include "transport/packet/header/packet/ptype.c"
#include "transport/packet/header/packet/resbits.c"
#include "transport/packet/header/packet/retry.c"
#include "transport/packet/header/packet/vneg.c"
#include "transport/conn/cid/path/antiamp.c"
#include "transport/conn/cid/pathsel/pathsel.c"
#include "transport/conn/cid/pathsel/pathsel_end.c"
#include "transport/conn/cid/peercid/peercid.c"
#include "transport/conn/cid/peercid/peercid_live.c"
#include "transport/conn/cid/peercid/peercid_reset.c"
#include "transport/conn/cid/peercid/peercid_retire.c"
#include "transport/conn/path/mpath/mpath.c"
#include "transport/conn/path/mpath/mpath_dead.c"
#include "transport/conn/cid/pmtu/pmtu.c"
#include "transport/packet/protect/protect/protect.c"
#include "app/qpack/qpack/huffman.c"
#include "app/qpack/qpack/huffman_enc.c"
#include "app/qpack/qpack/huffman_step.c"
#include "app/qpack/qpack/instruction.c"
#include "app/qpack/qpack/integer.c"
#include "app/qpack/qpack/prefix.c"
#include "app/qpack/qpack/static_table.c"
#include "app/qpack/qpack/string.c"
#include "transport/recovery/detect/recovery/ackdelay.c"
#include "transport/recovery/detect/recovery/ackpolicy.c"
#include "transport/recovery/detect/recovery/inflight.c"
#include "transport/recovery/detect/recovery/largestacked.c"
#include "transport/recovery/detect/recovery/lossdetect.c"
#include "transport/recovery/detect/recovery/probe.c"
#include "transport/recovery/detect/recovery/pto.c"
#include "transport/recovery/detect/recovery/rtt.c"
#include "transport/recovery/stats/stats.c"
#include "transport/conn/pnspace/recvpn/recvpn.c"
#include "transport/conn/cid/retrytoken/retrytoken.c"
#include "transport/conn/cid/retrytoken/tokentype.c"
#include "transport/conn/cid/retrytoken/newtoken.c"
#include "transport/conn/cid/spin/spin.c"
#include "transport/conn/cid/sreset/sreset.c"
#include "transport/stream/data/stream/stream_id.c"
#include "transport/stream/data/stream/stream_role.c"
#include "transport/stream/data/stream/streamstate.c"
#include "tls/handshake/core/tls/appkeys.c"
#include "tls/handshake/core/tls/binder.c"
#include "tls/handshake/core/tls/cert.c"
#include "tls/handshake/core/tls/encext_check.c"
#include "tls/handshake/core/tls/finished.c"
#include "tls/handshake/core/tls/handshake.c"
#include "tls/handshake/core/tls/initial.c"
#include "tls/handshake/core/tls/newsessionticket.c"
#include "tls/handshake/core/tls/ticketfreshness.c"
#include "tls/handshake/core/tls/master.c"
#include "tls/handshake/core/tls/msgassembly.c"
#include "tls/handshake/core/tls/retry_tag.c"
#include "tls/handshake/core/tls/retry_tag_v2.c"
#include "tls/handshake/core/tls/schedule.c"
#include "tls/handshake/core/tls/suitehash.c"
#include "tls/handshake/core/tls/tpext.c"
#include "tls/handshake/core/tls/x25519.c"
#include "tls/handshake/core/tls/x25519_clamp.c"
#include "tls/handshake/core/tls/x25519_fe.c"
#include "tls/handshake/core/tls/zerortt_params.c"
#include "tls/ext/tparam/tparam.c"
#include "tls/ext/tparam/tpblob.c"
#include "tls/ext/tparam/tpblob_pa.c"
#include "tls/ext/tparam/tpcheck.c"
#include "common/bytes/varint/varint.c"
#include "transport/version/version/availfilter.c"
#include "transport/version/version/compat.c"
#include "transport/version/version/v2keys.c"
#include "transport/version/version/v2types.c"
#include "transport/version/version/verinfo.c"
#include "transport/version/version/verselect.c"
#include "transport/version/version/version.c"
#include "crypto/pki/encoding/x509/chain.c"
#include "crypto/pki/encoding/x509/basicconstraints.c"
#include "crypto/pki/encoding/x509/san.c"
#include "crypto/pki/encoding/x509/san_ipv4.c"
#include "common/bytes/iptext/iptext_v4.c"
#include "common/bytes/iptext/iptext_v6.c"
#include "common/bytes/iptext/iptext_v6_list.c"
#include "crypto/pki/encoding/x509/san_x509.c"
#include "app/qpack/qpack/dyntable.c"
#include "app/qpack/qpack/dynget.c"
#include "app/qpack/qpack/dynfind.c"
#include "app/qpack/qpackenc/qpackenc.c"
#include "app/qpack/qpackenc/qpackenc_decrx.c"
#include "app/qpack/qpackenc/section.c"
#include "transport/io/udp/udploop/rxloop.c"
#include "transport/recovery/detect/lossdrive/lossdelay.c"
#include "transport/recovery/detect/ackgen/ackrange.c"
#include "transport/recovery/detect/ackgen/ackrangeconv.c"
#include "crypto/pki/encoding/x509/certpolicies.c"
#include "crypto/pki/encoding/x509/dirstring.c"
#include "crypto/pki/encoding/x509/dirstring_atv.c"
#include "crypto/pki/encoding/x509/dirstring_norm.c"
#include "crypto/pki/encoding/x509/dirstring_prep.c"
#include "crypto/pki/encoding/x509/dirstring_table.c"
#include "crypto/pki/encoding/x509/dirstring_transcode.c"
#include "crypto/pki/encoding/x509/nameconstraints.c"
#include "crypto/pki/encoding/x509/nameconstraints_nc.c"
#include "crypto/pki/encoding/x509/nameconstraints_typed.c"
#include "crypto/pki/encoding/x509/nameconstraints_bounds.c"
#include "crypto/pki/encoding/x509/policyconstraints.c"
#include "crypto/pki/encoding/x509/policymap.c"
#include "crypto/pki/encoding/x509/policytree.c"
#include "crypto/pki/encoding/x509/policytree_map.c"
#include "crypto/pki/encoding/x509/policytree_node.c"
#include "crypto/pki/trust/castore/castore.c"
#include "crypto/pki/trust/castore/chainverify.c"
#include "crypto/pki/trust/castore/chainverify_ecdsa.c"
#include "crypto/pki/trust/castore/pathvalidate.c"
#include "crypto/pki/cert/chainpol/chainpol.c"
#include "crypto/pki/trust/castore/pathvalidate_path.c"
#include "crypto/pki/trust/castore/pathvalidate_policy.c"
#include "crypto/pki/trust/castore/pathvalidate_skipcerts.c"
#include "tls/handshake/core/sdrv/sdrv.c"
#include "tls/handshake/core/sdrv/sdrv_certsig.c"
#include "tls/handshake/core/sdrv/sdrv_ch.c"
#include "tls/handshake/core/sdrv/sdrv_ch_require.c"
#include "tls/handshake/core/sdrv/sdrv_ch_decode.c"
#include "tls/handshake/core/sdrv/sdrv_ch_shape.c"
#include "tls/handshake/core/sdrv/sdrv_ch_psk.c"
#include "tls/handshake/core/sdrv/sdrv_early.c"
#include "tls/handshake/core/sdrv/sdrv_early_ticket.c"
#include "tls/handshake/core/sdrv/sdrv_hrr.c"
#include "tls/handshake/core/sdrv/sdrv_ch_fields.c"
#include "tls/handshake/core/sdrv/sdrv_group.c"
#include "tls/handshake/core/sdrv/sdrv_ch_tp.c"
#include "tls/handshake/core/sdrv/sdrv_psk.c"
#include "tls/handshake/core/sdrv/sdrv_set.c"
#include "tls/handshake/core/sdrv/sdrv_take.c"
#include "tls/handshake/core/sdrv/sdrv_tcp.c"
#include "tls/handshake/core/sdrv/sdrv_flight.c"
#include "tls/handshake/core/sdrv/sdrv_flight_emit.c"
#include "crypto/pki/cert/selfcert/derenc.c"
#include "transport/packet/build/hspkt/hspkt_build.c"
#include "transport/packet/build/hspkt/hspkt_open.c"
#include "transport/packet/build/hspkt/onertt.c"
#include "transport/packet/build/hspkt/unprotect.c"
#include "tls/handshake/roles/srvfin/verify.c"
#include "tls/handshake/roles/srvfin/complete.c"
#include "tls/handshake/roles/srvfin/hsdone.c"
#include "tls/ext/salpn/ch_ext.c"
#include "tls/ext/salpn/negotiate.c"
#include "tls/ext/salpn/salpn_raw.c"
#include "tls/ext/salpn/salpn_raw_server.c"
#include "tls/ext/salpn/sni_extract.c"
#include "tls/ext/stp/server_tp.c"
#include "tls/ext/stp/parse_tp.c"
#include "app/http3/core/h3settings/control_open.c"
#include "app/http3/core/h3settings/settings_build.c"
#include "app/http3/core/h3settings/control_settings.c"
#include "app/http3/core/h3settings/wtver.c"
#include "app/http3/core/capsule/capsule.c"
#include "app/http3/core/sfield/sfield.c"
#include "app/http3/core/sfield/sfield_dict.c"
#include "app/http3/core/sfield/sfield_dict_bare.c"
#include "app/http3/core/sfield/sfield_bare9651.c"
#include "transport/packet/header/lhdr/lhdr_build.c"
#include "transport/packet/header/lhdr/lhdr_parse.c"
#include "transport/packet/build/vpn/vpn_open.c"
#include "transport/stream/data/appdata/stream_send.c"
#include "transport/stream/data/appdata/app_send.c"
#include "app/http3/request/h3resp/field_encode.c"
#include "app/http3/request/h3resp/resp_build.c"
#include "app/http3/request/h3resp/resp_size.c"
#include "transport/conn/loop/connrunner/level.c"
#include "app/http3/core/h3conn/establish.c"
#include "app/http3/core/h3conn/request.c"
#include "app/http3/core/h3conn/response.c"
#include "app/http3/request/h3reqdrive/request_parse.c"
#include "app/http3/request/h3reqdrive/request_parse_frames.c"
#include "app/http3/request/h3reqdrive/request_drive.c"
#include "app/http3/request/h3reqdrive/request_drive_authority.c"
#include "app/http3/request/h3reqdrive/request_drive_check.c"
#include "app/http3/request/h3reqdrive/request_drive_h3reqdrive.c"
#include "app/http3/request/h3reqdrive/request_drive_line.c"
#include "app/http3/request/h3reqdrive/request_drive_rd.c"
#include "app/http3/request/h3reqdrive/request_drive_take.c"
#include "app/http3/request/h3reqdrive/request_drive_trailer.c"
#include "tls/keys/kuswitch/derive.c"
#include "tls/keys/kuswitch/twogen.c"
#include "tls/keys/xkeys/xkeys.c"
#include "app/http3/request/h3reqenc/pseudo_encode.c"
#include "app/http3/request/h3reqenc/header_encode.c"
#include "app/http3/request/h3reqenc/request_headers.c"
#include "transport/recovery/rtx/sentmeta/record.c"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed.c"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed_table.c"
#include "crypto/asymmetric/ecc/p256sign/rfc6979.c"
#include "crypto/asymmetric/ecc/p256sign/sign.c"
#include "crypto/asymmetric/ecc/ecdsasig/der_int.c"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.c"
#include "crypto/pki/cert/p256cert/spki.c"
#include "crypto/pki/cert/p256cert/tbs.c"
#include "crypto/pki/cert/p256cert/p256cert.c"
#include "crypto/asymmetric/ecc/cvecdsa/signed.c"
#include "crypto/asymmetric/ecc/cvecdsa/cvecdsa.c"
#include "tls/handshake/roles/eebuild/eebuild.c"
#include "transport/conn/loop/crecv/collect.c"
#include "transport/conn/loop/crecv/message.c"
#include "tls/handshake/roles/server/server.c"
#include "tls/handshake/roles/server/server_early.c"
#include "tls/handshake/roles/server/server_feed.c"
#include "tls/handshake/roles/server/server_cauth.c"
#include "tls/handshake/roles/server/server_cauth_cv.c"
#include "tls/handshake/roles/server/server_order.c"
#include "tls/handshake/roles/server/server_srv.c"
#include "tls/handshake/roles/server/serverio.c"
#include "app/http3/server/h3srv/control.c"
#include "app/http3/server/h3srv/peer.c"
#include "app/http3/server/h3srv/state.c"
#include "app/http3/server/h3srv/respond.c"
#include "app/http3/server/h3srv/priupdate.c"
#include "app/http3/server/srvwire/wire.c"
#include "app/http3/server/srvwire/wire_srvwire.c"
#include "app/http3/server/srvloop/body_window.c"
#include "app/http3/server/srvloop/body_window_bodywin.c"
#include "app/http3/server/srvloop/body_window_bodywin_capq.c"
#include "app/http3/server/srvloop/keys.c"
#include "app/http3/server/srvloop/recv.c"
#include "app/http3/server/srvloop/recv_version.c"
#include "app/http3/server/srvloop/recv_onertt.c"
#include "app/http3/server/srvloop/priority_ctrl.c"
#include "app/http3/server/srvloop/priority_ctrl_ctrl.c"
#include "app/http3/server/srvloop/priority_ctrl_frames.c"
#include "app/http3/server/srvloop/dispatch.c"
#include "app/http3/server/srvloop/dispatch_gather.c"
#include "app/http3/server/srvloop/dispatch_max.c"
#include "app/http3/server/srvloop/dispatch_max_reset.c"
#include "app/http3/server/srvloop/dispatch_mp.c"
#include "app/http3/server/srvloop/dispatch_ncid.c"
#include "app/http3/server/srvloop/dispatch_credit.c"
#include "app/http3/server/srvloop/dispatch_qdec.c"
#include "app/http3/server/srvloop/dispatch_qenc.c"
#include "app/http3/server/srvloop/dispatch_wt_bidi.c"
#include "app/http3/server/srvloop/dispatch_head.c"
#include "app/http3/server/srvloop/dispatch_head_tab.c"
#include "app/http3/server/srvloop/dispatch_stray.c"
#include "app/http3/server/srvloop/dispatch_stray_keep.c"
#include "app/http3/server/srvloop/dispatch_stray_adopt.c"
#include "app/http3/server/srvloop/dispatch_queue.c"
#include "app/http3/server/srvloop/dispatch_raw.c"
#include "app/http3/server/srvloop/dispatch_reassemble.c"
#include "app/http3/server/srvloop/dispatch_route.c"
#include "app/http3/server/srvloop/dispatch_route_note.c"
#include "app/http3/server/srvloop/dispatch_route_body.c"
#include "app/http3/server/srvloop/dispatch_wt.c"
#include "app/http3/server/srvloop/send.c"
#include "app/http3/server/srvloop/srvloop_sent.c"
#include "app/http3/server/srvloop/respond.c"
#include "app/http3/server/srvloop/respond_ack.c"
#include "app/http3/server/srvloop/respond_app.c"
#include "app/http3/server/srvloop/respond_body.c"
#include "app/http3/server/srvloop/respond_confirm.c"
#include "app/http3/server/srvloop/respond_emit.c"
#include "app/http3/server/srvloop/respond_ticket.c"
#include "app/http3/server/sendq/sendq.c"
#include "app/http3/server/sendsess/sendsess.c"
#include "app/http3/server/sendsess/sendsess_leave.c"
#include "app/http3/server/sendsess/sendsess_lost.c"
#include "app/http3/server/sendsess/sendsess_ring.c"
#include "app/http3/server/sendsess/sendsess_peek.c"
#include "app/http3/server/srvloop/srvloop.c"
#include "app/http3/server/srvloop/srvloop_close.c"
#include "app/http3/server/srvloop/srvloop_closed.c"
#include "app/http3/server/srvloop/srvloop_ecn.c"
#include "app/http3/server/srvloop/srvloop_crit.c"
#include "app/http3/server/srvloop/srvloop_init.c"
#include "app/http3/server/srvloop/srvloop_note.c"
#include "app/http3/server/srvloop/srvloop_opened.c"
#include "app/http3/server/srvloop/srvloop_pending.c"
#include "app/http3/server/srvloop/srvloop_priority.c"
#include "app/http3/server/srvloop/srvloop_rearm.c"
#include "app/http3/server/srvloop/srvloop_slot.c"
#include "app/http3/server/srvloop/srvloop_step.c"
#include "app/http3/server/srvloop/srvloop_step_reset.c"
#include "app/http3/server/srvloop/srvloop_validate.c"
#include "app/http3/server/srvloop/srvloop_rxacct.c"
#include "app/http3/server/srvloop/srvloop_rxacct_reset.c"
#include "app/http3/server/srvloop/srvloop_rxacct_frame.c"
#include "app/http3/server/srvloop/srvloop_wt.c"
#include "app/http3/server/srvloop/srvloop_wt_slot.c"
#include "app/http3/server/srvloop/srvloop_wt_uni.c"
#include "app/http3/server/srvloop/srvloop_wt_window.c"
#include "app/http3/server/srvboot/srvboot.c"
#include "app/http3/server/srvboot/srvboot_acc.c"
#include "app/http3/server/srvboot/srvboot_accept.c"
#include "app/http3/server/srvboot/srvboot_seal.c"
#include "app/http3/server/srvboot/srvboot_vn.c"
#include "app/http3/server/srvboot/srvboot_zerortt.c"
#include "app/http3/server/srvboot/srvdemo.c"
#include "app/http3/server/certcache/certcache.c"
#include "app/http3/server/sigterm/sigterm.c"
#include "app/http3/server/certreload/certreload.c"
#include "app/http3/server/srvkeys/srvkeys.c"
#include "app/http3/server/hq09/hq09.c"
#include "app/http3/server/srvinbox/srvinbox.c"
#include "app/http3/core/h3prio/h3prio.c"
#include "app/http3/server/srvrun/srvrun.c"
#include "app/http3/server/srvrun/srvrun_abort.c"
#include "app/http3/server/srvrun/srvrun_aead.c"
#include "app/http3/server/srvrun/srvrun_amp.c"
#include "app/http3/server/srvrun/srvrun_own_cid.c"
#include "app/http3/server/srvrun/srvrun_mp_cid.c"
#include "app/http3/server/srvrun/srvrun_mp_away.c"
#include "app/http3/server/srvrun/srvrun_mp_skip.c"
#include "app/http3/server/srvrun/srvrun_mp_open.c"
#include "app/http3/server/srvrun/srvrun_mp_pick.c"
#include "app/http3/server/srvrun/srvrun_mp_spread.c"
#include "app/http3/server/srvrun/srvrun_mp_abandon.c"
#include "app/http3/server/srvrun/srvrun_mp_free.c"
#include "app/http3/server/srvrun/srvrun_path_cc.c"
#include "app/http3/server/srvrun/srvrun_peer_reset.c"
#include "app/http3/server/srvrun/srvrun_answer.c"
#include "app/http3/server/srvrun/srvrun_wt_in.c"
#include "app/http3/server/srvrun/srvrun_resp_order.c"
#include "app/http3/server/srvrun/srvrun_apply.c"
#include "app/http3/server/srvrun/srvrun_bbr.c"
#include "app/http3/server/srvrun/srvrun_bcast.c"
#include "app/http3/server/srvrun/srvrun_bcast_ring.c"
#include "app/http3/server/srvrun/srvrun_dgring_send.c"
#include "app/http3/server/srvrun/srvrun_dgring_overdue.c"
#include "app/http3/server/srvrun/srvrun_dgring_evict.c"
#include "app/http3/server/srvrun/srvrun_boot.c"
#include "app/http3/server/srvrun/srvrun_boot_hrr.c"
#include "app/http3/server/srvrun/srvrun_claim.c"
#include "app/http3/server/srvrun/srvrun_close.c"
#include "app/http3/server/srvrun/srvrun_close_long.c"
#include "app/http3/server/srvrun/srvrun_closing.c"
#include "app/http3/server/srvrun/srvrun_conn.c"
#include "app/http3/server/srvrun/srvrun_copy.c"
#include "app/http3/server/srvrun/srvrun_dcid.c"
#include "app/http3/server/srvrun/srvrun_deliver.c"
#include "app/http3/server/srvrun/srvrun_dg.c"
#include "app/http3/server/srvrun/srvrun_dgring.c"
#include "app/http3/server/srvrun/srvrun_dispatch.c"
#include "app/http3/server/srvrun/srvrun_drain.c"
#include "app/http3/server/srvrun/srvrun_env.c"
#include "app/http3/server/srvrun/srvrun_evict.c"
#include "app/http3/server/srvrun/srvrun_feed.c"
#include "app/http3/server/srvrun/srvrun_free.c"
#include "app/http3/server/srvrun/srvrun_ghost.c"
#include "app/http3/server/srvrun/srvrun_aux.c"
#include "app/http3/server/srvrun/srvrun_goaway.c"
#include "app/http3/server/srvrun/srvrun_grant.c"
#include "app/http3/server/srvrun/srvrun_sess_pto.c"
#include "app/http3/server/srvrun/srvrun_held.c"
#include "app/http3/server/srvrun/srvrun_hdr.c"
#include "app/http3/server/srvrun/srvrun_hdr_dup.c"
#include "app/http3/server/srvrun/srvrun_http.c"
#include "app/http3/server/srvrun/srvrun_wt_protocol.c"
#include "app/http3/server/srvrun/srvrun_live.c"
#include "app/http3/server/srvrun/srvrun_busy_poll.c"
#include "app/http3/server/srvrun/srvrun_method.c"
#include "app/http3/server/srvrun/srvrun_origin.c"
#include "app/http3/server/srvrun/srvrun_metrics.c"
#include "app/http3/server/srvrun/srvrun_note.c"
#include "app/http3/server/srvrun/srvrun_notify.c"
#include "app/http3/server/srvrun/srvrun_open.c"
#include "app/http3/server/srvrun/srvrun_pace.c"
#include "app/http3/server/srvrun/srvrun_pace_refill.c"
#include "app/http3/server/srvrun/srvrun_path.c"
#include "app/http3/server/srvrun/srvrun_path_chal.c"
#include "app/http3/server/srvrun/srvrun_peer.c"
#include "app/http3/server/srvrun/srvrun_persistent.c"
#include "app/http3/server/srvrun/srvrun_own.c"
#include "app/http3/server/srvrun/srvrun_own_str.c"
#include "app/http3/server/srvrun/srvrun_wt_ref.c"
#include "app/http3/server/srvrun/srvrun_pin.c"
#include "app/http3/server/srvrun/srvrun_pmtu.c"
#include "app/http3/server/srvrun/srvrun_polling.c"
#include "app/http3/server/srvrun/srvrun_prime.c"
#include "app/http3/server/srvrun/srvrun_pto.c"
#include "app/http3/server/srvrun/srvrun_pto_probe.c"
#include "app/http3/server/srvrun/srvrun_loss_timer.c"
#include "app/http3/server/srvrun/srvrun_pump.c"
#include "app/http3/server/srvrun/srvrun_pump_one.c"
#include "app/http3/server/srvrun/srvrun_qenc.c"
#include "app/http3/server/srvrun/srvrun_qlog.c"
#include "app/http3/server/srvrun/srvrun_raw.c"
#include "app/http3/server/srvrun/srvrun_load.c"
#include "app/http3/server/srvrun/srvrun_reannounce.c"
#include "app/http3/server/srvrun/srvrun_reap.c"
#include "app/http3/server/srvrun/srvrun_recover.c"
#include "app/http3/server/srvrun/srvrun_recover_delay.c"
#include "app/http3/server/srvrun/srvrun_rebind.c"
#include "app/http3/server/srvrun/srvrun_reconfirm.c"
#include "app/http3/server/srvrun/srvrun_recv.c"
#include "app/http3/server/srvrun/srvrun_recv_shut.c"
#include "app/http3/server/srvrun/srvrun_refuse.c"
#include "app/http3/server/srvrun/srvrun_reload.c"
#include "app/http3/server/srvrun/srvrun_req.c"
#include "app/http3/server/srvrun/srvrun_resend.c"
#include "app/http3/server/srvrun/srvrun_boot_pto.c"
#include "app/http3/server/srvrun/srvrun_reset.c"
#include "app/http3/server/srvrun/srvrun_resp.c"
#include "app/http3/server/srvrun/srvrun_retry.c"
#include "app/http3/server/srvrun/srvrun_rst.c"
#include "app/http3/server/srvrun/srvrun_seal.c"
#include "app/http3/server/srvrun/srvrun_seal_data.c"
#include "app/http3/server/srvrun/srvrun_send.c"
#include "app/http3/server/srvrun/srvrun_send_pending.c"
#include "app/http3/server/srvrun/srvrun_server.c"
#include "app/http3/server/srvrun/srvrun_credit.c"
#include "app/http3/server/srvrun/srvrun_server_wt.c"
#include "app/http3/server/srvrun/srvrun_wt_export.c"
#include "app/http3/server/srvrun/srvrun_wt_shut.c"
#include "app/http3/server/srvrun/srvrun_wt_watch.c"
#include "app/http3/server/srvrun/srvrun_wt_fair.c"
#include "app/http3/server/srvrun/srvrun_wt_share.c"
#include "app/http3/server/srvrun/srvrun_wt_turn.c"
#include "app/http3/server/srvrun/srvrun_sess.c"
#include "app/http3/server/srvrun/srvrun_slice.c"
#include "app/http3/server/srvrun/srvrun_stage.c"
#include "app/http3/server/qxsrv/qxsrv.c"
#include "app/http3/server/qxsrv/qxsrv_poll.c"
#include "app/http3/server/qxsrv/qxsrv_conn.c"
#include "app/http3/server/qxsrv/qxsrv_tx.c"
#include "app/http3/server/qxsrv/qxsrv_send.c"
#include "app/http3/server/qxsrv/qxsrv_stage.c"
#include "app/http3/server/qxsrv/qxsrv_close.c"
#include "app/http3/server/qxsrv/qxsrv_shut.c"
#include "app/http3/server/qxsrv/qxsrv_alpn.c"
#include "app/http3/server/qxsrv/qxsrv_bridge.c"
#include "app/http3/server/qxsrv/qxsrv_wt.c"
#include "app/http3/server/qxsrv/qxsrv_ws.c"
#include "app/http3/server/qxsrv/qxsrv_ws_close.c"
#include "app/http3/h3qx/h3qx.c"
#include "app/http3/h3qx/h3qx_ctrl.c"
#include "app/http3/h3qx/h3qx_ctrl_skip.c"
#include "app/http3/h3qx/h3qx_uni.c"
#include "app/http3/h3qx/h3qx_req.c"
#include "app/http3/h3qx/h3qx_resp.c"
#include "app/http3/h3qx/h3qx_wt.c"
#include "app/http3/h3qx/h3qx_wt_strm.c"
#include "app/http3/h3qx/h3qx_wt_end.c"
#include "app/http3/server/qxsrv/qxsrv_h3.c"
#include "app/http3/server/srvrun/srvrun_start.c"
#include "app/http3/server/srvrun/srvrun_stream.c"
#include "app/http3/server/srvrun/srvrun_io.c"
#include "app/http3/server/srvrun/srvrun_tok.c"
#include "app/http3/server/srvrun/srvrun_token.c"
#include "app/http3/server/srvrun/srvrun_wt.c"
#include "app/http3/server/srvrun/srvrun_wt_capsule.c"
#include "app/http3/server/srvrun/srvrun_wt_connect.c"
#include "app/http3/server/srvrun/srvrun_wt_owner.c"
#include "app/http3/server/srvrun/srvrun_wt_slot.c"
#include "app/http3/server/srvrun/srvrun_wtfc.c"
#include "app/http3/server/srvrun/srvrun_wtfc_grant.c"
#include "app/http3/server/srvrun/srvrun_wtfc_pend.c"
#include "app/http3/server/srvrun/srvrun_wt_defer.c"
#include "app/http3/server/srvrun/srvrun_wtsend.c"
#include "app/http3/server/srvrun/httpx.c"
#include "app/http3/server/staticfile/staticfile.c"
#include "app/media/mp4frag/mp4frag.c"
#include "app/http3/server/mimetype/mimetype.c"
#include "app/http3/server/srvpin/srvpin.c"
#include "app/http3/server/srvsteer/srvsteer.c"
#include "app/http3/server/srvworkers/srvworkers.c"
#include "app/http3/server/srvthreads/srvthreads.c"
#include "app/http3/server/srvthreads/srvthreads_cores.c"
#include "app/http3/server/srvthreads/srvthreads_spawn.c"
#include "app/http3/server/srvthreads/srvthreads_fwd.c"
#include "app/http3/server/srvdriver/srvdriver.c"
#include "app/http3/server/srvdriver/srvdriver_run.c"
#include "app/http3/server/srvpoll/srvpoll.c"
#include "tls/handshake/roles/client/clientwire.c"
#include "app/webtransport/session/session/session.c"
#include "app/webtransport/session/session/session_flow.c"
#include "app/webtransport/exporter/exporter.c"
#include "app/webtransport/errmap/errmap/errmap.c"
#include "app/rawquic/rawq.c"
#include "app/webtransport/capsule/wtcapsule/wtcapsule.c"
#include "common/bytes/text/utf8.c"
#include "app/webtransport/wtwire/wtwire.c"
#include "tls/ext/salpn/sni_check.c"
#include "tls/handshake/core/tls/chguard.c"
#include "tls/handshake/core/tls/cryptolevel.c"
#include "tls/keys/keyupdate/pncheck.c"
#include "app/datagram/dgpriority/dgpriority.c"
#include "app/moqt/vi/moqvi.c"
#include "app/moqt/kvp/moqkvp.c"
#include "app/moqt/ctl/moqctl.c"
#include "app/moqt/ctl/moqctl_ftn.c"
#include "app/moqt/ctl/moqctl_goaway.c"
#include "app/moqt/ctl/moqctl_locfilter.c"
#include "app/moqt/ctl/moqctl_ns.c"
#include "app/moqt/ctl/moqctl_param.c"
#include "app/moqt/ctl/moqctl_param_take.c"
#include "app/moqt/ctl/moqctl_params.c"
#include "app/moqt/ctl/moqctl_pp.c"
#include "app/moqt/ctl/moqctl_publish.c"
#include "app/moqt/ctl/moqctl_pv.c"
#include "app/moqt/ctl/moqctl_rangefilter.c"
#include "app/moqt/ctl/moqctl_rangeloc19.c"
#include "app/moqt/ctl/moqctl_rangeloc22.c"
#include "app/moqt/ctl/moqctl_errdet.c"
#include "app/moqt/ctl/moqctl_errdet_put.c"
#include "app/moqt/ctl/moqctl_request.c"
#include "app/moqt/ctl/moqctl_rngf.c"
#include "app/moqt/ctl/moqctl_rngf_put.c"
#include "app/moqt/ctl/moqctl_setup.c"
#include "app/moqt/ctl/moqctl_ssa.c"
#include "app/moqt/ctl/moqctl_ssts.c"
#include "app/moqt/ctl/moqctl_subscribe.c"
#include "app/moqt/ctl/moqctl_token.c"
#include "app/moqt/ctl/moqctl_type.c"
#include "app/moqt/data/moqdata.c"
#include "app/moqt/data/moqdata_blob.c"
#include "app/moqt/data/moqdata_obj.c"
#include "app/moqt/data/moqdata_obj_head.c"
#include "app/moqt/data/moqdata_subhdr.c"
#include "app/moqt/dgram/moqdg.c"
#include "app/moqt/dgram/moqdg_put2.c"
#include "app/moqt/dgram/moqdg_put.c"
#include "app/moqt/sess/moqsess.c"
#include "app/moqt/run/moqtrun.c"
#include "app/moqt/run/moqtrun_accept.c"
#include "app/moqt/run/moqtrun_alias.c"
#include "app/moqt/run/moqtrun_asm.c"
#include "app/moqt/run/moqtrun_asm_pool.c"
#include "app/moqt/run/moqtrun_bidi.c"
#include "app/moqt/run/moqtrun_ctl.c"
#include "app/moqt/run/moqtrun_decode.c"
#include "app/moqt/run/moqtrun_dg.c"
#include "app/moqt/run/moqtrun_disc.c"
#include "app/moqt/run/moqtrun_disc_mask.c"
#include "app/moqt/run/moqtrun_dispatch.c"
#include "app/moqt/run/moqtrun_dispatch_subscribe.c"
#include "app/moqt/run/moqtrun_done.c"
#include "app/moqt/run/moqtrun_drain.c"
#include "app/moqt/run/moqtrun_each.c"
#include "app/moqt/run/moqtrun_ccode.c"
#include "app/moqt/run/moqtrun_early.c"
#include "app/moqt/run/moqtrun_encode.c"
#include "app/moqt/run/moqtrun_fetch.c"
#include "app/moqt/run/moqtrun_fetch_last.c"
#include "app/moqt/run/moqtrun_fetch_start.c"
#include "app/moqt/run/moqtrun_fetches.c"
#include "app/moqt/run/moqtrun_fend.c"
#include "app/moqt/run/moqtrun_fill.c"
#include "app/moqt/run/moqtrun_fill_on.c"
#include "app/moqt/run/moqtrun_fill_wait.c"
#include "app/moqt/run/moqtrun_frag.c"
#include "app/moqt/run/moqtrun_cut.c"
#include "app/moqt/run/moqtrun_cut_round.c"
#include "app/moqt/run/moqtrun_gone.c"
#include "app/moqt/run/moqtrun_ofilt.c"
#include "app/moqt/run/moqtrun_ofilt_round.c"
#include "app/moqt/run/moqtrun_ofilt_sel.c"
#include "app/moqt/run/moqtrun_fsel.c"
#include "app/moqt/run/moqtrun_fsel_fetch.c"
#include "app/moqt/run/moqtrun_fwin.c"
#include "app/moqt/run/moqtrun_goaway.c"
#include "app/moqt/run/moqtrun_hold.c"
#include "app/moqt/run/moqtrun_hold_replay.c"
#include "app/moqt/run/moqtrun_hub.c"
#include "app/moqt/run/moqtrun_setup.c"
#include "app/moqt/run/moqtrun_hooks.c"
#include "app/moqt/run/moqtrun_relay_shed.c"
#include "app/moqt/run/moqtrun_key.c"
#include "app/moqt/run/moqtrun_late.c"
#include "app/moqt/run/moqtrun_live.c"
#include "app/moqt/run/moqtrun_live_send.c"
#include "app/moqt/run/moqtrun_malformed.c"
#include "app/moqt/run/moqtrun_moqt.c"
#include "app/moqt/run/moqtrun_newer.c"
#include "app/moqt/run/moqtrun_ngr.c"
#include "app/moqt/run/moqtrun_own.c"
#include "app/moqt/run/moqtrun_param.c"
#include "app/moqt/run/moqtrun_params.c"
#include "app/moqt/run/moqtrun_past.c"
#include "app/moqt/run/moqtrun_past_relay.c"
#include "app/moqt/run/moqtrun_peer.c"
#include "app/moqt/run/moqtrun_pre.c"
#include "app/moqt/run/moqtrun_pubdone.c"
#include "app/moqt/run/moqtrun_pubinit.c"
#include "app/moqt/run/moqtrun_pubst.c"
#include "app/moqt/run/moqtrun_pubst_move.c"
#include "app/moqt/run/moqtrun_pubupd.c"
#include "app/moqt/run/moqtrun_rdv.c"
#include "app/moqt/run/moqtrun_rdv_do.c"
#include "app/moqt/run/moqtrun_rdv_owned.c"
#include "app/moqt/run/moqtrun_resume.c"
#include "app/moqt/run/moqtrun_rel.c"
#include "app/moqt/run/moqtrun_rel_late.c"
#include "app/moqt/run/moqtrun_rel_maybe.c"
#include "app/moqt/run/moqtrun_rel_replay.c"
#include "app/moqt/run/moqtrun_rel_round.c"
#include "app/moqt/run/moqtrun_rel_send.c"
#include "app/moqt/run/moqtrun_rel_tick.c"
#include "app/moqt/run/moqtrun_relay.c"
#include "app/moqt/run/moqtrun_relay_open.c"
#include "app/moqt/run/moqtrun_relay_stale.c"
#include "app/moqt/run/moqtrun_req.c"
#include "app/moqt/run/moqtrun_req_stream.c"
#include "app/moqt/run/moqtrun_reqs.c"
#include "app/moqt/run/moqtrun_reset.c"
#include "app/moqt/run/moqtrun_resolve.c"
#include "app/moqt/run/moqtrun_rid.c"
#include "app/moqt/run/moqtrun_rid_win.c"
#include "app/moqt/run/moqtrun_rngf.c"
#include "app/moqt/run/moqtrun_route.c"
#include "app/moqt/run/moqtrun_row.c"
#include "app/moqt/run/moqtrun_rp.c"
#include "app/moqt/run/moqtrun_rx.c"
#include "app/moqt/run/moqtrun_sched.c"
#include "app/moqt/run/moqtrun_set.c"
#include "app/moqt/run/moqtrun_sgfin.c"
#include "app/moqt/run/moqtrun_sgt.c"
#include "app/moqt/run/moqtrun_ssts.c"
#include "app/moqt/run/moqtrun_startobj.c"
#include "app/moqt/run/moqtrun_stream.c"
#include "app/moqt/run/moqtrun_sub.c"
#include "app/moqt/run/moqtrun_subscribe.c"
#include "app/moqt/run/moqtrun_subtracks.c"
#include "app/moqt/run/moqtrun_subtracks_encode.c"
#include "app/moqt/run/moqtrun_subtracks_sync.c"
#include "app/moqt/run/moqtrun_take.c"
#include "app/moqt/run/moqtrun_tprops.c"
#include "app/moqt/run/moqtrun_tprops_d23.c"
#include "app/moqt/run/moqtrun_track.c"
#include "app/moqt/run/moqtrun_tstat.c"
#include "app/moqt/run/moqtrun_up.c"
#include "app/moqt/run/moqtrun_up_announcer.c"
#include "app/moqt/run/moqtrun_up_of.c"
#include "app/moqt/run/moqtrun_up_forget.c"
#include "app/moqt/run/moqtrun_up_on.c"
#include "app/moqt/run/moqtrun_up_rx.c"
#include "app/moqt/run/moqtrun_up_send.c"
#include "app/moqt/run/moqtrun_up_settle.c"
#include "app/moqt/run/moqtrun_up_fan.c"
#include "app/moqt/run/moqtrun_mpub.c"
#include "app/moqt/run/moqtrun_mpub_dd.c"
#include "app/moqt/run/moqtrun_upd.c"
#include "app/moqt/run/moqtrun_upd_is.c"
#include "app/moqt/run/moqtrun_upd_ns.c"
#include "app/moqt/run/moqtrun_upd_run.c"
#include "app/moqt/run/moqtrun_update.c"
#include "app/moqt/run/moqtrun_upf.c"
#include "app/moqt/run/moqtrun_upf_data.c"
#include "app/moqt/run/moqtrun_upf_end.c"
#include "app/moqt/run/moqtrun_upf_failed.c"
#include "app/moqt/run/moqtrun_upf_from.c"
#include "app/moqt/run/moqtrun_upf_io.c"
#include "app/moqt/run/moqtrun_upf_move.c"
#include "app/moqt/run/moqtrun_upf_mal.c"
#include "app/moqt/run/moqtrun_upf_no.c"
#include "app/moqt/run/moqtrun_upf_nt.c"
#include "app/moqt/run/moqtrun_upf_obj.c"
#include "app/moqt/run/moqtrun_upf_on.c"
#include "app/moqt/run/moqtrun_upf_rx.c"
#include "app/moqt/run/moqtrun_upf_small.c"
#include "app/moqt/run/moqtrun_upf_store.c"
#include "app/moqt/run/moqtrun_upf_tail.c"
#include "app/moqt/run/moqtswitch.c"
#include "app/moqt/run/moqtswitch_moqtsw.c"
#include "app/moqt/run/moqtswitch_moqtsw_bound.c"
#include "app/moqt/run/moqtswitch_moqtsw_old.c"
#include "app/moqt/run/moqtswitch_moqtsw_soft.c"
#include "app/moqt/run/moqtswitch_moqtsw_step.c"
#include "app/moqt/run/moqtswitch_moqtsw_upd.c"
#include "app/moqt/run/moqtssts_run.c"
#include "app/moqt/run/moqtssts_run_moqtss.c"
#include "app/moqt/run/moqtssts_run_moqtss_in.c"
#include "app/moqt/run/moqtssts_run_moqtss_on.c"
#include "app/moqt/run/moqtssts_run_moqtss_prime.c"
#include "app/moqt/run/moqtssts_run_moqtss_ring.c"
#include "app/moqt/run/moqtssts_run_moqtss_room.c"
#include "app/moqt/run/moqtssts_run_moqtss_tick.c"
#include "app/moqt/run/moqtssts_run_moqtss_view.c"
#include "app/moqt/run/moqtrel.c"
#include "app/moqt/ns/moqns.c"
#include "app/moqt/tstat/moqtstat.c"
#include "app/moqt/fetch/moqfetch.c"
#include "app/moqt/fetch/moqfetch_eor.c"
#include "app/moqt/fetch/moqfetch_fill.c"
#include "app/moqt/fetch/moqfetch_obj.c"
#include "app/moqt/fetch/moqfetch_ok.c"
#include "app/moqt/fetch/moqfetch_ok23.c"
#include "app/moqt/fetch/moqfetch_put.c"
#include "app/moqt/fetch/moqfetch_put_eor.c"
#include "app/moqt/fetch/moqfetch_req.c"
#include "app/moqt/fetch/moqfetch_take.c"
#include "app/moqt/cache/moqcache.c"
#include "app/moqt/cache/moqcache_evict.c"
#include "app/moqt/cache/moqcache_expire.c"
#include "app/moqt/cache/moqcache_item.c"
#include "app/moqt/cache/moqcache_rec.c"
#include "app/moqt/ver/moqver.c"
#include "app/moqt/qraw/moqraw.c"
#include "app/moqt/qraw/moqrawio.c"
#include "app/moqt/uri/moquri.c"
#include "app/moqt/uri/moquri_host.c"
#include "app/moqt/ssts/moqssts.c"
#include "app/moqt/ssts/moqssts_bp.c"
#include "app/moqt/ssts/moqssts_spent.c"
#include "common/bytes/crc/crc32.c"
#include "crypto/symmetric/hash/hash/hmac_sha1.c"
#include "app/webrtc/stun/stun.c"
#include "app/webrtc/stun/stun_mac.c"
#include "app/webrtc/stun/stun_write.c"
#include "app/webrtc/ice/icelite.c"
#include "app/webrtc/ice/icelite_pair.c"
#include "app/webrtc/ice/icelite_reply.c"
#include "app/webrtc/ice/icelite_check.c"
#include "app/webrtc/rtp/rtp.c"
#include "app/webrtc/rtp/rtp_ext.c"
#include "app/webrtc/srtp/srtp.c"
#include "app/webrtc/srtp/srtp_win.c"
#include "app/webrtc/srtp/srtp_open.c"
#include "app/webrtc/srtp/srtp_xf.c"
#include "app/webrtc/srtp/srtp_cm.c"
#include "app/webrtc/srtp/srtp_gcm.c"
#include "app/webrtc/rtp/rtcp.c"
#include "app/webrtc/rtp/rtcp_get.c"
#include "app/webrtc/rtp/rtcp_put.c"
#include "app/webrtc/rtp/rtcp_fb.c"
#include "app/webrtc/rtp/rtcp_ccfb.c"
#include "app/webrtc/rtp/rtcp_ccfb_get.c"
#include "app/webrtc/rtp/rtcptm.c"
#include "app/webrtc/rtp/rtprx.c"
#include "app/webrtc/rtp/rtpnack.c"
#include "app/webrtc/rtp/rtptx.c"
#include "app/webrtc/rtp/rtpjb.c"
#include "app/webrtc/rtp/vp8pl.c"
#include "app/webrtc/rtp/opuspl.c"
#include "app/webrtc/stun/stun_srv.c"
#include "app/http1/h1/h1post.c"
#include "app/http3/server/qxsrv/qxsrv_post.c"
#include "app/http3/server/srvrun/srvrun_udp.c"
#include "app/webrtc/sdp/rtcsdp_lex.c"
#include "app/webrtc/sdp/rtcsdp_lines.c"
#include "app/webrtc/sdp/rtcsdp_mline.c"
#include "app/webrtc/sdp/rtcsdp_attr.c"
#include "app/webrtc/sdp/rtcsdp_rtp.c"
#include "app/webrtc/sdp/rtcsdp_transport.c"
#include "app/webrtc/sdp/rtcsdp_settle.c"
#include "app/webrtc/sdp/rtcsdp_offer.c"
#include "app/webrtc/sdp/rtcsdp_put.c"
#include "app/webrtc/sdp/rtcsdp_section.c"
#include "app/webrtc/sdp/rtcsdp_answer.c"
#include "tls/dtls/dtlskdf.c"
#include "tls/dtls/dtlsrec.c"
#include "tls/dtls/dtlsrec_v12.c"
#include "tls/dtls/dtlsrec_hdr13.c"
#include "tls/dtls/dtlsrec_v13.c"
#include "tls/dtls/dtlsmsg_store.c"
#include "tls/dtls/dtlsmsg.c"
#include "tls/dtls/dtlsack.c"
#include "tls/dtls/dtlsfl.c"
#include "tls/dtls/dtls_hello.c"
#include "tls/dtls/dtls_offer.c"
#include "tls/dtls/dtls_peer.c"
#include "tls/dtls/dtls_out.c"
#include "tls/dtls/dtls_hs.c"
#include "tls/dtls/dtls_frag.c"
#include "tls/dtls/dtls_post.c"
#include "tls/dtls/dtls_timer.c"
#include "tls/dtls/dtls13_offer.c"
#include "tls/dtls/dtls13_flight.c"
#include "tls/dtls/dtls13.c"
#include "tls/dtls/dtls12_offer.c"
#include "tls/dtls/dtls12_hello.c"
#include "tls/dtls/dtls12.c"
#include "tls/dtls/dtls.c"
#include "app/webrtc/sctp/sctp.c"
#include "app/webrtc/sctp/sctp_api.c"
#include "app/webrtc/sctp/sctp_in.c"
#include "app/webrtc/sctp/sctp_pkt.c"
#include "app/webrtc/sctp/sctp_param.c"
#include "app/webrtc/sctp/sctp_cookie.c"
#include "app/webrtc/sctp/sctp_tcb.c"
#include "app/webrtc/sctp/sctp_stream.c"
#include "app/webrtc/sctp/sctp_setup.c"
#include "app/webrtc/sctp/sctp_initack.c"
#include "app/webrtc/sctp/sctp_collide.c"
#include "app/webrtc/sctp/sctp_rxmap.c"
#include "app/webrtc/sctp/sctp_rxblk.c"
#include "app/webrtc/sctp/sctp_rxq.c"
#include "app/webrtc/sctp/sctp_rxmsg.c"
#include "app/webrtc/sctp/sctp_rxpurge.c"
#include "app/webrtc/sctp/sctp_rx.c"
#include "app/webrtc/sctp/sctp_sackout.c"
#include "app/webrtc/sctp/sctp_cc.c"
#include "app/webrtc/sctp/sctp_rtt.c"
#include "app/webrtc/sctp/sctp_txq.c"
#include "app/webrtc/sctp/sctp_drop.c"
#include "app/webrtc/sctp/sctp_tx.c"
#include "app/webrtc/sctp/sctp_t3.c"
#include "app/webrtc/sctp/sctp_ack.c"
#include "app/webrtc/sctp/sctp_acked.c"
#include "app/webrtc/sctp/sctp_lost.c"
#include "app/webrtc/sctp/sctp_fwd.c"
#include "app/webrtc/sctp/sctp_rst.c"
#include "app/webrtc/sctp/sctp_rstreq.c"
#include "app/webrtc/sctp/sctp_rstout.c"
#include "app/webrtc/sctp/sctp_hb.c"
#include "app/webrtc/sctp/sctp_down.c"
#include "app/webrtc/dcep/rtcdc.c"
#include "app/webrtc/dcep/rtcdc_chan.c"
#include "app/webrtc/dcep/rtcdc_ev.c"
#include "app/webrtc/dcep/rtcdc_dcep.c"
#include "app/webrtc/ice/icelite_path.c"
#include "app/webrtc/peer/rtcpeer.c"
#include "app/webrtc/peer/rtcpeer_end.c"
#include "app/webrtc/peer/rtcpeer_line.c"
#include "app/webrtc/peer/rtcpeer_offer.c"
#include "app/webrtc/peer/rtcpeer_reoffer.c"
#include "app/webrtc/peer/rtcpeer_answer.c"
#include "app/webrtc/peer/rtcpeer_media.c"
#include "app/webrtc/peer/rtcpeer_ice.c"
#include "app/webrtc/peer/rtcpeer_in.c"
#include "app/webrtc/peer/rtcpeer_hello.c"
#include "app/webrtc/peer/rtcpeer_dtls.c"
#include "app/webrtc/peer/rtcpeer_data.c"
#include "app/webrtc/peer/rtcpeer_tx.c"
#include "app/webrtc/peer/rtcpeer_bind.c"
#include "app/webrtc/peer/rtcpeer_route.c"
#include "app/webrtc/peer/rtcpeer_rx.c"
#include "app/webrtc/peer/rtcpeer_rtcpin.c"
#include "app/webrtc/peer/rtcpeer_fb.c"
#include "app/webrtc/peer/rtcpeer_rep.c"
#include "app/webrtc/peer/rtcpeer_rtcpout.c"
#include "app/webrtc/ice/icelite_host.c"
#include "app/webrtc/peer/rtcpeer_clash.c"
#include "app/webrtc/peer/rtcpeer_keep.c"
#include "app/webrtc/peer/rtcpeer_key.c"
#include "app/webrtc/peer/rtcpeer_member.c"
#include "app/http3/server/qxsrv/qxsrv_accept.c"
#include "app/http3/server/srvrun/srvrun_udp_stage.c"
#include "app/http3/server/srvrun/srvrun_rxdrop.c"
#include "common/bytes/iptext/ipnet.c"
#include "transport/io/socket/pxyhdr/pxyhdr.c"
#include "transport/io/socket/pxyhdr/pxyhdr_v1.c"
#include "app/http3/server/qxsrv/qxsrv_proxy.c"
#include "tls/dtls/dtlsck.c"
#include "tls/dtls/dtls_cookie.c"
#include "tls/dtls/dtls_cookie13.c"
#include "tls/dtls/dtlsfl_timer.c"
#include "tls/dtls/dtlspair.c"
#include "app/webrtc/rtp/rtcp_cclog.c"
#include "app/webrtc/rtp/rtcp_remb.c"
#include "app/webrtc/rtp/rtcp_tcc.c"
#include "app/webrtc/rtp/rtcp_tcc_put.c"
#include "app/webrtc/cc/rcbreak.c"
#include "app/webrtc/cc/rcbreak_cong.c"
#include "app/webrtc/cc/rcmath.c"
#include "app/webrtc/cc/rcnada.c"
#include "app/webrtc/cc/rcnada_loss.c"
#include "app/webrtc/cc/rcnada_rate.c"
#include "app/webrtc/cc/rcrate.c"
#include "app/webrtc/cc/rcsent.c"
#include "app/webrtc/cc/rctfrc.c"
#include "app/webrtc/sdp/rtcsdp_bw.c"
#include "app/webrtc/sdp/rtcsdp_ext.c"
#include "app/webrtc/sdp/rtcsdp_ls.c"
#include "app/webrtc/sdp/rtcsdp_param.c"
#include "app/webrtc/dcep/rtcdc_part.c"
#include "app/webrtc/sctp/sctp_fwdin.c"
#include "app/webrtc/sctp/sctp_pmtu.c"
#include "app/webrtc/sctp/sctp_relieve.c"
#include "app/webrtc/sctp/sctp_rstask.c"
#include "app/webrtc/sctp/sctp_rxorder.c"
#include "app/webrtc/sctp/sctp_rxpart.c"
#include "app/webrtc/sctp/sctp_sched.c"
#include "app/webrtc/sctp/sctp_txadd.c"
#include "app/webrtc/sctp/sctp_txsent.c"
#include "app/webrtc/peer/rtcpeer_cc.c"
#include "app/webrtc/peer/rtcpeer_cc_admit.c"
#include "app/webrtc/peer/rtcpeer_cc_api.c"
#include "app/webrtc/peer/rtcpeer_cc_brk.c"
#include "app/webrtc/peer/rtcpeer_cc_budget.c"
#include "app/webrtc/peer/rtcpeer_cc_bw.c"
#include "app/webrtc/peer/rtcpeer_cc_cap.c"
#include "app/webrtc/peer/rtcpeer_cc_cut.c"
#include "app/webrtc/peer/rtcpeer_cc_est.c"
#include "app/webrtc/peer/rtcpeer_cc_fb.c"
#include "app/webrtc/peer/rtcpeer_cc_gen.c"
#include "app/webrtc/peer/rtcpeer_cc_limit.c"
#include "app/webrtc/peer/rtcpeer_cc_q.c"
#include "app/webrtc/peer/rtcpeer_cc_rr.c"
#include "app/webrtc/peer/rtcpeer_cc_sdes.c"
#include "app/webrtc/peer/rtcpeer_cc_tcc.c"
#include "app/webrtc/peer/rtcpeer_cfg.c"
#include "app/webrtc/peer/rtcpeer_change.c"
#include "app/webrtc/peer/rtcpeer_qos.c"
#include "app/webrtc/peer/rtcpeer_rxset.c"
#include "app/webrtc/peer/rtcpeer_cc_leave.c"
#include "common/varint_test.c"
#include "transport/header_test.c"
#include "transport/dcidresolve_test.c"
#include "transport/pnum_test.c"
#include "tls/tparam_test.c"
#include "transport/frame_test.c"
#include "crypto/sha256_test.c"
#include "crypto/sha1_test.c"
#include "crypto/hmac_test.c"
#include "crypto/hkdf_test.c"
#include "crypto/aes_test.c"
#include "crypto/gcm_test.c"
#include "crypto/gcmx86_test.c"
#include "crypto/aesct_test.c"
#include "crypto/gcm256_test.c"
#include "crypto/chacha20_test.c"
#include "crypto/bssl_aes128gcm_test.c"
#include "crypto/bssl_aes256gcm_test.c"
#include "crypto/bssl_chacha20poly1305_test.c"
#include "crypto/poly1305_test.c"
#include "crypto/aead_test.c"
#include "tls/initial_test.c"
#include "transport/hp_test.c"
#include "transport/rtt_test.c"
#include "transport/cc_test.c"
#include "transport/flow_test.c"
#include "transport/udp_test.c"
#include "transport/udp_recvmmsg_test.c"
#include "transport/udp_recvfrom_test.c"
#include "transport/udpfam_test.c"
#include "transport/udp_gso_test.c"
#include "transport/ack_test.c"
#include "transport/ncid_test.c"
#include "transport/protect_test.c"
#include "transport/net_test.c"
#include "tls/x25519_test.c"
#include "tls/handshake_test.c"
#include "tls/schedule_test.c"
#include "tls/suitehash_test.c"
#include "transport/stream_ctl_test.c"
#include "transport/connctl_test.c"
#include "transport/dispatch_test.c"
#include "common/error_test.c"
#include "transport/packet2_test.c"
#include "transport/flowctl_test.c"
#include "transport/ackdelay_test.c"
#include "transport/ackpolicy_test.c"
#include "tls/aeadlimit_test.c"
#include "tls/aeadintegrity_test.c"
#include "transport/antiamp_test.c"
#include "tls/appkeys_test.c"
#include "transport/availfilter_test.c"
#include "app/base_test.c"
#include "tls/binder_test.c"
#include "tls/bitset_test.c"
#include "transport/ccloss_test.c"
#include "tls/cert_test.c"
#include "transport/coalesce_test.c"
#include "transport/compat_test.c"
#include "app/connect_test.c"
#include "app/contentlen_test.c"
#include "app/critical_test.c"
#include "app/datagram_test.c"
#include "transport/demux_test.c"
#include "transport/conntable_test.c"
#include "transport/bbr_test.c"
#include "transport/drate_test.c"
#include "transport/bbr3_ctl_test.c"
#include "transport/bbr3_loss_test.c"
#include "transport/bbr3_test.c"
#include "transport/bbr3_probe_test.c"
#include "transport/bbr3_undo_test.c"
#include "transport/cubic_test.c"
#include "transport/hystart_test.c"
#include "app/dgcheck_test.c"
#include "transport/ecn_test.c"
#include "crypto/ed25519_test.c"
#include "crypto/bssl_ed25519_test.c"
#include "crypto/bssl_x25519_test.c"
#include "tls/encext_check_test.c"
#include "app/errclass_test.c"
#include "app/fieldline_test.c"
#include "app/fieldsize_test.c"
#include "transport/finalsize_test.c"
#include "tls/finished_test.c"
#include "app/frame_permit_test.c"
#include "tls/grease_test.c"
#include "app/h3control_test.c"
#include "app/h3frame_test.c"
#include "app/h3grease_test.c"
#include "app/h3reqgrease_test.c"
#include "app/h3stream_type_test.c"
#include "app/headercase_test.c"
#include "app/h3method_test.c"
#include "transport/hp_chacha_test.c"
#include "transport/hpapply_test.c"
#include "transport/hpsample_test.c"
#include "transport/idlefloor_test.c"
#include "transport/inflight_test.c"
#include "transport/inittoken_test.c"
#include "app/insertcount_test.c"
#include "tls/keyphase_test.c"
#include "tls/kuderive_test.c"
#include "transport/largestacked_test.c"
#include "app/literal_test.c"
#include "transport/lossdetect_test.c"
#include "tls/master_test.c"
#include "transport/middlebox_test.c"
#include "tls/msgassembly_test.c"
#include "transport/ncid_check_test.c"
#include "transport/pacing_test.c"
#include "transport/mpath_test.c"
#include "transport/pathsel_test.c"
#include "transport/peercid_test.c"
#include "transport/permit_test.c"
#include "transport/persistent_test.c"
#include "transport/pmtu_test.c"
#include "transport/probe_test.c"
#include "app/pseudoheader_test.c"
#include "transport/pto_test.c"
#include "transport/ptype_test.c"
#include "app/pushid_test.c"
#include "app/qpack_huffman_test.c"
#include "app/qpack_instruction_test.c"
#include "app/qpack_prefix_test.c"
#include "app/qpack_settings_test.c"
#include "app/qpack_test.c"
#include "transport/recvpn_test.c"
#include "app/relindex_test.c"
#include "transport/resbits_test.c"
#include "tls/retry_tag_test.c"
#include "tls/retry_tag_v2_test.c"
#include "transport/retrytoken_test.c"
#include "transport/newtoken_test.c"
#include "app/settings_check_test.c"
#include "app/settings_dup_test.c"
#include "transport/spin_test.c"
#include "transport/sreset_test.c"
#include "transport/stream_bounds_test.c"
#include "transport/stream_id_test.c"
#include "transport/stream_role_test.c"
#include "transport/streamstate_test.c"
#include "transport/tokentype_test.c"
#include "tls/tpblob_test.c"
#include "tls/tpcheck_test.c"
#include "tls/tpext_test.c"
#include "transport/v2keys_test.c"
#include "transport/v2types_test.c"
#include "transport/verinfo_test.c"
#include "transport/verselect_test.c"
#include "transport/version_test.c"
#include "tls/zerortt_params_test.c"
#include "transport/zerortt_policy_test.c"
#include "transport/zerortt_seen_test.c"
#include "app/priority_test.c"
#include "tls/sni_test.c"
#include "tls/alpn_test.c"
#include "tls/alpn_match_test.c"
#include "tls/ticketversion_test.c"
#include "tls/ticket_test.c"
#include "tls/newsessionticket_test.c"
#include "tls/ticketfreshness_test.c"
#include "app/zerortt_dgram_test.c"
#include "crypto/der_test.c"
#include "crypto/derseq_test.c"
#include "crypto/derval_test.c"
#include "crypto/pem_test.c"
#include "crypto/eckey_test.c"
#include "common/fio_test.c"
#include "common/qlog_test.c"
#include "common/qlogevent_test.c"
#include "common/keylog_test.c"
#include "common/cliargs_test.c"
#include "common/envp_test.c"
#include "common/hosts_test.c"
#include "common/clock_test.c"
#include "common/debug_test.c"
#include "common/fmt_test.c"
#include "common/text_test.c"
#include "common/utf8_test.c"
#include "common/thread_test.c"
#include "common/rng_test.c"
#include "common/cidgen_test.c"
#include "common/challenge_test.c"
#include "tls/cipher_test.c"
#include "tls/aead_params_test.c"
#include "tls/hp_select_test.c"
#include "tls/ext_versions_test.c"
#include "tls/ext_algs_test.c"
#include "tls/ext_block_test.c"
#include "tls/transcript_test.c"
#include "tls/hs_message_test.c"
#include "crypto/bignum_test.c"
#include "crypto/modexp_test.c"
#include "crypto/rsa_verify_test.c"
#include "crypto/sha384_test.c"
#include "crypto/sigalgoid_test.c"
#include "crypto/rsachain_test.c"
#include "crypto/chainpol_test.c"
#include "crypto/p256_field_test.c"
#include "crypto/p256field_n_test.c"
#include "crypto/p256_ecdhe_test.c"
#include "crypto/p384_field_test.c"
#include "crypto/p384_point_test.c"
#include "crypto/ecdsa_p384_verify_test.c"
#include "crypto/p384chain_test.c"
#include "crypto/p521chain_test.c"
#include "crypto/p521_field_test.c"
#include "crypto/p521_point_test.c"
#include "crypto/ecdsa_p521_verify_test.c"
#include "crypto/p256_point_test.c"
#include "crypto/ecdsa_verify_test.c"
#include "crypto/x509_test.c"
#include "crypto/certpolicies_test.c"
#include "crypto/dirstring_test.c"
#include "crypto/nameconstraints_test.c"
#include "crypto/policyconstraints_test.c"
#include "crypto/policymap_test.c"
#include "crypto/policytree_test.c"
#include "crypto/policytree_path_test.c"
#include "crypto/keyusage_test.c"
#include "crypto/eku_test.c"
#include "crypto/spki_test.c"
#include "crypto/validity_test.c"
#include "tls/ext_keyshare_test.c"
#include "tls/clienthello_test.c"
#include "tls/serverhello_test.c"
#include "crypto/mgf1_test.c"
#include "crypto/rsa_pss_test.c"
#include "crypto/rsa_pubkey_test.c"
#include "crypto/ec_pubkey_test.c"
#include "tls/certverify_test.c"
#include "tls/hsdriver_test.c"
#include "transport/txpacket_test.c"
#include "transport/rxpacket_test.c"
#include "transport/framewalk_test.c"
#include "transport/mpfr_test.c"
#include "crypto/keyset_test.c"
#include "crypto/chain_test.c"
#include "crypto/basicconstraints_test.c"
#include "crypto/san_test.c"
#include "crypto/san_ipv6_test.c"
#include "app/dyntable_test.c"
#include "app/dynget_test.c"
#include "app/dynfind_test.c"
#include "app/h3run_settings_seq_test.c"
#include "transport/aead_suite_test.c"
#include "transport/hp_suite_test.c"
#include "tls/keyschedule_test.c"
#include "tls/keyschedule_rfc8448_test.c"
#include "transport/rxloop_test.c"
#include "transport/lossdelay_test.c"
#include "transport/ackrange_test.c"
#include "transport/ackrangeconv_test.c"
#include "crypto/castore_test.c"
#include "crypto/chainverify_test.c"
#include "crypto/pathvalidate_test.c"
#include "crypto/pathvalidate_path_test.c"
#include "crypto/pathvalidate_rows_test.c"
#include "transport/crypto_stream_test.c"
#include "tls/tlsdriver_test.c"
#include "tls/cert_chain_test.c"
#include "transport/idlenego_test.c"
#include "transport/sresetdrive_detect_test.c"
#include "app/reqorder_test.c"
#include "app/reqbuild_test.c"
#include "app/respparse_test.c"
#include "tls/odcid_test.c"
#include "tls/iscid_test.c"
#include "tls/rscid_test.c"
#include "transport/initpkt_test.c"
#include "crypto/ed25519_sign_test.c"
#include "tls/shbuild_test.c"
#include "tls/sflight_certmsg_test.c"
#include "tls/sflight_finished_build_test.c"
#include "tls/sdrv_test.c"
#include "tls/sdrv_hrr_test.c"
#include "tls/sdrv_tcp_test.c"
#include "crypto/selfcert_test.c"
#include "transport/hspkt_build_test.c"
#include "transport/onertt_test.c"
#include "tls/srvfin_verify_test.c"
#include "tls/srvfin_complete_test.c"
#include "tls/srvfin_hsdone_test.c"
#include "tls/ch_ext_test.c"
#include "tls/chguard_test.c"
#include "tls/negotiate_test.c"
#include "tls/salpn_raw_test.c"
#include "tls/sni_srv_test.c"
#include "tls/sni_extract_test.c"
#include "tls/server_tp_test.c"
#include "app/h3settings_control_open_test.c"
#include "app/h3settings_build_test.c"
#include "app/h3settings_control_settings_test.c"
#include "app/wtver_test.c"
#include "app/capsule_test.c"
#include "app/sfield_test.c"
#include "transport/lhdr_build_test.c"
#include "transport/lhdr_parse_test.c"
#include "transport/vpn_open_test.c"
#include "transport/stream_send_test.c"
#include "app/field_encode_test.c"
#include "app/resp_build_test.c"
#include "crypto/certreq_test.c"
#include "tls/hrr_build_test.c"
#include "tls/hrr_detect_test.c"
#include "tls/legacy_fields_test.c"
#include "transport/maxstreams_test.c"
#include "transport/poll_test.c"
#include "app/insert_encode_test.c"
#include "app/qpackdyn_field_encode_test.c"
#include "app/field_decode_test.c"
#include "app/qpackdyn_enc_stream_test.c"
#include "app/qpackdyn_dec_stream_test.c"
#include "app/qpackenc_test.c"
#include "tls/pskmodes_test.c"
#include "tls/preshared_test.c"
#include "tls/earlydata_test.c"
#include "app/dg_send_test.c"
#include "app/dg_recv_test.c"
#include "transport/pnspaces_recv_test.c"
#include "transport/avail_test.c"
#include "app/h3conn_establish_test.c"
#include "app/h3conn_roundtrip_test.c"
#include "app/h3reqdrive_test.c"
#include "app/h3reqdrive_check_test.c"
#include "app/h3cancel_test.c"
#include "tls/kuswitch_derive_test.c"
#include "tls/xkeys_test.c"
#include "app/pseudo_encode_test.c"
#include "app/header_encode_test.c"
#include "transport/sentmeta_test.c"
#include "tls/keyring_test.c"
#include "crypto/rfc6979_test.c"
#include "crypto/p256fixed_test.c"
#include "crypto/p256sign_test.c"
#include "crypto/ecdsasig_der_int_test.c"
#include "crypto/ecdsasig_sig_value_test.c"
#include "crypto/ecdsa_diff_test.c"
#include "crypto/bssl_ecdsa_test.c"
#include "crypto/bssl_hmac_test.c"
#include "crypto/wyc_rsa_pkcs1_test.c"
#include "crypto/wyc_rsa_pss_test.c"
#include "crypto/wyc_aesgcm_test.c"
#include "crypto/wyc_chacha20poly1305_test.c"
#include "crypto/wyc_hmac_sha256_test.c"
#include "crypto/wyc_hkdf_sha256_test.c"
#include "crypto/wyc_x25519_test.c"
#include "crypto/wyc_ed25519_test.c"
#include "crypto/wyc_ecdsa_test.c"
#include "crypto/p256cert_test.c"
#include "crypto/cvecdsa_test.c"
#include "tls/eebuild_test.c"
#include "transport/crecv_collect_test.c"
#include "transport/crecv_message_test.c"
#include "tls/server_test.c"
#include "tls/srvcauth_test.c"
#include "tls/keylog_test.c"
#include "app/h3srv_test.c"
#include "app/h3srv_priupdate_test.c"
#include "app/srvwire_test.c"
#include "app/body_window_test.c"
#include "app/srvloop_test.c"
#include "app/srvloop_priupdate_test.c"
#include "app/srvboot_version_test.c"
#include "app/srvboot_pnshort_test.c"
#include "app/srvboot_demo_test.c"
#include "app/certcache_test.c"
#include "app/priupdate_test.c"
#include "app/sendq_test.c"
#include "app/sendsess_test.c"
#include "app/srvrun_test.c"
#include "app/srvrun_httpx_test.c"
#include "app/srvrun_pin_test.c"
#include "app/qxsrv_test.c"
#include "app/qxsrv_conn_test.c"
#include "app/qxsrv_route_test.c"
#include "app/qxsrv_moq_test.c"
#include "app/h3qx_test.c"
#include "app/h3qx_wt_test.c"
#include "app/qxsrv_ws_test.c"
#include "app/qxsrv_qmuxgo_test.c"
#include "app/qxsrv_qmuxgo_ws_test.c"
#include "app/qxsrv_moqgo_test.c"
#include "app/qxsrv_browser_test.c"
#include "app/srvrun_token_test.c"
#include "app/srvrun_close_test.c"
#include "app/srvrun_raw_test.c"
#include "app/srvrun_wtflow_test.c"
#include "app/srvrun_credit_test.c"
#include "app/srvrun_wtfc_test.c"
#include "app/srvrun_wtfc_wire_test.c"
#include "app/srvrun_wtfc_pend_test.c"
#include "app/srvrun_wtsess_test.c"
#include "app/srvrun_wtend_test.c"
#include "app/srvrun_rec_test.c"
#include "app/srvrun_rfc9002_test.c"
#include "app/srvrun_rfc8899_test.c"
#include "app/srvrun_rfc9221_test.c"
#include "app/srvrun_rfc9000_test.c"
#include "app/srvrun_rfc9114_test.c"
#include "app/srvrun_wth3_test.c"
#include "app/srvrun_rfc9297_test.c"
#include "app/srvrun_rfc9204_test.c"
#include "app/srvrun_rfc9218_test.c"
#include "app/srvrun_mp_test.c"
#include "app/srvrun_mp_cid_test.c"
#include "app/srvrun_mp_rec_test.c"
#include "app/srvrun_mp_open_test.c"
#include "app/srvrun_mp_close_test.c"
#include "app/srvrun_mp_pick_test.c"
#include "app/sigmask_test.c"
#include "app/certreload_test.c"
#include "app/srvkeys_test.c"
#include "tls/client_wire_test.c"
#include "app/h3_loopback_test.c"
#include "app/hq09_test.c"
#include "app/staticfile_test.c"
#include "app/mp4frag_test.c"
#include "app/mimetype_test.c"
#include "app/h3reqenc_test.c"
#include "app/srvpin_test.c"
#include "app/srvsteer_test.c"
#include "app/srvworkers_test.c"
#include "app/srvinbox_test.c"
#include "app/srvfwd_test.c"
#include "app/srvthreads_test.c"
#include "app/srvthreads_datagram_test.c"
#include "app/srvdriver_test.c"
#include "app/srvbigbuf_test.c"
#include "transport/stats_test.c"
#include "app/wt_session_test.c"
#include "app/wterrmap_test.c"
#include "app/rawq_test.c"
#include "app/wtcapsule_test.c"
#include "app/wtwire_test.c"
#include "app/srvpoll_test.c"
#include "transport/eth_test.c"
#include "transport/xdpmac_test.c"
#include "transport/rpsteer_test.c"
#include "transport/xdpbpf_test.c"
#include "transport/xskring_test.c"
#include "transport/xskumem_test.c"
#include "transport/xsksetup_test.c"
#include "transport/xdpframe_test.c"
#include "transport/srvxdpbpf_test.c"
#include "transport/srvxdp_test.c"
#include "tls/sni_check_test.c"
#include "tls/cryptolevel_test.c"
#include "tls/pncheck_test.c"
#include "app/dgpriority_test.c"
#include "crypto/ed25519_field_test.c"
#include "tls/v2ku_appendix_test.c"
#include "app/h3prio_test.c"
#include "app/moqvi_test.c"
#include "app/moqkvp_test.c"
#include "app/moqctl_test.c"
#include "app/moqctl_errdet_test.c"
#include "app/moqctl_d23_test.c"
#include "app/moqdata_test.c"
#include "app/moqdg_test.c"
#include "app/moqsess_test.c"
#include "app/moqtrun_test.c"
#include "app/moqtrun_sub_test.c"
#include "app/moqtrun_fetch_test.c"
#include "app/moqtrun_fetch_d23_test.c"
#include "app/moqtrun_ns_test.c"
#include "app/moqtrun_subtracks_test.c"
#include "app/moqtrun_upd_test.c"
#include "app/moqtrun_ofilt_test.c"
#include "app/moqtrun_fill_test.c"
#include "app/moqtrun_drain_test.c"
#include "app/moqtrun_xver_test.c"
#include "app/moqtrun_alias_test.c"
#include "app/moqtrun_cut_test.c"
#include "app/moqtrun_done_test.c"
#include "app/moqtrun_vgate_test.c"
#include "app/moqtrun_misc_test.c"
#include "app/moqtrun_ctlfix_test.c"
#include "app/moqtrun_sess_test.c"
#include "app/moqtrun_hooks_test.c"
#include "app/moqtrun_cc_test.c"
#include "app/moqtrun_fillfix_test.c"
#include "app/moqtrun_rdv_test.c"
#include "app/moqraw_test.c"
#include "app/moquri_test.c"
#include "app/moqtrun_raw_test.c"
#include "app/moqtrun_rawpeer_test.c"
#include "app/moqssts_test.c"
#include "app/moqtrun_upsub_test.c"
#include "app/moqtrun_nsx_test.c"
#include "app/moqtrun_errdet_test.c"
#include "app/moqtrun_mpub_test.c"
#include "app/moqtrun_repath_test.c"
#include "app/moqtrun_upfetch_test.c"
#include "app/moqtrun_upfetch_d23_test.c"
#include "app/moqctl_switch_test.c"
#include "app/moqtrun_switch_test.c"
#include "app/moqtrun_d23uo_test.c"
#include "app/moqtrun_d23lg_test.c"
#include "app/moqtrun_tprops_test.c"
#include "app/moqtrun_ssts_test.c"
#include "app/moqtrun_malformed_test.c"
#include "app/moqtrun_bycons_test.c"
#include "app/moqtrel_test.c"
#include "app/moqns_test.c"
#include "app/moqtstat_test.c"
#include "app/moqfetch_test.c"
#include "app/moqfetch_d23_test.c"
#include "app/moqcache_test.c"
#include "app/moqver_test.c"
#include "app/moqt_multidraft_golden_test.c"
#include "app/moqctl_limits_test.c"
#include "crypto/secp256k1_test.c"
#include "crypto/bip340_test.c"
#include "app/nostrev_test.c"
#include "app/nip05json_test.c"
#include "app/nip98_test.c"
#include "app/dnsmsg_test.c"
#include "app/dnsstub_test.c"
#include "transport/tcpc_test.c"
#include "transport/tcpl_test.c"
#include "transport/qxfr_test.c"
#include "transport/qxrec_test.c"
#include "transport/qxtp_test.c"
#include "transport/qxconn_test.c"
#include "transport/qxconn_stream_test.c"
#include "transport/qxconn_ext_test.c"
#include "transport/qxmon_test.c"
#include "tls/tlsrec_test.c"
#include "tls/tlsc_test.c"
#include "tls/tlsc_alpn_test.c"
#include "tls/tlss_test.c"
#include "tls/tlss_post_test.c"
#include "app/h1_test.c"
#include "app/wshs_test.c"
#include "app/wsfr_test.c"
#include "app/wsconn_test.c"
#include "app/ssrf_test.c"
#include "app/https_test.c"
#include "app/chatroom_test.c"
#include "app/chatgate_test.c"
#include "app/chatnip05_test.c"
#include "app/chatsrv_test.c"
#include "common/crc32_test.c"
#include "crypto/hmac_sha1_test.c"
#include "app/webrtc/stun_test.c"
#include "app/webrtc/icelite_test.c"
#include "app/webrtc/rtp_test.c"
#include "app/webrtc/srtp_test.c"
#include "app/webrtc/rtcp_test.c"
#include "app/webrtc/rtcptm_test.c"
#include "app/webrtc/rtpflow_test.c"
#include "app/webrtc/rtppl_test.c"
#include "app/webrtc/stun_srv_test.c"
#include "app/h1post_test.c"
#include "app/qxsrv_post_test.c"
#include "app/srvrun_udp_test.c"
#include "app/rtcsdp_test.c"
#include "app/rtcdemux_test.c"
#include "tls/dtlskdf_test.c"
#include "tls/dtlsrec_test.c"
#include "tls/dtlsmsg_test.c"
#include "tls/dtlsfl_test.c"
#include "tls/dtls_hello_test.c"
#include "tls/dtls_capture_test.c"
#include "tls/dtls_peer_test.c"
#include "app/sctp_bench_test.c"
#include "app/sctp_setup_test.c"
#include "app/sctp_cookie_test.c"
#include "app/sctp_rx_test.c"
#include "app/sctp_tx_test.c"
#include "app/sctp_pr_test.c"
#include "app/sctp_reset_test.c"
#include "app/sctp_down_test.c"
#include "app/sctp_pair_test.c"
#include "app/sctp_capture_test.c"
#include "app/rtcdc_test.c"
#include "app/webrtc/chatrtc_ctl_test.c"
#include "app/webrtc/chatrtc_up_test.c"
#include "app/webrtc/chatrtc_dn_test.c"
#include "app/webrtc/rtcpeer_test.c"
#include "app/webrtc/rtcpeer_path_test.c"
#include "app/webrtc/rtcpeer_media_test.c"
#include "app/webrtc/rtcpeer_data_test.c"
#include "app/webrtc/chatrtc_offer_test.c"
#include "app/webrtc/chatsrv_rtc_test.c"
#include "transport/pxyhdr_test.c"
#include "app/qxsrv_proxy_test.c"
#include "tls/dtls_cookie_test.c"
#include "tls/dtls_path_test.c"
#include "tls/dtlspair_test.c"
#include "app/webrtc/rcctl_test.c"
#include "app/webrtc/rcsim_test.c"
#include "app/rtcsdp_limits_test.c"
#include "app/sctp_pmtu_test.c"
#include "app/sctp_idata_test.c"
#include "app/sctp_sched_test.c"
#include "app/sctp_part_test.c"
#include "app/sctp_ask_test.c"
#include "app/sctp_usr_test.c"
#include "app/webrtc/rtcpeer_opt_test.c"
#include "app/webrtc/rtcpeer_reoffer_test.c"
#include "app/webrtc/rtcpeer_cc_test.c"
#include "app/webrtc/rtcpeer_ccsim_test.c"
// clang-format on

int main(void) {
  /* Deterministic unit runs: no 1-RTT packet-number skip at a random
   * position (RFC 9000 21.4). Skip tests re-enable the RNG themselves. */
  srvloop_test_force_pn_skip_rng_fail(1);
  test_varint();
  test_header();
  test_dcidresolve();
  test_pnum();
  test_tparam();
  test_frame();
  test_sha256();
  test_sha1();
  test_hmac();
  test_hkdf();
  test_aes();
  test_gcm();
  test_gcmx86();
  test_aesct();
  test_gcm256();
  test_chacha20();
  test_bssl_aes128gcm();
  test_bssl_aes256gcm();
  test_bssl_chacha20poly1305();
  test_poly1305();
  test_aead();
  test_initial();
  test_hp();
  test_rtt();
  test_cc();
  test_flow();
  test_udp();
  test_udp_recvfrom();
  test_udpfam();
  test_udp_gso();
  test_udp_recvmmsg();
  test_ack();
  test_ncid();
  test_protect();
  test_net();
  test_x25519();
  test_handshake();
  test_schedule();
  test_suitehash();
  test_stream_ctl();
  test_connctl();
  test_dispatch();
  test_error();
  test_flowctl();
  test_ackdelay();
  test_ackpolicy();
  test_aeadlimit();
  test_aeadintegrity();
  test_antiamp();
  test_appkeys();
  test_availfilter();
  test_base();
  test_binder();
  test_bitset();
  test_ccloss();
  test_cert();
  test_coalesce();
  test_compat();
  test_connect();
  test_contentlen();
  test_critical();
  test_datagram();
  test_demux();
  test_conntable();
  test_conntable_hash();
  test_bbr();
  test_drate();
  test_bbr3_ctl();
  test_bbr3_loss();
  test_bbr3();
  test_bbr3_probe();
  test_bbr3_undo();
  test_cubic();
  test_hystart();
  test_dgcheck();
  test_ecn();
  test_ed25519();
  test_bssl_ed25519();
  test_bssl_x25519();
  test_encext_check();
  test_errclass();
  test_fieldline();
  test_fieldsize();
  test_finalsize();
  test_finished();
  test_frame_permit();
  test_grease();
  test_h3control();
  test_h3frame();
  test_h3grease();
  test_h3reqgrease();
  test_h3stream_type();
  test_headercase();
  test_h3method();
  test_hp_chacha();
  test_hpapply();
  test_hpsample();
  test_idlefloor();
  test_inflight();
  test_inittoken();
  test_insertcount();
  test_keyphase();
  test_kuderive();
  test_largestacked();
  test_literal();
  test_lossdetect();
  test_master();
  test_middlebox();
  test_msgassembly();
  test_ncid_check();
  test_pacing();
  test_mpath();
  test_pathsel();
  test_peercid();
  test_permit();
  test_persistent();
  test_pmtu();
  test_probe();
  test_pseudoheader();
  test_pto();
  test_ptype();
  test_packet2();
  test_pushid();
  test_qpack_instruction();
  test_qpack_prefix();
  test_qpack_settings();
  test_qpack_huffman();
  test_qpack();
  test_recvpn();
  test_relindex();
  test_resbits();
  test_retry_tag();
  test_retry_tag_v2();
  test_retrytoken();
  test_newtoken();
  test_settings_check();
  test_settings_dup();
  test_spin();
  test_sreset();
  test_stream_bounds();
  test_stream_id();
  test_stream_role();
  test_streamstate();
  test_tokentype();
  test_tpblob();
  test_tpcheck();
  test_tparam_range_ok();
  test_tparam_client_tp_ok();
  test_tpext();
  test_v2keys();
  test_v2types();
  test_verinfo();
  test_verselect();
  test_version();
  test_zerortt_params();
  test_zerortt_policy();
  test_zerortt_seen();
  test_priority();
  test_sni();
  test_alpn();
  test_alpn_match();
  test_ticketversion();
  test_ticket();
  test_newsessionticket();
  test_ticketfreshness();
  test_zerortt_dgram();
  test_der();
  test_derseq();
  test_derval();
  test_pem();
  test_eckey();
  test_fio();
  test_qlog();
  test_qlogevent();
  test_keylog();
  test_cliargs();
  test_envp();
  test_hosts();
  test_rng();
  test_clock();
  test_debug();
  test_fmt();
  test_text();
  test_utf8();
  test_thread();
  test_cidgen();
  test_challenge();
  test_cipher();
  test_aead_params();
  test_hp_select();
  test_ext_versions();
  test_ext_algs();
  test_ext_block();
  test_transcript();
  test_hs_message();
  test_bignum();
  test_modexp();
  test_rsa_verify();
  test_sha384();
  test_sigalgoid();
  test_rsachain();
  test_chainpol();
  test_p256_field();
  test_p256field_n();
  test_p384_field();
  test_p384_point();
  test_ecdsa_p384_verify();
  test_p384chain();
  test_p521chain();
  test_p521_field();
  test_p521_point();
  test_ecdsa_p521_verify();
  test_p256_point();
  test_p256_ecdhe();
  test_ecdsa_verify();
  test_x509();
  test_certpolicies();
  test_dirstring();
  test_nameconstraints();
  test_policyconstraints();
  test_policymap();
  test_policytree();
  test_policytree_path();
  test_keyusage();
  test_eku();
  test_spki();
  test_validity();
  test_ext_keyshare();
  test_clienthello();
  test_serverhello();
  test_mgf1();
  test_rsa_pss();
  test_rsa_pubkey();
  test_ec_pubkey();
  test_certverify();
  test_hsdriver();
  test_txpacket();
  test_rxpacket();
  test_framewalk();
  test_mpfr();
  test_keyset();
  test_chain();
  test_basicconstraints();
  test_san();
  test_san_ipv6();
  test_dyntable();
  test_dynget();
  test_dynfind();
  test_h3run_settings_seq();
  test_aead_suite();
  test_hp_suite();
  test_keyschedule();
  test_keyschedule_rfc8448();
  test_rxloop();
  test_lossdelay();
  test_ackrange();
  test_ackrangeconv();
  test_castore();
  test_chainverify();
  test_pathvalidate();
  test_pathvalidate_path();
  test_pathvalidate_rows();
  test_crypto_stream();
  test_tlsdriver();
  test_cert_chain();
  test_idlenego();
  test_sresetdrive_detect();
  test_reqorder();
  test_reqbuild();
  test_respparse();
  test_odcid();
  test_iscid();
  test_rscid();
  test_initpkt();
  test_ed25519_sign();
  test_shbuild();
  test_sflight_certmsg();
  test_sflight_finished_build();
  test_sdrv();
  test_sdrv_hrr();
  test_sdrv_tcp();
  test_selfcert();
  test_hspkt_build();
  test_onertt();
  test_srvfin_verify();
  test_srvfin_complete();
  test_srvfin_hsdone();
  test_ch_ext_finds_alpn_and_sni();
  test_ch_ext_absent_returns_zero();
  test_ch_ext_truncated_returns_zero();
  test_chguard();
  test_negotiate_selects_h3_from_clienthello();
  test_negotiate_rejects_non_h3();
  test_negotiate_h3_among_others();
  test_negotiate_truncated();
  test_negotiate_build_response();
  test_negotiate_selects_hq();
  test_negotiate_follows_client_order();
  test_negotiate_selects_hq_when_only_offered();
  test_negotiate_none_when_neither_offered();
  test_salpn_raw();
  test_sni_srv();
  test_sni_extract_from_clienthello();
  test_sni_extract_truncated();
  test_sni_extract_wrong_name_type();
  test_sni_extract_empty();
  test_server_tp();
  test_h3settings_control_open();
  test_h3settings_build();
  test_h3settings_build_connect_protocol();
  test_h3settings_build_h3_datagram_and_wt_enabled();
  test_h3settings_build_h3_datagram_and_wt_disabled();
  test_h3settings_control_settings();
  test_h3settings_control_settings_advertises_connect_protocol();
  test_h3settings_control_settings_advertises_wt();
  test_h3settings_build_grease_zero_omits_pair();
  test_h3settings_build_grease_nonzero_appends_pair();
  test_h3settings_build_wt_flow_control_initial_limits();
  test_h3settings_build_wt_flow_control_zero_omits_pairs();
  test_h3settings_zerortt_compatible_identical_ok();
  test_h3settings_zerortt_compatible_raised_fields_ok();
  test_h3settings_zerortt_compatible_extension_withdrawn_rejected();
  test_h3settings_zerortt_compatible_lowered_core_limit_rejected();
  test_h3settings_zerortt_compatible_wt_sessions_lowered();
  test_h3settings_zerortt_compatible_wt_flow_control_lowered_rejected();
  test_h3settings_zerortt_remembered_ok();
  test_h3settings_control_stream_always_greased();
  test_wtver();
  test_capsule();
  test_sfield();
  test_lhdr_build();
  test_lhdr_parse();
  test_vpn_open();
  test_stream_send();
  test_field_encode();
  test_resp_build();
  test_certreq();
  test_hrr_build();
  test_hrr_detect();
  test_legacy_fields();
  test_maxstreams();
  test_poll();
  test_qpackdyn_insert_encode();
  test_qpackdyn_field_encode();
  test_qpackdyn_field_decode();
  test_qpackdyn_enc_stream();
  test_qpackdyn_dec_stream();
  test_qpackenc();
  test_pskmodes();
  test_preshared();
  test_earlydata();
  test_dg_send_with_length();
  test_dg_send_no_length();
  test_dg_send_over_max();
  test_dg_send_unsupported();
  test_dg_send_no_room();
  test_dg_recv_with_length();
  test_dg_recv_no_length();
  test_dg_recv_truncated();
  test_pnspaces_recv();
  test_avail();
  test_h3conn_establish();
  test_h3conn_roundtrip();
  test_h3reqdrive();
  test_h3reqcheck();
  test_h3cancel();
  test_kuswitch_derive();
  test_kuswitch_derive_suite_chacha20_full_key();
  test_kuswitch_derive_suite_aes_matches_plain();
  test_kuswitch_derive_suite_v2_labels();
  test_kuswitch_twogen();
  test_xkeys();
  test_pseudo_encode();
  test_header_encode();
  test_sentmeta();
  test_keyring();
  test_rfc6979();
  test_p256fixed();
  test_p256sign();
  test_ecdsasig_der_int();
  test_ecdsasig_sig_value();
  test_ecdsa_diff();
  test_bssl_ecdsa();
  test_bssl_hmac();
  test_wyc_rsa_pkcs1();
  test_wyc_rsa_pss();
  test_wyc_aesgcm();
  test_wyc_aesgcm_invalid_ModifiedTag_rejected();
  test_wyc_chacha20poly1305();
  test_wyc_chacha20poly1305_invalid_ModifiedTag_rejected();
  test_wyc_hmac_sha256();
  test_wyc_hmac_invalid_ModifiedTag_rejected();
  test_wyc_hkdf_sha256();
  test_wyc_x25519();
  test_wyc_ed25519();
  test_wyc_ecdsa();
  test_p256cert();
  test_cvecdsa();
  test_eebuild();
  test_eebuild_selects_hq();
  test_eebuild_rejects_no_negotiation();
  test_crecv_collect();
  test_crecv_message();
  test_server();
  test_srvcauth();
  test_tls_keylog();
  test_h3srv();
  test_h3srv_priupdate();
  test_srvwire();
  test_body_window();
  test_srvloop();
  test_srvloop_priupdate();
  test_srvboot_version();
  test_srvboot_pnshort();
  test_srvboot_demo();
  test_srvrun_httpx();
  test_srvboot_cert_sha256();
  test_certcache();
  test_priupdate();
  test_sendq();
  test_sendsess();
  test_srvrun();
  test_srvrun_pin();
  test_qxsrv();
  test_qxsrv_conn();
  test_qxsrv_route();
  test_qxsrv_moq();
  test_h3qx();
  test_h3qx_wt();
  test_qxsrv_ws();
  test_qxsrv_qmuxgo();
  test_qxsrv_qmuxgo_ws();
  test_qxsrv_moqgo();
  test_qxsrv_browser();
  test_srvrun_token();
  test_srvrun_close();
  test_srvrun_raw();
  test_srvrun_wtflow();
  test_srvrun_credit();
  test_srvrun_wtfc();
  test_srvrun_wtfc_wire();
  test_srvrun_wtfc_pend();
  test_srvrun_wtsess();
  test_srvrun_wtend();
  test_srvrun_rec();
  test_srvrun_rfc9002();
  test_srvrun_rfc8899();
  test_srvrun_rfc9221();
  test_srvrun_rfc9000();
  test_srvrun_rfc9114();
  test_srvrun_wth3();
  test_srvrun_rfc9297();
  test_srvrun_rfc9204();
  test_srvrun_rfc9218();
  test_srvrun_mp();
  test_srvrun_mp_cid();
  test_srvrun_mp_rec();
  test_srvrun_mp_opening();
  test_srvrun_mp_closing();
  test_srvrun_mp_picking();
  test_sigmask();
  test_certreload();
  test_srvkeys();
  test_client_wire();
  test_h3_loopback();
  test_hq09();
  test_staticfile();
  test_mp4frag();
  test_mimetype();
  test_h3reqenc();
  test_stats();
  test_srvpin();
  test_srvsteer();
  test_srvworkers();
  test_srvinbox();
  test_srvfwd();
  test_srvthreads();
  test_srvthreads_datagram();
  test_srvdriver();
  test_srvbigbuf();
  test_wt_session();
  test_wterrmap();
  test_rawq();
  test_wtcapsule();
  test_wtwire();
  test_srvpoll();
  test_eth();
  test_xdpmac();
  test_rpsteer();
  test_xdpbpf();
  test_xskring();
  test_xskumem();
  test_xsksetup();
  test_xdpframe();
  test_srvxdpbpf();
  test_srvxdp();
  test_sni_check();
  test_cryptolevel();
  test_pncheck();
  test_dgpriority();
  test_moqvi();
  test_moqkvp();
  test_moqctl();
  test_moqctl_errdet();
  test_moqctl_d23();
  test_moqdata();
  test_moqdg();
  test_moqsess();
  test_moqtrun();
  test_moqtrun_sub();
  test_moqtrun_ofilt();
  test_moqtrun_fetch();
  test_moqtrun_fetch_d23();
  test_moqtrun_fill();
  test_moqtrun_ns();
  test_moqtrun_subtracks();
  test_moqtrun_upd();
  test_moqtrun_drain();
  test_moqtrun_xver();
  test_moqtrun_alias();
  test_moqtrun_cut();
  test_moqtrun_done();
  test_moqraw();
  test_moquri();
  test_moqtrun_vgate();
  test_moqtrun_misc();
  test_moqtrun_raw();
  test_moqtrun_rawpeer();
  test_moqtrun_ctlfix();
  test_moqtrun_sess();
  test_moqtrun_hooks();
  test_moqtrun_cc();
  test_moqtrun_fillfix();
  test_moqtrun_rdv();
  test_moqtrun_upsub();
  test_moqtrun_nsx();
  test_moqtrun_errdet();
  test_moqtrun_mpub();
  test_moqtrun_repath();
  test_moqtrun_upfetch();
  test_moqtrun_upfetch_d23();
  test_moqctl_switch();
  test_moqtrun_switch();
  test_moqtrun_d23uo();
  test_moqtrun_d23lg();
  test_moqtrun_tprops();
  test_moqtrun_ssts();
  test_moqtrun_malformed();
  test_moqtrun_bycons();
  test_moqtrel();
  test_moqns();
  test_moqtstat();
  test_moqfetch();
  test_moqfetch_d23();
  test_moqcache();
  test_moqver();
  test_moqssts();
  test_moqt_multidraft_golden();
  test_moqctl_limits();
  test_ed25519_field();
  test_v2ku_appendix();
  test_h3prio();
  test_secp256k1();
  test_bip340();
  test_nostrev();
  test_nip05json();
  test_nip98();
  test_dnsmsg();
  test_dnsstub();
  test_tcpc();
  test_tcpl();
  test_qxfr();
  test_qxrec();
  test_qxtp();
  test_qxconn();
  test_qxconn_stream();
  test_qxconn_ext();
  test_qxmon();
  test_tlsrec();
  test_tlsc();
  test_tlsc_alpn();
  test_tlss();
  test_tlss_post();
  test_h1();
  test_wshs();
  test_wsfr();
  test_wsconn();
  test_ssrf();
  test_https();
  test_chatroom();
  test_chatgate();
  test_chatnip05();
  test_chatsrv();
  test_crc32();
  test_hmac_sha1();
  test_stun();
  test_icelite();
  test_rtp();
  test_srtp();
  test_rtcp();
  test_rtcptm();
  test_rtpflow();
  test_rtppl();
  test_stun_srv();
  test_h1post();
  test_qxsrv_post();
  test_srvrun_udp();
  test_rtcsdp();
  test_rtcdemux();
  test_dtlskdf();
  test_dtlsrec();
  test_dtlsmsg();
  test_dtlsfl();
  test_dtls_hello();
  test_dtls_capture();
  test_dtls_peer();
  test_sctp_bench();
  test_sctp_setup();
  test_sctp_cookie();
  test_sctp_rx();
  test_sctp_tx();
  test_sctp_pr();
  test_sctp_reset();
  test_sctp_down();
  test_sctp_pair();
  test_sctp_capture();
  test_rtcdc();
  test_chatrtc_ctl();
  test_chatrtc_up();
  test_chatrtc_dn();
  test_rtcpeer();
  test_rtcpeer_path();
  test_rtcpeer_media();
  test_rtcpeer_data();
  test_chatrtc_offer();
  test_chatsrv_rtc();
  test_pxyhdr();
  test_qxsrv_proxy();
  test_dtls_cookie();
  test_dtls_path();
  test_dtlspair();
  test_rcctl();
  test_rcsim();
  test_rtcsdp_limits();
  test_sctp_pmtu();
  test_sctp_idata();
  test_sctp_sched();
  test_sctp_part();
  test_sctp_ask();
  test_sctp_usr();
  test_rtcpeer_opt();
  test_rtcpeer_reoffer();
  test_rtcpeer_cc();
  test_rtcpeer_ccsim();
  return TEST_REPORT();
}
