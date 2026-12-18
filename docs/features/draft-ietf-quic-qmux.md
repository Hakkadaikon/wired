[ドキュメント](../README.md) › [機能](README.md) › draft-ietf-quic-qmux-02

# draft-ietf-quic-qmux-02: QMux

仕様の本文(`tasks/specs/draft-ietf-quic-qmux-02.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。

QMux は QUIC のフレームを TCP 上の TLS などの信頼性のあるバイトストリームで運ぶプロトコルです。この SDK では `wired_srvrun_opt.qmux_alpns` を設定したときに TCP 側(`src/app/http3/server/qxsrv/`)で動きます。ワイヤー形式に関わる項目は、RFC のベクターか第三者の実装の記録でテストを固定するまで `[x]` にしません。第三者の実装との実行の記録は [相互運用性の検証結果](../verification/interop.md) の 2.11 にあります。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 13/124、間接 71、未テスト 40。**

## §1, §3 プロトコルの形と下位のトランスポート

- [~] QMUX-001 (§1) サーバーは、RFC 9000 §2.4 のストリームの操作と §5.3 の接続の操作をアプリケーションに提供しなければならない。
  - evidence: `tests/app/qxsrv_moq_test.c` の `test_qxsrv_wt_routed_ops`、`test_qxsrv_wt_dispatch_owned`、`test_qxsrv_moq_close_maps_to_0x1d` で、QUIC と同じ wired_server_wt_* の呼び出し(ストリームを開く、送る、FIN、データグラム、接続を閉じる)が QMux のセッションに届くことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-002 (§3.1) サーバーは、順序が保たれ信頼性のある双方向のバイトストリーム(ここでは TCP 上の TLS 1.3)の上でだけ QMux を動かさなければならない。
- [x] QMUX-003 (§3) サーバーは、QMux レコードを個別に暗号化せず、TLS のレコード層に application_data として渡さなければならない。
  - test: `tests/app/qxsrv_conn_test.c` — `test_qxsrv_conn_echo_stream`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_stream_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)は TLS の application_data からサーバーのレコードを読み、ストリームと DATAGRAM のエコーを受け取りました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [ ] QMUX-004 (§3) サーバーは、QUIC のパケットヘッダー、パケット番号、ヘッダー保護、接続 ID を送っても解析してもならない。
- [x] QMUX-005 (§3.1) TLS の上で QMux を動かす構成では、サーバーはアプリケーションプロトコルを TLS の ALPN から得なければならない。
  - test: `tests/app/qxsrv_route_test.c` — `test_qxsrv_route_native_alpn`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_tls_handshake_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)は ALPN に moqt-22qx だけを提示し、サーバーはそれを選んで QMux を始めました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。この固定のクライアントは X25519 だけを提示します(go1.27.5 の既定の ClientHello は HelloRetryRequest を引き、その cookie が乱数なので再生できません)。

## §3.2 QMux レコード

- [ ] QMUX-006 (§3.2) 実装は、QMux レコードを可変長整数の Size と、それに続くちょうど Size バイトの Frames として符号化しなければならない。
- [ ] QMUX-007 (§3.2) Size の可変長整数を読み終えたとき、サーバーはちょうど Size バイトを読み、QUIC バージョン 1 のフレームの連なりとして解析しなければならない。
- [ ] QMUX-008 (§3.2) サーバーは、各フレームを 1 つの QMux レコードの中に収めなければならない。
- [ ] QMUX-009 (§3.2) LEN ビットのない STREAM フレームか型 0x30 の DATAGRAM フレームを解析するとき、サーバーはそのデータがレコードの終わりまで続くものとして扱わなければならない。
- [ ] QMUX-010 (§3.2) レコードの最後のフレームが途中で切れている(長さを含むどれかのフィールドがレコードの終わりを越える)場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない。
- [ ] QMUX-011 (§3.2) サーバーは、Frames に 1 つ以上の QUIC フレームを入れたレコードだけを送らなければならない。
  - note: §3.2 は Frames が 1 つ以上の QUIC フレームを含むと定めているので、Size が 0 のレコードは形式に合いません。受信したときのエラーコードは定められていません。
- [ ] QMUX-012 (§3.2) サーバーは、TLS レコードや TCP セグメントの境界にかかわらず QMux レコードを解析しなければならない(1 つの QMux レコードが複数の TLS レコードにまたがる場合も、1 つの TLS レコードに複数の QMux レコードが入る場合も含む)。

## §4 QUIC のフレーム

- [~] QMUX-013 (§4) サーバーは、PADDING、RESET_STREAM、STOP_SENDING、STREAM、MAX_DATA、MAX_STREAM_DATA、MAX_STREAMS、DATA_BLOCKED、STREAM_DATA_BLOCKED、STREAMS_BLOCKED、CONNECTION_CLOSE(0x1c と 0x1d)を 1-RTT のフレームとして受け入れなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stream_roundtrip_bidi_uni`、`test_qxconn_late_stream_after_reset_ignored`、`test_qxconn_stop_sending_answers_reset`、`test_qxconn_send_refused_then_blocked_once`(MAX_STREAM_DATA)、`test_qxconn_no_open_before_peer_tp`(MAX_STREAMS)、`test_qxconn_tiny_credit_monitor_pv`(MAX_DATA)、`test_qxconn_blocked_frames_accepted`(3 種の BLOCKED)で、各フレームを受け入れて処理することを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-014 (§4) サーバーは、§4.1 の順序の規則を除き、使ってよいフレームを RFC 9000 §19 の定めどおりに符号化、復号、処理しなければならない。
- [ ] QMUX-015 (§4) サーバーは、冗長なフィールド(STREAM の Offset など)を省かずに送り、受信したときは検証しなければならない。
- [~] QMUX-016 (§4) サーバーは、再送のために送信済みのフレームを記録してはならず、ACK フレームを送ってはならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_no_ack_frames_sent` で、送信、リセット、STOP_SENDING、クレジットの引き上げ、BLOCKED の出力に ACK フレームがないことを確かめています。送ったフレームは記録せず、再送もしません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-017 (§4) ストリームのデータ、FIN、RESET_STREAM を TLS の層に渡したとき、サーバーは RFC 9000 §3.1 の送信ストリームの状態を、確認応答を受けたものとして進めなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stop_sending_answers_reset` で、RESET_STREAM を書いたあとの送信が拒否されることを確かめています。FIN か RESET_STREAM を書いた時点で送信側を終わったものとして扱います。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-018 (§4) サーバーは、書き込んだデータをピアのアプリケーションが消費したものとして報告してはならない。
- [~] QMUX-019 (§4) サーバーは、型 0x01、0x02-0x03、0x06、0x07、0x18、0x19、0x1a、0x1b、0x1e のフレームを送ってはならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_no_ack_frames_sent` で、出力のどのフレームも型 0x01、0x02-0x03、0x06、0x07、0x18-0x1b、0x1e でないことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-020 (§4) 型 0x01、0x02-0x03、0x06、0x07、0x18、0x19、0x1a、0x1b、0x1e のフレームを受信した場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない。
- [ ] QMUX-021 (§9) フレーム型が QMUX-013 のどれでもなく、QX_TRANSPORT_PARAMETERS でも QX_PING でもなく、ネゴシエーション済みの拡張のフレームでもない場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない。
- [ ] QMUX-022 (§4) サーバーは、すべてのフレーム型を最短の可変長整数で符号化しなければならない(RFC 9000 §12.4)。
- [ ] QMUX-023 (§4) 受信したフレーム型が最短の符号化でない場合、サーバーは PROTOCOL_VIOLATION で接続を閉じてもよい(RFC 9000 §12.4)。

## §4.1 STREAM フレームの順序

- [~] QMUX-024 (§4.1) サーバーは、各ストリームのペイロードを隙間も重なりも再送もなく、オフセットの昇順に続けて送らなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stream_split_by_peer_record_max` で、65536 バイトの送信がオフセット順に届き、パターンのずれがないことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-025 (§4.1) STREAM フレームの Offset が、同じストリームの直前の STREAM フレームの終わりのオフセット(最初のフレームでは 0)と異なる場合、サーバーは PROTOCOL_VIOLATION で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_offset_gap_pv` で、オフセットが 1 バイト飛んだ STREAM フレームが PROTOCOL_VIOLATION になることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-026 (§4.1) サーバーは、順序どおりに届いた STREAM のペイロードを、並べ直し用のバッファーを使わずにアプリケーションに渡さなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stream_split_by_peer_record_max` と `test_qxconn_never_reading_app_no_growth` で、各 STREAM フレームがそのままコールバックに渡ることを確かめています。qxconn は並べ直し用のバッファーを持ちません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-027 (§4.1) サーバーは、異なるストリームの STREAM フレームがどの順序で入り混じって届いても受け入れなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_open_implicit_lower`(ストリーム 8、0、4 の順)と `test_qxconn_stream_roundtrip_bidi_uni` で、ストリームが入り混じって届いても受け入れることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。

## §4.2 QX_TRANSPORT_PARAMETERS フレーム

- [x] QMUX-028 (§4.2) 実装は、QX_TRANSPORT_PARAMETERS を 8 バイトの可変長整数の型 0x3f5153300d0a0d0a、可変長整数の Length、Length バイトの RFC 9000 §18 のトランスポートパラメーターとして符号化しなければならない。
  - test: `tests/transport/qxtp_test.c` — `test_qxtp_frame_prefix`, `test_qxtp_roundtrip`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_tp_parsed`, `test_qmuxgo_tls_handshake_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)はサーバーの QX_TRANSPORT_PARAMETERS を受け入れ、サーバーは qmux-go のものを解析しました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [x] QMUX-029 (§4.2) TLS 接続で application_data を送れるようになった最初のとき(サーバーは自分の Finished の直後)、サーバーは最初のフレームとして QX_TRANSPORT_PARAMETERS を送らなければならない。
  - test: `tests/app/qxsrv_conn_test.c` — `test_qxsrv_tp_before_client_finished`
  - test: `tests/tls/tlss_test.c` — `test_tlss_server_appdata_before_client_fin`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_tls_handshake_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)は、サーバーの Finished の直後に届いた QX_TRANSPORT_PARAMETERS を最初のフレームとして受け入れました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-030 (§4.2) サーバーは、ピアの QX_TRANSPORT_PARAMETERS を待たずに、自分の QX_TRANSPORT_PARAMETERS を送らなければならない。
  - evidence: `tests/app/qxsrv_conn_test.c` の `test_qxsrv_tp_before_client_finished` で、クライアントが Finished も QX_TRANSPORT_PARAMETERS も送る前に、サーバーの QX_TRANSPORT_PARAMETERS が届くことを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-031 (§4.2) ピアの QX_TRANSPORT_PARAMETERS を処理し終えるまでの間、サーバーはストリームを開いてはならず、STREAM のデータ、DATAGRAM、RESET_STREAM_AT を送ってはならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_no_open_before_peer_tp` で、ピアの QX_TRANSPORT_PARAMETERS の前に qxconn_open が -1 を返すことを確かめています。開いていないストリームには STREAM を送れません。DATAGRAM は `tests/transport/qxconn_ext_test.c` の `test_qxconn_dgram_refused_when_peer_zero` で、ピアの QX_TRANSPORT_PARAMETERS の前に qxconn_send_dgram が 0 を返すことを確かめています。RESET_STREAM_AT は開いたストリームにしか送れません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-032 (§4.2) サーバーは、QX_TRANSPORT_PARAMETERS フレームを、最初のレコードの最初のフレームとしてちょうど 1 つ送らなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_start_emits_tp_first` で、最初のレコードが QX_TRANSPORT_PARAMETERS だけを運び、2 回目の qxconn_start が何も書かないことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-033 (§4.2) 最初に受信したフレーム(PADDING を含む)が QX_TRANSPORT_PARAMETERS でない場合か、QX_TRANSPORT_PARAMETERS が 2 つ目以降のフレームとして届いた場合、サーバーは PROTOCOL_VIOLATION で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_first_frame_not_tp_closes`(先頭が PADDING)と `test_qxconn_second_tp_closes_pv` で PROTOCOL_VIOLATION を確かめています。WebSocket 上では PADDING を先に受け入れる意図的な逸脱があり、`test_qxconn_ws_padding_before_tp_ok` で固定しています。TCP 側の WebSocket の経路では `tests/app/qxsrv_ws_test.c` の `test_qxsrv_ws_padding_before_tp_ok` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-034 (§4.2) QX_TRANSPORT_PARAMETERS の Length がレコードの終わりを越える場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない(§3.2)。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_tp_len_past_record_fee` で FRAME_ENCODING_ERROR を確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-035 (§4.2) トランスポートパラメーターの並びが壊れている(ID、長さ、値がはみ出す、値の可変長整数の長さが合わない)場合、サーバーは TRANSPORT_PARAMETER_ERROR で接続を閉じなければならない(RFC 9000 §7.4)。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_bad_varint_len` で、値の可変長整数の長さの不一致、空の値、はみ出し、途中で切れた ID を確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。

## §4.3 QX_PING フレーム

- [x] QMUX-036 (§4.3) 実装は、QX_PING を型 0x348c67529ef8c7bd(要求)か 0x348c67529ef8c7be(応答)と、それに続く可変長整数の Sequence Number として符号化しなければならない。
  - test: `tests/transport/qxtp_test.c` — `test_qxping_roundtrip`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_ping_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)のキープアライブの QX_PING 要求 3 つ(番号 0〜2)に、サーバーは同じ番号の応答を返しました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [x] QMUX-037 (§4.3) QX_PING の要求を受信したとき、サーバーは QX_PING の応答を送らなければならない。
  - test: `tests/transport/qxconn_test.c` — `test_qxconn_ping_echo`
  - test: `tests/transport/qxconn_test.c` — `test_qxconn_ping_answer_retried_on_tick`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_ping_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)のキープアライブの QX_PING 要求 3 つ(番号 0〜2)に、サーバーは同じ番号の応答を返しました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-038 (§4.3) サーバーは、QX_PING の要求の Sequence Number を、送るたびに必ず大きくしなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_ping_seq_increasing` で、要求の番号が 0、1 と増えることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [x] QMUX-039 (§4.3) 応答するとき、サーバーは受信した要求の Sequence Number を応答に入れなければならない。
  - test: `tests/transport/qxconn_test.c` — `test_qxconn_ping_echo`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_ping_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)のキープアライブの QX_PING 要求 3 つ(番号 0〜2)に、サーバーは同じ番号の応答を返しました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-040 (§4.3) 応答を送る前に複数の要求が届いた場合、サーバーは受信した最大の Sequence Number を入れた応答を 1 つだけ送ってもよい。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_ping_coalesce` で、1、2、3 の要求に番号 3 の応答を 1 つだけ返すことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-041 (§4.3) QX_PING の応答の Sequence Number が、送った要求の最大の番号より大きい場合か、要求を送る前に応答が届いた場合、サーバーは PROTOCOL_VIOLATION で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_ping_resp_unsolicited_pv` と `test_qxconn_ping_resp_above_sent_pv` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-042 (§4.3) QX_PING の応答の Sequence Number が送っていない番号の場合、サーバーは PROTOCOL_VIOLATION で接続を閉じてもよい。
- [~] QMUX-043 (§4.3) QX_PING の要求の Sequence Number が直前の要求の番号以下の場合、サーバーは PROTOCOL_VIOLATION で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_ping_req_nonincreasing_pv` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。

## §5, §5.1 トランスポートパラメーター

- [ ] QMUX-044 (§5) サーバーは、QMux の TLS ハンドシェイクで quic_transport_parameters 拡張(0x39)を送っても求めてもならず、クライアントが送ってきたときは無視しなければならない。
- [ ] QMUX-045 (§5.1) サーバーは、max_idle_timeout(0x01)、initial_max_data(0x04)、initial_max_stream_data_bidi_local(0x05)、initial_max_stream_data_bidi_remote(0x06)、initial_max_stream_data_uni(0x07)、initial_max_streams_bidi(0x08)、initial_max_streams_uni(0x09)を、RFC 9000 §18.2 の定めどおりに受け入れて適用しなければならない。
- [ ] QMUX-046 (§5.1) ストリームを開いたとき、サーバーは開いた時期にかかわらず、そのストリームのフロー制御の上限を対応する initial_max_stream_data_* の値で初期化しなければならない。
- [ ] QMUX-047 (§5.1) サーバーは、トランスポートパラメーター 0x00、0x02、0x03、0x0a、0x0b、0x0c、0x0d、0x0e、0x0f、0x10 を送ってはならない。
- [~] QMUX-048 (§5.1) 受信したトランスポートパラメーターに 0x00、0x02、0x03、0x0a、0x0b、0x0c、0x0d、0x0e、0x0f、0x10 が含まれる場合、サーバーは TRANSPORT_PARAMETER_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_forbidden_params` で、10 個の ID すべてが 0x08 になることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-049 (§5.1) サーバーは、予約済みのトランスポートパラメーター(31 * N + 27)を送ってもよく、受信したときは無視しなければならない。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_reserved_and_unknown_ignored` で、予約済みの ID 27 を無視することを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-050 (§5.1) サーバーは、RFC 9000 の外で定義されたトランスポートパラメーターのうち、max_record_size、max_datagram_frame_size(0x20)、reset_stream_at 以外を送ってはならない。
- [~] QMUX-051 (§5.1) RFC 9000 の外で定義され、QMux に対応付けられていないトランスポートパラメーターを受信したとき、サーバーはエラーにせずに無視しなければならない。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_reserved_and_unknown_ignored` で ID 0x11 と 0x2ab2 を、`test_qxtp_many_unknown_ignored` で 40 個の未知の ID を無視することを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-052 (§5.1) 使ってよいトランスポートパラメーターの値が不正な(initial_max_streams_* が 2^60 を超える、値のバイト列が長さちょうどの 1 つの可変長整数でない)場合、サーバーは TRANSPORT_PARAMETER_ERROR で接続を閉じなければならない(RFC 9000 §7.4、§4.6)。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_streams_over_2p60` と `test_qxtp_bad_varint_len` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-053 (§5) サーバーは、各トランスポートパラメーターを 1 回までしか送ってはならない(RFC 9000 §7.4)。
- [~] QMUX-054 (§5) 受信したトランスポートパラメーターの ID が重複する場合、サーバーは TRANSPORT_PARAMETER_ERROR で接続を閉じるべきである(RFC 9000 §7.4)。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_duplicate_param` と `test_qxtp_duplicate_known_ext` で、QMux が扱う ID の重複を確かめています。扱わない未知の ID の重複は無視します(RFC 9000 §7.4.2)。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-055 (§5.1) 使ってよいトランスポートパラメーターが送られてこなかったとき、サーバーは RFC 9000 §18.2 の既定値(0。フロー制御の上限なし、ストリームなし、アイドルタイムアウトなし)を使わなければならない。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_absent_defaults` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。

## §5.2 max_record_size トランスポートパラメーター

- [x] QMUX-056 (§5.2) サーバーは、受信できるレコードの大きさの上限を max_record_size(ID 0x0571c59429cd0845、値はバイト数を表す可変長整数)で通知しなければならない。
  - test: `tests/transport/qxtp_test.c` — `test_qxtp_max_record_id_on_wire`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_tls_handshake_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)は、max_record_size 16382 を含むサーバーの QX_TRANSPORT_PARAMETERS を受け入れました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [x] QMUX-057 (§5.2) ピアが max_record_size を送ってこなかったとき、サーバーは 16382 を使わなければならない。
  - test: `tests/transport/qxtp_test.c` — `test_qxtp_record_size_below_min`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_tp_parsed`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)は max_record_size を送らず、サーバーは 16382 を使いました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-058 (§5.2) サーバーは、16382 以上の max_record_size を通知するか、通知を省かなければならない。
  - evidence: `tests/app/qxsrv_route_test.c` の `test_qxsrv_server_tp_values` で、クライアントが受け取ったサーバーの max_record_size が 16382 であることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-059 (§5.2) ピアの max_record_size が 16382 未満の場合、サーバーは TRANSPORT_PARAMETER_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_record_size_below_min` で、16381 が 0x08、16382 が受け入れられることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-060 (§5.2) サーバーは、各レコードの Size をピアの max_record_size(ピアのトランスポートパラメーターを処理するまでは 16382)以下にしなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stream_split_by_peer_record_max` で、65536 バイトの送信のどのレコードも Size が 16382 以下であることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-061 (§5.2) 復号した Size が自分の通知した max_record_size を超える場合、サーバーは Frames をバッファーに入れる前に FRAME_ENCODING_ERROR で接続を閉じなければならない。
- [ ] QMUX-062 (§5.2) サーバーは、QUIC バージョン 1 の接続では max_record_size を送ってはならず、受信したときは無視しなければならない。
- [ ] QMUX-063 (§5.2) 送るレコードの大きさを決めるとき、サーバーは 1 つのレコード(Size フィールドと Frames)を 2^14 バイトの TLS の平文レコード 1 つに収めるべきである。

## §6 前進の保証とフロー制御

- [~] QMUX-064 (§6) アプリケーションがストリームを読んでいない間も、サーバーは TLS からレコードを読んで処理し続けなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_never_reading_app_no_growth` で、アプリケーションがストリームを保留している間もレコードを処理し続けることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-065 (§6) サーバーは、トランスポートからの読み込みを、どれか 1 つのストリームについてのアプリケーションの読み込みに待たせてはならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_never_reading_app_no_growth` で、保留中のストリームがあってもレコードの処理が止まらないことを確かめています。qxconn はデータをコールバックに渡すだけで、読み込みをアプリケーションの読み込みに結び付けません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-066 (§6) ピアがサーバーの通知したストリームか接続の上限を超えてデータを送った場合、サーバーは FLOW_CONTROL_ERROR で接続を閉じなければならない(RFC 9000 §4.1)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_flow_control_error` で、ストリームの上限と接続の上限を超えたデータが FLOW_CONTROL_ERROR になることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-067 (§6) ピアが通知したストリーム数を超えてストリームを開いた場合、サーバーは STREAM_LIMIT_ERROR で接続を閉じなければならない(RFC 9000 §4.6)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stream_limit_error` と `test_qxconn_max_streams_after_close` で、上限を超えたストリームが STREAM_LIMIT_ERROR になることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-068 (§6) ストリームの最終サイズが変わった場合か、最終サイズを越えてデータが届いた場合、サーバーは FINAL_SIZE_ERROR で接続を閉じるべきである(RFC 9000 §4.5)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_final_size_error` で FIN のあとのデータと受信済みより小さい RESET_STREAM の最終サイズを、`test_qxconn_data_past_reset_final_fse` で RESET_STREAM の最終サイズを越えるデータを確かめ、どれも FINAL_SIZE_ERROR になります。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-069 (§6) サーバーは、ピアの接続、ストリーム、ストリーム数の上限を超えて送ってはならず、アプリケーションがデータを消費するにつれて MAX_DATA、MAX_STREAM_DATA、MAX_STREAMS を送らなければならない(RFC 9000 §4)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_send_refused_then_blocked_once`(上限を超える送信の拒否)、`test_qxconn_max_stream_data_after_delivery`(MAX_STREAM_DATA)、`test_qxconn_max_streams_after_close`(MAX_STREAMS)で確かめています。MAX_DATA は同じ半分の窓の規則で送りますが、専用のテストはありません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-070 (§6) ピアの上限で送信が止まったとき、サーバーは DATA_BLOCKED、STREAM_DATA_BLOCKED、STREAMS_BLOCKED を送るべきである(RFC 9000 §4)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_send_refused_then_blocked_once` で、STREAM_DATA_BLOCKED を上限の値ごとに 1 回だけ送ることを確かめています。`tests/app/h3qx_test.c` の `test_h3qx_zero_window_sends_blocked` で、クレジットが 0 のときの HTTP/3 の応答も STREAM_DATA_BLOCKED を 1 回だけ送り、クレジットが来てから応答を送り切ることを確かめています。DATA_BLOCKED は同じ規則で送ります。STREAMS_BLOCKED は送りません(qxconn_open は出力先を受け取りません)。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-071 (§6) アプリケーションが受信した DATAGRAM をすぐに受け取れない場合、サーバーはそれを捨ててもよい。

## §7 接続の終了

- [~] QMUX-072 (§7) サーバーは、アイドルタイムアウト、CONNECTION_CLOSE、下位のトランスポートの終了、ローカルからの終了のときだけ接続を終え、その原因をアプリケーションに知らせなければならない。
  - evidence: `tests/transport/qxconn_test.c` の各テストで、on_close に原因(IDLE、PEER_CLOSE、ERROR、LOCAL、ABRUPT)が渡ることを確かめています。TRANSPORT_CLOSE は `tests/app/qxsrv_conn_test.c` の `test_qxsrv_peer_close_notify_cause` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-073 (§7.1) サーバーは、両側の 0 でない max_idle_timeout のうち小さいほうをアイドルタイムアウトとし、両方とも 0 か送られていないときはアイドルタイムアウトなしとしなければならない(RFC 9000 §10.1)。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_idle_min_of_both` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-074 (§7.1) レコードを最後まで受信したとき、サーバーはアイドルタイマーをやり直さなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_idle_restart_on_record_and_write` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-075 (§7.1) レコードの最後のバイトをカーネルのソケットが受け取ったとき(書き込みがそのバイトまで書けたと返したとき)、サーバーはアイドルタイマーをやり直さなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_idle_restart_on_record_and_write` で、qxconn_on_written がタイマーをやり直すことを確かめています。`tests/app/qxsrv_conn_test.c` の `test_qxsrv_idle_restart_on_write` で、6 秒と 12 秒に書いたレコードをソケットが受け取るたびにタイマーがやり直され、10 秒のアイドルタイムアウトでも 15 秒の時点で接続が開いたままであることを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-076 (§7.1) サーバーは、TCP の ACK、キープアライブ、TLS の KeyUpdate など、レコードを運ばない通信でアイドルタイマーをやり直してはならない。
- [ ] QMUX-077 (§7.1) サーバーは、アイドルタイムアウトを PTO の倍数に合わせて引き上げてはならない。
- [~] QMUX-078 (§7.2) アイドルタイマーが切れたとき、サーバーはフレームを送らずに、TLS の close_notify を送って TCP の送信側を閉じなければならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_idle_restart_on_record_and_write` で、アイドルタイムアウトがフレームを書かずに接続を閉じることを確かめています。`tests/app/qxsrv_conn_test.c` の `test_qxsrv_idle_expiry_close_notify` で、クライアントが CONNECTION_CLOSE を受けずに close_notify を受け、そのあと FIN を受けることを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。
- [x] QMUX-079 (§7.2) アプリケーションかプロトコルのエラーで接続を閉じるとき、サーバーは CONNECTION_CLOSE を 1 つ送り、次に close_notify を送り、それから TCP の送信側を閉じなければならない。
  - test: `tests/transport/qxconn_test.c` — `test_qxconn_close_app_code`
  - test: `tests/app/qxsrv_conn_test.c` — `test_qxsrv_close_sequence`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_close_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)との接続 B で、サーバーは CONNECTION_CLOSE(0x1d、コード 0x15)、close_notify、FIN の順に送り、qmux-go はそれをリモートのアプリケーションエラー 0x15 として受け取りました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-080 (§7.2) 送信側を閉じたあとの間、サーバーはピアの close_notify か FIN を、アイドルタイムアウトを超えない固定の時間まで待ってから TCP 接続を閉じるべきである。
  - evidence: `tests/app/qxsrv_conn_test.c` の `test_qxsrv_close_sequence` で、クライアントの close_notify を受けて接続を閉じることを、`test_qxsrv_drain_bounded` で、閉じないクライアントでも QXSRV_DRAIN_MS(アイドルタイムアウトとの小さいほう)で閉じることを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-081 (§7.2) ピアの終了を待つ間、サーバーは受信したバイトを処理せずに捨てるべきである。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_close_app_code` と `test_qxconn_peer_close_answered_once` で、閉じたあとのレコードを処理しないことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-082 (§7.3) CONNECTION_CLOSE か、ピアの close_notify か FIN を受信したとき、サーバーは CONNECTION_CLOSE を多くても 1 つ送って、送信側を閉じるべきである。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_peer_close_answered_once` で、CONNECTION_CLOSE への返答が 1 つだけであることを確かめています。close_notify と FIN を受けたときの扱いはまだありません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-083 (§7) トランスポートのエラーで閉じるとき、サーバーは型 0x1c のフレームに RFC 9000 §20.1 のエラーコードと原因のフレーム型を入れて送り、アプリケーションが閉じるときは型 0x1d を使わなければならない(RFC 9000 §19.19)。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_first_frame_not_tp_closes` などで 0x1c のエラーコードと原因のフレーム型を、`test_qxconn_close_app_code` で 0x1d を確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-084 (§7.4) TCP のリセット、TLS の致命的なアラート、TLS のレコードの処理の失敗が起きたとき、サーバーはすぐに接続を終えてすべてのストリームを中断しなければならず、それ以上何も送ってはならない。
  - evidence: `tests/transport/qxconn_test.c` の `test_qxconn_abort_no_output` で、qxconn_abort が何も書かずに接続を終えることを確かめています。`tests/app/qxsrv_conn_test.c` の `test_qxsrv_peer_reset_mid_handshake_frees_slot` で、ハンドシェイク中の TCP のリセットのあと次のステップでスロットが空くことを、`test_qxsrv_eof_without_close_notify_abrupt` で、close_notify のない EOF が ABRUPT として知らされることを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-085 (§7.4) レコードの途中で下位のトランスポートが終わった(FIN か close_notify が来た)場合、サーバーはそれを突然の終了として扱い、すべてのストリームを中断しなければならず、何も送ってはならない。
  - note: 仕様はレコードの途中での終了を定めていません。この SDK は §7.4 の突然の終了と同じに扱うと決めています。

## §8 TLS の使用

- [x] QMUX-086 (§8.1) QMux の TLS クライアントは ALPN の識別子を提示しなければならず、サーバーはその中から 1 つを選ばなければならない。
  - test: `tests/app/qxsrv_route_test.c` — `test_qxsrv_route_native_alpn`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_tls_handshake_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)は moqt-22qx を提示し、サーバーはそれを選びました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。この固定のクライアントは X25519 だけを提示します(go1.27.5 の既定の ClientHello は HelloRetryRequest を引き、その cookie が乱数なので再生できません)。
- [~] QMUX-087 (§8.1) サーバーは、アプリケーションが TLS 上の QMux 用に登録した ALPN の識別子(moqt-NNqx、h3qx-02)だけを選ばなければならない。
  - evidence: tlss が選ぶのは wired_srvrun_opt.qmux_alpns の識別子だけで、MoQT 用の一覧は wired_moqt_qx_alpns が作ります。`tests/app/qxsrv_route_test.c` の `test_qxsrv_qx_alpns_list` で一覧が moqt-23qx moqt-22qx moqt-19qx moqt-18qx であることを確かめています。`tests/app/qxsrv_moq_test.c` の `test_qxsrv_start_rejects_non_qmux_alpn` で、moqt-NNqx 以外の識別子を含む qmux_alpns では TCP の側が起動しないことを確かめています。h3qx-02 は `wired_srvrun_opt.qmux_h3` を設定したときに加わり、`tests/app/h3qx_test.c` の `test_qxsrv_h3qx_alpn_selected` で選ばれることを確かめています。
- [~] QMUX-088 (§8.1) サーバーは、アプリケーションごとに、TLS 上の QMux の ALPN 識別子の集合と QUIC の ALPN 識別子の集合が重ならないようにしなければならない(MoQT は QUIC で moqt-22、TLS 上の QMux で moqt-22qx。HTTP/3 は h3 と h3qx-02)。
  - evidence: MoQT の QUIC 用の一覧(wired_moqt_wt_protocols、moqt-NN)と TLS 上の QMux 用の一覧(wired_moqt_qx_alpns、moqt-NNqx)を同じ表から作るため、重なりません。`tests/app/qxsrv_route_test.c` の `test_qxsrv_qx_alpns_list` で後者の全体を確かめています。
- [~] QMUX-089 (§8.1) クライアントがサーバーの対応する ALPN を 1 つも提示しない場合、サーバーは致命的なアラート no_application_protocol(120)でハンドシェイクを中断しなければならない(RFC 7301 §3.2)。
  - evidence: `tests/app/qxsrv_route_test.c` の `test_qxsrv_alpn_h3_only_alert120` で、h3 だけを提示したクライアントが平文のアラートのレコード(level 2、description 120)を受け取ることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-090 (§8.1) サーバーの EncryptedExtensions に ALPN がない場合か、提示していない ALPN が入っている場合、QMux の TLS クライアントは no_application_protocol(120)でハンドシェイクを中断しなければならない。
- [~] QMUX-091 (§8.1) サーバーは、QMux だけを表す ALPN の識別子を選んでも提示してもならない。
  - evidence: `tests/app/qxsrv_route_test.c` の `test_qxsrv_qx_alpns_list` で、MoQT 用の一覧に qmux だけの識別子がないことを確かめています。選ぶ一覧は wired_srvrun_opt.qmux_alpns を設定するアプリケーションが決めます。
- [~] QMUX-092 (§8.1) QMux がドラフトである間、サーバーが登録する QMux の各 ALPN 識別子は、その定義の中で draft-ietf-quic-qmux-02 に結び付けられていなければならない。
  - evidence: wired_moqt_qx_alpns の説明(moqver.h)で、qx の接尾辞を draft-ietf-quic-qmux-02 8.1 に結び付けています。

## §9 拡張

- [ ] QMUX-093 (§9) サーバーは、QMux に対応付けられた QUIC の拡張(DATAGRAM、RESET_STREAM_AT)だけを有効にしなければならない。
- [x] QMUX-094 (§9.1) データグラムを有効にした構成では、サーバーは max_datagram_frame_size(0x20)を通知し、DATAGRAM フレーム 0x30 と 0x31 を RFC 9221 §4 の定めどおりに符号化しなければならない。
  - test: `tests/transport/qxconn_ext_test.c` — `test_qxconn_dgram_roundtrip`
  - test: `tests/app/qxsrv_route_test.c` — `test_qxsrv_server_tp_values`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_datagram_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)が送った 0x31 の DATAGRAM をサーバーは受け取り、サーバーの 0x30 のエコーを qmux-go は受け取りました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-095 (§9.1) サーバーは、ピアが 0 でない max_datagram_frame_size を通知する前に DATAGRAM を送ってはならず、フレーム全体がその値を超える DATAGRAM も送ってはならない(RFC 9221 §3)。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_dgram_refused_when_peer_zero`(ピアの QX_TRANSPORT_PARAMETERS の前と、ピアが 0 を通知したとき)と `test_qxconn_dgram_max_16381`(ピアの値が 100 のときペイロードは 99 バイトまで)で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-096 (§9.1) サーバーがサポートを通知していないのに DATAGRAM が届いた場合か、通知した大きさを超える DATAGRAM が届いた場合、サーバーは PROTOCOL_VIOLATION で接続を閉じなければならない(RFC 9221 §3)。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_dgram_unadvertised_pv` と `test_qxconn_dgram_oversize_pv`(通知した 10 バイトちょうどのフレームは受け入れ、11 バイトで PROTOCOL_VIOLATION)で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-097 (§9.1) サーバーは、各 DATAGRAM フレームをピアの max_record_size から同じレコードのほかのフレームの分を引いた大きさ以下にもしなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_dgram_max_16381` で、ピアの max_datagram_frame_size が 65535 でも、レコードが 16382 バイトを超えないことを確かめています。DATAGRAM はいつも自分だけのレコードで送ります。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-098 (§9.1) レコードに収まる DATAGRAM をすべて受け入れる構成では、サーバーは自分の max_record_size と同じ値の max_datagram_frame_size を通知するべきである。
- [~] QMUX-099 (§9.1) サーバーは、使えるデータグラムのペイロードの大きさを上限からフレーム型と Length フィールドの分を引いた値(既定の大きさのレコードに 0x30 のフレームが 1 つだけのときは 16381)として報告しなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_dgram_max_16381` で、qxconn_dgram_max が 16381 を返し、16381 バイトは送れて 16382 バイトは断ることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-100 (§9.1) トランスポートかフロー制御で送信が止まっている間、サーバーはまだ書き込んでいない DATAGRAM を捨ててもよいが、書き込んだ DATAGRAM を捨ててはならない。
- [~] QMUX-101 (§9.2) RESET_STREAM_AT を有効にした構成では、サーバーは reset_stream_at トランスポートパラメーター(値は空)を通知し、RESET_STREAM_AT を draft-ietf-quic-reliable-stream-reset-11 の定めどおりに符号化しなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_sender_never_increases` で、送った RESET_STREAM_AT を既存のデコーダーで読み戻しています。トランスポートパラメーターの通知は qxtp が行います。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-102 (§9.2) reset_stream_at トランスポートパラメーターの値が空でない場合、サーバーは TRANSPORT_PARAMETER_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxtp_test.c` の `test_qxtp_reset_stream_at_nonempty` で、値が 1 バイトの reset_stream_at を TRANSPORT_PARAMETER_ERROR(0x08)として断り、空の値は受け入れることを確かめています。デコードのエラーで接続を閉じることは `tests/transport/qxconn_test.c` の `test_qxconn_tp_bad_params_tpe` が固定しています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-103 (§9.2) RESET_STREAM_AT の Reliable Size が Final Size より大きい場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_reliable_gt_final_fee` で、手で組んだフレームに FRAME_ENCODING_ERROR で閉じることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-104 (§9.2) RESET_STREAM_AT がストリームのフロー制御の上限を超える場合、サーバーは FLOW_CONTROL_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_over_credit_fce` で、Final Size がストリームの上限ちょうどなら受け入れ、1 バイト超えると FLOW_CONTROL_ERROR で閉じることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-105 (§9.2) あとから届いた RESET_STREAM_AT、RESET_STREAM、FIN が Application Error Code を変える場合、サーバーは STREAM_STATE_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_code_change_sse` で、2 つ目の RESET_STREAM_AT と RESET_STREAM のどちらでも STREAM_STATE_ERROR になることを確かめています。reset_stream_at を通知していない接続では RFC 9000 にこの規則がないため、コードの違う RESET_STREAM を受け入れます(`test_qxconn_rst_code_change_unnegotiated_ok`)。FIN にはエラーコードがありません。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-106 (§9.2) あとから届いた RESET_STREAM_AT、RESET_STREAM、FIN が Final Size を変える場合、サーバーは FINAL_SIZE_ERROR で接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_final_change_fse` で確かめています。FIN と RESET_STREAM の組み合わせは `tests/transport/qxconn_stream_test.c` の既存のテストが固定しています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-107 (§9.2) RESET_STREAM_AT が前に受信したものより Reliable Size を大きくする場合、サーバーはその RESET_STREAM_AT を無視しなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_increase_ignored` で、大きくした Reliable Size を無視し、小さくした値はすぐに使うことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-108 (§9.2) サーバーは、同じストリームをあとからリセットするときに Reliable Size を大きくしてはならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_rsa_sender_never_increases` で、2 回目の qxconn_reset が何も書かずに 0 を返すことと、Reliable Size が書いたバイト数を超えないことを確かめています。ピアが reset_stream_at を通知していないときは RESET_STREAM を送ります(`test_qxconn_rsa_unadvertised_sends_reset_stream`)。第三者の実装の記録でこの行を固定したテストはまだありません。
- [x] QMUX-109 (§9.2) RESET_STREAM_AT を受信したとき、サーバーは Reliable Size までのストリームのデータをアプリケーションに渡してから、リセットを知らせなければならない。
  - test: `tests/transport/qxconn_ext_test.c` — `test_qxconn_rsa_delivers_up_to_reliable`
  - test: `tests/transport/qxconn_ext_test.c` — `test_qxconn_rsa_fin_reports_reset_only`
  - test: `tests/app/qxsrv_qmuxgo_test.c` — `test_qmuxgo_reset_stream_at_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)はストリーム 4 に 13 バイトを書いてから RESET_STREAM_AT(コード 7、Reliable Size 13)を送り、サーバーは 13 バイトを渡してからリセットを知らせました(`tasks/qmux-peer/logs_2026-12-14/`、2026-12-14)。
- [~] QMUX-110 (§9) ネゴシエーションしていない DATAGRAM(0x30、0x31)が届いた場合は PROTOCOL_VIOLATION で、ネゴシエーションしていない RESET_STREAM_AT(0x24)が届いた場合は FRAME_ENCODING_ERROR で、サーバーは接続を閉じなければならない。
  - evidence: `tests/transport/qxconn_ext_test.c` の `test_qxconn_dgram_unadvertised_pv`(PROTOCOL_VIOLATION)と `test_qxconn_rsa_unnegotiated_fee`(FRAME_ENCODING_ERROR)で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。

## §10 バージョンの切り替え

- [ ] QMUX-111 (§10.1) サーバーは、平文(TLS なし)の QMux を提供してはならない。
- [ ] QMUX-112 (§10.2) サーバーは、QMux バージョン 1 の接続で帯域内のバージョンアップグレードを試みてはならず、version_information を送ってはならない。

## §11, §12 実装とセキュリティの考慮事項

- [ ] QMUX-113 (§11) トランスポートに書き込めるようになったとき、サーバーは前もって積んだ深いフレームのキューからではなく、その時点のストリームの優先度からフレームを組み立てなければならない。
- [ ] QMUX-114 (§12) サーバーは、RFC 9000 §21 の資源の制限のうち QMux にも当てはまるもの(ストリーム数、フロー制御、CONNECTION_CLOSE の理由の長さ、フレームの処理のコスト)を適用しなければならない。
- [~] QMUX-115 (§12.1) サーバーは、アプリケーションがまったく読まない場合を含むどの読み方でも、QMUX-064 と QMUX-065 を満たさなければならない。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_never_reading_app_no_growth` で、まったく読まないアプリケーションに対して、届くバイトが最初のクレジットで止まり、MAX_STREAM_DATA も接続のエラーも出ないことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-116 (§12.2) サーバーは、小さなレコードの大量の送信、PADDING フレーム、小さなフロー制御の引き上げ、QX_PING フレームのような通信のパターンを監視するべきであり、疑わしい動きを接続エラーとして扱ってもよい。
  - evidence: `tests/transport/qxmon_test.c` の `test_qxmon_small_records`、`test_qxmon_padding`、`test_qxmon_ping`、`test_qxmon_credit` でしきい値を、`tests/transport/qxconn_test.c` の `test_qxconn_monitor_small_records_closes` で PROTOCOL_VIOLATION で閉じることを確かめています。小さなフロー制御の引き上げは、`tests/transport/qxconn_stream_test.c` の `test_qxconn_tiny_credit_monitor_pv` で 1001 回目に PROTOCOL_VIOLATION で閉じることを確かめています。qxconn に届かない Size 0 のレコードは、`tests/app/qxsrv_conn_test.c` の `test_qxsrv_empty_records_trip_monitor` で、1000 個までは開いたまま、1001 個目で PROTOCOL_VIOLATION で閉じることを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。
- [ ] QMUX-117 (§12.2) サーバーは、下位のバイトストリームで少しずつ届く受信途中のレコードを保持するために使う資源を考慮しなければならない。
- [~] QMUX-118 (§12.2) TCP 接続がリセットされたとき、または close_notify なしで終わったとき、サーバーはピアの CONNECTION_CLOSE と区別できるトランスポートの終了としてアプリケーションに知らせなければならない。
  - evidence: `tests/app/qxsrv_conn_test.c` の `test_qxsrv_eof_without_close_notify_abrupt` で、close_notify のない EOF が PEER_CLOSE ではなく ABRUPT として on_close に渡ることを確かめています。確立後の TCP のリセットは同じ経路(gone から qxconn_abort)を通りますが、専用のテストはありません。CONNECTION_CLOSE のない close_notify は、`test_qxsrv_peer_close_notify_cause` で TRANSPORT_CLOSE として渡ることを確かめています。wired_srvrun_opt.qmux_alpns を設定した srvrun からこの経路に届きますが、第三者の実装の記録でこの行を固定したテストはまだありません。

## §13 IANA のコードポイント

- [ ] QMUX-119 (§13) 実装は QX_TRANSPORT_PARAMETERS のフレーム型に 0x3f5153300d0a0d0a、QX_PING のフレーム型に 0x348c67529ef8c7bd と 0x348c67529ef8c7be、max_record_size のトランスポートパラメーターに 0x0571c59429cd0845 を使わなければならない。
  - note: §4.2 の本文は QX_TRANSPORT_PARAMETERS の型をワイヤー上で "\xffQMX\r\n\r\n" と書いていますが、0x3f5153300d0a0d0a を符号化すると ff 51 53 30 0d 0a 0d 0a になります。この SDK は数値(図 2 と §13.1 の表)に従います。

## §4 が引き継ぐ RFC 9000 のストリームの規則

- [~] QMUX-120 (§4) サーバーは、ストリーム ID の種類(bit 0 が開始した側、bit 1 が方向)を使い、ストリーム N を開くことを、同じ種類で番号の小さいストリームをすべて開くこととして扱わなければならない(RFC 9000 §2.1、§3.2)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_open_implicit_lower` で、ストリーム 8 を開くとストリーム 0 と 4 も開いたものとして扱うことを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-121 (§4) フレームが向きの合わないストリームか、自分が開始するはずでまだ開いていないストリームを対象にする場合、サーバーは STREAM_STATE_ERROR で接続を閉じなければならない(RFC 9000 §19.4、§19.5、§19.8、§19.10)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_wrong_direction_stream_state` で、自分の単方向ストリーム 3 と、まだ開いていない自分のストリーム 1 への STREAM が STREAM_STATE_ERROR になることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-122 (§4) STREAM フレームのオフセットと長さの和が 2^62-1 を超える場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない(RFC 9000 §19.8)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_offset_overflow_fee` で、オフセット 2^62-2 と長さ 2 の STREAM が FRAME_ENCODING_ERROR になることを確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-123 (§4) MAX_STREAMS か STREAMS_BLOCKED の値が 2^60 を超える場合、サーバーは FRAME_ENCODING_ERROR で接続を閉じなければならない(RFC 9000 §19.11、§19.14)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_max_streams_over_2p60_fee` で、2^60+1 の MAX_STREAMS が FRAME_ENCODING_ERROR になることを確かめています。STREAMS_BLOCKED も同じ検査を通ります。第三者の実装の記録でこの行を固定したテストはまだありません。
- [~] QMUX-124 (§4) Ready か Send の状態のストリームに STOP_SENDING が届いたとき、サーバーは RESET_STREAM を送らなければならない(RFC 9000 §3.5)。
  - evidence: `tests/transport/qxconn_stream_test.c` の `test_qxconn_stop_sending_answers_reset` で、STOP_SENDING(コード 9)に同じコードと送信済みのバイト数を最終サイズにした RESET_STREAM で応えることを確かめています。出力に入りきらなかった応答は `test_qxconn_stop_reset_retried_on_tick`(1 レコードで 10 本)と `test_qxconn_stop_reset_after_full_out`(出力が満杯のとき)で、次の qxconn_tick で 1 ストリームに 1 回だけ、STOP_SENDING と同じコードで送ることを確かめています。応答を送るまでそのストリームがデータも FIN も受け付けないことは `test_qxconn_send_refused_while_reset_owed` で確かめています。第三者の実装の記録でこの行を固定したテストはまだありません。

## 対象外

この SDK が実装しないと決めた要件です。カバレッジの分母から除いています。

- (§8.2) 0-RTT の早期データ(クライアントの送信、早期データを受け入れるサーバーのトランスポートパラメーターの制約、再開したサーバーの値をクライアントが検査すること、max_datagram_frame_size の引き継ぎ)。TCP の TLS サーバーはセッション再開を実装していません。
- (§4.2, §10.1) 平文の先頭 8 バイトで QMux の接続を見分けること。平文の QMux は提供せず、TLS の ALPN で見分けます。
- (§7.1) アイドル中に QX_PING の要求を送るキープアライブ(MAY)。実装しません。

## 参考情報

コードを持たない要件です。カバレッジの分母から除いています。

- (§3.1) 損失回復、輻輳制御、ペーシングを持たないこと。構造上ないので、対応するコードもありません。
- (§11) TCP の送信バッファーにある未送信のバイト数を制限すること(MAY)。送信用のリングの大きさが固定なので、設定を持ちません。
- (§1.1) トランスポートの種類をアプリケーションに見せること。使う側がないので実装しません。
