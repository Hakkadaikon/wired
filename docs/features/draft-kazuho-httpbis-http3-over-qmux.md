[ドキュメント](../README.md) › [機能](README.md) › draft-kazuho-httpbis-http3-over-qmux-00

# draft-kazuho-httpbis-http3-over-qmux-00: HTTP/3 over QMux

仕様の本文(`tasks/specs/draft-kazuho-httpbis-http3-over-qmux-00.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。

このドラフトは HTTP/3(RFC 9114)を QMux の上でそのまま動かす結び付けを定めます。この SDK では `wired_srvrun_opt.qmux_h3` を設定したときに TCP 側(`src/app/http3/server/qxsrv/qxsrv_h3.c` と `src/app/http3/h3qx/`)で動きます。ドラフトが定める ALPN ID は draft-ietf-quic-qmux-01 向けの `h3qx-01` だけなので、この SDK が追う draft-ietf-quic-qmux-02 に合わせて `h3qx-02` を自分で定義しています。確かめたのは自分の実装どうしのループバックだけです。ワイヤー形式に関わる項目は、第三者の実装の記録でテストを固定するまで `[x]` にしません。WebTransport over HTTP/3 over QMux(draft-ietf-webtrans-http3-17 をこの結び付きの上で動かすこと)は未実装です([相互運用性の検証結果](../verification/interop.md) の 2.11)。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 0/4、間接 4、未テスト 0。**

## §3 プロトコル

- [~] H3QX-001 (§3) サーバーは、QMux が提供する QUIC と同じ操作の組の上で、HTTP/3 を変更なしで動かさなければならない。
  - evidence: `tests/app/h3qx_test.c` の `test_h3qx_settings_on_control_stream` と `test_h3qx_get_handler` で、制御ストリーム(型 0x00 + SETTINGS)、QPACK の 2 ストリーム、リクエストとレスポンスが RFC 9114 の形のまま qxconn のストリームで流れることを確かめています。RFC 9114 側の拒否規則は `test_h3qx_fin_on_encoder_stream_closes`(6.2.1 の critical stream)、`test_h3qx_data_frame_on_control_closes` と `test_h3qx_second_settings_on_control_closes`(7.2 のフレーム列)、`test_h3qx_client_push_stream_closes`(6.2.2)、`test_h3qx_second_control_stream_closes`(6.2.1)で確かめています。ストリームの扱いは、最初の配送が 0 バイトの単方向ストリームを `test_h3qx_uni_empty_first_then_control` で、ウィンドウより大きいレスポンスをクレジットの分ずつ順に送り、最後の部分に FIN を付けることを `test_h3qx_response_follows_credit` で、出力の空きが足りずに送れなかったレスポンスを次の tick で送ることを `test_h3qx_two_requests_partly_full_ring` で、リクエストストリームへの STOP_SENDING(RFC 9000 §3.5)を `test_h3qx_stop_drops_pending_response`、`test_qxsrv_h3qx_stop_sending_request`、`test_h3qx_request_after_stop_not_served` で、シャットダウン時の H3_NO_ERROR(RFC 9114 §8.1)を `test_qxsrv_h3qx_shutdown_h3_no_error` で確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。

## §3.1 QPACK の考慮事項

- [~] H3QX-002 (§3.1) QMux はストリームをまたぐ順序を保証するので、デコーダーはパケットロスでブロックされない。エンコーダーは、相手が通知した SETTINGS_QPACK_BLOCKED_STREAMS の値にかかわらず、トランスポートへ出した直後の動的テーブルのエントリーを参照してよい。
  - evidence: `tests/app/h3qx_test.c` の `test_h3qx_qpack_insert_then_reference_not_blocked` で、エンコーダーストリームの Insert の直後に同じ接続のリクエストがそのエントリーを参照し、ブロックせずに復号されることを確かめています。届いていないエントリーへの参照は `test_h3qx_reference_unreceived_entry_fails` で QPACK_DECOMPRESSION_FAILED(0x200)の接続エラーになります。デコーダーストリーム(RFC 9204 §4.4)は `test_h3qx_section_ack_on_decoder_stream_closes` と `test_h3qx_abort_sends_stream_cancellation` で確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。

## §4 HTTP/3 over QMux の開始

- [~] H3QX-003 (§4) "https" URI スキームでは、クライアントは TLS と ALPN([QMUX] §8)を使う。サーバーは ALPN で HTTP/3 over QMux を選ばなければならない。
  - evidence: `tests/app/h3qx_test.c` の `test_qxsrv_h3qx_alpn_selected` で、ALPN `h3qx-02` の接続が HTTP/3 over QMux として扱われ、トランスポートパラメーターがクライアントの制御 + QPACK の 3 本の単方向ストリームを許すことを確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] H3QX-004 (§4) RFC として公開されるまで、実装は ALPN ID "h3qx" を名乗ってはならない。
  - evidence: `tests/app/h3qx_test.c` の `test_qxsrv_h3qx_bare_refused` で、`h3qx` だけを提示した ClientHello が alert 120(no_application_protocol)で拒否されることを確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。

## 対象外

- (§4) HTTP/1.1 と同じ既定ポート(443)の規則: ポートは運用者が `qmux_port` で選ぶため、参考情報です。
- (§4.1) ドラフトの ALPN ID `h3qx-01`: draft-ietf-quic-qmux-01 向けの ID です。この SDK は qmux-02 を追っているため `h3qx-02` を自分で定義し、`h3qx-01` は提示も選択もしません。
- (§1、§2、§5、§6) 概要、記法、セキュリティと IANA の考慮事項: 参考情報。セキュリティは RFC 9114 §10 と QMux §12 の台帳に従います。
