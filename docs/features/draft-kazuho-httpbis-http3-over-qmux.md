[ドキュメント](../README.md) › [機能](README.md) › draft-kazuho-httpbis-http3-over-qmux-00

# draft-kazuho-httpbis-http3-over-qmux-00: HTTP/3 over QMux

仕様の本文(`tasks/specs/draft-kazuho-httpbis-http3-over-qmux-00.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。

このドラフトは HTTP/3(RFC 9114)を QMux の上でそのまま動かす結び付けを定めます。この SDK では `wired_srvrun_opt.qmux_h3` を設定したときに TCP 側(`src/app/http3/server/qxsrv/qxsrv_h3.c` と `src/app/http3/h3qx/`)で動きます。ドラフトが定める ALPN ID は draft-ietf-quic-qmux-01 向けの `h3qx-01` だけなので、この SDK が追う draft-ietf-quic-qmux-02 に合わせて `h3qx-02` を自分で定義しています。確かめたのは自分の実装どうしのループバックだけです。ワイヤー形式に関わる項目は、第三者の実装の記録でテストを固定するまで `[x]` にしません。WebTransport over HTTP/3 over QMux(draft-ietf-webtrans-http3-17 をこの結び付きの上で動かすこと)は、`wt_on_session` を登録したときに `src/app/http3/h3qx/h3qx_wt.c` と `h3qx_wt_strm.c` で動きます。セッションは 1 接続に 1 つで、QUIC のときと同じ `wt_on_*` コールバックに届きます([相互運用性の検証結果](../verification/interop.md) の 2.11)。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 0/10、間接 10、未テスト 0。**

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

## WebTransport over HTTP/3 over QMux

この節の要件文は draft-ietf-webtrans-http3-17(括弧の節番号)、RFC 9220、RFC 9297 から取ったもので、QMux の上で動かすときに当てはめています。

- [~] H3QX-005 (§3.1) WebTransport を受け付けるサーバーは、SETTINGS_WT_ENABLED、SETTINGS_ENABLE_CONNECT_PROTOCOL、SETTINGS_H3_DATAGRAM をすべて 1 で送らなければならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_settings` で、`wt_on_session` を登録した h3qx-02 の接続の制御ストリームに 3 つの設定が値 1 で載ることを確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] H3QX-006 (§3.2、§3.3) サーバーは、:protocol が WebTransport の Extended CONNECT でセッションを作り、WT-Available-Protocols から選んだプロトコルを 200 の応答の WT-Protocol で返さなければならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_connect_session_cb` で、`"moqt-22"` の提示に 200 と `wt-protocol: "moqt-22"` が返り、`wt_on_session` がトークン `moqt-22`、:path、`wired_server_session_is_raw` が 0 の状態で呼ばれることを確かめています。200 の応答を送れたときだけセッションを作って `wt_on_session` を呼ぶこと(`test_h3qx_wt_200_waits_for_credit` で CONNECT ストリームのクレジットが 0 の間は 200 をスロットに保留して接続を開いたままにし、MAX_STREAM_DATA が届いて 200 を送ってから `wt_on_session` を 1 回呼ぶこと、`test_h3qx_wt_fin_while_200_held`、`test_h3qx_wt_reset_while_200_held`、`test_h3qx_wt_stop_while_200_held` で保留中にクライアントが CONNECT ストリームを FIN、RESET_STREAM、STOP_SENDING で終えると接続を H3_NO_ERROR で閉じてどちらのコールバックも呼ばないこと、`test_h3qx_wt_connect_reset_ends_session` で確立済みのセッションの CONNECT ストリームのリセットで `wt_on_session_close` が 1 回だけ呼ばれること、`test_h3qx_wt_200_before_session_cb` でクレジット以外の理由(出力の空き不足)で 200 を書けないと接続が H3_INTERNAL_ERROR で閉じ、`wt_on_session` も `wt_on_session_close` も呼ばれないこと)、2 つ目の CONNECT に QUIC と同じ 429 を返すこと(`test_h3qx_wt_second_connect_429`、1 接続に 1 セッション)、知らない :protocol に 501(`test_h3qx_wt_unknown_protocol_501`)、アプリが断った Origin に 403(`test_h3qx_wt_origin_refused_403`)、`wt_resource_check` の応答コード(`test_h3qx_wt_resource_check_status`)を返すことも確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] H3QX-007 (§3.1) クライアントの SETTINGS に値 1 の SETTINGS_H3_DATAGRAM がない場合、サーバーはそのクライアントとの WebTransport のセッションを作ってはならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_client_without_dgram_rejected` で、SETTINGS_H3_DATAGRAM のないクライアントの CONNECT に 400 が返り、セッションができないことを確かめています。`test_h3qx_wt_client_tp_without_dgram_rejected` で、トランスポートパラメーターに max_datagram_frame_size のないクライアントも 400 で断ることを確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] H3QX-008 (§4.2、§4.3) サーバーは、ストリームの合図(単方向は型 0x54、双方向はフレーム型 0x41)で始まるストリームを、その合図のセッションへ渡さなければならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_uni_stream_signal_routed` で、0x54 とセッション ID で始まるクライアントの単方向ストリームが、合図を取り除いて `wt_on_stream_data` に届くことを確かめています。`test_h3qx_wt_server_bidi_reply` でサーバーが開いた双方向ストリームへのクライアントの返信が届くこと、`test_h3qx_wt_body_chunk_not_hijacked` でリクエストの本文の途中が合図と同じバイトで始まっても HTTP/3 のままであること、`test_h3qx_wt_rejected_request_chunk_not_claimed` で枠がなく断られたリクエストのストリームの後続のデータも WebTransport として扱わないこと(受信オフセット 0 から始まるデータだけを分類します)を確かめています。WebTransport のストリームには HTTP/3 のストリームとは別に `H3QX_WT_STREAMS` のクレジットを広告し、grease 用の単方向ストリームの枠は使いません。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] H3QX-009 (§4.4) WebTransport のストリームをリセットするとき、サーバーは、Reliable Size にストリームの先頭の WebTransport のヘッダーの長さを入れた RESET_STREAM_AT を使わなければならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_reset_uses_rsa` で、サーバーが開いた単方向ストリームを `wired_server_wt_stream_reset` でリセットすると、クライアントに Reliable Size 3(0x54 とセッション ID 0 のヘッダー)が届くことを確かめています。Reliable Size を運ぶのは RESET_STREAM_AT(0x24)だけです。クライアントからの RESET_STREAM と STOP_SENDING が、アプリのエラーコードに戻されて `wt_on_stream_reset` に届くことを `test_h3qx_wt_server_stream_resets_reported` と `test_h3qx_wt_client_bidi_stop_then_reset` で確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] H3QX-010 (§4.5) サーバーは、WebTransport のデータグラムを、CONNECT ストリームの Quarter Stream ID のあとに置いた HTTP Datagram として送らなければならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_datagram_fits_record` で、データグラムが QMux の DATAGRAM フレームで Quarter Stream ID 0 を先頭に届くこと、Quarter Stream ID と合わせて 1 つのレコードに収まる最大のペイロードが送れ、1 バイト多いものは断られることを確かめています。クライアントのデータグラムが Quarter Stream ID を外して `wt_on_datagram` に届くことを `test_h3qx_wt_datagram_in` で確かめています。
  - gap: h3qx-02 を実装した第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。

## 対象外

- (§4) HTTP/1.1 と同じ既定ポート(443)の規則: ポートは運用者が `qmux_port` で選ぶため、参考情報です。
- (§4.1) ドラフトの ALPN ID `h3qx-01`: draft-ietf-quic-qmux-01 向けの ID です。この SDK は qmux-02 を追っているため `h3qx-02` を自分で定義し、`h3qx-01` は提示も選択もしません。
- (§1、§2、§5、§6) 概要、記法、セキュリティと IANA の考慮事項: 参考情報。セキュリティは RFC 9114 §10 と QMux §12 の台帳に従います。
