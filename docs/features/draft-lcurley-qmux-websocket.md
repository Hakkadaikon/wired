[ドキュメント](../README.md) › [機能](README.md) › draft-lcurley-qmux-websocket-01

# draft-lcurley-qmux-websocket-01: QMux over WebSocket

仕様の本文(`tasks/specs/draft-lcurley-qmux-websocket-01.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。

この文書は個人の提案で、moq-dev/moq の実装から AI が生成したと冒頭に書かれています。この SDK は draft-ietf-quic-qmux-02 に従い、Record 層のない qmux-00 の規則は「対象外」に置いています。この結び付けは `wired_srvrun_opt.qmux_ws_path` を設定したときに TCP 側(`src/app/http3/server/qxsrv/qxsrv_ws.c`)で動きます。qmux-go(gorilla/websocket)とヘッドレス Chrome 上の @moq/qmux の記録で、固定できた項目を `[x]` にしています([相互運用性の検証結果](../verification/interop.md) の 2.11)。ほかのワイヤー形式に関わる項目は、第三者の実装の記録でテストを固定するまで `[x]` にしません。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 5/17、間接 8、未テスト 4。**

## §3 接続の確立

- [ ] QXWS-001 (§3) サーバーの配備は wss(TLS 上の WebSocket)を使うべきである。
- [ ] QXWS-002 (§3) ネイティブの QUIC で TLS を前提にするアプリケーションの構成では、サーバーは wss を要求するべきである。

## §3.1 サブプロトコルの交渉

- [x] QXWS-003 (§3.1) サーバーは、Sec-WebSocket-Protocol のトークンを `qmux-` と 2 桁の数字からなる Version と、任意の "." と ALPN の形として解釈しなければならない。
  - test: `tests/app/wshs_test.c` — `test_wshs_pick_token`
  - test: `tests/app/qxsrv_qmuxgo_ws_test.c` — `test_qmuxgo_ws_upgrade_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)を gorilla/websocket v1.5.3 で動かし、クライアントが提示した qmux-02.moqt-22 をサーバーは Version 02 と ALPN moqt-22 として解釈して選び、その上で QMux が動きました(`tasks/qmux-peer/logs_ws_2026-12-14/`、2026-12-14)。
- [x] QXWS-004 (§3.1) サーバーは、クライアントが優先度の高い順に提示したトークンから多くても 1 つを選び、それをそのまま返さなければならない。
  - test: `tests/app/wshs_test.c` — `test_wshs_pick_token`, `test_wshs_101_single_protocol_no_extensions`
  - test: `tests/app/qxsrv_qmuxgo_ws_test.c` — `test_qmuxgo_ws_upgrade_replay`
  - test: `tests/app/qxsrv_browser_test.c` — `test_moqqmux_browser_ws_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)を gorilla/websocket v1.5.3 で動かし、101 はクライアントの提示したトークンをそのまま 1 つだけ返し、gorilla はその一致を確かめて受け入れました(`tasks/qmux-peer/logs_ws_2026-12-14/`、2026-12-14)。
  - interop: ヘッドレス Chrome 155 の @moq/qmux 0.4.0 が qmux-02.moqt-22 と素の Version のトークンを提示し、サーバーは qmux-02.moqt-22 を 1 つだけ返し、ページは protocol=moqt-22 を報告しました(`tasks/qmux-peer/logs_browser_2026-12-14/`、2026-12-14)。
  - note: 単独の Version のトークンはアプリケーションを決めないので、この SDK は登録したアプリケーションが 1 つのときだけ選びます。
- [~] QXWS-005 (§3.1) 提示されたトークンのどれにも対応しない場合、サーバーはハンドシェイクを失敗させなければならない。
  - evidence: `tests/app/qxsrv_ws_test.c` の `test_qxsrv_ws_no_protocol_400` で、対応するトークンがないと 400 を返してアップグレードしないことを確かめています。

## §4 レコードのフレーミング

- [x] QXWS-006 (§4) サーバーは、各バイナリメッセージに QMux レコードの Frames だけを入れ、Size を送らず、受け取るときにも期待してはならない。
  - test: `tests/app/qxsrv_ws_test.c` — `test_qxsrv_ws_upgrade_and_qmux`
  - test: `tests/app/qxsrv_qmuxgo_ws_test.c` — `test_qmuxgo_ws_tp_message_replay`, `test_qmuxgo_ws_stream_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)を gorilla/websocket v1.5.3 で動かし、サーバーの各バイナリメッセージは Size なしの Frames だけで(最初のメッセージは QX_TRANSPORT_PARAMETERS の型から始まります)、qmux-go の DialMessages がそれを解析し、qmux-go が Size なしで送ったメッセージをサーバーはエコーしました(`tasks/qmux-peer/logs_ws_2026-12-14/`、2026-12-14)。
- [~] QXWS-007 (§4) サーバーは、空のバイナリメッセージを何もしないメッセージとして受け付けなければならない。
  - evidence: `tests/app/wsconn_test.c` の `test_wsconn_empty_message` で空のメッセージを Pong も Close もなしに渡すことを確かめています。qxsrv はそれを qxconn に渡さず、Size 0 のレコードと同じく小さなレコードの監視(draft-ietf-quic-qmux-02 §12.2)にだけ数えます。
- [x] QXWS-008 (§4) サーバーは、最初に送る PADDING 以外の QMux フレームを QX_TRANSPORT_PARAMETERS にしなければならない。
  - test: `tests/app/qxsrv_ws_test.c` — `test_qxsrv_ws_upgrade_and_qmux`
  - test: `tests/app/qxsrv_qmuxgo_ws_test.c` — `test_qmuxgo_ws_tp_message_replay`
  - test: `tests/app/qxsrv_browser_test.c` — `test_moqqmux_browser_ws_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)を gorilla/websocket v1.5.3 で動かし、101 のあとのサーバーの最初のメッセージは QX_TRANSPORT_PARAMETERS で、qmux-go はそれを受け入れて接続を開きました(`tasks/qmux-peer/logs_ws_2026-12-14/`、2026-12-14)。
  - interop: ヘッドレス Chrome 155 の @moq/qmux 0.4.0 でも、Session.ready はサーバーの QX_TRANSPORT_PARAMETERS を受けて解決し、セッションが開きました(`tasks/qmux-peer/logs_browser_2026-12-14/`、2026-12-14)。
- [~] QXWS-009 (§4) Record 層のある QMux の版では、サーバーは、相手が通知した max_record_size を超えるバイナリメッセージを送ってはならない。
  - evidence: qxconn は相手の max_record_size を超えないレコードを作り、qxsrv はレコード 1 つを 1 メッセージにします。`tests/app/qxsrv_ws_test.c` の `test_qxsrv_ws_upgrade_and_qmux` で、40000 バイトの送信が 16382 バイト以下の複数のメッセージに分かれて届くことを確かめています。

## §4.1 WebSocket のメッセージの種類

- [ ] QXWS-010 (§4.1) サーバーはテキストメッセージを送ってはならない。
- [~] QXWS-011 (§4.1) テキストメッセージを受け取ったとき、サーバーは接続エラーとして WebSocket 接続を閉じなければならない。
  - evidence: `tests/app/qxsrv_ws_test.c` の `test_qxsrv_ws_text_closes_1003` で、テキストメッセージを受け取ると CONNECTION_CLOSE(PROTOCOL_VIOLATION)のメッセージのあとに Close 1003 を送ることを確かめています。

## §4.2 QMux の版

- [~] QXWS-012 (§4.2) サーバーは、交渉したサブプロトコルで QMux の版を決め、別の版の交渉をしてはならない。
  - evidence: `tests/app/wshs_test.c` の `test_wshs_pick_token` で、`wshs_pick` が `WSHS_QMUX_VERSION`(qmux-02)のトークンだけを選ぶことを確かめています。

## §6 接続を閉じる

- [x] QXWS-013 (§6) 接続を終えるとき、サーバーは WebSocket の Close フレームを送って WebSocket のストリームを閉じなければならず、QMux の CONNECTION_CLOSE を使うならその前の最後のバイナリメッセージで送るべきである。
  - test: `tests/app/qxsrv_ws_test.c` — `test_qxsrv_ws_close_drains`
  - test: `tests/app/qxsrv_qmuxgo_ws_test.c` — `test_qmuxgo_ws_close_replay`
  - interop: qmux-go(wired-local 1b81c9d、quic-go v0.66.0)を gorilla/websocket v1.5.3 で動かし、接続 B でサーバーは CONNECTION_CLOSE(0x1d、コード 0x15)のメッセージ、Close 1000、close_notify の順に送り、qmux-go はリモートのアプリケーションエラー 0x15 として受け取りました(`tasks/qmux-peer/logs_ws_2026-12-14/`、2026-12-14)。
- [~] QXWS-014 (§6) WebSocket の Close フレームを受け取ったとき、または下位のトランスポートを失ったとき、サーバーは QMux の接続とすべてのストリームを終えなければならない。
  - evidence: `tests/app/qxsrv_ws_test.c` の `test_qxsrv_ws_peer_close` で、Close を受け取るとセッションを終え(`wt_on_session_close` が 1 回)、スロットを空けることを確かめています。トランスポートを失った場合は TCP の QMux と同じ経路(`test_qxsrv_peer_reset_mid_handshake_frees_slot` など)です。

## §7 セキュリティの考慮事項

- [ ] QXWS-015 (§7) 機密性と完全性が必要な配備では、サーバーは wss を使わなければならない。
- [~] QXWS-016 (§7) サーバーは、Ping と Pong の量を制限するべきである。
  - evidence: `tests/app/wsconn_test.c` の `test_wsconn_ping_flood_1008` で、10 秒に 100 回を超える Ping を 1008 で閉じることを確かめています。
- [~] QXWS-017 (§7) サーバーは、選んだサブプロトコルを自分が対応する集合と照らし合わせなければならず、クライアントの値を無条件に返してはならない。
  - evidence: `tests/app/wshs_test.c` の `test_wshs_pick_token` で、登録した ALPN にないトークン(`qmux-02.moqt-19` 相当)を選ばないことを確かめています。

## 対象外

このサーバー SDK が実装しない要件です。カバレッジの分母から除いています。

- (§3.1) クライアントは、レスポンスに Sec-WebSocket-Protocol がないか、提示していないトークンが返った場合にハンドシェイクを失敗させなければならない: クライアントの動作。
- (§4.2) Record 層のない QMux の版(draft-ietf-quic-qmux-00)で、1 メッセージに 1 フレームを入れ、max_frame_size で大きさを制限する規則: この SDK は qmux-02 だけに対応します。
- (§5) qmux-00 で WebSocket の Ping を定期的に送る規則: 同じ理由で対象外です。qmux-01 以降は max_idle_timeout と QX_PING が無応答の相手を検出します。
- (§2、§8) 概要と IANA の考慮事項: 参考情報。
