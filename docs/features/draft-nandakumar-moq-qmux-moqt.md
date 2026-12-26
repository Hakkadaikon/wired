[ドキュメント](../README.md) › [機能](README.md) › draft-nandakumar-moq-qmux-moqt-00

# draft-nandakumar-moq-qmux-moqt-00: QMux 上の MoQT

仕様の本文(`tasks/specs/draft-nandakumar-moq-qmux-moqt-00.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。

この文書は MoQ WG が採択していない個人の提案で、参照先も古い版(draft-ietf-moq-transport-16、draft-opik-quic-qmux-00)です。この SDK は draft-ietf-moq-transport-22 と draft-ietf-quic-qmux-02 に従い、食い違う箇所は「対象外」の節に理由を書いています。ワイヤー形式に関わる項目は、第三者の実装の記録でテストを固定するまで `[x]` にしません。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 4/20、間接 9、未テスト 7。**

## §1, §2 構成とトランスポートの選択

- [x] MQQX-001 (§1) SDK は、ネイティブの QUIC の代わりに QMux(TCP 上の TLS 1.3)の上で MoQT のセッションを動かさなければならない。
  - test: `tests/app/qxsrv_moq_test.c` — `test_qxsrv_moq_setup_roundtrip`
  - test: `tests/app/qxsrv_moqgo_test.c` — `test_moqgo_qmux_setup_replay`, `test_moqgo_qmux_subscribe_replay`
  - interop: moq-go の interop-client(フォーク wired-qmux 72a2519、MoQT draft-22)が TCP 上の TLS 1.3 の QMux で wired_moqt_ ハブと SETUP を終え、setup-only と subscribe-error のシナリオを TAP の ok で完走しました(`tasks/qmux-peer/logs_moqgo_2026-12-14/`、2026-12-14)。
- [x] MQQX-002 (§2.1) MoQT の層は、間に HTTP の層を挟まず、QMux のストリームとデータグラムの操作の上に直接載らなければならない。
  - test: `tests/app/qxsrv_moq_test.c` — `test_qxsrv_wt_dispatch_owned`, `test_qxsrv_wt_routed_ops`
  - test: `tests/app/qxsrv_moqgo_test.c` — `test_moqgo_qmux_subscribe_replay`
  - interop: ハブの制御ストリーム、SETUP、SUBSCRIBE への REQUEST_ERROR が、HTTP の層を挟まず QMux のストリームとして moq-go の interop-client に届きました(`tasks/qmux-peer/logs_moqgo_2026-12-14/`、2026-12-14)。
- [~] MQQX-003 (§2.2) クライアントは、Auto、QUIC のみ、QMux のみのモードを持つトランスポートの選択を実装しなければならない。Auto では QUIC を先に試し、失敗したとき、または短い遅延のあとに QMux へ切り替えなければならない。
  - evidence: moq-go の interop-client(フォーク wired-qmux)の `-transport auto|quic|qmux` と、moqt_chat のフロントエンドのトランスポート選択(`examples/moqt_chat/frontend/src/lib/moqtTransport.ts`)が実装しています。UDP の死んだ環境の auto の実行は QUIC の失敗のあと QMux で 8/8 に合格し、ブラウザーの e2e(s39)は WebTransport の失敗のあと QMux へ切り替えて合格しました([相互運用性の検証結果](../verification/interop.md) の 2.11)。この SDK の tests/ のテストはありません。
- [~] MQQX-004 (§2.2.1) モードが Auto の場合、クライアントは QUIC の試行から短い遅延をおいて QMux の試行を始め、先に MoQT のセットアップを終えた接続を使い、もう一方を閉じてもよい。
  - evidence: moq-go の interop-client の auto は `-fallback-delay`(実行では 250 ms)のあとに QMux の試行を始め、先にセットアップを終えた接続を使います。UDP の死んだ環境の実行では、各テストの所要時間が遅延とハンドシェイクの和になり、QMux 側で合格しました([相互運用性の検証結果](../verification/interop.md) の 2.11)。moqt_chat のフロントエンドの Auto は 750 ms 後(WebTransport が失敗したときはすぐ)に QMux の試行を始めます。WebTransport は、開始から 1250 ms までに準備ができれば QMux より優先し、そのあとは先に準備できたほうを使って、もう一方を閉じます(`examples/moqt_chat/frontend/src/lib/moqtTransport.ts`)。この SDK の tests/ のテストはありません。

## §3 接続の確立とトランスポートパラメーター

- [x] MQQX-005 (§3.1) MoQT の ALPN の QMux 接続が確立したとき、エンドポイントは QX_TRANSPORT_PARAMETERS を交換し、そのあと draft-22 §6.3 のセットアップを 1 組の単方向の制御ストリームで行わなければならない。
  - test: `tests/app/qxsrv_moq_test.c` — `test_qxsrv_moq_setup_roundtrip`
  - test: `tests/app/qxsrv_moqgo_test.c` — `test_moqgo_qmux_setup_replay`
  - test: `tests/app/qxsrv_browser_test.c` — `test_moqqmux_browser_ws_replay`
  - interop: moq-go の interop-client(TLS/TCP、ALPN moqt-22qx)も、ヘッドレス Chrome 上の @moq/qmux 0.4.0(WebSocket、サブプロトコル qmux-02.moqt-22)も、QX_TRANSPORT_PARAMETERS の交換のあと単方向の制御ストリームの SETUP でセッションを確立しました(`tasks/qmux-peer/logs_moqgo_2026-12-14/`、`tasks/qmux-peer/logs_browser_2026-12-14/`、2026-12-14)。
- [~] MQQX-006 (§3.2) MoQT を QMux 上の WebTransport で動かす場合、エンドポイントは MoQT の版を WT-Available-Protocols で決めなければならない。
  - evidence: `tests/app/h3qx_wt_test.c` の `test_h3qx_wt_moq_setup` で、HTTP/3 over QMux(ALPN h3qx-02)の Extended CONNECT が `"moqt-22"` を提示すると、ハブのセッションが draft-22 になり、`wired_moqraw_io()` が SERVER_SETUP をストリームの合図のあとに送ることを確かめています。
  - gap: h3qx-02 で WebTransport を話す第二の実装がないため、自分の実装どうしのループバック以外で確かめられません。
- [~] MQQX-007 (§3.2) サーバーは、MoQT のセッションのトランスポートを、ALPN ではなく受け付けたリスナー(UDP か TCP か)から知らなければならない。
  - evidence: `tests/app/qxsrv_moq_test.c` の `test_qxsrv_wt_dispatch_owned` で、TCP のリスナーで受け付けたセッションへの呼び出しが QMux の経路に回ることを確かめています。振り分けはセッションが qxsrv のスロットにあるかどうかで決まり(qxsrv_wt_owns)、ALPN は見ません。
- [x] MQQX-008 (§3.3) 設定で上書きしない場合、QMux 上の MoQT のエンドポイントは表 1 の値と、QUIC でハブが使うストリームごとの値と同じで 262144 以上の initial_max_stream_data_uni を広告するべきである。
  - test: `tests/app/qxsrv_route_test.c` — `test_qxsrv_server_tp_values`
  - test: `tests/app/qxsrv_moqgo_test.c` — `test_moqgo_qmux_setup_replay`
  - interop: サーバーの広告(initial_max_data 1048576、各ストリーム 262144、ストリーム数 100)はピン留めしたバイト列に含まれ、moq-go の interop-client はそれを受け入れてセッションを進めました(`tasks/qmux-peer/logs_moqgo_2026-12-14/`、2026-12-14)。

## §4 ストリームの対応と流量制御

- [ ] MQQX-009 (§4.3) MoQT の層は、サブグループのストリームを、QUIC と同じヘッダーとオブジェクトの符号化で QMux の単方向ストリームに送らなければならない。
- [~] MQQX-010 (§4.4) QMux の接続、ストリーム、ストリーム数のクレジットを使い切っている間、MoQT の層は自身の規則でデータを保留するか捨てなければならず、クレジットを超えてはならない。
  - evidence: `tests/app/qxsrv_moq_test.c` の `test_qxsrv_moq_busy_refusal_retried` で、ストリームのクレジットを超える wired_server_wt_stream_send が QUIC の経路と同じ -1 で断られ、クライアントのクレジットの引き上げのあとに同じ送信が受け付けられることを確かめています。ハブの再送の経路そのものはこのテストでは通していません。

## §5 実装の構成

- [~] MQQX-011 (§5.2) MoQT の中核(publish/subscribe、オブジェクトのモデル、優先度、キャッシュ)は、両方のトランスポートで 1 つの実装を使わなければならない。
  - evidence: `tests/app/qxsrv_moq_test.c` の `test_qxsrv_moq_setup_roundtrip`、`test_qxsrv_moq_close_maps_to_0x1d`、`test_qxsrv_moq_control_stream_fin_pv` で、ネイティブの QUIC と同じ wired_moqt_hub と wired_moqraw_io を変更なしで QMux のセッションに使っています。

## §6, §7 運用上の考慮事項

- [ ] MQQX-012 (§6) QMux の接続が失われた場合、MoQT のセッションは終わらなければならず、クライアントは再接続とフォールバックの方針を適用しなければならない。
- [ ] MQQX-013 (§7) QMux 上の MoQT の送信側は、キューに入れたまま送っていないバイトを少なく保ち、ソケットが書き込めるときにフレームを組み立てるべきである。
- [~] MQQX-014 (§7) CONNECTION_CLOSE かトランスポートの喪失で QMux の接続が終わった場合、MoQT のセッションは終わらなければならない。ストリームがリセットされた場合、MoQT の層はそのストリームの種類に対する draft-22 の規則を適用しなければならない。
  - evidence: `tests/app/qxsrv_moq_test.c` の `test_qxsrv_moq_close_maps_to_0x1d` で wired_moqt_close がアプリケーションの CONNECTION_CLOSE(0x1d、コード 3)になることを、`test_qxsrv_wt_stale_session` で TCP の切断のあとにセッションの終了が 1 回だけ通知されることを確かめています。ストリームのリセットの経路は qxsrv_bridge.c が raw QUIC と同じ対応で通知します。
- [ ] MQQX-015 (§7) MoQT の層は、認可トークンとセットアップのオプションを含め、QMux と QUIC で同じように振る舞わなければならない。
- [ ] MQQX-016 (draft-22 §6.2.2) MoQT を QMux で動かす場合、エンドポイントは authority、path、query のセットアップのオプションをネイティブの QUIC と同じように送り、検査しなければならない。
  - note: TLS/TCP の QMux のセッションは raw_on_session に渡し、ネイティブの QUIC と同じくセットアップのオプションを検査します。WebSocket の QMux のセッションは、wt_on_session が設定されていれば WebTransport と同じく GET の request-target(path と query)を path として渡します(`tests/app/qxsrv_ws_test.c` の `test_qxsrv_ws_wt_session_path`)。ブラウザーはセットアップで authority と path を送らないためです。
- [~] MQQX-017 (draft-22 §6.2) MoQT を QMux で動かす場合、エンドポイントは自身の max_record_size と同じ max_datagram_frame_size を広告しなければならない。
  - evidence: `tests/app/qxsrv_route_test.c` の `test_qxsrv_server_tp_values` で max_datagram_frame_size が max_record_size(16382)と等しいことを、`tests/app/qxsrv_moq_test.c` の `test_qxsrv_wt_routed_ops` で wired_server_wt_send_datagram_prio が DATAGRAM としてクライアントに届くことを確かめています。
- [~] MQQX-018 (draft-22 §6.3) セッション中にピアの制御ストリームが QMux 上で終わるかリセットされた場合、エンドポイントは QUIC と同じく PROTOCOL_VIOLATION でセッションを閉じなければならない。
  - evidence: `tests/app/qxsrv_moq_test.c` の `test_qxsrv_moq_control_stream_fin_pv` で、クライアントが制御ストリームに FIN を送ると、コード PROTOCOL_VIOLATION(0x3)の CONNECTION_CLOSE が届くことを確かめています。リセットの場合はまだテストしていません。

## draft-22 §6.6.1 トランスポートの切り替え

- [ ] MQQX-019 (draft-22 §6.6.1) サーバーがクライアントを別のトランスポートに移したい場合、そのトランスポートを示す New Session URI(wss://)を付けた GOAWAY を送り、クライアントが閉じるか GOAWAY のタイムアウトが切れるまで古いセッションを保たなければならない。
- [ ] MQQX-024 (draft-22 §6.6.1) GOAWAY のタイムアウトが切れても古いセッションに購読が残っている場合、サーバーは QUIC と同じく GOAWAY_TIMEOUT でそのセッションを閉じるべきである。

## 対象外

この SDK が実装しないと決めた要件と、裁定でこの文書から外れた要件です。カバレッジの分母から除いています。

- (§5.4) TLS の早期データ(0-RTT)で QX_TRANSPORT_PARAMETERS と CLIENT_SETUP を送ること。TCP の TLS サーバーはセッション再開を実装していません。
- (draft-22 §6.6.1) サーバーが求めるネイティブのトランスポートの切り替え。裁定で対応しないことにしました。moqt:// のトランスポートを示す仕様もありません。
- (§3.2) ネイティブと同じ ALPN(moqt-NN)を使うこと。draft-ietf-quic-qmux-02 §8.1 に合わせて moqt-NNqx を使います(`tests/app/qxsrv_route_test.c` の `test_qxsrv_route_native_alpn`)。
- (§4.1, §4.2) 制御ストリームに双方向ストリーム 0 を使うこと。draft-22 §6.3 の単方向の制御ストリームを使います(`test_qxsrv_moq_setup_roundtrip`)。
- (draft-22 §6.1) TCP+TLS のクライアントが h2 を提示して HTTP/2 上の WebTransport を使うこと。HTTP/2 は実装しておらず、ネイティブのクライアントは moqt-NNqx を提示します。
- (§7) Publisher Priority を QMux のストリームのスケジューリングに対応させること。フレームは呼び出しの時点で固定の大きさのリングに組み立てるので、送る順序はハブが優先度の順に呼んだ順序そのものです。QMux 側にスケジューラーはありません。
- (§3.3) max_frame_size(初期値 16384)。draft-ietf-quic-qmux-02 の max_record_size(既定値 16382)に置き換わりました。

## 参考情報

コードを持たない要件です。カバレッジの分母から除いています。

- (§3.3) 設定した値で表 1 の値を置き換えてよいこと(MAY)。
- (§6) TCP のヘッドオブラインブロッキング。トランスポートの性質で、対応するコードはありません。
- (§6) データグラムは書き込んだ時点で確実に届くものとして扱われること。draft-ietf-quic-qmux-02 の台帳で扱います。
- (§8) セキュリティの節(TODO のみ)。draft-ietf-quic-qmux-02 §12 と MoQT draft-22 の規則をそのまま適用します。
- (§10.1) 参照する版が古いこと。食い違う箇所は draft-22 と draft-ietf-quic-qmux-02 に従います。
