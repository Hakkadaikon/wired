[ドキュメント](../README.md) › [機能](README.md) › draft-ietf-webtrans-http3-17

# draft-ietf-webtrans-http3-17: WebTransport over HTTP/3

仕様の本文(`tasks/specs/draft-ietf-webtrans-http3-17.txt`。git には含まない)から抽出した、サーバー側の要件台帳です。サーバーは -16 と -17 の両方を広告し、クライアントの SETTINGS から接続ごとに版を 1 つ選びます(WT17-084〜WT17-087)。

[-16 の台帳](draft-webtrans-http3.md)と変わらない要件は、その文言とテストの参照を同じ番号で流用しています(WT17-084 以降が -17 で加わった項目です)。-17 で変わった要件は -17 の振る舞いに書き直しています。WT17-019 は -17 がその規定を削ったので欠番です。WT17-025 と WT17-042 は、-16 の台帳にもない番号です。選んだ版で振る舞いが変わるのは WT17-035 のエラーコードだけなので、流用したテストは -16 を選んだ接続のものもそのまま挙げています。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 75/85、間接 10、未テスト 0。**

## §3.1 WebTransport に対応した HTTP/3 接続の確立

- [~] WT17-001 (§3.1, §9.2) サーバーは、コードポイント 0x20b8933b で値 1 の SETTINGS_WT_ENABLED 設定を送ることで、WebTransport over HTTP/3 のサポートを示さなければならない。
  - test: `tests/app/h3settings_control_settings_test.c` —
    `test_h3settings_control_settings_advertises_wt`
  - test: `tests/app/h3settings_build_test.c` —
    `test_h3settings_build_h3_datagram_and_wt_enabled`
  - evidence: webtransport-go のクライアントの qlog は、このサーバーの SETTINGS を 0x20b8933b=1 と 0x2c7cf000=1 を含むものとして記録しました。-17 を話す ngtcp2 のクライアントは、この SETTINGS を受け取ってセッションを確立しました([相互接続性の検証](../verification/interop.md))。
  - gap: 第三者のクライアントが受け取ったバイト列を固定するテストはありません。
- [x] WT17-002 (§3.1) WebTransport を設定していない構成では、サーバーは SETTINGS_WT_ENABLED を送らず、既定値の 0 のままにしなければならない。
  - test: `tests/app/h3settings_build_test.c` —
    `test_h3settings_build_h3_datagram_and_wt_disabled`
  - test: `tests/app/h3settings_control_settings_test.c` —
    `test_h3settings_control_settings_advertises_wt`
- [x] WT17-003 (§3.1) サーバーは、SETTINGS_ENABLE_CONNECT_PROTOCOL 設定を含め、RFC 9220 に記述された Extended CONNECT をサポートしなければならない。
  - test: `tests/app/h3settings_build_test.c` —
    `test_h3settings_build_connect_protocol`
  - test: `tests/app/connect_test.c` — `test_connect_protocol_negotiation`
- [x] WT17-004 (§3.1) サーバーは、値 1 の SETTINGS_H3_DATAGRAM 設定を送ることで、HTTP/3 データグラムのサポートを示さなければならない。
  - test: `tests/app/h3settings_build_test.c` —
    `test_h3settings_build_h3_datagram_and_wt_enabled`
  - test: `tests/app/h3settings_control_settings_test.c` —
    `test_h3settings_control_settings_advertises_wt`
- [x] WT17-005 (§3.1) WebTransport を設定した構成では、サーバーは QUIC データグラムのサポートを示すために、0 より大きい値の max_datagram_frame_size トランスポートパラメーターを送らなければならない。
  - test: `tests/tls/server_tp_test.c` —
    `test_server_tp_datagram_frame_size`
- [x] WT17-006 (§3.1) サーバーは、RESET_STREAM_AT 拡張を有効にするために、空の reset_stream_at トランスポートパラメーターを送らなければならない。
  - test: `tests/tls/server_tp_test.c` — `test_server_tp_reset_stream_at_empty`
- [x] WT17-007 (§3.1) WebTransport に必要な設定・パラメーターのどれかについて正しい値を持たない SETTINGS またはトランスポートパラメーターを受け取った場合、サーバーは確立済みのものと新たに届くものを含むすべての WebTransport セッションを不正な形式として扱わなければならない。
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_settings_h3_datagram_required`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_no_datagram_tp_malformed`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_h3_token_requires_reset_stream_at`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_held_connect_rejected_after_settings`
  - evidence: クライアントが SETTINGS_H3_DATAGRAM=1、0 でない max_datagram_frame_size、さらに `webtransport-h3` トークンの場合は reset_stream_at(draft-07 の `webtransport` トークンはこれより前のもの)を送っていなければ、CONNECT は H3_MESSAGE_ERROR でリセットされます(RFC 9114 4.1.2、`srvrun_wt_peer_ok`)。クライアントの SETTINGS より前にセッションは確立できず(WT17-009)、2 つ目の SETTINGS フレームは接続エラーになるので、CONNECT ごとのこの検査は確立済みのセッションにも及びます。
- [~] WT17-008 (§3.1, §7.1) WebTransport のドラフト版では、サーバーはサポートする版の SETTINGS_WT_ENABLED を、異なるコードポイントごとに 1 回ずつ送らなければならない。
  - test: `tests/app/h3settings_build_test.c` —
    `test_h3settings_build_h3_datagram_and_wt_enabled`
  - test: `tests/app/h3settings_control_settings_test.c` —
    `test_h3settings_control_settings_advertises_wt`
  - evidence: 組み立てた SETTINGS は -17 (0x20b8933b) と -15/-16 (0x2c7cf000) の SETTINGS_WT_ENABLED を同じフレームに 1 回ずつ載せます。-15 と -16 はコードポイントが同じなので、載せるのは 1 回です。draft-02 の設定 (0x2b603742) と draft-07 の設定 (0xc671706a) も同じフレームに載せます。
  - gap: 第三者での確認は WT17-001 の evidence にある観測だけです。
- [x] WT17-009 (§3.1, §7.1) WebTransport のドラフト版では、サーバーはクライアントの SETTINGS を受け取るまで、届いた WebTransport リクエストを処理してはならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_before_client_settings_held`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_two_held_connects_each_processed_once`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_after_client_settings_establishes`
  - evidence: 先に届いた CONNECT は拒否せずに応答を返さないまま保留し、クライアントの SETTINGS が届いた時点で処理します。
- [x] WT17-088 (§3.1) サーバーは、クライアントが送った SETTINGS_WT_ENABLED の値を無視しなければならず、版の選択(WT17-084)にはコードポイントだけを使う。
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_h3ctrl_wt_draft_select`
  - evidence: テストの表は値が 2、0、0x3fffffff の行を含みます。どの行でも接続は閉じず、版はコードポイントで決まります。

## §3.2 新しいセッションの作成

- [x] WT17-010 (§3.2) 新しい WebTransport セッションを作るために、サーバーは `:protocol` 擬似ヘッダーフィールドが "webtransport-h3"(または実際に使われている draft-07 の "webtransport" トークン)であることを求めなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_establishes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_webtransport_token`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_plain_connect_no_protocol_no_wt_session`
- [x] WT17-011 (§3.2) WebTransport の CONNECT リクエストの `:scheme` フィールドは https でなければならない。
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_connect_http_scheme_malformed`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_missing_scheme_no_session`
- [x] WT17-012 (§3.2) WebTransport の CONNECT リクエストには `:authority` と `:path` の両方の値を設定しなければならない。これらのフィールドは求める WebTransport サーバーのリソースを識別する。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_missing_authority_no_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_missing_path_no_session`
  - test: `tests/app/srvrun_test.c` — `test_srvrun_wt_accept_records_path`
- [x] WT17-013 (§3.2) リクエストが Origin ヘッダーを含む場合、サーバーは Origin ヘッダーを検証し、指定されたオリジンがそのサーバーへのアクセスを許可されていることを確かめなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_origin_check_allowed_establishes`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_origin_check_disallowed_403`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_origin_check_absent_empty_span`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_origin_check_unset_unchanged`
  - evidence: アプリケーションの `wired_srvrun_opt.wt_origin_check` コールバックが Origin ごとに可否を決めます(ヘッダーがないときは空のスパンとして渡されます)。存在するが空の Origin は、コールバックより前に 403 で拒否します。コールバックを設定していないときは、形式の正しさの検査だけを行います。
- [x] WT17-014 (§3.2) Origin の検証に失敗した場合、サーバーはステータスコード 403 で応答するべきである。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_origin_malformed_403`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_origin_check_disallowed_403`
- [x] WT17-015 (§3.2) すべての検査に通った場合、サーバーは 2xx 系のステータスコードで応答してセッションを受け入れてもよい。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_establishes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_origin_ok_establishes`
- [x] WT17-016 (§3.2) 対象のリソースが WebTransport をサポートしない場合、サーバーはステータスコード 405 で応答するべきである。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_resource_check_405_no_session`
  - evidence: アプリケーションが `wired_wt_resource_check` コールバックを登録します(`srvrun_wt_resource_decide`)。このコールバックはセッションを確立する前にすべての Extended CONNECT について呼ばれます。コールバックが "not found" を報告すると、本文のない 405 レスポンスを組み立て、リクエストはアプリケーションのハンドラーには届きません。
- [x] WT17-017 (§3.2) サーバーから見ると、WebTransport セッションは 2xx レスポンスを送った時点で確立する。
  - test: `tests/app/wt_session_test.c` —
    `test_close_from_established`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_establishes_session`
- [x] WT17-018 (§3.2) サーバーは、リダイレクトを示す 3xx レスポンスで応答してもよい。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_resource_check_redirect_3xx_with_location`
  - evidence: 同じ `wired_wt_resource_check` コールバック(WT17-016)が、Location の値とともに 3xx ステータスを報告できます。`srvrun_reject_wt_redirect` は、Location ヘッダーを Literal Field Line With Literal Name で載せたリダイレクトレスポンスを組み立てます。
- [x] WT17-020 (§3.2) サーバーが 2xx レスポンスを送ると、"webtransport-h3" アップグレードトークンについてカプセルプロトコルがネゴシエートされる。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_establishes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_close_session_capsule_received`
  - vuln: V-0496
- [x] WT17-075 (§3.2) サーバーは、セッションを受け入れる 2xx レスポンスを送るまで CONNECT ストリームで受け取ったバイトをカプセルとして処理してはならず、セッションを拒否した場合はそれらを破棄しなければならない。
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_capsule_before_2xx_waits`
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_capsule_on_rejected_discarded`
  - gap: 2xx の前に受け取ったカプセルは、セッションを受け入れたステップでは処理されず、次の受信のときに処理されます。`srvrun_wt_rx_capsules` は `srvrun_on_step` で動き、保留した CONNECT は後の `srvrun_sess_on_step` で受け入れるためです。遅れはクライアントの次のパケットまでで、通常は 200 への ACK が max_ack_delay 以内に届きます。クライアントがそれ以上パケットを送らなければ、カプセルは処理されないままです。

## §3.3 アプリケーションプロトコルのネゴシエーション

- [x] WT17-021 (§3.3) クライアントが CONNECT リクエストに WT-Available-Protocols ヘッダーフィールドを含める場合、サーバーはクライアントのリストからちょうど 1 つの要素を選び、成功のレスポンスに WT-Protocol フィールドとして含めてもよい。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_negotiate_picks_first_client_choice`
- [x] WT17-022 (§3.3) 自身のリストとクライアントの提示に共通のサブプロトコルがないとき、サーバーは WT-Protocol ヘッダーフィールドを含めてはならず、それでもセッションを受け入れてもよい。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_negotiate_no_common_no_header`
- [x] WT17-023 (§3.3) WT-Available-Protocols ヘッダーフィールドがないとき、サーバーは WT-Protocol フィールドを含めてはならず、セッションの確立には影響しない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_negotiate_absent_offer_no_header`
- [x] WT17-024 (§3.3) WT-Available-Protocols ヘッダーフィールドが String 以外の型の値を持つ(またはほかの理由で有効な Structured Field の List でない)場合、サーバーはそのフィールド全体を無視しなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_negotiate_bad_syntax_no_header`,
    `test_srvrun_wt_negotiate_late_bad_member_no_header`
  - test: `tests/app/sfield_test.c` — `test_sfield_leading_htab_is_error`
- [x] WT17-076 (§3.3) サーバーは、WT-Available-Protocols のリストの要素に付いたパラメーターをすべて無視しなければならない。
  - test: `tests/app/sfield_test.c` — `test_sfield_parameters_are_skipped`,
    `test_sfield_param_date`, `test_sfield_param_display_string`,
    `test_sfield_param_display_string_malformed`

## §3.4 優先度付け

- [x] WT17-026 (§3.4) WebTransport の CONNECT リクエストとレスポンスは Priority ヘッダーフィールドを含んでもよく、クライアントは PRIORITY_UPDATE フレームを送って優先度を変えてもよい。
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_priority_update_on_connect`

## §4 WebTransport の機能 / セッション ID

- [x] WT17-027 (§4) セッション ID は、QUIC の可変長整数の方式でエンコードしなければならない。
  - test: `tests/app/wtwire_test.c` — `test_wtwire_signal_put_uni`
  - test: `tests/app/wtwire_test.c` — `test_wtwire_qsid_put`
- [x] WT17-028 (§4) クライアントは CONNECT リクエストを送った直後から、楽観的にそのセッションでストリームを開いたりデータグラムを送ったりしてもよい。サーバー側では、CONNECT リクエストを受け取った直後から、ストリームを開くこととデータグラムを送ることができる。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_uni_streams_payload_on_wire`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_bidi_allocates_ids_and_holds_view`
- [x] WT17-029 (§4) セッション ID は、常にクライアントが開始した双方向ストリームに対応しなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_connect_client_bidi_id_establishes_session`
- [x] WT17-030 (§4) 単方向ストリーム、双方向ストリーム、データグラムで、クライアントが開始した双方向ストリームの ID に対応しないセッション ID を受け取った場合、サーバーは H3_ID_ERROR エラーコードで接続を閉じなければならない。
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_non_client_bidi_session_id_closes`
  - evidence: データグラムの Quarter Stream ID は必ず 4 の倍数に対応するので、そのような ID を運べるのは WT ストリームのヘッダーだけです。クライアントが開始した双方向ストリームでない ID の CONNECT は、そもそもクライアントが開けません(それでも H3_ID_ERROR になります。`test_srvrun_wt_connect_non_client_bidi_id_rejected`)。
- [x] WT17-031 (§4) 閉じたセッションに対応するセッション ID は、それ自体を、クライアントが開始した双方向ストリームかどうかの検査で無効と見なしてはならない。閉じたセッションのデータは、エンドポイントがセッション終了の規則に従って扱う。
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_closed_session_id_not_an_id_error`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_foreign_stream_id_rejected`

## §4.2 単方向ストリーム

- [x] WT17-032 (§4.2) WebTransport の HTTP/3 単方向ストリームの型は 0x54 とし、その後ろに可変長整数のセッション ID、さらにその後ろにユーザーが指定したストリームデータが続かなければならない。
  - test: `tests/app/wtwire_test.c` — `test_wtwire_signal_put_uni`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_uni_stream_data_delivered_on_offer`

## §4.3 双方向ストリーム

- [x] WT17-033 (§4.3) サーバーは、自身が開始する各 WebTransport 双方向ストリームで、開始者が送る先頭のバイトとして、可変長整数でエンコードしたシグナル値 0x41 を送り、その後ろにセッション ID を続けなければならない。
  - test: `tests/app/wtwire_test.c` — `test_wtwire_signal_put_bidi`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_bidi_allocates_ids_and_holds_view`
- [x] WT17-034 (§4.3) 実装は、クライアントが開始した WebTransport 双方向ストリームの先頭のバイトにあるクライアントのシグナル値 0x41 を認識しなければならない。
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_wt_bidi_stream_not_request`
  - test: `tests/app/srvloop_test.c` — `test_srvloop_wt_bidi_stream_reassembled`
- [~] WT17-035 (§4.3) WT_STREAM のシグナル値 (0x41) を、双方向ストリームの開始者が送るまさに先頭のバイト以外の場所で、HTTP/3 ストリームのフレーム型として受け取った場合、サーバーはそれを H3_FRAME_UNEXPECTED 型の接続エラーとして扱わなければならない。
  - note: デコードしたリクエストストリームのフレーム型(バッファー付きのパーサーと、ストリーミングされるボディのウィンドウ)と制御ストリームのフレーム型で検査し、DATA のペイロードのバイトは検査しません(issue #212)。
  - note: エラーコードはクライアントの SETTINGS から選んだ版で決まり、-17 と SETTINGS の受信前は H3_FRAME_UNEXPECTED、-16 以前は H3_FRAME_ERROR です(`wtver_signal_error`)。
  - test: `tests/app/wtver_test.c` —
    `test_wtver_signal_error_by_draft`
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_h3ctrl_wt_draft_select`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_signal_frame_after_headers_closes_d17`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_on_body_wt_signal_frame_error_d17`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_wt_signal_closes_d17`
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_signal_before_settings_unexpected`
  - test: `tests/app/h3reqdrive_test.c` —
    `test_reqdrive_wt_signal_frame_after_headers`
  - test: `tests/app/body_window_test.c` —
    `test_bodywin_wt_signal_frame_error`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_body_bytes_like_wt_signal_served`
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_wt_signal_offset_zero_opens_wt`
  - gap: 第三者のクライアントがこのエラーコードを受け取ったことは観測していません。

## §4.4 データストリームのリセット

- [x] WT17-036 (§4.4) サーバーは、WebTransport のデータストリームに対する RESET_STREAM または STOP_SENDING をアプリケーションに伝えなければならず、自身が送るリセット・停止のそれぞれでアプリケーションのエラーコードを受け付けなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_reset_mapped_delivers_app_error_code`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_stop_sending_mapped_delivers_app_error_code`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_stream_reset_sends_reset_and_frees_slot`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_stream_stop_sends_stop_sending`
  - evidence: テストのフレームの出どころは WT17-039 の evidence に書いています。
- [x] WT17-037 (§4.4) ストリームに対する WebTransport のアプリケーションエラーコードは、WT_APPLICATION_ERROR の範囲にマッピングしなければならない。0x00000000 は 0x52e4a40fa8db に、0xffffffff は 0x52e5ac983162 に対応し、0x1f*N+0x21 の形の予約済みコードポイントは飛ばす。
  - test: `tests/app/wterrmap_test.c` — `test_wterrmap`
- [~] WT17-038 (§4.4) WebTransport の実装は、WebTransport のデータストリームをリセットするとき、Reliable Size を WebTransport ヘッダーのサイズにアプリケーションが渡したオフセットを足した値にした RESET_STREAM_AT フレームを使わなければならない。
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_reset_stream_at_covers_header`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_reset_stream_at_fallbacks`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_reset_before_header_defers`、
    `test_srvrun_wt_deferred_reset_copies_view_header`、
    `test_srvrun_wt_reset_waits_for_header_credit`、
    `test_srvrun_wt_deferred_reset_partial_header`、
    `test_srvrun_wt_deferred_reset_ignores_full_latch`、
    `test_srvrun_wt_deferred_resets_fill_send_slots`、
    `test_srvrun_wt_session_close_keeps_deferred_reset`、
    `test_srvrun_wt_session_close_stops_deferred_bidi`、
    `test_srvrun_wt_stop_before_header_defers`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_reset_stream_at_matches_peer_bytes`(送る
    RESET_STREAM_AT が、同じコード・Final Size・Reliable Size の aiomoqt
    のフレームと、ストリーム ID を除いてバイト単位で一致する)
  - test: `tests/tls/sdrv_test.c` —
    `test_sdrv_recv_client_hello_reset_stream_at`
  - evidence: リセットの API(`wired_server_wt_stream_reset`)はオフセットを受け取らないので、Reliable Size は常に WebTransport ヘッダーの長さです。RESET_STREAM_AT は reset_stream_at トランスポートパラメーターを広告した相手にだけ送り(draft-ietf-quic-reliable-stream-reset-11 §3。ネゴシエートしていない 0x24 を送ると Chrome の接続が切れます)、それ以外には RESET_STREAM を送ります(`test_srvrun_wt_abort_frames_match_stream_type`)。ヘッダーのバイトは STREAM フレームとして同じ保持中のパケットに載るので、送信スロットを解放したあとも ACK されるまで再送されます。クライアントが開始したストリームでは、サーバー側の半分にヘッダーがないので、RESET_STREAM でリセットします(Reliable Size 0 と同等。draft-ietf-quic-reliable-stream-reset-11 §5)。STOP_SENDING への応答でも Reliable Size は WebTransport ヘッダーの長さのままにします。draft-ietf-quic-reliable-stream-reset-11 §5.4 の 0 にする規定は SHOULD で、この仕様の §4.4 はヘッダーを届けることを MUST とするためです。ヘッダーを送りきる前のリセット(アプリケーションのリセット、セッション終了時の一括リセット、STOP_SENDING への応答)は、送信スロットに保留します。キューはヘッダーまでに切り詰め、ヘッダーはスロット自身のバッファーに写すので、アプリケーションのバッファーはすぐに再利用できます。送信がストリームとコネクションのフロー制御の範囲でヘッダーを送りきったら、次のステップで Final Size と Reliable Size をヘッダーの長さにした RESET_STREAM_AT を送り、スロットを解放します(draft-ietf-quic-reliable-stream-reset-11 §4 の、クレジットが足りるまで遅らせる扱い)。保留したストリームはセッションから外れるので、その間にセッションが閉じても、保留したリセットはそのまま送ります(§6 はセッションのストリームの送信側をリセットすることを求めるためです)。サーバーが開いた双方向ストリームには、セッションが閉じた時点で STOP_SENDING(WT_SESSION_GONE)をすぐに送り、受信側の読み取りを中止します(§6)。保留中は送信スロットを使い続けるので、相手がストリームのクレジットを与えない限り、こうしたリセットが重なると送信スロットが埋まり、新しいストリームを開けなくなります(`srvrun.h` の `wired_server_wt_stream_reset` に記載)。
  - gap: アプリケーションが渡すオフセットは常に 0 です(API がないため。「対象外」の §4.4 を参照)。-17 を話す相手がこのサーバーの RESET_STREAM_AT を受け取った記録はありません。ngtcp2 から取り込んだのは SETTINGS だけです(`tests/app/wt17_peer_golden.h`)。
- [x] WT17-039 (§4.4) WT_APPLICATION_ERROR の範囲のエラーコードを持つ RESET_STREAM、RESET_STREAM_AT または STOP_SENDING フレームを受け取ったとき、サーバーはそのエラーコードをアプリケーションへ変えずに渡さなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_reset_mapped_delivers_app_error_code`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_at_delivers_reset`(相手の
    RESET_STREAM_AT もリセットとして扱う。フレームは aiomoqt から取り込んだもの)
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_at_before_header_delivers_reset`
    (ヘッダーより先に届いた RESET_STREAM_AT を、ヘッダーがセッションを
    示した時点でアプリケーションへ渡す。双方向と単方向)
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_at_with_header_delivers_once`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_at_survives_table_churn`(ヘッダーが
    届くまでに受信の管理表が一巡しても、記録したコードを渡す)
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_at_between_type_and_session`
    (ヘッダーの型とセッション ID のあいだに届いたリセット)
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_before_header_ends_slot`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_stop_sending_mapped_delivers_app_error_code`
  - evidence: STOP_SENDING のテストと、範囲外のコードを持つ RESET_STREAM_AT のテスト(WT17-040)のフレームは、§4.4 の対応付けの式から手で組み立てたものです。相手の実装から取り込んだものではありません。
  - evidence: エラーコードを変えるリセットは STREAM_STATE_ERROR で、最終サイズを変えるリセットは FINAL_SIZE_ERROR で接続を閉じます(draft-ietf-quic-reliable-stream-reset-11 §5.2。`test_srvloop_rxacct_reset_code_change_is_stream_state_error` と `test_srvloop_rxacct_reset_at_fixes_final_size`)。RESET_STREAM と RESET_STREAM_AT の Final Size は接続単位のフロー制御に計上し、そのストリームに広告した上限とも比べます。どちらかを超えると FLOW_CONTROL_ERROR で接続を閉じます(draft-ietf-quic-reliable-stream-reset-11 §4。`test_srvrun_rfc9000_uni_stream_limit_closes`)。
  - gap: ヘッダーより先に届くリセットのテストは、aiomoqt のフレームを使って順序を手で組み立てたものです。相手の実装がその順序で送った記録はありません。Reliable Size がヘッダーより大きい RESET_STREAM_AT を受け取った場合、まだ届いていない Reliable Size 未満のアプリケーションデータは、リセットを先に処理するので渡しません(dispatch_queue.c の `srvloop_reset_at_frame` の shortcut)。
  - gap: ヘッダーを待つリセットのコードは受信の管理表(`WIRED_SRVLOOP_RXACCT_CAP` 個)に残し、ほかに外せる項目がないときだけ外します。相手がそれを超える数のストリームでヘッダーより先にリセットすると、外れたリセットのコードは失われ、ヘッダーが届いたときにアプリケーションのエラーコードのないリセットとして渡します(`test_srvrun_wt_reset_stream_at_held_overflow`)。ストリームはそれでも終わります。表がまだ閉じていないストリームで埋まっていると、リセットは最初から残せず、同じ結果になります(dispatch_max_reset.c の `srvloop_reset_hold_owed` の shortcut)。どちらの場合も、そのストリームが HTTP/3 のリクエストだったときは取り消さないので、アイドルタイムアウトか、相手がリセットを送り直すまで未完了のリクエストとして残ります。raw QUIC でも、失われたコードは 0 ではなく、アプリケーションのエラーコードのないリセットとして渡します(`test_srvrun_raw_reset_stream_before_data_ends_slot`)。
  - gap: ヘッダーの型の可変長整数そのものが STREAM フレームの境目で割れると、そのストリームは WebTransport のストリームと認識されず、リセットもアプリケーションへ届きません(コードを読んだ限り、リセットがなくても同じです。`test_srvrun_wt_reset_stream_at_inside_split_header` がこの限界を固定しています)。型のあとで割れる場合は渡します。
- [x] WT17-040 (§4.4) WT_APPLICATION_ERROR の範囲外のエラーコードを持つ RESET_STREAM、RESET_STREAM_AT または STOP_SENDING フレームを受け取った場合、実装はそれをアプリケーションのエラーコードのないストリームのリセットとしてアプリケーションへ渡すべきである。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_reset_unmapped_delivers_no_app_error_code`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code`
  - evidence: テストのフレームの出どころは WT17-039 の evidence に書いています。

## §4.5 データグラム

- [x] WT17-041 (§4.5) WebTransport のデータグラムのペイロードは、HTTP Datagram Payload フィールドに手を加えずに入れ、Quarter Stream ID フィールドの直後に置いて送らなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_send_datagram_to_prefixes_qsid`

## §4.6 受信したストリームとデータグラムのバッファリング

- [x] WT17-043 (§4.6) WebTransport のエンドポイントは、ストリームとデータグラムを、確立したセッションに結びつけられるまでバッファーに保持するべきである。
  - test: `tests/app/wt_session_test.c` —
    `test_stream_buffered_then_established`
  - test: `tests/app/wt_session_test.c` —
    `test_datagram_buffered_then_established`
- [x] WT17-044 (§4.6) リソースの枯渇を避けるために、エンドポイントはバッファーに保持するストリームとデータグラムの数を制限しなければならない。
  - test: `tests/app/wt_session_test.c` —
    `test_stream_buffer_limit_rejects_overflow`
  - test: `tests/app/wt_session_test.c` —
    `test_datagram_buffer_limit_drops_overflow`
- [x] WT17-045 (§4.6) バッファーに保持するストリームの数を超えたとき、ストリームは WT_BUFFERED_STREAM_REJECTED エラーコードの RESET_STREAM と STOP_SENDING の一方または両方を送って閉じなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_bidi_stream_buffer_full_sends_reset`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_uni_stream_buffer_full_sends_reset`
  - evidence: 断るときはそのストリームをリセットするだけで、ストリームが指していたセッションは閉じません(§4.6 の「バッファーに保持したストリームを断っても、宛先のセッションには影響しない」)。断ったあとのセッションの状態を確かめるアサーションは、挙げたテストにはありません。
- [x] WT17-046 (§4.6) バッファーに保持するデータグラムの数を超えたとき、データグラムは破棄しなければならない。
  - test: `tests/app/wt_session_test.c` —
    `test_datagram_buffer_limit_drops_overflow`

## §4.7 HTTP/3 の GOAWAY フレームとの関係

- [x] WT17-047 (§4.7) GOAWAY を送ったとき、サーバーは GOAWAY のストリーム ID 以上のストリームで、新しい WebTransport セッションのための CONNECT リクエストを受け入れてはならない。
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_connect_past_goaway_rejected`
- [x] WT17-048 (§4.7) HTTP/3 の GOAWAY フレームは、すべての WebTransport セッションの終了処理を始めるようにアプリケーションへ伝える合図でもある。1 つのセッションだけを終了するには、どちらのエンドポイントも WT_DRAIN_SESSION カプセルを送れる。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_send_wt_drain_seals_capsule_on_connect_stream`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_send_wt_drain_all_skips_inactive_slot`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_drain_session_sends_once`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_drain_rx_notifies_app`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_drain_rx_with_value_closes`
  - evidence: GOAWAY を送ると、`srvrun_send_wt_drain_all` が有効な各 WebTransport セッションに WT_DRAIN_SESSION カプセルを送り、各セッションの `wired_wt_session_drain` による ESTABLISHED->DRAINING の遷移を起こします。`wired_server_wt_drain_session` は 1 つのセッションを最大 1 回ドレインします。相手の WT_DRAIN_SESSION は `wt_on_session_draining` でアプリケーションに届き、値を持つ DRAIN はセッションを不正な形式として閉じます。
  - evidence: SIGTERM で終了するハブは、MOQT の GOAWAY、HTTP/3 の GOAWAY、WT_DRAIN_SESSION(`80 00 78 ae 00`)を同じミリ秒に送りました。moqtail `af2bc0d` のクライアント(wtransport)はそのパケットに確認応答し、エラーなしで接続を閉じました([相互接続性の検証](../verification/interop.md) 2.9)。
- [x] WT17-049 (§4.7) WT_DRAIN_SESSION カプセルを送った、または受け取ったあとも、エンドポイントはそのセッションを使い続け、新しい WebTransport ストリームを開いてもよい(ドレインは通知にすぎず、セッションを終わらせるものではない)。
  - test: `tests/app/wt_session_test.c` —
    `test_drain_is_advisory_not_terminal`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_drain_one_session_leaves_others_untouched`

## §4.8 鍵素材エクスポーターの使用

- [x] WT17-050 (§4.8) サーバーは、ラベル "EXPORTER-WebTransport" と、WebTransport Exporter Context 構造体をシリアライズしたコンテキストを使って、指定した WebTransport セッションの TLS エクスポーターを導出できなければならない。
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_exporter_matches_tls_exporter`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_exporter_sha384_suite`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_exporter_refusals`
  - test: `tests/tls/keyschedule_test.c` —
    `test_keyschedule_exporter_secret_matches_oneshot`

## §5.1 フロー制御の使用のネゴシエーション

- [x] WT17-051 (§5.1, §8) サーバーは、0 でない SETTINGS_WT_INITIAL_MAX_STREAMS_UNI、SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI、SETTINGS_WT_INITIAL_MAX_DATA を送ってフロー制御を有効にしなければならない。
  - test: `tests/app/h3settings_control_settings_test.c` —
    `test_h3settings_control_settings_advertises_wt`
  - evidence: サーバーは 2^60 / 2^60 / 2^62-1 を送ります(`DEFAULT_WT_INITIAL_*`、control_settings.c)。テストは、広告した各値が 0 でない上限として受け入れられることと、1000 本のストリームがその範囲に収まることを確かめます。クライアントも 0 でない値を送れば、フロー制御は有効になります(`srvrun_wt_seed_limits`)。
- [x] WT17-052 (§5.1) フロー制御が有効でないときに、接続上で 2 つ以上の WebTransport セッションを受け取った場合、サーバーは超過した CONNECT ストリームを H3_REQUEST_REJECTED でリセットしなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_second_wt_connect_rejected_when_flow_control_disabled`
  - vuln: V-0503, V-0509
- [x] WT17-053 (§5.1) フロー制御が有効でない場合、サーバーは受け取ったフロー制御のカプセルをすべて無視しなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_max_data_capsule_ignored_when_flow_control_disabled`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_max_streams_capsule_ignored_when_flow_control_disabled`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_streams_blocked_ignored_when_flow_control_disabled`
  - vuln: V-0505

## §5.2 同時セッション数の制限

- [x] WT17-054 (§5.2) サーバーは、リソースの過剰な消費を防ぐために、H3_REQUEST_REJECTED または HTTP ステータスコード 429 を使って、届く WebTransport セッションの頻度を制限するべきである。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_reject_at_session_limit`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_session_creation_rate_limited`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_second_wt_connect_rejected_429`
  - test: `tests/app/srvrun_test.c` — `test_srvrun_wt_occupancy_counts_open`
  - evidence: `wired_server_wt_occupancy` が開いているセッションの数と上限を返すので、アプリケーションは上限に達する前に負荷を減らせます。
  - vuln: V-0506
- [x] WT17-055 (§5.2) フロー制御が有効でない間、サーバーは届く WebTransport セッションを同時に 2 つ以上受け入れてはならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_second_wt_connect_rejected_when_flow_control_disabled`
  - vuln: V-0503, V-0509

## §5.3 セッション内のストリーム数の制限

- [x] WT17-056 (§5.3) WT_MAX_STREAMS カプセルは、WebTransport セッション内のストリーム数の上限を定めなければならず、単方向ストリームと双方向ストリームで別々の型を持つ。
  - test: `tests/app/wtcapsule_test.c` —
    `test_wtcapsule_max_streams_bidi_roundtrip`
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_streams_bidi_enforced`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_rx_max_streams_capsules_raise_limits`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_rx_max_streams_capsule_via_dispatch_raises_limit`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_initial_max_streams_from_settings`
- [x] WT17-057 (§5.3) エンドポイントは、相手が設定した現在のストリーム数の上限を超えてストリームを開いてはならない。
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_streams_bidi_enforced`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_uni_exceeding_max_streams_refused`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_bidi_exceeding_max_streams_refused`
- [~] WT17-058 (§5.3) 広告した Maximum Streams の値を超えることになるストリームをセッションについて受け取った場合、エンドポイントは WT_FLOW_CONTROL_ERROR エラーコードで WebTransport セッションを閉じなければならない。
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_bidi_past_limit_closes`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_uni_past_limit_closes`
  - test: `tests/app/srvrun_wtfc_wire_test.c` —
    `test_srvrun_wtfc_wire_bidi_past_limit_closes`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_refused_within_limit_owed`
  - test: `tests/app/srvrun_wtfc_wire_test.c` —
    `test_srvrun_wtfc_wire_holds_long_lived_bidi`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_refused_charged_to_named_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_refused_stream_reset_and_credited`
  - evidence: 初期値は双方向 24 本(WT の双方向の表全体)、単方向 6 本です(moqt_chat のプロファイル では 47 本と 9 本)(`H3SETTINGS_WT_INIT_STREAMS_BIDI_VALUE`/`_UNI_VALUE`)。双方向で上限を超えるストリームは表が満杯なので断り、その数を数えてセッションを閉じます。SETTINGS_WT_INITIAL_MAX_DATA だけを送る相手(proxygen)は、ストリーム数の上限を超えても閉じません。
  - gap: 第三者の実装では確認していません。
- [x] WT17-059 (§5.3, §5.6.3) ストリームを開きたいが、相手が設定したセッション単位のストリーム数の上限のために開けないとき、サーバーは WT_STREAMS_BLOCKED カプセルを送るべきである。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_uni_blocked_sends_streams_blocked`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_bidi_blocked_sends_streams_blocked`
  - test: `tests/app/wtcapsule_test.c` —
    `test_wtcapsule_streams_blocked_roundtrip`
- [x] WT17-069 (§5.6.2) 受け取った WT_MAX_STREAMS の値が、その型で前に受け取った Maximum Streams の値(まだ受け取っていなければクライアントの SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI または SETTINGS_WT_INITIAL_MAX_STREAMS_UNI の値)を増やさない(同じ値か減少)か、2^60 を超える場合、サーバーは WT_FLOW_CONTROL_ERROR エラーコードで WebTransport セッションを閉じなければならない。
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_streams_equal_value_rejected`
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_streams_decreasing_rejected`
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_streams_over_ceiling_rejected`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_nonincreasing_flow_control_capsule_closes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_max_streams_over_ceiling_closes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_initial_max_streams_from_settings`
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_streams_baseline_separate_from_send_cap`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_data_only_peer_streams_capsule_accepted`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_streams_capsule_equal_to_settings_closes`
  - evidence: 比べる基準は相手が最後に示した値で、サーバーがストリームを開けるかを決める送信側の上限とは別に持ちます。SETTINGS_WT_INITIAL_MAX_DATA だけを送る相手では送信側の上限を 2^60 にしますが、基準は 0 のままなので、最初の WT_MAX_STREAMS は 1 以上なら受け入れます。
- [x] WT17-070 (§5.6.3) 受け取った WT_STREAMS_BLOCKED の値が 2^60 を超える場合、サーバーは WT_FLOW_CONTROL_ERROR エラーコードで WebTransport セッションを閉じなければならない。
  - test: `tests/app/wt_session_test.c` — `test_streams_blocked_ceiling`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_streams_blocked_over_ceiling_closes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_streams_blocked_within_ceiling_is_noop`

## §5.4 データ量の制限

- [x] WT17-060 (§5.4) WT_MAX_DATA カプセルは、WebTransport セッション内で送れるデータ量の上限を定めなければならない。
  - test: `tests/app/wtcapsule_test.c` — `test_wtcapsule_max_data_roundtrip`
  - test: `tests/app/wt_session_test.c` — `test_flow_control_max_data_enforced`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_rx_max_data_capsule_via_dispatch_unblocks_send`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_rx_max_data_capsule_via_on_step_raises_max_data`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_initial_max_data_from_settings`
- [x] WT17-077 (§5.6.4) サーバーは、相手が広告した Maximum Data の値を超えて、セッションのストリームで Stream Body のデータを送ってはならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_uni_exceeding_max_data_refused`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_stream_reply_exceeding_max_data_refused`
- [~] WT17-061 (§5.4) WT_MAX_DATA の上限を超える Stream Body のデータを受け取った場合、エンドポイントは WT_FLOW_CONTROL_ERROR エラーコードで WebTransport セッションを閉じなければならない。
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_data_past_limit_closes`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_reset_final_size_counts`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_data_only_peer`
  - test: `tests/app/srvrun_wtfc_pend_test.c` —
    `test_srvrun_wtfc_pend_refused_bytes_count`
  - test: `tests/app/srvrun_wtfc_pend_test.c` —
    `test_srvrun_wtfc_pend_rejected_bytes_count`
  - evidence: 初期値は 1474560 バイト(30 本分の受信の窓 49152 バイト。moqt_chat のプロファイル では 56 本分の 2752512 バイト)です。数えるのは各ストリームの最大のオフセット(リセットされたストリームは最終サイズ)からストリームのヘッダーを引いた値です。開く前に断ったストリームは、最終サイズが届いた時点で数えます。
  - gap: 第三者の実装では確認していません。
- [x] WT17-062 (§5.4, §5.6.5) データを送りたいが、セッション単位のフロー制御のために送れないとき、サーバーは WT_DATA_BLOCKED カプセルを送るべきである。
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_data_limited_send_emits_data_blocked_once`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_open_uni_blocked_by_data_limit_sends_data_blocked`
- [x] WT17-063 (§5.4) WT_MAX_STREAM_DATA または WT_STREAM_DATA_BLOCKED カプセルを受け取った場合、サーバーはそれをセッションエラーとして扱わなければならない。
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_stream_level_flow_capsule_session_error`
  - evidence: セッションは WT_FLOW_CONTROL_ERROR(このセッションエラーのコードをドラフトは定めていない)と CONNECT ストリームの FIN で閉じます。
- [x] WT17-071 (§5.6.4) 受け取った WT_MAX_DATA の値が、前に受け取った Maximum Data の値(まだ受け取っていなければクライアントの SETTINGS_WT_INITIAL_MAX_DATA の値)を増やさない(同じ値か減少)場合、サーバーは WT_FLOW_CONTROL_ERROR エラーコードで WebTransport セッションを閉じなければならない。
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_data_equal_value_rejected`
  - test: `tests/app/wt_session_test.c` —
    `test_flow_control_max_data_decreasing_rejected`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_nonincreasing_flow_control_capsule_closes_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_initial_max_data_from_settings`

## §5.6 フロー制御のカプセル

- [~] WT17-078 (§5.6) フロー制御が有効な間、サーバーはデータを消費したりストリームを閉じたりするのに合わせて WT_MAX_DATA と WT_MAX_STREAMS のカプセルを送るべきであり、それらを送る前に WT_DATA_BLOCKED や WT_STREAMS_BLOCKED のカプセルを待ってはならない。
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_stream_end_raises_limit`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_consumed_data_raises_limit`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_long_lived_session`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_raise_retransmitted_after_loss`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_refused_raise_sent_on_tick`
  - test: `tests/app/srvrun_wtfc_wire_test.c` —
    `test_srvrun_wtfc_wire_stream_end_raises`
  - test: `tests/app/srvrun_wtfc_test.c` —
    `test_srvrun_wtfc_rejected_stream_owed`
  - test: `tests/app/srvrun_wtfc_pend_test.c` —
    `test_srvrun_wtfc_pend_long_refusals_keep_credit`
  - evidence: クライアントのストリームが終わるたび(断ったストリームも含む)に WT_MAX_STREAMS を 1 つ上げ、アプリが受け取ったバイト数が窓の半分進むたびに WT_MAX_DATA を「受け取ったバイト数 + 初期値」に上げます。カプセルは CONNECT ストリームの送信スロットに載り、失われると送り直します。スロットが受け付けなかった分は、次のステップか tick で送ります。
  - gap: 第三者の実装では確認していません。

## §6 セッションの終了

- [x] WT17-064 (§6) CONNECT ストリームが(正常にまたは突然に)閉じたとき、または WT_CLOSE_SESSION カプセルを送るか受け取ったときに、WebTransport セッションは終了したと見なさなければならない。
  - test: `tests/app/wt_session_test.c` — `test_close_from_established`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_reset_closes_wt_session`
  - test: `tests/app/srvrun_wtend_test.c` —
    `test_srvrun_wt_end_close_capsule_every_order`(HEADERS、カプセル、FIN がどの位置で分かれ、どの順序で届いても、セッションは 1 回だけ開いて 1 回だけ閉じる)
  - test: `tests/app/srvrun_wtend_test.c` —
    `test_srvrun_wt_end_reset_beside_another`, `test_srvrun_wt_end_reset_of_two_sessions`, `test_srvrun_wt_end_headers_and_reset`(RESET_STREAM が別のストリームのリセットや CONNECT の HEADERS と同じパケットで届いても、各セッションは 1 回だけ開いて 1 回だけ閉じる)
  - evidence: FIN はその手前のバイトがすべて届いてからセッションを終了させ、RESET_STREAM は直ちに終了させます。
- [x] WT17-065 (§6) セッションが終了したと知ったとき、エンドポイントはそのセッションに結びついたすべてのストリームについて、WT_SESSION_GONE エラーコードで送信側をリセットし、受信側の読み取りを中止しなければならない。WT_SESSION_GONE はプロトコルレベルの HTTP/3 エラーコードであり、そのままの値で送り、WebTransport のアプリケーションエラーコードの範囲にはマッピングしない。また、エンドポイントは新しいデータグラムを送ったり、新しいストリームを開いたりしてはならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_reset_resets_owned_wt_bidi_stream`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_reset_resets_owned_wt_uni_stream`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_session_close_stops_deferred_bidi`(ヘッダーを送りきる前のサーバーの双方向ストリームにも、セッションの終了で STOP_SENDING を送る)
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_session_close_stops_deferred_bidi_no_rx`(wt_streams[] が満杯で受信スロットのない双方向ストリームにも、STOP_SENDING を 1 回だけ送る)
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_reset_leaves_other_sessions_streams`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_send_datagram_to_requires_send_side_open`
  - evidence: CONNECT ストリームが閉じると、`srvrun_reset_wt_streams_for_session` が、閉じるセッションが持つすべての WT の双方向・単方向ストリーム(`wt_session_slot` で追跡)を WT_SESSION_GONE でリセットします。データグラムの送受信はそれとは別にセッションの状態で制限されます(9297-007/008)。
- [x] WT17-066 (§6) 詳しいエラーメッセージ付きでセッションを終了するために、アプリケーションは 32 ビットの Application Error Code と最大 1024 バイトのエラーメッセージを運ぶ WT_CLOSE_SESSION (0x2843) カプセルでそのメッセージを渡してもよい。
  - test: `tests/app/wtcapsule_test.c` — `test_wtcapsule_close_roundtrip`
  - test: `tests/app/wtcapsule_test.c` —
    `test_wtcapsule_close_encode_rejects_long_message`
- [x] WT17-067 (§6) WT_CLOSE_SESSION カプセルを送るとき、サーバーは直ちに CONNECT ストリームで FIN を送らなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_send_wt_close_seals_capsule_with_fin`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_close_session_latches_pending`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_drain_wt_close_pending_closes_session`
  - evidence: 公開 API の `wired_server_wt_close_session` がクローズの要求を保持し、`srvrun_drain_wt_close_pending` が WT_CLOSE_SESSION カプセルを CONNECT ストリームの最後の送信として封じるので、その後ろに FIN が続きます。カプセルは CONNECT ストリーム上の HTTP/3 DATA フレームの中で運ばれます(RFC 9297 3.2。[rfc9297.md](rfc9297.md) の 9297-024 を参照)。送信側は webtransport-go と照らし合わせて確かめました。
- [x] WT17-079 (§6) WT_CLOSE_SESSION カプセルを受け取ったとき、サーバーはそれへの応答として CONNECT ストリームを閉じるかリセットしなければならない。
  - test: `tests/app/srvrun_close_test.c` —
    `test_srvrun_close_peer_capsule_fins_connect`
  - test: `tests/app/srvrun_close_test.c` —
    `test_srvrun_close_peer_fin_fins_connect`
  - test: `tests/app/srvrun_close_test.c` —
    `test_srvrun_close_peer_capsule_and_fin_one_fin`
  - test: `tests/app/srvrun_close_test.c` —
    `test_srvrun_close_bad_capsule_resets_no_fin`
  - evidence: `srvrun_wt_connect_fin` は、このサーバーの側をストリームの現在の終端での FIN で 1 回だけ閉じます(クローズの本体が不正なときは、代わりにストリームをリセットします。WT17-072)。ループバックでのみテストしており、moq-playa との相互接続性のケース(`transport.closed`)はまだ再実行していません。
- [x] WT17-080 (§6) WT_CLOSE_SESSION カプセルのあとに CONNECT ストリームで追加のストリームデータを受け取った場合、サーバーはコード H3_MESSAGE_ERROR でそのストリームをリセットしなければならない。
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_data_after_close_same_frame_resets`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_data_after_close_later_frame_resets`
  - test: `tests/app/srvrun_wtsess_test.c` —
    `test_srvrun_wt_fin_after_close_no_reset`
  - evidence: クローズのあとに監視する CONNECT ストリームは接続ごとに 1 本です(`wired_srvloop_wt_watch`)。その間に別のセッションが閉じると、監視の対象はそちらに置き換わります。
- [x] WT17-068 (§6) WT_CLOSE_SESSION カプセルなしで CONNECT ストリームを正常に終了することは、エラーコード 0 と空のエラー文字列を持つ WT_CLOSE_SESSION カプセルで終了することと意味の上で同じでなければならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_reset_closes_wt_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_other_stream_reset_does_not_close_wt_session`
- [x] WT17-072 (§6) 受け取った WT_CLOSE_SESSION カプセルの Application Error Message が 1024 バイトを超えるか、有効な UTF-8 でない場合、サーバーはエラーコード H3_MESSAGE_ERROR で CONNECT ストリームをリセットしなければならない(WT17-064 により、これでセッションも終了する)。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_close_message_too_long_resets_and_closes`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_close_message_invalid_utf8_resets_and_closes`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_close_message_at_max_len_closes_session`
  - test: `tests/common/utf8_test.c` — `test_utf8_valid_ascii`
  - test: `tests/common/utf8_test.c` —
    `test_utf8_invalid_truncated_sequence`
- [x] WT17-073 (§6) アプリケーションが渡した WT_CLOSE_SESSION の Application Error Message を 1024 バイトの上限に切り詰めるとき、サーバーは上限以下で最後の UTF-8 の文字全体の境界で切り詰めなければならず、マルチバイトの並びを分割してはならない。
  - test: `tests/common/utf8_test.c` —
    `test_utf8_truncate_len_backs_off_before_split_sequence`
  - test: `tests/common/utf8_test.c` —
    `test_utf8_truncate_len_keeps_sequence_ending_at_cap`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_close_session_truncates_at_utf8_boundary`
- [x] WT17-081 (§6) WT_CLOSE_SESSION を送り、QUIC 接続を閉じるつもりのとき、サーバーは CONNECTION_CLOSE を送る前に、すべての CONNECT ストリームが相手によって閉じられるまで待つべきである。
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_shutdown_waits_for_connect_close`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_shutdown_wait_ends_on_reset_or_closing`
  - evidence: グレースフルシャットダウン(srvrun_loop)では、GOAWAY のドレインのあとにすべての生きているセッションに WT_CLOSE_SESSION を送り、相手がそれらの CONNECT ストリームを閉じるまで(上限は SRVRUN_WT_CLOSE_MS の 2 秒)処理を続けてから、H3_NO_ERROR の CONNECTION_CLOSE を送ります。エラーによるクローズは即座のままです。

## §7.1 ドラフト版のネゴシエーション

- [~] WT17-084 (§7.1) クライアントの SETTINGS を受け取ったとき、サーバーはクライアントが送った SETTINGS_WT_ENABLED のコードポイントから、その接続で使う WebTransport の版を 1 つ選ばなければならない。
  - test: `tests/app/wtver_test.c` —
    `test_wtver_select_table`
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_h3ctrl_wt_draft_select`
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_connect_before_settings_takes_draft`
  - evidence: 版は接続ごとに 1 回だけ決まり、その接続のすべてのセッションが共有します。SETTINGS より先に届いた CONNECT は保留し(WT17-009)、SETTINGS が届いてから処理します。
  - gap: 第三者のクライアントのバイト列で確かめたのは、-17 を選ぶ場合(WT17-085)だけです。
- [x] WT17-085 (§7.1) クライアントの SETTINGS がコードポイント 0x20b8933b の SETTINGS_WT_ENABLED を含む場合、サーバーは -17 を選ばなければならない。
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_peer_settings_select_d17`
  - test: `tests/app/wt17_peer_golden.h` — `wt17_ngtcp2_ctrl`
  - test: `tests/app/wtver_test.c` —
    `test_wtver_select_table`
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_h3ctrl_wt_draft_select`
  - evidence: `wt17_ngtcp2_ctrl` は ngtcp2 のクライアントが interop テストケース `handshake` で送った制御ストリームのバイト列です。0x20b8933b と 0x2c7cf000 の両方を含みます。0x2c7cf000 や draft-07 までの設定が一緒にあっても -17 を選びます。
- [~] WT17-086 (§7.1) クライアントの SETTINGS が 0x20b8933b を含まず、サーバーがサポートするドラフト版のコードポイントを含む場合、サーバーはそのうち最も新しい版を選ばなければならない。
  - test: `tests/app/wtver_test.c` —
    `test_wtver_select_table`
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_h3ctrl_wt_draft_select`
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_signal_after_d16_settings_frame_error`
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_connect_before_settings_takes_draft`
  - evidence: 当てはまるコードポイントは 0x2c7cf000 だけです。-15 と -16 はこのコードポイントを共有していてワイヤ上で区別できないので、-16 として扱います。draft-07 までの設定(0x2b603742、0xc671706a)が一緒にあっても -16 を選びます。
  - gap: 選んだ版がワイヤ上に表れるのは 0x41 の位置違反のエラーコード(WT17-035)だけで、第三者のクライアントでは観測していません。
- [~] WT17-087 (§7.1) クライアントの SETTINGS が SETTINGS_WT_ENABLED のコードポイントを 1 つも含まない場合、サーバーは -17 を選ばなければならない。
  - test: `tests/app/wtver_test.c` —
    `test_wtver_select_table`
  - test: `tests/app/srvloop_test.c` —
    `test_srvloop_h3ctrl_wt_draft_select`
  - test: `tests/app/srvrun_wth3_test.c` —
    `test_srvrun_wth3_signal_after_d07_settings_frame_error`
  - evidence: SETTINGS_WT_ENABLED のコードポイントも draft-07 までの設定も送らない接続では、-17 を選びます(`wtver_select(0) == WTVER_D17`)。draft-07 までの設定(0x2b603742 か 0xc671706a)だけを送った接続は、-17 ではなく draft-07 として扱います(`wtver_select(4) == WTVER_D07`)。
  - gap: draft-07 までの設定だけを送る接続を draft-07 として扱うのは、この要件からの意図した逸脱で、古いクライアントに合わせたものです。Firefox のクライアントのイメージは SETTINGS_WT_ENABLED のコードポイントを持たず、0x2b603742 を持ちます。観測できる違いは 0x41 の位置違反のエラーコード(WT17-035)だけで、第三者のクライアントでは観測していません。

## §8 セキュリティに関する考慮事項

- [x] WT17-082 (§8) サーバーは、届くストリームやデータグラムの数など、WebTransport の機能の使用状況を追跡し、その使用に上限を設けるべきである。
  - test: `tests/app/srvrun_test.c` — `test_srvrun_wt_usage_counters_exposed`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_stream_churn_bounded_by_slot_table`
  - vuln: V-0494, V-0512
- [x] WT17-083 (§8) サーバーは、接続を共有する各セッションに送信とストリームを開くためのリソースを妥当な割合で配る公平性の仕組みを実装するべきである。
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_fair_pass_equal_per_session`
  - test: `tests/app/srvrun_wtflow_test.c` —
    `test_srvrun_wt_open_capped_per_session`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_sched_equal_flows_share`
  - evidence: 各送信パスで、送れるストリームを持つすべてのセッションが同じ数のスライス(それらのセッションの送れる数の最小値)を送り、自分のストリームの間で順に回します。1 つのセッションが持てるのは、接続の内部処理が空けている送信スロット表のうち、均等に分けた分までです。

## §9.5 HTTP/3 エラーコードの登録

- [x] WT17-074 (§9.5) WT_BUFFERED_STREAM_REJECTED と WT_SESSION_GONE は IANA の "HTTP/3 Error Code" レジストリに登録された HTTP/3 レベルのエラーコードであり、サーバーはそれらをそのままの値で送らなければならず、WebTransport のアプリケーションエラーコードの範囲にマッピングしてはならない。
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_wt_bidi_stream_buffer_full_sends_reset`
  - test: `tests/app/srvrun_test.c` —
    `test_srvrun_connect_stream_reset_resets_owned_wt_bidi_stream`

## 対象外

このサーバー SDK が実装しない、クライアントだけ・中継者だけの要件と参考情報の要件です。カバレッジの分母から除いています。

- (§2.1.1) QPACK の静的な展開と Huffman 復号のサポート。RFC 9204 の台帳で追跡しています。
- (§2.1.2) draft-ietf-webtrans-http2 が定義する、カプセルを使って 1 本のストリームの上で WebTransport を運ぶプロトコル("webtransport" HTTP/2 アップグレードトークンの変種)と、この文書のプロトコルを優先する SHOULD。この文書のネイティブなストリームへの対応付けとは別のプロトコルであり、HTTP/3 専用というこの SDK の範囲の外です。
- (§3.1) クライアントの義務: 1 より大きい SETTINGS_WT_ENABLED を H3_SETTINGS_ERROR として扱うこと、サーバーの設定より前にセッションを試みないこと、サポートする各ドラフト版とこの文書の版の SETTINGS_WT_ENABLED を送ること、サーバーの要件が満たされないときにセッションを確立しないこと、任意の WT_REQUIREMENTS_NOT_MET でのクローズ。クライアントの動作です。
- (§3.2) ブラウザーのクライアントが Origin を送る義務、3xx のリダイレクトに自動で従わないこと、前の接続から保持したこの文書の設定の値を捨てること。クライアントの動作です。
- (§3.2) サーバーが、前に送った設定の値と比べずに 0-RTT を受け入れること。任意の緩和("A server can therefore accept 0-RTT regardless of ...")で、サーバーへの MUST はありません。この SDK は使わず、-16 の規則(WTH3-019。下げていれば 0-RTT を断る)を -17 のクライアントにも当てます。0-RTT を断るのはいつでも許されます。この文書の設定の値はコンパイル時の定数なので、WebTransport を広告し続けるかぎり、2 つの規則の結果は同じです(`tests/app/h3settings_control_settings_test.c` の `test_h3settings_zerortt_remembered_ok`)。
- (§3.2) 0-RTT で届いた拡張 CONNECT を断ること。0-RTT でセッションを始めないのはクライアントの義務で、サーバーへの要件はありません。0-RTT は既定で無効(`wired_srvboot_id.early_data`)です。有効にしたサーバーは、0-RTT で届いたかどうかでリクエストを分けないので、0-RTT の CONNECT もほかのリクエストと同じように処理します。
- (§3.3) アプリケーションプロトコルのネゴシエーションを必須とするサーバーが、適切な WT-Available-Protocols のない、または不正な形式の WT-Available-Protocols を持つリクエストを拒否すること。この SDK が提供しない任意(MAY)の厳格モードです。ネゴシエーションはオプトインで、拒否はしません。
- (§3.3) クライアント側での WT-Available-Protocols ヘッダーの組み立てと、不正な WT-Protocol のレスポンスに対する WT_ALPN_ERROR でのセッションのクローズ。クライアントの動作です。
- (§3.4) 同じ接続上のほかのセッションやリクエストと比べて WebTransport セッションの優先度を決めるときの、エンドポイント間のやり取りに関する懸念。定性的な指針であり、直接テストできるサーバーの動作ではありません。
- (§4.1) "Pooling" トランスポートプロパティーで、本当のプーリングのサポートの代わりにクォータのヘッダーを使う方法。任意(MAY)の補足であり、この SDK では、すでに確かめているセッション数の上限の動作(WT17-052/054/055)とは別のコード経路として実装していません。
- (§4.3) クライアントが開く双方向ストリームで 0x41 のシグナルを送るクライアントの義務。クライアントの動作です(サーバーの認識は WT17-034)。
- (§4.4) アプリケーションが Reliable Size にヘッダーより後ろのオフセットを足す API(draft-ietf-webtrans-overview-14 §4.3 の "abort send side" のオフセット)。§4.4 が求めるのは「ヘッダーのサイズに、アプリケーションが渡したオフセットを足す」ことで、オフセットを渡す手段そのものは MUST ではありません。overview は "The sender can indicate an offset"、省略時は 0 としています。`wired_server_wt_stream_reset` はオフセットを受け取らないので、常に 0 です(WT17-038)。
- (§4.4) 中継者が RESET_STREAM、RESET_STREAM_AT、STOP_SENDING を同じフレーム型とエラーコードで転送することと、RESET_STREAM_AT を転送するときに WebTransport ヘッダーより後ろの Reliable Size を保つこと。中継者の動作です。
- (§4.6) クライアントが CONNECT を送る前にサーバーの SETTINGS を待つこと。クライアントの動作です(サーバー側の保留は WT17-009)。
- (§4.7) GOAWAY を受け取ったクライアントが、新しいセッションのために新しい接続を開くこと。クライアントの動作です。
- (§5.1) フロー制御が有効でないときに、クライアントが 2 つ以上のセッションを試みないこと。クライアントの動作です(サーバー側の拒否は WT17-052)。
- (§5.2) クォータの方針を伝えるレート制限のヘッダーフィールド(I-D.ietf-httpapi-ratelimit-headers)。この SDK が実装しない別のドラフトです。
- (§5.6.1-§5.6.5) 中継者に固有の、フロー制御のカプセルの消費と表現し直しの動作。この SDK はエンドポイントであり、WebTransport の中継者ではありません。
- (§7) 現在ネゴシエートしているドラフトのコードポイントより先の、将来の WebTransport のバージョンに関する考慮事項。将来に向けた指針であり、このドラフト自身の実装への要件ではありません。
- (§8) クライアント側でのセッション数の自主的な制限と、不審な動きに対する任意(MAY)の H3_EXCESSIVE_LOAD でのクローズ。クライアントの動作、または任意の要件です。`H3_EXCESSIVE_LOAD` は定義されています(RFC 9114)が、ここでは使っていません。
- (§8) フロー制御が有効でない接続では、HTTP のレスポンスを待つアプリケーションがデッドロックしうるという注意。助言であり、サーバーへの要件ではありません。
