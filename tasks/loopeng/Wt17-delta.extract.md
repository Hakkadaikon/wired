closed (2026-12-11), successor: docs/features/draft-webtrans-http3-17.md
# 抽出台帳: Wt17 (draft-ietf-webtrans-http3 -16 → -17 の差分だけ)

元仕様: draft-ietf-webtrans-http3-17 / `tasks/specs/draft-ietf-webtrans-http3-17.txt`(行番号 L は特記なければこのファイル)。旧版: `tasks/specs/draft-ietf-webtrans-http3-16.txt`(「-16 Lnnn」と書く)。差分: `tasks/specs/draft-ietf-webtrans-http3.16-17.diff`(データとして読んだ。改ページのノイズが多いので、両 txt を段落単位で突き合わせた結果と照合した)。
走査アンカー: 段落差分の `+`/`-` 段落(規範語 grep + 記述文 + IANA 表の値)。-17 の章立て: §3.1 L360-、§3.2 L478、§4.3 L754、§4.4 L809、§4.6、§5.6.1 L1293、§5.6.2 L1316、§5.6.4 L1435、§7.1 L1649、§8、§9.2 L1819。

版の共存(repo 規則 `.claude/skills/spec-freshness/SKILL.md` L50: WebTransport は -15/-16 を並べて引く draft なので MoQT 規則=-17 は置き換えでなく**追加**): -15 と -16 は SETTINGS_WT_ENABLED が同じ 0x2c7cf000(-15/-16 §9.2)で、ワイヤ上は区別できない。-17 は §9.2 の値を 0x20b8933b に変えた(§7.1 L1654「incompatible changes define distinct codepoints」)ので、-17 は -16 とワイヤ非互換の別版として足す。

今の SDK の版の選び方: SETTINGS では選ばない。サーバは WT を広告するとき(`in->wt_max_sessions` が 0 でないとき、つまり `control_settings.c:52-58` の advertise_wt のとき)に限り、WT 用の 3 世代(0xc671706a draft-07 max-sessions、0x2b603742 draft-02、0x2c7cf000 -15/-16)をまとめて送る(`src/app/http3/core/h3settings/settings_build.c:46-59` append_wt_max_sessions。冒頭の `if (!in->wt_max_sessions) return;` で条件付き)。クライアントの SETTINGS_WT_ENABLED も 0x2b603742/0xc671706a も読まない(`src/app/http3/server/srvloop/priority_ctrl_frames.c:71-80` は重複・予約 id の検査と、WT_INITIAL_* 3 つ・field-section・H3_DATAGRAM・QPACK 容量の latch だけ)。世代の分岐は `:protocol` トークンで行う: "webtransport-h3" なら -15+ 扱い(reset_stream_at 必須など、`src/app/http3/server/srvrun/srvrun_wt_protocol.c:97-101`)。draft-07 扱いは「"webtransport-h3" ではない」こと、つまり `!srvrun_wt_protocol_is_h3(...)` で決まる(`srvrun_dispatch.c:138`。"webtransport" トークンそのものの受理は `srvrun_wt_protocol.c:108-112`)。

EARS は SHALL だけで書く。原文の MAY/SHOULD・記述文は型の横に原文の語を残す。各行の「現状」は src/ を読んだ結果で、満たす / 満たさない / 対象外 / 一部満たす のどれか(サーバに義務がない行と、決定で見送った行は「対象外」とし、理由を添える)。この SDK はサーバ専用(`request_parse_frames.c:19-21` "this SDK is server-only")。

## 台帳

- [x] S-001 §9.2 L1824-1826 「Setting Name: SETTINGS_WT_ENABLED / Value: 0x20b8933b」(-16 L: 0x2c7cf000) [コードポイント]
      → WHERE WebTransport is configured, the system SHALL send SETTINGS_WT_ENABLED=1 under 0x20b8933b in addition to 0x2c7cf000. (optional)
      現状: 満たさない。`settings_build.c:21` は 0x2c7cf000 だけ。足すと送る対が 13 になり `src/app/http3/core/h3/frame.h:77` H3_SETTINGS_MAX 12 を超える(設計メモ 1)。
- [x] S-002 §3.1 L376-378 「SETTINGS_WT_ENABLED has no meaning when sent by a client; a server MUST ignore it.」+ L380-382 RFC editor 注「Servers that advertise draft versions ... do not ignore」
      → WHEN a client's SETTINGS carries SETTINGS_WT_ENABLED under any codepoint, the system SHALL NOT treat its value as an error and SHALL use it only for version selection (S-008). (event)
      現状: 前半は満たす(値は見ず、`priority_ctrl_frames.c:62-65` の重複・予約検査だけ)。後半(選択に使う)は満たさない=S-008。
- [x] S-003 §3.1 L437-441 「clients MUST also send SETTINGS_WT_ENABLED for each draft version they support, and for the version described in this document if they support it」(-16: draft-specific codepoint を 1 つ)
      → The system SHALL NOT require a client to send any SETTINGS_WT_ENABLED codepoint before accepting a WebTransport session. (ubiquitous)
      現状: 満たす。`srvrun_dispatch.c:120-139` の受け入れ条件は SETTINGS_H3_DATAGRAM・max_datagram_frame_size・reset_stream_at だけ。送る義務自体はクライアントの動作で対象外。
- [x] S-004 §3.2 L536-544 「a client MUST discard any values for the settings defined in this document (Section 9.2) that it retained ... A server can therefore accept 0-RTT regardless of the values it previously sent」
      → WHERE the selected version is -17, the system MAY accept 0-RTT without comparing the §9.2 settings against the prior connection's. (optional, 原文 MUST はクライアント側)
      現状: 対象外(サーバの義務ではない MAY。決定: 使わず -16 の規則を維持、設計メモ 2)。`src/app/http3/core/h3settings/control_settings.c:103-116` wt_flow_limits_compatible が「下げない」を今も検査。0-RTT 受け入れ時点ではクライアントの版が分からない(設計メモ 2)。
- [x] S-005 §3.2 削除: -16 L528-533 「If the server accepts 0-RTT, the server MUST NOT reduce these initial flow control values ... A client MUST close the connection with H3_SETTINGS_ERROR if ...」
      → WHILE -15/-16 clients may resume, the system SHALL keep the SETTINGS_WT_INITIAL_* values it sends non-decreasing across resumptions. (state)
      現状: 満たす(値はコンパイル時定数 `control_settings.c:55-57`)。-17 では MUST が消えたが -16 を残す限り維持(WTH3-019 は [~] のまま)。
- [x] S-006 §4.3 L803-805 「MUST NOT send WT_STREAM as a frame type on HTTP/3 streams other than as the very first bytes sent by the initiator of a bidirectional stream」(-16 L789-790: "of a request stream")
      → The system SHALL send 0x41 only as the first bytes of a bidirectional stream it initiated. (ubiquitous)
      現状: 満たす。サーバ開始 bidi の先頭だけに書く(WTH3-033、`srvrun_wt.c:110-123` の wired_wtwire_signal_put と同じヘッダ)。-17 で「サーバ開始 bidi の先頭」が明文で合法になった(-16 の "request stream" では曖昧だった)。
- [x] S-007 §4.3 L805-807 「Receiving this frame type in any other circumstances MUST be treated as a connection error of type H3_FRAME_UNEXPECTED.」(-16: H3_FRAME_ERROR) [エラーコード]
      → IF 0x41 arrives as a frame type anywhere but a client-initiated bidi stream's offset 0, THEN the system SHALL close with H3_FRAME_UNEXPECTED when -17 is selected and H3_FRAME_ERROR when -16 is selected. (unwanted)
      現状: 満たさない(全版 H3_FRAME_ERROR)。送り元 4 箇所: `src/app/http3/request/h3reqdrive/request_parse_frames.c:14-26`(code 2)、`src/app/http3/server/srvrun/srvrun_aead.c:35-45`(req_frame_error==2 → H3_FRAME_ERROR)、`srvrun_wt_capsule.c:114-118`(BODYWIN_WT_SIGNAL)、`priority_ctrl_frames.c:139`(制御ストリーム)。版が未確定の時点の扱いは H3_FRAME_UNEXPECTED(決定 Q2)。
- [x] S-008 §7.1 L1662-1665 「A server that supports draft versions uses the SETTINGS_WT_ENABLED codepoints that a client sends to select a version.」
      → WHEN the client's SETTINGS frame arrives, the system SHALL record one selected WebTransport version for the connection from the client's SETTINGS_WT_ENABLED codepoints. (event)
      現状: 満たさない。接続単位の版の状態が無い(`src/app/http3/server/srvloop/` の h3peer に WT_ENABLED の latch なし)。CONNECT はクライアント SETTINGS まで保留されるので(WTH3-009、`srvrun_dispatch.c:120-122` srvrun_wt_settings_ready)セッション確立前には必ず決まる。入力・出力の全域表は設計メモ 6。
- [x] S-009 §7.1 L1667-1669 「An endpoint that supports both a draft version and the version described in this document also sends SETTINGS_WT_ENABLED with a value of "1" using the codepoint in Section 9.2.」
      → WHERE both -16 and -17 are supported, the system SHALL send both the 0x2c7cf000 and the 0x20b8933b SETTINGS_WT_ENABLED pairs with value 1 in one SETTINGS frame. (optional)
      現状: 満たさない(S-001 と同じ箇所)。
- [x] S-010 §7.1 L1672-1673 「If the client sends the codepoint in Section 9.2, the server selects the version described in this document.」
      → IF the client's SETTINGS contains id 0x20b8933b, THEN the system SHALL select -17. (unwanted)
      現状: 満たさない(S-008)。値が 1 でなくても id があれば -17(決定 Q3、設計メモ 8)。
- [x] S-011 §7.1 L1683-1685 「Otherwise, if the client sends codepoints for draft versions that the server supports, the server selects the highest of those versions.」
      → IF the client's SETTINGS lacks 0x20b8933b but contains 0x2c7cf000, THEN the system SHALL select -16 (the higher of -15/-16, which share the codepoint), whether or not a draft-07 setting is also present. (unwanted)
      現状: 満たさない(S-008)。-15 と -16 は区別できないので -16 を選ぶ。0x2b603742/0xc671706a は SETTINGS_WT_ENABLED ではないので、§7.1 の「最も高い draft のコードポイント」の候補にはならない(設計メモ 6 の表)。
- [x] S-012 §7.1 L1687-1688 「Otherwise, the server selects the version described in this document.」
      → IF the client's SETTINGS contains neither SETTINGS_WT_ENABLED codepoint nor a draft-07-era setting (0x2b603742 / 0xc671706a), THEN the system SHALL select -17. (unwanted)
      → IF the client's SETTINGS contains neither SETTINGS_WT_ENABLED codepoint but contains a draft-07-era setting, THEN the system SHALL keep draft-07 behaviour for the connection. (unwanted, 決定 Q1)
      現状: 満たさない(S-008)。0x2b603742/0xc671706a を受信側で latch していない(`priority_ctrl_frames.c:71-80`)。全域表は設計メモ 6。
- [x] S-013 §7.1 L1653-1660 「Draft versions that introduce incompatible changes define distinct SETTINGS_WT_ENABLED codepoints ... sends SETTINGS_WT_ENABLED once for each distinct codepoint.」(-16: each draft version defines a distinct codepoint)
      → The system SHALL send each distinct SETTINGS_WT_ENABLED codepoint at most once, even when several supported drafts share it. (ubiquitous)
      現状: 満たす(-15/-16 共通の 0x2c7cf000 を 1 回だけ、`settings_build.c:56-58`)。0x20b8933b を足しても重複しない。
- [x] S-014 §4.4 L862-868 「MUST use the RESET_STREAM_AT frame ... with a Reliable Size set to the size of the WebTransport header on that stream plus any offset provided by the application」(-16: "at least the size of the WebTransport header") [ワイヤ形式: Reliable Size の値]
      → WHEN the application resets a WT data stream with a reliable offset, the system SHALL send RESET_STREAM_AT with Reliable Size = header length + that offset. (event)
      現状: 対象外(offset API は見送り、決定 Q6)。アプリが offset を渡せないので offset は常に 0 で、その場合の MUST は満たす。`srvrun_wt.c:110-123` srvrun_wt_reset_hdr はヘッダ長固定、`srvrun.h:935` wired_server_wt_stream_reset は code だけを受ける(設計メモ 3)。
- [x] S-015 §4.4 L862-868 + draft-ietf-quic-reliable-stream-reset-11 §5(Reliable Size 0 の RESET_STREAM_AT は RESET_STREAM と同等)の帰結: クライアント開始 bidi のサーバ送信半分はヘッダ 0
      → IF the reset stream's server-sent half carries no WT header and the offset is 0, THEN the system SHALL send RESET_STREAM. (unwanted)
      現状: 満たす(`srvrun_wt.c:101-106` srvrun_wt_reset_at_ok の `stream_id & 1`、`srvrun_wt.c:147-156` rel==0 で RESET_STREAM)。offset 対応後は offset>0 で RESET_STREAM_AT が要る(設計メモ 3)。
- [x] S-016 §4.4 L872-874 「An error code in the WT_APPLICATION_ERROR range MUST be delivered unchanged ... by endpoints delivering to the application.」(-16: "The error code from a WebTransport stream reset MUST be delivered unchanged")
      → WHEN a RESET_STREAM, RESET_STREAM_AT or STOP_SENDING with a code in the WT_APPLICATION_ERROR range arrives, the system SHALL deliver the unmapped 32-bit application code unchanged. (event)
      現状: 一部満たす。RESET_STREAM / RESET_STREAM_AT は満たす(`srvrun_peer.c:107-120` srvrun_deliver_wt_reset、rawq_reset_code_in で範囲写像)。STOP_SENDING は満たさない: 受信した STOP_SENDING はアプリへ届かない。サーバ内部で送信側を止めるのに使うだけ(`srvrun_wt.c:172` 付近の srvrun_wt_abort_reset、`srvrun_answer.c:134-150`)で、アプリ向けのコールバックは `srvrun.h` の wt_on_* 7 つ(datagram, stream_data, session, stream_reset, session_close, session_draining, stream_credit)のどれも STOP_SENDING を運ばない。-17 は MUST を WT_APPLICATION_ERROR の範囲内の全コードに広げたので、この欠落は MUST 違反。決定: 実装する(設計メモ 10)。範囲外のコードは S-017 の SHOULD。
      訂正(2026-12-11): 上の「STOP_SENDING は満たさない」は読み落としで、抽出の時点のコードも満たしていた。受信した STOP_SENDING は `wt_on_stream_reset` でアプリへ届く(`dispatch_max.c` の `srvloop_gather_one_wt_reset` → `srvrun_peer.c` の `srvrun_deliver_one_wt_reset`、送信スロット側は `srvrun_stream.c` の `srvrun_wtsend_stop_notify`)。新しいコールバックは足していない(決定 (e))。`test_srvrun_wt_stop_sending_mapped_delivers_app_error_code` が固定する(`93e287675`、`0927b2dda`)。
- [x] S-017 §4.4 L883-888 「If a RESET_STREAM, RESET_STREAM_AT, or STOP_SENDING frame is received with an error code outside the range ... SHOULD deliver this to the application as a stream reset with no application error code.」(-16: RESET_STREAM_AT なし)
      → IF a RESET_STREAM_AT arrives with a code outside the WT_APPLICATION_ERROR range, THEN the system SHALL deliver a stream reset with no application error code. (unwanted, 原文 SHOULD)
      → IF a STOP_SENDING arrives on a WT data stream with a code outside the WT_APPLICATION_ERROR range, THEN the system SHALL report it to the application with no application error code. (unwanted, 原文 SHOULD)
      現状: RESET_STREAM_AT は満たす(`dispatch_queue.c:207-217` srvloop_wt_reset_frame が RESET_STREAM_AT を RESET_STREAM と同じ経路へ畳む → S-016 と同じ写像)。ただし RESET_STREAM_AT × 範囲外コードの専用テストは無い(WTH3-040 のテストは RESET_STREAM)。STOP_SENDING は満たさない(アプリへ届かない、S-016)。WTH3-040 は文面に STOP_SENDING を含むのに [x] で、STOP_SENDING 側はテストも実装も無いギャップ(設計メモ 10)。
      訂正(2026-12-11): 「STOP_SENDING は満たさない」は誤り。S-016 の訂正と同じ経路で、範囲外のコードの STOP_SENDING はアプリのエラーコードなしのリセットとして届く。無かったのはテストだけで、`test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code` と `test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code` を足した(`93e287675`、`0927b2dda`)。
- [x] S-018 §4.4 L875-882 中継者: RESET_STREAM_AT も同じフレーム型で転送し、Reliable Size はヘッダ後のデータ量を保つ(ヘッダ長は hop ごとに違ってよい)
      → (対象外) The system is an endpoint, not an HTTP intermediary. (—)
      現状: 対象外。MoQT リレー(`srvrun.h:920` 付近の relay 用リセット)はアプリ層の中継で、WT ストリームを hop 間で転送しない。
- [x] S-019 §4.6 L936-944 「Rejecting a buffered stream does not affect the session it was intended for. ... An endpoint can open new streams for the session to resend any data that was rejected.」(新設・記述文)
      → WHEN the system rejects a buffered stream with WT_BUFFERED_STREAM_REJECTED, the session it named SHALL stay in its current state. (event)
      現状: 満たす。`srvrun_refuse.c:40-50` はストリームだけをリセットし、セッションは閉じない(WTH3-045)。サーバ自身は 2xx 送信後にしかストリームを開かないので、2xx 前のサーバ発ストリームの拒否は起きない。
- [x] S-020 §5.6.2 L1366-1373 「does not increase the Maximum Streams value previously received, or the corresponding initial value (SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI or ..._UNI) if no WT_MAX_STREAMS capsule of that type has been received, it MUST close the WebTransport session with a WT_FLOW_CONTROL_ERROR」
      → IF the first WT_MAX_STREAMS of a direction does not exceed the client's SETTINGS_WT_INITIAL_MAX_STREAMS_* for it, THEN the system SHALL close the session with WT_FLOW_CONTROL_ERROR. (unwanted)
      現状: 原則満たす(`srvrun_start.c:40-49` srvrun_wt_seed_limits が SETTINGS 値を基準として wired_wt_session_set_max_streams に入れる)。ただし決定済みの逸脱 `srvrun_start.c:24-31` srvrun_wt_streams_seed_cap(proxygen 対策で基準を 2^60 にする)が -17 の明文 MUST と衝突する(設計メモ 4、決定 Q4: 受信の基準を SETTINGS の値として別に持つ)。
- [x] S-021 §5.6.4 L1478-1484 「does not increase the Maximum Data value previously received, or the value of SETTINGS_WT_INITIAL_MAX_DATA if no WT_MAX_DATA capsule has been received, it MUST close the WebTransport session with a WT_FLOW_CONTROL_ERROR」
      → IF the first WT_MAX_DATA does not exceed the client's SETTINGS_WT_INITIAL_MAX_DATA, THEN the system SHALL close the session with WT_FLOW_CONTROL_ERROR. (unwanted)
      現状: 満たす(`srvrun_start.c:48` set_max_data(s, v[2]) で基準化。SETTINGS 不在=0 なので 0 の capsule は拒否、正の値は受理)。
- [x] S-022 §5.6.1 L1304-1308 中継者がフロー制御の上限を言い直すとき「as long as each capsule it sends increases the corresponding limit on that connection」
      → (対象外) The system is not a WebTransport intermediary. (—)
      現状: 対象外(台帳の対象外節 §5.6.1-§5.6.5 と同じ理由)。ただし自分が送る WT_MAX_* も単調増加であることは既存要件(WTH3-078)。
- [x] S-023 §8 L1756-1764 「When flow control is not enabled, a WebTransport session is limited only by the stream and data limits of the underlying QUIC connection ... can deadlock. ... can avoid this by enabling flow control, or by using a separate connection」(新設・記述文)
      → WHILE flow control is not enabled on a connection, the system SHALL keep serving non-WebTransport requests on that connection within the QUIC limits. (state, 原文は助言)
      現状: 規範なし。サーバは常に 0 でない SETTINGS_WT_INITIAL_* を送り(`control_settings.c:52-58`)、有効化はクライアント次第(`srvrun_wt_slot.c:93-96`)。フロー制御無効時の 1 セッション制限は WTH3-052/055。背景として記録するだけ。

編集のみ(要件・ワイヤ・定数・エラーコードに変化なし):
§2.2 L315 サーバの識別を「authority + path(RFC 3986)」から「HTTPS URI(HTTP §4.2.2)」へ言い換え(`:scheme` https 必須は既存 WTH3-011、`srvrun_wt_protocol.c` wt_scheme_https)/ §3.3 重複した "The client MAY include a WT-Available-Protocols header field in the CONNECT" の削除 / §4.3 二段落を一段落へ結合 / §9.2 登録項目 "Specification" → "Reference / Change Controller / Contact" / §9.6 WT_MAX_STREAMS 行の改行 / 参考文献の版上げ(OVERVIEW -12→-13、RESET-STREAM-AT -09→-11、WEBTRANS-H2 -14→-15)と RFC3986 の削除 / 目次・索引・日付。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001    | WT17-001 | - | `test_h3settings_build_h3_datagram_and_wt_enabled`、`test_h3settings_control_settings_advertises_wt`(`c8132c511`) |
| S-002    | WT17-088 | - | `test_srvloop_h3ctrl_wt_draft_select`(値 2、0、0x3fffffff の行。`2599786b0`) |
| S-003    | WT17-007 | - | WT17-007 の 4 テスト(`test_srvrun_wt_settings_h3_datagram_required` ほか)。WT_ENABLED 無しのクライアントで確立することだけを見る専用のテストは確かめていない |
| S-004    | 対象外(-17 の台帳の対象外節。-16 の規則を維持、設計メモ 2) | - | - |
| S-005    | WTH3-019(-16 側に残す。WT17-019 は欠番)| - | `test_h3settings_zerortt_compatible_wt_flow_control_lowered_rejected` |
| S-006    | WT17-033 | - | `test_wtwire_signal_put_bidi` と WT17-033 のテスト |
| S-007    | WT17-035 `[~]`(第三者では未観測) | なし(TDD、設計メモ 6 の出力列) | `test_wtver_signal_error_by_draft`、`test_srvrun_wt_signal_frame_after_headers_closes_d17`、`test_srvrun_on_body_wt_signal_frame_error_d17`、`test_srvrun_connect_stream_wt_signal_closes_d17`、`test_srvrun_wth3_signal_before_settings_unexpected`、`test_srvrun_wth3_signal_after_d16_settings_frame_error`、`test_srvrun_wth3_signal_after_d07_settings_frame_error`(`692386ca9`、`2599786b0`) |
| S-008    | WT17-084 `[~]` | なし(経路は TDD、設計メモ 6) | `test_wtver_select_table`、`test_srvloop_h3ctrl_wt_draft_select`、`test_srvrun_wth3_connect_before_settings_takes_draft`(`692386ca9`、`2599786b0`) |
| S-009    | WT17-008 `[~]` | - | S-001 と同じ |
| S-010    | WT17-085 | なし(TDD) | `test_srvrun_wth3_peer_settings_select_d17`(ngtcp2 の `wt17_ngtcp2_ctrl`、`bc9c692c4`)、`test_wtver_select_table` |
| S-011    | WT17-086 `[~]` | なし(TDD) | `test_wtver_select_table`、`test_srvrun_wth3_signal_after_d16_settings_frame_error` |
| S-012    | WT17-087 `[~]` | なし(TDD) | `test_wtver_select_table`、`test_srvrun_wth3_signal_after_d07_settings_frame_error` |
| S-013    | WT17-008 `[~]` | - | `test_h3settings_build_h3_datagram_and_wt_enabled` |
| S-014    | WT17-038(offset API は見送り、決定 Q6)| - | WT17-038 のテスト(offset 0 の場合だけ) |
| S-015    | WT17-038 | - | `test_srvrun_wt_reset_stream_at_fallbacks` |
| S-016    | WT17-036、WT17-039(STOP_SENDING は既存の `wt_on_stream_reset` で届く。訂正は台帳の S-016) | - | `test_srvrun_wt_reset_mapped_delivers_app_error_code`、`test_srvrun_wt_stop_sending_mapped_delivers_app_error_code`(`93e287675`、`0927b2dda`) |
| S-017    | WT17-040 | - | `test_srvrun_wt_reset_unmapped_delivers_no_app_error_code`、`test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code`、`test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code`(`93e287675`、`0927b2dda`) |
| S-018    | 対象外 | - | - |
| S-019    | WT17-045 | - | WT17-045 のテスト |
| S-020    | WT17-069 | - | `test_flow_control_max_streams_baseline_separate_from_send_cap`、`test_srvrun_wt_data_only_peer_streams_capsule_accepted`、`test_srvrun_wt_streams_capsule_equal_to_settings_closes`(`32c692bde`) |
| S-021    | WT17-071 | - | `test_flow_control_max_data_equal_value_rejected`、`test_srvrun_wt_initial_max_data_from_settings` |
| S-022    | 対象外 | - | - |
| S-023    | 背景(要件なし)| - | - |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001..S-023)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: 段落差分の全 25 ハンク(題名・日付・目次・索引を含む)を S-ID か編集のみのリストへ割り当てた。確かめ方は `tasks/loopeng/wt17-check.py`(下の出力)。§9.3-§9.5(フレーム・ストリーム型・エラーコード)、§9.6 のカプセル値、§9.7 のヘッダ名は差分なし。SETTINGS_WT_INITIAL_* の 0x2b64/0x2b65/0x2b61 も不変。
- [x] 信頼境界: (1) クライアントの SETTINGS(SETTINGS_WT_ENABLED の各コードポイント → 版の選択)、(2) 要求/CONNECT/制御ストリーム上のフレーム型(0x41 の位置)、(3) 受信した RESET_STREAM/RESET_STREAM_AT/STOP_SENDING のエラーコード、(4) WT_MAX_STREAMS/WT_MAX_DATA の値、(5) アプリが渡すリセットの reliable offset(S-014 を入れた場合)
- [x] STRIDE を信頼境界ごとに当てた
      - (1) S なりすまし: 該当なし: SETTINGS は 1-RTT の AEAD 内。クライアントが自分の版を選ぶのは仕様どおり。
      - (1) T 改ざん: 該当なし: 経路上での版のダウングレードは QUIC の AEAD で不可。
      - (1) R 否認: 該当なし: 選んだ版はログに出す価値はあるが要件ではない。
      - (1) I 情報漏洩: 該当なし: 送る SETTINGS は公開情報。
      - (1) D サービス拒否: S-002(値が 1 以外でも閉じない)。異なる id を大量に送っても `settings_dup.h:10` H3_SETTINGS_SEEN_MAX 16 を超えた分は検査なしで受理するだけで資源は増えない。
      - (1) E 権限昇格: S-012 決定 Q1(WT_ENABLED が無く draft-07 世代の設定がある接続は draft-07 扱いのままで、-17 の厳しさでは扱わない)。権限ではなく挙動の選択なので昇格は無し。
      - (2) S/T/R/I/E: 該当なし: フレーム型の位置検査は接続エラーを出すだけ。
      - (2) D サービス拒否: S-007(接続エラーで即座に閉じる。版で変わるのはコードだけ)。
      - (3) S/T/R/E: 該当なし: 同じ接続の相手のフレーム。
      - (3) I 情報漏洩: 該当なし: 範囲外コードは「コードなし」で渡す(S-017)。STOP_SENDING も同じ写像で渡す(S-016、設計メモ 10)。
      - (3) D サービス拒否: 該当なし(-11 の Reliable Size 増加・コード変更は ReliableReset11 台帳で扱い済み)。
      - (4) D サービス拒否: S-020(逸脱で基準が 2^60 のとき、相手の正当な capsule でセッションを閉じる=自分側の誤閉鎖)。T/S/R/I/E は該当なし: 同じ接続の相手の値。
      - (5) T/D: S-014 を入れるなら offset+ヘッダ長が送信済みバイト(final size)を超えないこと(Reliable Size ≤ Final Size、reliable-stream-reset-11 §4)を unwanted 要件にする。S/R/I/E は該当なし: アプリは信頼側。
- [x] CWE: 入力のパースや長さ・オフセットの算術があれば、カテゴリごとに S-ID か「該当なし: 理由」
      - CWE-190 整数オーバーフロー: S-014(ヘッダ長 + offset の加算。u64 で飽和か拒否が要る)。S-020/S-021 は比較だけで算術なし。
      - CWE-125/787 境界外読み書き: S-001/S-009(送る SETTINGS 対が 13 になる。`frame.h:77` H3_SETTINGS_MAX と `control_settings.h:71-72` H3SETTINGS_CONTROL_STREAM_MAX=96 を両方見直す。最悪 82+5=87 バイトで 96 以内)。
      - CWE-20 入力検証不備: S-002/S-010(値 ≠1 の WT_ENABLED を誤って接続エラーにしない/選択に使う条件)、S-007。
      - CWE-670 常に誤った制御フロー: S-012(版未確定時の既定)。
- [x] 境界と失敗時の意味論
      - 版の選択(S-008..S-012) 空・未設定: SETTINGS に WT_ENABLED 無し → -17(S-012)。SETTINGS 自体が未着 → CONNECT は保留(WTH3-009)だが、0x41 位置違反などの接続エラーは SETTINGS 前に起こり得る → H3_FRAME_UNEXPECTED(決定 Q2)。
      - 版の選択 取得失敗・エラー(fail-open / fail-close): SETTINGS の不正は既存どおり H3_SETTINGS_ERROR(fail-close)。WT_ENABLED の値の異常は無視(fail-open、S-002 の MUST ignore に従う)。
      - 版の選択 エラーを真偽値に畳んで否定していないか: 選択は 4 値(未確定 / draft-07 / -16 / -17)で持つ。「0x20b8933b が無い」を「-16」と読まない(S-011 は 0x2c7cf000 の存在が条件)。「WT_ENABLED が無い」を「-17」と読まない(draft-07 の設定があれば draft-07、S-012)。
      - 版の選択 境界の向き: 0x20b8933b があれば 0x2c7cf000 の有無に関係なく -17(S-010 が S-011 より先)。
      - 版の選択 値を決めるのは誰か: クライアントの SETTINGS(1 接続 1 回、RFC 9114 7.2.4)。サーバの設定では上書きしない(決定 Q5: -17 の広告を止める運用スイッチは持たない)。
      - 版の選択 境界をまたぐ表現の約束: 版は接続単位で、クライアントの SETTINGS が届いた時に 1 回だけ書かれ、全セッションが共有する(SETTINGS が接続単位で 1 回だけなので)。`:protocol` トークンは版の入力ではなく、リクエストごとの受け入れ検査(reset_stream_at を要求するか、`srvrun_dispatch.c:138`)のまま残す。
      - 版の選択 死んだ設定・効いていない設定: 現状 0x2c7cf000 を送るが受信側で読まない=半分だけの設定。S-008 で解消。
      - 0x41 のエラーコード(S-007) 空・未設定: 版未確定時 → H3_FRAME_UNEXPECTED(決定 Q2)。取得失敗: なし。境界の向き: offset 0 かつクライアント開始 bidi だけ合法(off != 0 で違反、`request_parse_frames.c:15`)。値を決めるのは誰か: 選ばれた版。表現の約束: 4 送り元で同じ表を引く。死んだ設定: なし。エラーの畳み込み: request_parse の戻り値 2 を「WT 由来」とだけ読み、コードは版で引く。
      - WT_MAX_* の基準(S-020/S-021) 空・未設定: SETTINGS 不在=0 が基準。fail-close(WT_FLOW_CONTROL_ERROR)。境界の向き: 「増やさない」=等しいも違反。値を決めるのは誰か: クライアント SETTINGS、seed_cap は送信判定だけに効かせ、受信の基準は SETTINGS の値として別フィールドに持つ(決定 Q4)。死んだ設定: 決定 Q4 で解消(今は seed_cap 時の 2^60 がどの capsule でも上げられない)。
      - Reliable Size(S-014/S-015) 空・未設定: offset 未指定=0。境界の向き: ヘッダ 0 + offset 0 で RESET_STREAM。値を決めるのは誰か: アプリ(offset)と SDK(ヘッダ長)。表現の約束: Reliable Size は送信半分のバイト数で、ヘッダを含む。エラー: 送信済みバイトを超える offset は拒否か切り詰め → 設計メモ 3。
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - SETTINGS の構文・重複: 閉じる(H3_SETTINGS_ERROR)。WT_ENABLED の値: 開く(無視、S-002)。意図: 仕様が MUST ignore を指定。
      - 0x41 位置違反: 閉じる(接続エラー、コードだけ版依存)。
      - WT_MAX_* の非増加: 閉じる(セッション単位)。seed_cap 逸脱下では正当な値でも閉じる=漏れ側に倒れる → 決定 Q4 で受信の基準を SETTINGS の値として別に持ち、正当な値では閉じない。
      - 受信リセットの範囲外コード: 開く(コードなしで届ける、S-017)。
      - 版が分からない時点のエラー: 閉じる(H3_FRAME_UNEXPECTED、決定 Q2)。既知の逸脱: のちに -16(0x2c7cf000 だけ)や draft-07 を示す SETTINGS を送るはずだったクライアントには、-16 / draft-07 の MUST(H3_FRAME_ERROR)と違うコードで閉じることになる。どちらでも接続は閉じるので、違うのは相手に見えるエラーコードだけ。
      - 受信 STOP_SENDING のコード: 今はアプリへ届かない(S-016)。決定後は、範囲内なら写像を戻したコードで、範囲外ならコードなしで届ける(リセットと揃える)。

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. S-001/S-009 SETTINGS の容量: 今送る対は 3(共通)+ CONNECT + H3_DATAGRAM + WT 3 世代 + WT_INITIAL 3 + grease = 12 で `frame.h:77` H3_SETTINGS_MAX 12 ちょうど。0x20b8933b(4 バイト varint)+ 値 1 で 13 対・+5 バイト。
   確認済み(コードを読んだ):
   - `h3_settings` は本番の受信では使っていない。相手の SETTINGS は `priority_ctrl_frames.c:71-80` ctrl_settings_walk が配列を持たずに 1 対ずつ読む(重複検査は別の `settings_dup.h:10` H3_SETTINGS_SEEN_MAX 16)。`h3_settings` を使うのは組み立て(`settings_build.c:112` の h3settings_build)と、デコーダ `h3_settings_get`(`frame_put.c:109`)を呼ぶテスト・fuzz だけ: `tests/app/h3settings_build_test.c`(8 箇所)、`tests/app/h3settings_control_settings_test.c:16,66,115,141,149,258`、`tests/app/srvrun_test.c:399`、`tests/app/h3frame_test.c:68-139`、`fuzz/fuzz_capsule.c:71`。
   - 12 のまま 13 対目を足すとどうなるか: settings_build.c の append_* は境界検査なしで `s->pairs[s->n]` に書くので、`h3settings_build` のスタック上の `h3_settings s` を 1 要素はみ出す(CWE-787)。そのあと `h3_settings_put` が `frame_put.c:80` の `s->n > H3_SETTINGS_MAX` で 0 を返し、制御ストリームが組み立てられない。よって H3_SETTINGS_MAX は 13 に上げる必要がある(上げるのは必須)。
   - 13 に上げた影響: 送信側は `h3_settings` 1 個につき 16 バイト増えるだけ。受信の本番経路は影響なし。テストの `h3_settings_get` も上限 13 になるので、サーバ自身の 13 対の SETTINGS を読み戻せる(12 のままだと `take_pair_id` `frame_put.c:21-23` で 0 が返り、上のテストが落ちる)。`h3frame_test.c:114-139` は定数を記号で参照しているので自動で追従する(`buf[1] = 2 * 14 = 28` で長さは 1 バイトのまま)。fuzz_capsule は上限が 1 増えるだけ。
   - `control_settings.h:68-72` の最悪値コメント(82)は 87 に直す(H3SETTINGS_CONTROL_STREAM_MAX 96 以内なので値は変えない)。`frame.h:73-76` の「11 defined pairs」コメントは 12 にする。`h3settings_build_test.c:65-70` の pairs[] 添字の期待値も 0x20b8933b を差し込む位置に合わせて直す。
2. S-004/S-005 0-RTT: 0-RTT を受け入れる時点ではクライアントの SETTINGS はまだ無く、版が分からない。-16 クライアントには「下げない」MUST が残るので、両版を受けるサーバは厳しい方(下げない)を全員に適用すれば両方を満たす。-17 の緩和は「してよい」なので使わなくても違反にならない。よって提案: 変更しない。-17 台帳の行は「サーバに要件なし、-16 規則を維持」と書く。WTH3-019 の gap(チケット発行時の設定を保存する場所が無い)は版と無関係に残る。
3. S-014/S-015 Reliable Size + アプリの offset: draft-ietf-webtrans-overview-13 §4.3 "abort send side" の任意 offset を指す。今の公開 API(`wired_server_wt_stream_reset`)は offset を受けないので、offset=0 として -17 の MUST を満たす。追加するなら (a) 公開 API に u64 offset を足す(no-compat 規則で examples/guide も同時更新)、(b) offset ≤ 送信済みバイト − ヘッダ長、(c) クライアント開始 bidi でも offset>0 なら RESET_STREAM_AT(今は stream_id&1 で除外している、`srvrun_wt.c:101-106`)、(d) reset_stream_at 未ネゴシエートの相手には offset を捨てて RESET_STREAM。MoQT 側に需要が無ければ YAGNI として見送る → 決定 Q6 で見送り(設計メモ 8)。
4. S-020 seed_cap の逸脱: proxygen(moxygen/moqx)は SETTINGS_WT_INITIAL_MAX_DATA だけを送り WT_MAX_STREAMS capsule を送らない、という観測に基づく `srvrun_start.c:24-31`。-16 では「previously received」の基準が曖昧だったので逸脱の幅は解釈の範囲内だったが、-17 は基準を SETTINGS 値(不在=0)と明文化した。逸脱下で相手が 1 以上の WT_MAX_STREAMS を送ると、-17 では正当なのにこのサーバは WT_FLOW_CONTROL_ERROR で閉じる。案: (a) seed_cap は送信可否の判定だけに効かせ、受信 capsule の比較基準は SETTINGS 値のまま別に持つ、(b) 逸脱を -16 選択時だけに限る、(c) 現状維持(proxygen は capsule を送らないので実害なし)。(a) が最小で版に依らない。
5. S-007 版で分ける理由: -16 の MUST(H3_FRAME_ERROR)と -17 の MUST(H3_FRAME_UNEXPECTED)は両立しない。どちらも接続を閉じるので相互運用への影響は相手の診断表示だけだが、MoQT 規則(版を並べる)に従い選択した版で引く。4 送り元のうち `request_parse_frames.c` の戻り値 2 と `srvrun_wt_capsule.c` の BODYWIN_WT_SIGNAL は「WT 由来」の印として残し、H3 コードへの写像を 1 箇所の版付き表に寄せると分岐が増えない(CCN≤3)。
6. S-007/S-008..S-012 版の選択(決定 E2、コーディネータ 2026-12-09)。接続ごとの入力は次の 3 つ:
   - クライアントの SETTINGS: {未着, 到着}
   - 送られた SETTINGS_WT_ENABLED のコードポイント: {なし, 0x2c7cf000 だけ, 0x20b8933b だけ, 両方}
   - draft-07 世代の設定を送ったか: 0x2b603742(draft-02 の SETTINGS_ENABLE_WEBTRANSPORT)か 0xc671706a(draft-07 の SETTINGS_WEBTRANSPORT_MAX_SESSIONS)。これらは SETTINGS_WT_ENABLED ではないので、§7.1 の「最も高い draft のコードポイント」の候補にはならない。draft-07 扱いを残すかどうかの判断にだけ使う。

   | 行 | SETTINGS | WT_ENABLED のコードポイント | draft-07 の設定 | 選ぶ版 | 0x41 位置違反のコード(S-007) | 根拠 |
   |----|----------|-----------------------------|-----------------|--------|-------------------------------|------|
   | 1 | 未着 | (不明) | (不明) | 未確定 | H3_FRAME_UNEXPECTED | 決定 Q2(既定は -17)。-16 / draft-07 クライアントには既知の逸脱 |
   | 2 | 到着 | なし | なし | -17 | H3_FRAME_UNEXPECTED | S-012(§7.1 第 3 項) |
   | 3 | 到着 | なし | あり | draft-07 | H3_FRAME_ERROR(今と同じ) | S-012 の 2 文目、決定 Q1 |
   | 4 | 到着 | 0x2c7cf000 だけ | なし | -16 | H3_FRAME_ERROR | S-011 |
   | 5 | 到着 | 0x2c7cf000 だけ | あり | -16 | H3_FRAME_ERROR | S-011(draft-07 の設定は候補外) |
   | 6 | 到着 | 0x20b8933b だけ | なし | -17 | H3_FRAME_UNEXPECTED | S-010 |
   | 7 | 到着 | 0x20b8933b だけ | あり | -17 | H3_FRAME_UNEXPECTED | S-010 |
   | 8 | 到着 | 両方 | なし | -17 | H3_FRAME_UNEXPECTED | S-010(S-011 より先) |
   | 9 | 到着 | 両方 | あり | -17 | H3_FRAME_UNEXPECTED | S-010 |

   SETTINGS 到着後の 8 通りは、どれも 1 行だけに当たる(全域で一意)。コードポイントの値は見ない(決定 Q3)。版は SETTINGS の到着時に 1 回だけ書かれ、以後変わらない(RFC 9114 7.2.4 で SETTINGS は 1 回だけ。2 回目は接続エラー)。行 1 から行 2-9 のどれかへの遷移も 1 回だけ。
   経路: TDD(レビュアーも同意)。接続ごとに 1 回だけ書かれる値で、並行性も無いので TLA+ も SMT も要らない。
   書くべきテスト:
   - 表駆動テスト(1 本): 上の 9 行それぞれについて、選ぶ版と 0x41 位置違反のコードを確かめる。
   - 順序テスト(同じ表駆動テストの行として入れる):
     - (a) CONNECT が SETTINGS より先に届く: 保留され、SETTINGS 到着後に選んだ版で処理される(WTH3-009 の既存テストの版付き拡張)。
     - (b) 0x41 の位置違反が SETTINGS より先に届く: H3_FRAME_UNEXPECTED で閉じる(行 1)。
     - (c) 0x2c7cf000 だけの SETTINGS の後に 0x41 の位置違反: H3_FRAME_ERROR で閉じる(行 4)。
     - (d) draft-07 の接続(WT_ENABLED なし、0x2b603742 か 0xc671706a あり)の後に 0x41 の位置違反: H3_FRAME_ERROR で閉じる(行 3)。
7. 相互運用(Chrome / 他の WT クライアント): Chrome は今も "webtransport" トークンと draft-02/draft-07 の SETTINGS で来る前提で `settings_build.c:12-20` と `srvrun_wt_protocol.c:103-112` が書かれている。Chrome が -17 を出すかは未確認(この台帳では実機・ソースを見ていない)。webtransport-go は 0x2c7cf000 を必須にしている(`settings_build.c:17-20` のコメント)ので、-17 へ上げた版は 0x20b8933b を要求するはず → 両方送れば新旧どちらの webtransport-go とも繋がる。0x2c7cf000 を消すと今の webtransport-go・aiomoqt・proxygen 系の draft-15/16 クライアントが切れるので、-17 は追加のみ。
8. 決定(コーディネータ、2026-12-09。確認質問 Q1-Q7 はすべて閉じた):
   - Q1 S-012 決定(E2 で見直し): SETTINGS_WT_ENABLED のコードポイントを 1 つも送らず、draft-07 世代の設定(0x2b603742 / 0xc671706a)を送った接続は、今の draft-07 扱いのままにする(設計メモ 6 の表の行 3)。判定は接続単位の SETTINGS で行い、`:protocol` トークンでは行わない。理由: §7.1 の手順は SETTINGS_WT_ENABLED を持つ版どうしを選ぶもので、draft-07 世代はその前。これを -17 として扱うと、今つながっている Chrome などの挙動を変えてしまう。
   - Q2 S-007 決定: クライアントの SETTINGS が届く前に 0x41 の位置違反を見たら H3_FRAME_UNEXPECTED で閉じる(設計メモ 6 の表の行 1)。理由: §7.1 の第 3 項で、版を示すコードポイントが無いときの既定は -17 になる。版が分からない状態は「コードポイントが無い」状態と同じに扱う。-16 / draft-07 クライアントにとっては既知の逸脱(閉じる前のチェックの「失敗時の倒れ方」に記録)。
   - Q3 S-010 決定: 0x20b8933b の id があるかどうかだけで判定し、値は見ない。理由: 原文は「sends the codepoint」と言い、値を条件にしていない。値は S-002 の MUST ignore で無視する対象。
   - Q4 S-020 決定: 受信した capsule を比べる基準は、クライアントの SETTINGS の値として専用のフィールドに持つ。seed_cap は、このサーバがストリームを送ってよいかの判定にだけ効かせる(設計メモ 4 の (a))。理由: 版に関係なく -17 の明文 MUST を満たせて、proxygen 向けの逸脱(送信側)も残せる。変更が最も小さい。
   - Q5 決定: -17 の広告を止める運用スイッチは持たない。理由: YAGNI。0x2c7cf000 も一緒に送るので、-17 クライアントで不具合が出てもクライアント側で -16 を選び直せる。
   - Q6 S-014 決定: reliable offset を受ける API は、MoQT で必要になるまで足さない。理由: offset=0 で -17 の MUST を満たしている。S-015 の現状(クライアント開始 bidi は RESET_STREAM)もそのまま正しい。
   - Q7 S-001 決定: 0x20b8933b は -17 の draft 用コードポイントとして扱う。後の draft がこれを変えたら、3 つ目として足す(MoQT 規則)。理由: §7.1 は「互換でない変更をした draft は別のコードポイントを定める」と言っており、§9.2 の値は版ごとに変わり得る。
9. 書くべきテスト(S-017): RESET_STREAM_AT で WT_APPLICATION_ERROR の範囲外のエラーコード(例: H3_NO_ERROR 0x100、または 0x52e4a40fa8db - 1)を WT データストリームに受けたとき、`wt_on_stream_reset` が mapped=0(アプリのエラーコードなし)で呼ばれ、ストリームのスロットだけが解放されてセッションは開いたままであることを確かめる。置き場所は `tests/app/srvrun_wtsess_test.c` の `test_srvrun_wt_reset_stream_at_delivers_reset` の隣。仮名: `test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code`(WTH3-040 の RESET_STREAM 版 `test_srvrun_wt_reset_unmapped_delivers_no_app_error_code` と対にする)。
10. S-016/S-017 受信 STOP_SENDING(決定 E1、コーディネータ 2026-12-09): 実装する。WT ストリームで相手から受けた STOP_SENDING をアプリへ届けるコールバックを足す。コードの扱いはリセットと同じ: WT_APPLICATION_ERROR の範囲内なら写像を戻した 32 ビットのアプリのコードを変えずに渡し、範囲外ならアプリのコードなしで渡す(rawq_reset_code_in と同じ写像を使う)。今の内部処理(送信側を止めて RESET_STREAM(_AT) で応える、`srvrun_wt.c:172` 付近・`srvrun_answer.c:134-150`)はそのまま残す。公開 API が増えるので、no-compat 規則に従い examples/ と guide/ を同じ変更で更新する。名前は実装前に `grep -rn` で衝突を確かめる(naming-and-unity-build 規則)。
    台帳への影響: WTH3-040 は文面に STOP_SENDING を含むのに [x] で、テストは RESET_STREAM だけ(`test_srvrun_wt_reset_unmapped_delivers_no_app_error_code`)。STOP_SENDING 側はテストも実装も無いギャップなので、-17 の台帳では WTH3-040 を [ ] か [~] に戻すか、STOP_SENDING 分を別の行に切り出す。WTH3-036 の「RESET_STREAM または STOP_SENDING をアプリケーションに伝えなければならず」も同じギャップを含む。
    書くべきテスト(`tests/app/srvrun_wtsess_test.c`):
    - `test_srvrun_wt_stop_sending_mapped_delivers_app_error_code`: 範囲内のコードの STOP_SENDING で、新しいコールバックが mapped=1 と元の 32 ビットのコードで呼ばれる。
    - `test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code`: 範囲外のコード(例: H3_NO_ERROR 0x100)の STOP_SENDING で、mapped=0 で呼ばれる。
    訂正(2026-12-11): 決定 E1 の前提(STOP_SENDING がアプリへ届かない)は誤りで、決定 (e) で取り下げた。受信した STOP_SENDING は既存の `wt_on_stream_reset` で届く(経路は S-016 の訂正)。コールバックは足さず、公開 API、examples/、guide/ は変えていない。上の 2 本のテストは新しいコールバックではなく `wt_on_stream_reset` を確かめる形で `tests/app/srvrun_wtsess_test.c` に入った。WTH3-040 / WTH3-036 に欠けていたのは STOP_SENDING のテストだけで、-17 の台帳の WT17-036 / 039 / 040 は `[x]`。
11. 閉じる前のチェックの出力(2026-12-09、`python3 -I tasks/loopeng/wt17-check.py`、repo のルートで実行、exit=0):
    ```
    unchecked in ## 台帳: 0
    S-IDs: 23 gap-free: True
    hunk  1 replace -16p0   -17p0   -> editorial: title/date
    hunk  2 replace -16p13  -17p13  -> editorial: date
    hunk  3 replace -16p18  -17p18  -> editorial: TOC
    hunk  4 replace -16p48  -17p48  -> editorial: §2.2 server identification
    hunk  5 replace -16p60  -17p60  -> S-002
    hunk  6 replace -16p76  -17p78  -> S-003
    hunk  7 replace -16p93  -17p95  -> S-004, S-005
    hunk  8 replace -16p98  -17p100 -> editorial: §3.3 duplicate
    hunk  9 replace -16p130 -17p132 -> S-006, S-007
    hunk 10 replace -16p138 -17p139 -> S-014, S-015; S-016, S-017, S-018
    hunk 11 insert  -16p146 -17p147 -> S-019
    hunk 12 replace -16p208 -17p210 -> S-022
    hunk 13 replace -16p220 -17p222 -> S-020
    hunk 14 replace -16p239 -17p241 -> S-021
    hunk 15 replace -16p271 -17p273 -> S-008..S-013
    hunk 16 insert  -16p277 -17p285 -> S-023
    hunk 17 replace -16p291 -17p300 -> S-001, S-009
    hunk 18 replace -16p343 -17p352 -> editorial: §9.2 registration fields
    hunk 19 replace -16p376 -17p387 -> editorial: §9.6 line break
    hunk 20 replace -16p396 -17p406 -> editorial: reference bump
    hunk 21 replace -16p398 -17p408 -> editorial: reference bump
    hunk 22 delete  -16p400 -17p410 -> editorial: reference removed
    hunk 23 replace -16p412 -17p421 -> editorial: reference bump
    hunk 24 replace -16p416 -17p425 -> editorial: reference bump
    hunk 25 replace -16p420 -17p429 -> editorial: index
    unmapped hunks: 0
    ```
    pN は段落の番号(改ページを除いて段落にまとめたもの)。S-ID 側から見た逆向きの対応: S-001..S-023 のうち、どのハンクにも出てこないものは無い(S-013 は hunk 15 の S-008..S-013 に含む)。
