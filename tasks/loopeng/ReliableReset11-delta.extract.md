# 抽出台帳: ReliableReset11 (draft-ietf-quic-reliable-stream-reset -09 → -11 の差分だけ)

元仕様: draft-ietf-quic-reliable-stream-reset-11 / `tasks/specs/draft-ietf-quic-reliable-stream-reset-11.txt`(行番号はこのファイル)。差分: `tasks/specs/draft-ietf-quic-reliable-stream-reset.09-11.diff`。旧版: `tasks/specs/draft-ietf-quic-reliable-stream-reset-09.txt`。fix-plan I-4。
走査アンカー: diff の `+` 行(規範語 grep + 記述文の変更)。-11 では TP が §3、フレームが §4、リセットが §5(5.1 FIN 後のリセット、5.2 複数フレーム、5.3 状態、5.4 STOP_SENDING)。fix-plan の「§4: 送らない」は -11 の §3。

EARS は SHALL だけで書く。原文の MAY / SHOULD は設計メモに置く。各行の「現状」は src/ を grep した結果で、満たす / 満たさない / 対象外 / 決定済みの逸脱 のどれか。

受信側の関数名: `src/app/http3/server/srvloop/dispatch_queue.c` の公開関数 srvloop_wt_reset_frame が、RESET_STREAM_AT のときに static の srvloop_reset_at_frame を呼ぶ。以下では入口の srvloop_wt_reset_frame で呼ぶ。

## 台帳

- [x] S-001 §1 L148-153 「RESET_STREAM_AT remains an abrupt termination: after providing the stream data guaranteed by the Reliable Size, the QUIC implementation signals a stream reset rather than a clean end」
      → WHEN a RESET_STREAM_AT is received, the system SHALL report a stream reset (never a clean end) to the application after the data below Reliable Size. (event)
      現状: 満たす(リセットとして届ける)。`dispatch_queue.c` srvloop_wt_reset_frame。Reliable Size 未満のデータを待たない既存の shortcut は -09 からの要件で差分外(設計メモ 1)。
- [x] S-002 §3 L181-182 「An endpoint MUST NOT send a RESET_STREAM_AT frame unless the peer advertised support using the reset_stream_at transport parameter.」
      → IF the peer did not advertise reset_stream_at, THEN the system SHALL send RESET_STREAM instead of RESET_STREAM_AT. (unwanted)
      現状: 満たす。`src/app/http3/server/srvrun/srvrun_wt.c` srvrun_wt_reset_at_peer(`sdrv.peer_reset_stream_at`)。
- [x] S-003 §3 L184-186 「When using 0-RTT, both endpoints MUST remember whether this extension was advertised by the server」(旧: the value of this transport parameter)
      → WHILE a connection resumes with 0-RTT, the system SHALL use the remembered fact of whether the server advertised reset_stream_at. (state)
      現状: サーバ側は満たす(`src/tls/ext/stp/server_tp.c` put_reset_stream_at が常に広告するので、覚える値は常に「広告した」)。クライアント側は src/ にクライアント役が無く対象外。
- [x] S-004 §3 L186-188 「When the server accepts 0-RTT data, the server MUST NOT disable this extension on the resumed connection.」
      → WHILE the server accepts 0-RTT on a resumed connection, the system SHALL keep advertising reset_stream_at. (state)
      現状: 満たす(無条件に広告、`server_tp.c` put_reset_stream_at)。
- [x] S-005 §4 L218-220 「Reliable Size: ... indicating the minimum amount of data that needs to be delivered」
      → The system SHALL treat Reliable Size as a lower bound on the bytes it delivers, never as an upper bound. (ubiquitous)
      現状: 満たす(受信側は上限として使っていない)。原文の「それを超えて届けてもよい」(§5 L263-268)は設計メモ 6。
- [x] S-006 §5 L270-274 「For purposes of data delivery, a RESET_STREAM_AT frame with [Reliable Size 0] is logically equivalent to a RESET_STREAM frame」
      → WHEN the system resets a stream with no byte to deliver reliably, it SHALL send RESET_STREAM. (event)
      現状: 満たす。`srvrun_wt.c` srvrun_wt_reset_frames(rel==0 で RESET_STREAM)。原文の MAY(どちらを送ってもよい)は設計メモ 6。
- [x] S-007 §5.2 L304-306 「The Reliable Size can only decrease; ... the initiator MUST NOT increase the Reliable Size.」
      → IF the system sends another RESET_STREAM_AT or RESET_STREAM for a stream, THEN its Reliable Size SHALL NOT exceed the previous one. (unwanted)
      現状: 満たす。1 ストリームに 1 回だけ送る(`srvrun_wt.c` srvrun_wt_abort_reset の srvrun_wt_send_ended 判定、送信後に srvrun_wtsend_release)。
- [x] S-008 §5.2 L306-309 「The sender MUST retransmit the information from the RESET_STREAM_AT frame carrying the current Reliable Size, as well as stream data up to that size, until both have been acknowledged.」
      → WHILE the RESET_STREAM_AT or the stream data below its current Reliable Size is unacknowledged, the system SHALL retransmit both. (state)
      現状: 満たす。`srvrun_wt.c` srvrun_wt_reset_at_put(STREAM[0,rel) と RESET_STREAM_AT を 1 つの kept packet に入れ、ACK まで再送)。
- [x] S-009 §5.2 L316-320 「The receiver MUST ignore the increase in Reliable Size and continue to use the smallest Reliable Size received.」(旧: ignore any RESET_STREAM_AT frame that increases)
      → IF a RESET_STREAM_AT arrives with a Reliable Size above the smallest one received for that stream, THEN the system SHALL keep the smallest and SHALL still check the frame's Application Error Code and Final Size (S-011, S-012). (unwanted)
      現状: 前半は満たす(受信側は Reliable Size を保持せず、実質 0 として扱う)。後半は S-011/S-012 と同じ欠落で満たさない(設計メモ 2)。
- [x] S-010 §5.2 L322-325 「the initiator MUST NOT change the Application Error Code in subsequent RESET_STREAM_AT or RESET_STREAM frames, or the Final Size in any such frame or a STREAM frame carrying the FIN bit.」
      → The system SHALL send the same Application Error Code and Final Size in every reset of a stream, and the same Final Size as any FIN it sent. (ubiquitous)
      現状: 満たす(リセットは 1 回だけで、kept packet を同じバイトのまま再送する。Final Size は送信済みバイト数 srvrun_wtsend_final_size)。
- [x] S-011 §5.2 L325-327 「A receiver that detects a change MUST close the connection with a connection error of type STREAM_STATE_ERROR」(Application Error Code 側)
      → IF a RESET_STREAM_AT or RESET_STREAM carries an Application Error Code different from an earlier RESET_STREAM_AT/RESET_STREAM on the same stream, THEN the system SHALL close the connection with STREAM_STATE_ERROR. (unwanted)
      現状: 満たさない。受信したリセットのエラーコードを覚えて比べる処理が無い(`dispatch_queue.c` srvloop_wt_reset_frame、`srvloop_rxacct_frame.c`)。
- [x] S-012 §5.2 L322-327 「... or the Final Size in any such frame or a STREAM frame carrying the FIN bit. ... FINAL_SIZE_ERROR, respectively.」/ §5 L285-286 「the final size for a stream cannot change once it is known」/ §5.1 L293-296(FIN より先に RESET_STREAM_AT が届き得る)
      → (a) IF a RESET_STREAM_AT carries a Final Size different from one already fixed by a FIN, a RESET_STREAM or an earlier RESET_STREAM_AT on the same stream, THEN the system SHALL close the connection with FINAL_SIZE_ERROR. (unwanted)
      → (b) IF, after a RESET_STREAM_AT fixed a stream's Final Size, a STREAM frame with FIN, a RESET_STREAM or another RESET_STREAM_AT carries a different Final Size, THEN the system SHALL close the connection with FINAL_SIZE_ERROR. (unwanted)
      現状: (a)(b) とも満たさない。`src/app/http3/server/srvloop/srvloop_rxacct_frame.c:81` の RXACCT_BY_KIND に FK_RESET_STREAM_AT が無いため、RESET_STREAM_AT の Final Size は finalsize_set を通らず、後から来るフレームとの比較の基準にもならない(設計メモ 3)。
- [x] S-013 §5.2 L322-327(差分で狭まった範囲: STREAM+FIN はエラーコード不変の対象から外れた)
      → IF a STREAM frame with FIN arrives on a stream already reset, THEN the system SHALL compare only its Final Size and SHALL close the connection with FINAL_SIZE_ERROR when it differs; it SHALL NOT raise STREAM_STATE_ERROR for that frame. (unwanted)
      現状: エラーコードを比べない点は満たす(比較そのものが無い)。RESET_STREAM が先なら Final Size の比較は `srvloop_rxacct_frame.c` rxacct_fin で満たす。RESET_STREAM_AT が先の場合は S-012(b) と同じ欠落。S-011 を直すとき、STREAM+FIN を比較対象に入れないこと。
- [x] S-014 §5.3 L367-369 「entering the "Data Sent" state might itself be deferred, because flow control can prevent the sender from transmitting the RESET_STREAM_AT frame; see Section 4.」
      → IF sending RESET_STREAM_AT would exceed the receiver's stream or connection flow-control limit, THEN the system SHALL defer it. (unwanted)
      現状: 満たす(Final Size は送信済みバイト数なので、すでに与えられたクレジットの範囲内)。
- [x] S-015 §5.4 L381-384 「If it sends a RESET_STREAM_AT frame in response, it SHOULD set the Reliable Size to zero」(旧: SHOULD send RESET_STREAM)/ webtrans-http3-17 L863-866(WT データストリームのリセットは MUST で WT ヘッダ長以上)
      → WHEN the system answers a STOP_SENDING on a WebTransport data stream with RESET_STREAM_AT, it SHALL set Reliable Size to the WebTransport header length. (event)
      → WHEN the system answers a STOP_SENDING on any other stream, it SHALL send RESET_STREAM. (event)
      現状: 決定済みの逸脱で、決定どおり満たす。`src/app/http3/server/srvrun/srvrun_answer.c` srvrun_wtsend_stop → `srvrun_wt.c` srvrun_wt_abort_reset が WT ヘッダ長を使う。raw QUIC では srvrun_wt_reset_at_peer が 0 なので RESET_STREAM。逸脱の理由は設計メモ 4。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | S-001 の EARS | 該当なし: TDD 経路 | |
| S-002 | S-002 の EARS | 該当なし: TDD 経路 | |
| S-003 | S-003 の EARS | 該当なし: TDD 経路 | |
| S-004 | S-004 の EARS | 該当なし: TDD 経路 | |
| S-005 | S-005 の EARS | 該当なし: TDD 経路 | |
| S-006 | S-006 の EARS | 該当なし: TDD 経路 | |
| S-007 | S-007 の EARS | 該当なし: TDD 経路 | |
| S-008 | S-008 の EARS | 該当なし: TDD 経路 | |
| S-009 | S-009 の EARS | 該当なし: TDD 経路 | |
| S-010 | S-010 の EARS | 該当なし: TDD 経路 | |
| S-011 | S-011 の EARS | 該当なし: TDD 経路 | |
| S-012 | S-012 の EARS (a), (b) | 該当なし: TDD 経路 | |
| S-013 | S-013 の EARS | 該当なし: TDD 経路 | |
| S-014 | S-014 の EARS | 該当なし: TDD 経路 | |
| S-015 | S-015 の EARS 2 行 | 該当なし: TDD 経路 | |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001〜S-015)
- [x] ゲートの機械確認(下の「ゲートの機械確認」に実行したコマンドと出力)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: diff の変更箇所は §1、§3、§4(フィールド定義、図の表記)、§5、§5.2、§5.3、§5.4、参考文献。図の表記(§4 L195)と参考文献の版(webtrans-http3-16)は要件でないので採らない。§4 のフロー制御の段落(L232-241)と §5.1(L288-296)は -09 と同じ文で差分外だが、S-012 の根拠として引いた。
- [x] 信頼境界: ネットワーク上の QUIC ピア(受信する RESET_STREAM_AT / RESET_STREAM / STREAM+FIN / STOP_SENDING)
- [x] STRIDE を信頼境界ごとに当てた(境界: QUIC ピア)
      - S なりすまし: 該当なし: フレームは 1-RTT で認証済みの接続上にしか来ない(§4 L243-244 は差分外)
      - T 改ざん: S-011, S-012, S-013(同じストリームのリセットでエラーコードや Final Size を変える入力)
      - R 否認: 該当なし: 証跡を求める記述は差分に無い
      - I 情報漏洩: 該当なし: 差分は秘密を扱わない
      - D サービス拒否: S-009(Reliable Size を増減させるフレームを繰り返し送る入力。保持するのは最小値 1 つなので状態は増えない)、S-014
      - E 権限昇格: S-002(広告していない相手へ送らない。逆向きの「広告していないのに受け取る」は、自分が常に広告するので起きない)
- [x] CWE: 入力のパースや長さ・オフセットの算術があれば、カテゴリごとに S-ID か「該当なし: 理由」
      - CWE-20 入力検証不備: S-011, S-012, S-013
      - CWE-190 整数オーバーフロー: 該当なし: 差分は varint の算術を足さない(Reliable Size ≤ Final Size の比較は -09 と同じ、`stream_ctl.c` rs_at_size_ok)
      - CWE-125/787 境界外読み書き: 該当なし: 差分はフレーム形式を変えない
      - CWE-400 資源の無制限消費: S-009(ストリームごとに保持するのは最小値 1 つ)
- [x] 境界と失敗時の意味論(判定: 「Reliable Size の増加を無視する」S-009)
      - 空・未設定: 最初の RESET_STREAM_AT より前は最小値が未設定。最初の値をそのまま採る(S-009)
      - 取得失敗・エラー(fail-open / fail-close): デコード失敗は frame decode の FRAME_ENCODING_ERROR(差分外)
      - エラーを真偽値に畳んで否定していないか: 該当なし: 否定を伴う判定ではない
      - 境界の向き: 「increase」は厳密な >。等しい値は変化なし(S-009)
      - 値を決めるのは誰か: ピアが決める。採るのは受信した値の最小(S-009)
      - 境界をまたぐ表現の約束: 該当なし: バイトオフセットだけ
      - 死んだ設定・効いていない設定: 受信側が Reliable Size を使わない今の shortcut では、S-009 の前半が空振りになる(設計メモ 1)
- [x] 境界と失敗時の意味論(判定: 「エラーコード/Final Size の変化検出」S-011, S-012, S-013)
      - 空・未設定: 先行するリセットが無ければ比べない。Final Size は FIN / RESET_STREAM / RESET_STREAM_AT のうち最初に来たもので固定する(S-012 (a)(b))
      - 取得失敗・エラー(fail-open / fail-close): 検出したら接続エラーで閉じる(fail-close、S-011, S-012, S-013)
      - エラーを真偽値に畳んで否定していないか: srvloop_wt_reset_frame はデコード失敗を 0 にし、「リセットでない」扱いにする。framewalk が先に FRAME_ENCODING_ERROR で止めるので届かない前提。要確認(設計メモ 5)
      - 境界の向き: 該当なし: 等値比較
      - 値を決めるのは誰か: ピア
      - 境界をまたぐ表現の約束: srvloop_wt_reset_frame が RESET_STREAM_AT を reset_stream_frame へ写すとき Reliable Size が落ちる。比較に要るのはエラーコードと Final Size だけなので、S-011/S-012 には足りる
      - 死んだ設定・効いていない設定: 該当なし
- [x] 境界と失敗時の意味論(判定: 「送ってよいか」S-002, S-015)
      - 空・未設定: TP が無い = 未広告 → RESET_STREAM(S-002)
      - 取得失敗・エラー(fail-open / fail-close): TP の解析に失敗すると peer_reset_stream_at は 0 のまま(送らない側に倒れる、`sdrv.c:137`)
      - エラーを真偽値に畳んで否定していないか: 該当なし
      - 境界の向き: 該当なし
      - 値を決めるのは誰か: ピアの TP
      - 境界をまたぐ表現の約束: 該当なし
      - 死んだ設定・効いていない設定: raw QUIC では srvrun_wt_reset_at_peer が常に 0(WT ヘッダが無いので RESET_STREAM_AT を使わない。意図どおり)
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - 送信判定(S-002): 送らない側(閉じる)
      - 変化検出(S-011, S-012, S-013): 接続エラー(閉じる)
      - 増加の無視(S-009): 値だけを無視し、フレームの検査は続ける(開く/閉じるの判定ではない)。揃っている

### ゲートの機械確認

2026-12-09 に tasks/loopeng/ で実行(ids はスクラッチの一時ファイル)。

```text
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' ReliableReset11-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | sort -u | wc -l
15
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' ReliableReset11-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | grep -oE '[0-9]{3}' > ids; seq -f '%03g' 1 $(wc -l < ids) | diff - ids && echo 'seq: no gaps'
seq: no gaps
$ grep -c '\[ \]' ReliableReset11-delta.extract.md
0
$ grep -cE '^\| S-[0-9]{3} \| S-[0-9]{3} の EARS.*\| 該当なし: TDD 経路 \|' ReliableReset11-delta.extract.md
15
```

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. S-001/S-009: `dispatch_queue.c` の shortcut コメントのとおり、受信側は RESET_STREAM_AT を即座にリセットとして扱い、Reliable Size 未満の未着データを待たない。-09 から続く要件で差分ではない。この shortcut を外すときは、S-009 の「最小値を保持」が実体を持つ。
2. S-009: -09 は「増やすフレームを丸ごと無視」だったので、そのフレームの Final Size やエラーコードの変化は検査しなくてよいとも読めた。-11 は増加分だけを無視するので、同じフレームにも S-011/S-012 の検査を当てる。
3. S-012: RESET_STREAM_AT の Final Size は rxacct を通らないため、接続のフロー制御の計上(-11 §4 L232-241、差分外)も抜けている。同じ根なので計画で一緒に扱う。(b) の「RESET_STREAM_AT が先、FIN が後」は §5.1 L293-296 の並べ替えで普通に起きる。
4. S-015(決定、2026-12-09 コーディネータ): WebTransport データストリームでは Reliable Size を WT ヘッダ長のまま保つ。webtrans-http3-17 L863-866 の MUST が、reliable-stream-reset -11 §5.4 の SHOULD(Reliable Size 0)より強いため。意図した逸脱として、理由を src のコメントと features 台帳に書く。
5. 確認質問: srvloop_wt_reset_frame がデコード失敗を 0(リセットでない)に畳む。framewalk が同じデコーダで先に弾いていることを、計画の段階で確かめる。
6. 原文の MAY / SHOULD(EARS から外したもの): §5 L263-268 の「Reliable Size を超えて届けてもよい」(MAY 相当)と「リセット信号を抑えてもよい」、§5 L274-276 の「Reliable Size 0 のときは RESET_STREAM と RESET_STREAM_AT のどちらを送ってもよい」(MAY)、§5.4 L383 の「Reliable Size を 0 にすべき」(SHOULD。WT では S-015 の決定で採らない)。
