[ドキュメント](../README.md) › [機能](README.md) › draft-ietf-ccwg-bbr-07

# draft-ietf-ccwg-bbr-07: BBR 輻輳制御(BBRv3)

仕様の本文(`tasks/specs/draft-ietf-ccwg-bbr-07.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。
各要件には、それを確かめるテストを付けます。チェックがなくテスト行もない項目は、未解決のギャップです。

節番号のあとの「付録 A.n」は、その要件を確かめる仕様のテストケースです。変数と関数の名前は仕様の疑似コードのものです。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 0/222、間接 0、未テスト 222。**

## §2 用語と単位

- [ ] BBR-001 (§2) サーバーは、データ量をバイト、速度をバイト毎秒で計算するべきである。

## §2.2 トランスポート接続の状態

- [ ] BBR-002 (§2.2) サーバーは、C.SMSS にトランスポートプロトコルのペイロードのデータを含めなければならない。
- [ ] BBR-003 (§2.2) サーバーは、C.SMSS を QUIC の最大データグラムサイズ(QUIC ヘッダーを含み、UDP と IP のヘッダーを含まない)にするべきである。
- [ ] BBR-004 (§2.2) サーバーは、すべての QUIC 接続で C.has_selective_acks を真として扱わなければならない。
- [ ] BBR-005 (§2.2) サーバーは、ACK だけのパケットを C.delivered に数えてはならない。
- [ ] BBR-006 (§2.2) 不要だった再送の配送が確認応答されたとき、サーバーはそのデータ量を C.delivered に含めるべきである。
- [ ] BBR-007 (§2.2) パケットを損失と宣言したとき、サーバーはそのデータ量を接続全体の累計 C.lost に加えなければならない。
- [ ] BBR-008 (§2.2) サーバーは、送信済みで、最後の送信から確認応答も損失の宣言もされていないバイト数を C.inflight としなければならない。
- [ ] BBR-009 (§2.2) サーバーは、ACK だけのパケットを C.inflight に数えてはならない。
- [ ] BBR-010 (§2.2) サーバーは、直近のパケット計時のラウンドトリップのどこかで C.cwnd を使い切ったときだけ、C.is_cwnd_limited を真にしなければならない。

## §2.3 ACK ごとのレートサンプルの状態

- [ ] BBR-011 (§2.3) ACK を受信したとき、サーバーはその ACK で新たに確認応答されたデータ量を RS.newly_acked としなければならない。
- [ ] BBR-012 (§2.3) ACK を受信したとき、サーバーは新たに確認応答されたパケットのうち最後に送信したものの P.tx_in_flight を RS.tx_in_flight としなければならない。
- [ ] BBR-013 (§2.3) ACK を受信したとき、サーバーは新たに確認応答されたパケットのうち最後に送信したものの送信から確認応答までに損失と宣言したデータ量を RS.lost としなければならない。

## §2.4 出力の制御パラメーター

- [ ] BBR-014 (§2.4) データを送信するとき、サーバーは C.inflight が C.cwnd を超えないようにしなければならない。

## §3.7 ECN

- [ ] BBR-015 (§3.7) ECT(0) か ECT(1) を付けてパケットを送信する構成では、サーバーは CE の印をすべて輻輳として扱わなければならない。
  - note: 仕様は CE に対する具体的な反応を定めていません。

## §4.1.1.1 配送速度のサンプリングの前提

- [ ] BBR-016 (§4.1.1.1) サーバーは、配送速度の計算にマイクロ秒かそれより細かい粒度のタイムスタンプを使わなければならない。
  - note: 仕様は、低い帯域ではミリ秒の粒度で足りる場合があるとしています。

## §4.1.1.3.1 受信側のフロー制御の上限

- [ ] BBR-017 (§4.1.1.3.1) 配送速度がピアのフロー制御の上限で制限された場合、サーバーは経路のボトルネックで制限された場合と同じに扱わなければならない。

## §4.1.2.1.1 接続ごとの状態

- [ ] BBR-018 (§4.1.2.1.1) サーバーは、トランスポート層より下で送信を待っているバイト数を C.pending_transmissions として追跡しなければならない。
- [ ] BBR-019 (§4.1.2.1.1) サーバーは、未確認のウィンドウのうち損失と宣言したデータ量を C.lost_out、再送中のデータ量を C.retrans_out として追跡しなければならない。
- [ ] BBR-020 (§4.1.2.1.1) サーバーは、接続全体で観測した最小の RTT を C.min_rtt として追跡しなければならない。
- [ ] BBR-021 (§4.1.2.1.1) サーバーは、観測した RTT の指数加重移動平均を C.srtt として追跡しなければならない。

## §4.1.2.2 データパケットの送信

- [ ] BBR-022 (§4.1.2.2) 送信中のデータがない状態からパケットを送信したとき、サーバーは C.first_send_time と C.delivered_time を P.send_time に設定しなければならない。
  - note: 疑似コードは「各送信の後」に実行するとしながら C.inflight == 0 を調べます。この項目では、そのパケットを加える前の C.inflight で判定すると読みます。
- [ ] BBR-023 (§4.1.2.2) パケットを送信したとき、サーバーはその時点の C.first_send_time、C.delivered_time、C.delivered をパケットごとの状態に記録しなければならない。
- [ ] BBR-024 (§4.1.2.2) パケットを送信したとき、サーバーは C.app_limited が 0 でなければ P.is_app_limited を真、0 なら偽として記録しなければならない。
- [ ] BBR-025 (§4.1.2.2) パケットを送信したとき、サーバーはそのパケット自身を含む C.inflight を P.tx_in_flight として記録しなければならない。
- [ ] BBR-026 (§4.1.2.2) パケットを送信したとき、サーバーはその時点の C.lost を P.lost として記録しなければならない。
- [ ] BBR-027 (§4.1.2.2) サーバーは、P.packet_id に QUIC のパケット番号を使わなければならない。

## §4.1.2.3 ACK の受信

- [ ] BBR-028 (§4.1.2.3) ACK を受信したとき、サーバーは RS.rtt を -1、RS.has_data を偽、RS.prior_time と RS.interval と RS.delivery_rate を 0 に初期化しなければならない。
- [ ] BBR-029 (§4.1.2.3) パケットが新たに確認応答されたとき、サーバーは C.delivered にそのパケットのデータ量を加え、C.delivered_time を現在の時刻に設定しなければならない。
- [ ] BBR-030 (§4.1.2.3) すでに確認応答されたパケットが再び確認応答された場合、サーバーはそのパケットを C.delivered にもレートサンプルにも数えてはならない。
- [ ] BBR-031 (§4.1.2.3) 1 つの ACK が複数のパケットを確認応答したとき、サーバーは最後に送信したパケットの記録から RS.prior_delivered、RS.prior_time、RS.is_app_limited、RS.last_acked_packet_id を設定しなければならない。
- [ ] BBR-032 (§4.1.2.3) 確認応答されたパケットの P.send_time が等しいとき、サーバーは P.packet_id が大きいほうを最後に送信したパケットとして扱わなければならない。
- [ ] BBR-033 (§4.1.2.3) レートサンプルを更新するとき、サーバーは RS.send_elapsed を P.send_time - P.first_send_time、RS.ack_elapsed を C.delivered_time - P.delivered_time としなければならない。
- [ ] BBR-034 (§4.1.2.3) レートサンプルを更新するとき、サーバーは C.first_send_time を、サンプルに使ったパケットの P.send_time に設定しなければならない。
- [ ] BBR-035 (§4.1.2.3) C.delivered が C.app_limited を超えたとき、サーバーは C.app_limited を 0 に戻さなければならない。
- [ ] BBR-036 (§4.1.2.3) ACK が新たに確認応答したパケットを含まない場合、サーバーは配送速度のサンプルを生成してはならない。
  - note: 疑似コードはこの場合の RS.delivered と RS.prior_delivered の値を定めていません。
- [ ] BBR-037 (§4.1.2.3, 付録 A.12) レートサンプルを生成するとき、サーバーは RS.interval を RS.send_elapsed と RS.ack_elapsed の大きいほうにしなければならない。
- [ ] BBR-038 (§4.1.2.3) レートサンプルを生成するとき、サーバーは RS.delivered を C.delivered - RS.prior_delivered としなければならない。
- [ ] BBR-039 (§4.1.2.3) RS.interval が C.min_rtt より短い場合、サーバーは RS.delivery_rate を設定してはならない。
- [ ] BBR-040 (§4.1.2.3) RS.interval が 0 でなく C.min_rtt 以上のとき、サーバーは RS.delivery_rate を RS.delivered / RS.interval としなければならない。

## §4.1.2.4 アプリケーション律速の検出

- [ ] BBR-041 (§4.1.2.4) アプリケーションがデータの送信を求めたとき、サーバーはそのデータを送信バッファーに入れるか送信する前に、アプリケーション律速かどうかを判定しなければならない。
- [ ] BBR-042 (§4.1.2.4) ACK の処理を始めるとき、サーバーは C.inflight、C.cwnd、C.pacing_rate を更新する前に、アプリケーション律速かどうかを判定しなければならない。
- [ ] BBR-043 (§4.1.2.4) データパケットを送信する可能性のあるタイマーの処理を始めるとき、サーバーはアプリケーション律速かどうかを判定しなければならない。
- [ ] BBR-044 (§4.1.2.4) 未送信のデータがなく、C.pending_transmissions が 0 で、C.inflight が C.cwnd より小さく、C.lost_out が C.retrans_out 以下であるときだけ、サーバーは接続をアプリケーション律速として印付けなければならない。
- [ ] BBR-045 (§4.1.2.4) 接続をアプリケーション律速として印付けるとき、サーバーは C.app_limited を C.delivered + C.inflight と 1 の大きいほうに設定しなければならない。
  - note: 変数の説明は C.app_limited をパケットの番号としていますが、この項目は疑似コードのとおりデータ量とします。

## §4.1.3.4 パケットの並べ替えの影響

- [ ] BBR-046 (§4.1.3.4) パケットの確認応答が送信の順と異なる場合も、サーバーは C.delivered と P.delivered の差から配送速度のサンプルを正しく計算しなければならない。

## §4.1.3.5 損失と再送の影響

- [ ] BBR-047 (§4.1.3.5) 再送したデータを運ぶパケットが確認応答されたとき、サーバーは実際に確認応答されたパケット番号の記録をサンプルの始点に使わなければならない。

## §4.2 RTT サンプル

- [ ] BBR-048 (§4.2) パケットを送信するとき、サーバーはペーシングが決めた送信予定時刻を P.send_time として記録しなければならない。
- [ ] BBR-049 (§4.2) ACK がデータを新たに確認応答したとき、サーバーは、その ACK で新たに確認応答されたパケットのうち最後に送信したものについて、RS.rtt を現在の時刻 - P.send_time として計算しなければならない。
  - note: この計算では、ピアが報告する確認応答の遅延を差し引きません。
- [ ] BBR-050 (§4.2) サーバーは、RTT サンプルを計算するとき、再送による確認応答のあいまいさを考慮しなければならない。

## §5.2.1 初期化

- [ ] BBR-051 (§5.2.1) 接続を初期化するとき、サーバーは BBR.max_bw_filter を値 0、時刻 0 で初期化しなければならない。
- [ ] BBR-052 (§5.2.1) 接続を初期化するとき、サーバーは BBR.min_rtt を C.srtt(まだなければ無限大)に、BBR.min_rtt_stamp を現在の時刻に、BBR.min_rtt_expired を偽に設定しなければならない。
- [ ] BBR-053 (§5.2.1) 接続を初期化するとき、サーバーは BBR.probe_rtt_done_stamp を 0、BBR.probe_rtt_round_done を偽、BBR.probe_rtt_cwnd を無限大に設定しなければならない。
- [ ] BBR-054 (§5.2.1) 接続を初期化するとき、サーバーは BBR.prior_cwnd を 0、BBR.undo_state を None、取り消し用に保存する 3 つの値を 0 に設定しなければならない。
- [ ] BBR-055 (§5.2.1) 接続を初期化するとき、サーバーは BBR.idle_restart を偽、BBR.extra_acked_interval_start を現在の時刻、BBR.extra_acked_delivered を 0 に設定しなければならない。
- [ ] BBR-056 (§5.2.1) 接続を初期化するとき、サーバーは BBR.full_bw_reached を偽、BBR.inflight_longterm を無限大に設定しなければならない。
- [ ] BBR-057 (§5.2.1) 接続を初期化するとき、サーバーは BBR.probe_up_acked_per_inc を無限大に、帯域の探査に使うほかのカウンター、時刻、真偽値を 0 か偽に設定しなければならない。
- [ ] BBR-058 (§5.2.1) 接続を初期化するとき、サーバーは輻輳の信号、短期モデル、ラウンドの計数、帯域到達の推定、ペーシングレートを初期化してから Startup に入らなければならない。

## §5.2.2 送信ごとの処理

- [ ] BBR-059 (§5.2.2) パケットを送信する前に、サーバーはアイドルからの再開かどうかを調べなければならない。

## §5.2.3 ACK ごとの処理

- [ ] BBR-060 (§5.2.3) ACK を受信したとき、サーバーは、レートサンプルの生成のあと、UpdateModelAndState() が並べる順でモデルと状態を更新しなければならない。
- [ ] BBR-061 (§5.2.3) ACK でモデルと状態を更新したとき、サーバーは続けてペーシングレート、送信単位、輻輳ウィンドウをこの順で更新しなければならない。

## §5.2.4 損失ごとの処理

- [ ] BBR-062 (§5.2.4) パケットを損失と宣言したとき、サーバーはそのパケットごとに HandleLostPacket() の処理を実行しなければならない。

## §5.2.5 不要だった損失回復の処理

- [ ] BBR-063 (§5.2.5) 損失回復が不要だったと判明したとき、サーバーは HandleSpuriousLossDetection() の処理を実行しなければならない。

## §5.3.1.1 Startup の動作

- [ ] BBR-064 (§5.3.1.1) Startup に入るとき、サーバーは BBR.pacing_gain を 2.77 に設定しなければならない。
- [ ] BBR-065 (§5.3.1.1) Startup に入るとき、サーバーは BBR.cwnd_gain を 2 に設定しなければならない。
- [ ] BBR-066 (§5.3.1.1, 付録 A.1, 付録 A.2) Startup の間に BBR.full_bw_reached が真になったとき、サーバーは Drain に移らなければならない。

## §5.3.1.2 帯域の頭打ちによる加速の終了

- [ ] BBR-067 (§5.3.1.2) 帯域到達の推定を始めるとき、サーバーは BBR.full_bw と BBR.full_bw_count を 0 に、BBR.full_bw_now を偽に設定しなければならない。
- [ ] BBR-068 (§5.3.1.2, 付録 A.7) レートサンプルがアプリケーション律速の場合、サーバーはそのサンプルを帯域到達の推定に使ってはならない。
- [ ] BBR-069 (§5.3.1.2) BBR.round_start が偽か BBR.full_bw_now が真の場合、サーバーは帯域到達の推定を進めてはならない。
- [ ] BBR-070 (§5.3.1.2) 帯域到達の推定で RS.delivery_rate が BBR.full_bw の 1.25 倍以上のとき、サーバーは推定をやり直し、BBR.full_bw を RS.delivery_rate に設定しなければならない。
- [ ] BBR-071 (§5.3.1.2, 付録 A.1, 付録 A.5) 配送速度の伸びが 25% に満たない、アプリケーション律速でないラウンドを 3 回数えたとき、サーバーは BBR.full_bw_now と BBR.full_bw_reached を真に設定しなければならない。

## §5.3.1.3 損失による Startup の終了

- [ ] BBR-072 (§5.3.1.3) 損失回復中でないか損失ラウンドの始まりでない場合、サーバーは損失を理由に Startup を終えてはならない。
- [ ] BBR-073 (§5.3.1.3) 1 ラウンドトリップの損失イベントが 6 回に満たない場合、サーバーは損失を理由に Startup を終えてはならない。
  - note: 疑似コードは、損失と宣言したパケット 1 個を 1 回と数えます。
- [ ] BBR-074 (§5.3.1.3) 1 ラウンドトリップの損失率が 2% を超えない場合、サーバーは損失を理由に Startup を終えてはならない。
- [ ] BBR-075 (§5.3.1.3, 付録 A.2) 損失で Startup を終える 3 つの条件がそろったとき、サーバーは BBR.full_bw_reached を真に設定しなければならない。
  - note: 付録 A.2 は BBR.full_bw_now も真になるとしますが、疑似コードと本文は BBR.full_bw_reached だけを設定します。実装は付録 A.2 に合わせて両方を設定します。
- [ ] BBR-076 (§5.3.1.3) 損失で Startup を終えるとき、サーバーは BBR.undo_state を Startup に設定しなければならない。
- [ ] BBR-077 (§5.3.1.3) 損失で Startup を終えるとき、サーバーは BBR.inflight_longterm を BBR.bdp と BBR.inflight_latest の大きいほうに設定しなければならない。

## §5.3.2 Drain

- [ ] BBR-078 (§5.3.2, 付録 A.3) Drain に入るとき、サーバーは BBR.pacing_gain を 0.5 に設定しなければならない。
- [ ] BBR-079 (§5.3.2) Drain に入るとき、サーバーは BBR.cwnd_gain を 2 に設定しなければならない。
- [ ] BBR-080 (§5.3.2, 付録 A.4) Drain に入るとき、サーバーは BBR.drain_start_round に BBR.round_count を記録しなければならない。
- [ ] BBR-081 (§5.3.2, 付録 A.3) Drain の間に C.inflight が Inflight(1.0) 以下になったとき、サーバーは ProbeBW に入らなければならない。
- [ ] BBR-082 (§5.3.2, 付録 A.4) Drain の間に BBR.round_count が BBR.drain_start_round + 3 を超えたとき、サーバーは C.inflight にかかわらず ProbeBW に入らなければならない。
  - note: 本文と付録 A.4 は「3 ラウンドトリップの後」としますが、この項目は疑似コードの比較に従います。

## §5.3.3.1 ProbeBW_DOWN

- [ ] BBR-083 (§5.3.3.1, 付録 A.8) ProbeBW_DOWN の間、サーバーは BBR.pacing_gain を 0.90 にしなければならない。
  - note: StartProbeBW_DOWN() の疑似コードにはこの設定がなく、値は本文と §5.6.1 の表にあります。

## §5.3.3.2 ProbeBW_CRUISE

- [ ] BBR-084 (§5.3.3.2) ProbeBW_CRUISE の間、サーバーは BBR.pacing_gain を 1.0 にしなければならない。
  - note: 疑似コードにはこの設定がなく、値は本文と §5.6.1 の表にあります。

## §5.3.3.3 ProbeBW_REFILL

- [ ] BBR-085 (§5.3.3.3) ProbeBW_REFILL に入るとき、サーバーは BBR.bw_shortterm と BBR.inflight_shortterm を無限大に戻さなければならない。
- [ ] BBR-086 (§5.3.3.3) ProbeBW_REFILL の間、サーバーは BBR.pacing_gain を 1.0 にしなければならない。
  - note: 疑似コードにはこの設定がなく、値は本文と §5.6.1 の表にあります。
- [ ] BBR-087 (§5.3.3.3, 付録 A.22) ProbeBW_REFILL の間に 1 回のパケット計時のラウンドトリップが終わったとき、サーバーは ProbeBW_UP に移らなければならない。

## §5.3.3.5 帯域を探査するための加速

- [ ] BBR-088 (§5.3.3.5) ProbeBW_UP の間、サーバーは BBR.pacing_gain を 1.25 にしなければならない。
  - note: 疑似コードにはこの設定がなく、値は本文と §5.6.1 の表にあります。
- [ ] BBR-089 (§5.3.3.5) ProbeBW_UP の間、サーバーは BBR.cwnd_gain を 2.25 にしなければならない。
  - note: 疑似コードにはこの設定がなく、値は本文と §5.6.1 の表にあります。
- [ ] BBR-090 (§5.3.3.5, 付録 A.15) ProbeBW_UP で BBR.inflight_longterm の上限まで使っている間、サーバーは 1 ラウンドトリップごとの BBR.inflight_longterm の増分を C.SMSS の 1、2、4、8 倍と倍にしていかなければならない。

## §5.3.3.6 慎重な帯域の探査

- [ ] BBR-091 (§5.3.3.6) ProbeBW_UP の間に、BBR.prev_probe_too_high が真で C.inflight が BBR.inflight_longterm 以上になったとき、サーバーは BBR.prev_probe_precautionary を真にして ProbeBW_DOWN に移らなければならない。
- [ ] BBR-092 (§5.3.3.6) 慎重な探査の確認応答を 1 ラウンドトリップ受け取り、過剰な損失がなかったとき、サーバーは ProbeBW_CRUISE を経ずに ProbeBW_REFILL へ移らなければならない。

## §5.3.3.7 帯域の探査の終了条件

- [ ] BBR-093 (§5.3.3.7, 付録 A.6, 付録 A.21) ProbeBW_UP の間に直近のラウンドトリップの損失率が 2% を超えたとき、サーバーは ProbeBW_DOWN に移らなければならない。
  - note: この遷移はサンプルがアプリケーション律速でも起きます。付録 A.6 は IsTimeToGoDown() が起こすとしますが、疑似コードでは HandleInflightTooHigh() が起こします。

## §5.3.3.8 帯域の探査の時間間隔

- [ ] BBR-094 (§5.3.3.8.2) ProbeBW_DOWN に入るとき、サーバーは BBR.bw_probe_wait を 2 秒から 3 秒の一様乱数で選ばなければならない。
- [ ] BBR-095 (§5.3.3.8.2) ProbeBW_DOWN に入るとき、サーバーは BBR.rounds_since_probe_up を 0 か 1 の乱数に設定しなければならない。
- [ ] BBR-096 (§5.3.3.8.3) ProbeBW_DOWN か ProbeBW_CRUISE の間に BBR.rounds_since_probe_up が BBR.bdp、C.cwnd、63 ラウンドの最小値に達したとき、サーバーは ProbeBW_REFILL に移らなければならない。
  - note: 疑似コードはデータ量とラウンド数を直接比べます。§5.3.3.8.1 の BDP の例がパケット数なので、この項目では BBR.bdp と C.cwnd をパケット数に換算して比べると読みます。
- [ ] BBR-097 (§5.3.3.8.3, 付録 A.9) ProbeBW_DOWN か ProbeBW_CRUISE の間に BBR.cycle_stamp からの経過時間が BBR.bw_probe_wait を超えたとき、サーバーは ProbeBW_REFILL に移らなければならない。

## §5.3.3.9 ProbeBW のアルゴリズムの詳細

- [ ] BBR-098 (§5.3.3.9) ProbeBW に入るとき、サーバーは BBR.cwnd_gain を 2 に設定し、ProbeBW_DOWN から始めなければならない。
- [ ] BBR-099 (§5.3.3.9) ProbeBW_DOWN に入るとき、サーバーは BBR.is_loss_in_round を偽に、BBR.loss_events_in_round、BBR.bw_latest、BBR.inflight_latest を 0 に戻さなければならない。
- [ ] BBR-100 (§5.3.3.9) ProbeBW_DOWN に入るとき、サーバーは BBR.probe_up_acked_per_inc を無限大に設定しなければならない。
- [ ] BBR-101 (§5.3.3.9) ProbeBW_DOWN に入るとき、サーバーは BBR.cycle_stamp を現在の時刻に設定しなければならない。
- [ ] BBR-102 (§5.3.3.9) ProbeBW_DOWN に入るとき、サーバーは BBR.is_bw_probe_stopping を真にし、新しいラウンドを始めなければならない。
- [ ] BBR-103 (§5.3.3.9, 付録 A.8) ProbeBW_DOWN の間に C.inflight が InflightWithHeadroom() と推定 BDP の両方以下になったとき、サーバーは ProbeBW_CRUISE に移らなければならない。
  - note: 疑似コードの Inflight(BBR.max_bw, 1.0) は 1 引数の定義と合いません。本文は BBR.bdp、付録 A.8 は Inflight(1.0) と比べるとしています。
- [ ] BBR-104 (§5.3.3.9) ProbeBW_REFILL に入るとき、サーバーは BBR.bw_probe_up_rounds と BBR.bw_probe_up_acked を 0 に、BBR.prev_probe_precautionary と BBR.is_bw_probe_stopping を偽にし、新しいラウンドを始めなければならない。
- [ ] BBR-105 (§5.3.3.9) ProbeBW_UP に入るとき、サーバーは新しいラウンドを始め、帯域到達の推定をやり直して BBR.full_bw を RS.delivery_rate に設定しなければならない。
- [ ] BBR-106 (§5.3.3.9) ProbeBW_REFILL から ProbeBW_UP に移るとき、サーバーは BBR.check_probe_loss を真に設定しなければならない。
- [ ] BBR-107 (§5.3.3.9) BBR.full_bw_reached が偽の場合、サーバーは長期モデルの調整も ProbeBW の状態遷移もしてはならない。
- [ ] BBR-108 (§5.3.3.9) 現在の状態が ProbeBW の 4 状態のどれでもないか、長期モデルの調整が遷移を決めた場合、サーバーは同じ ACK で ProbeBW の別の遷移を判定してはならない。
- [ ] BBR-109 (§5.3.3.9) 損失以外の理由で ProbeBW_UP を終えるとき、サーバーは BBR.prev_probe_too_high を偽にして ProbeBW_DOWN に移らなければならない。
- [ ] BBR-110 (§5.3.3.9) ProbeBW_UP の間に、C.is_cwnd_limited が真で C.cwnd が BBR.inflight_longterm 以上のとき、サーバーは帯域到達の推定をやり直し、BBR.full_bw を RS.delivery_rate に設定しなければならない。
- [ ] BBR-111 (§5.3.3.9, 付録 A.5) ProbeBW_UP の間に、BBR.inflight_longterm に制限されておらず BBR.full_bw_now が真のとき、サーバーは ProbeBW_DOWN に移らなければならない。
- [ ] BBR-112 (§5.3.3.9) BBR.inflight_longterm が無限大の場合、サーバーは InflightWithHeadroom() を無限大としなければならない。
- [ ] BBR-113 (§5.3.3.9) サーバーは、InflightWithHeadroom() を、BBR.inflight_longterm から余裕(BBR.inflight_longterm の 0.15 倍と C.SMSS の大きいほう)を引いた値とし、4 * C.SMSS を下回らないようにしなければならない。
- [ ] BBR-114 (§5.3.3.9) BBR.inflight_longterm の増分を上げるとき、サーバーは BBR.probe_up_acked_per_inc を、C.cwnd を 2 の BBR.bw_probe_up_rounds 乗で割った値と C.SMSS の大きいほうに設定し、BBR.bw_probe_up_rounds を 30 を上限に 1 増やさなければならない。
- [ ] BBR-115 (§5.3.3.9) C.is_cwnd_limited が偽か C.cwnd が BBR.inflight_longterm より小さい場合、サーバーは確認応答されたデータ量に応じた BBR.inflight_longterm の増加をしてはならない。
- [ ] BBR-116 (§5.3.3.9) ProbeBW_UP で BBR.inflight_longterm の上限まで使っている間、サーバーは BBR.probe_up_acked_per_inc のデータが確認応答されるごとに BBR.inflight_longterm を C.SMSS 増やし、端数を次に繰り越さなければならない。
- [ ] BBR-117 (§5.3.3.9) ProbeBW_UP に入ったときと、BBR.inflight_longterm の上限まで使ったまま新しいラウンドが始まったとき、サーバーは BBR.inflight_longterm の増分を上げなければならない。
- [ ] BBR-118 (§5.3.3.9) BBR.is_bw_probe_stopping が真で新しいラウンドが始まったとき、サーバーは BBR.check_probe_loss と BBR.is_bw_probe_stopping を偽に設定しなければならない。
- [ ] BBR-119 (§5.3.3.9) 損失率が 2% 以下で RS.tx_in_flight が BBR.inflight_longterm を超えたとき、サーバーは BBR.inflight_longterm を RS.tx_in_flight まで上げなければならない。
- [ ] BBR-120 (§5.3.3.9) 損失率が 2% を超えるか BBR.inflight_longterm が無限大の場合、サーバーは長期モデルの調整で BBR.inflight_longterm を増やしてはならない。

## §5.3.4 ProbeRTT

- [ ] BBR-121 (§5.3.4.1, 付録 A.10) ProbeRTT 以外の状態で BBR.min_rtt が 10 秒を超えて更新されていないとき、サーバーは ProbeRTT に入らなければならない。
- [ ] BBR-122 (§5.3.4.1, 付録 A.10) ProbeRTT に入るとき、サーバーは BBR.cwnd_gain を 0.5 に設定しなければならない。
- [ ] BBR-123 (§5.3.4.1) BBR.min_rtt が期限切れになったとき、サーバーは BBR.min_rtt を新しいサンプルで置き換える前に、推定 BDP の 0.5 倍を BBR.probe_rtt_cwnd に保存しなければならない。
- [ ] BBR-124 (§5.3.4.2) サーバーは、BBR.MinRTTFilterLen に標準の 10 秒を使わなければならない。
- [ ] BBR-125 (§5.3.4.2, 付録 A.11) アイドルからの再開で BBR.min_rtt が期限切れになっている場合、サーバーは ProbeRTT に入ってはならない。
- [ ] BBR-126 (§5.3.4.3) ACK を受信したとき、サーバーは現在の時刻が BBR.min_rtt_stamp + 10 秒を過ぎていれば BBR.min_rtt_expired を真、そうでなければ偽に設定しなければならない。
- [ ] BBR-127 (§5.3.4.3) RTT サンプルが BBR.min_rtt より小さいか BBR.min_rtt が期限切れのとき、サーバーは BBR.min_rtt を RS.rtt に、BBR.min_rtt_stamp を現在の時刻に設定しなければならない。
- [ ] BBR-128 (§5.3.4.3) ACK から RTT サンプルが得られない場合、サーバーは BBR.min_rtt を変更してはならない。
- [ ] BBR-129 (§5.3.4.3) ProbeRTT に入るとき、サーバーは BBR.pacing_gain を 1 に設定しなければならない。
- [ ] BBR-130 (§5.3.4.3) ProbeRTT に入るとき、サーバーは C.cwnd を保存し、BBR.probe_rtt_done_stamp を 0、BBR.is_bw_probe_stopping を真にして、新しいラウンドを始めなければならない。
- [ ] BBR-131 (§5.3.4.3) RS.delivered が 0 より大きい ACK を処理したとき、サーバーは ProbeRTT の判定のあとで BBR.idle_restart を偽に戻さなければならない。
- [ ] BBR-132 (§5.3.4.3) ProbeRTT の間、サーバーは ACK ごとに接続をアプリケーション律速として印付けなければならない。
- [ ] BBR-133 (§5.3.4.3, 付録 A.10) ProbeRTT の間に C.inflight が初めて ProbeRTTCwnd() 以下になったとき、サーバーは BBR.probe_rtt_done_stamp を 200 ms 後に設定し、新しいラウンドを始めなければならない。
- [ ] BBR-134 (§5.3.4.3, 付録 A.10) ProbeRTT の間、C.inflight を ProbeRTTCwnd() 以下にしてから 200 ms と 1 回のパケット計時のラウンドトリップの両方が過ぎたとき、サーバーは ProbeRTT を終えなければならない。
- [ ] BBR-135 (§5.3.4.3) ProbeRTT を終えるとき、サーバーは BBR.min_rtt_stamp を現在の時刻に設定しなければならない。
- [ ] BBR-136 (§5.3.4.3) ProbeRTT を終えるとき、サーバーは保存した値まで C.cwnd を戻さなければならない。
- [ ] BBR-137 (§5.3.4.4) ProbeRTT を終えるとき、サーバーは BBR.bw_shortterm と BBR.inflight_shortterm を無限大に戻さなければならない。
- [ ] BBR-138 (§5.3.4.4, 付録 A.10) BBR.full_bw_reached が真で ProbeRTT を終えるとき、サーバーは ProbeBW_DOWN の開始処理で帯域の探査の時計をやり直し、すぐに ProbeBW_CRUISE へ移らなければならない。
- [ ] BBR-139 (§5.3.4.4, 付録 A.20) BBR.full_bw_reached が偽で ProbeRTT を終えるとき、サーバーは Startup に戻らなければならない。

## §5.4.1 アイドルからの再開の処理

- [ ] BBR-140 (§5.4.1, 付録 A.11) C.inflight が 0 で C.app_limited が 0 でない状態からパケットを送信する前に、サーバーは BBR.idle_restart を真に設定しなければならない。
- [ ] BBR-141 (§5.4.1) アイドルから再開するとき、サーバーは BBR.extra_acked_interval_start を現在の時刻に設定しなければならない。
- [ ] BBR-142 (§5.4.1) ProbeBW の状態でアイドルから再開するとき、サーバーは C.pacing_rate を利得 1 で BBR.bw から設定しなければならない。
  - note: 本文は「ちょうど BBR.bw」としますが、疑似コードが呼ぶ SetPacingRateWithGain(1) は 1% の余裕を引きます。
- [ ] BBR-143 (§5.4.1) ProbeRTT の状態でアイドルから再開するとき、サーバーは送信の前に ProbeRTT の終了を判定しなければならない。
  - note: 疑似コードはこのとき BBR.probe_rtt_done_stamp だけを調べ、BBR.probe_rtt_round_done は調べません。

## §5.5.1 パケット計時のラウンドトリップの追跡

- [ ] BBR-144 (§5.5.1) 接続を初期化するとき、サーバーは BBR.next_round_delivered と BBR.round_count を 0 に、BBR.round_start を偽に設定しなければならない。
- [ ] BBR-145 (§5.5.1) BBR.next_round_delivered 以上の P.delivered を持つパケットが確認応答されたとき、サーバーは BBR.round_count と BBR.rounds_since_probe_up を 1 ずつ増やし、BBR.round_start を真にしなければならない。
- [ ] BBR-146 (§5.5.1) ACK がラウンドを終わらせない場合、サーバーは BBR.round_start を偽に設定しなければならない。
- [ ] BBR-147 (§5.5.1) 新しいラウンドを始めるとき、サーバーは BBR.next_round_delivered を C.delivered に設定しなければならない。

## §5.5.4 BBR.max_bw とアプリケーション律速のサンプル

- [ ] BBR-148 (§5.5.4, 付録 A.22) アプリケーション律速のサンプルの RS.delivery_rate が BBR.max_bw より小さい場合、サーバーはそのサンプルを BBR.max_bw の推定に使ってはならない。
- [ ] BBR-149 (§5.5.4) アプリケーション律速のサンプルの RS.delivery_rate が BBR.max_bw 以上のとき、サーバーはそのサンプルを BBR.max_bw の推定に使わなければならない。

## §5.5.5 BBR.max_bw の最大値フィルターの更新

- [ ] BBR-150 (§5.5.5, 付録 A.16) 有効な RS.delivery_rate を得たとき、サーバーは BBR.max_bw を、現在と直前の 2 つの ProbeBW の周期(BBR.MaxBwFilterLen = 2)にわたる最大値に更新しなければならない。
- [ ] BBR-151 (§5.5.5) RS.delivery_rate が 0 の場合、サーバーは BBR.max_bw を更新してはならない。

## §5.5.6 最大値フィルターの時刻の追跡

- [ ] BBR-152 (§5.5.6) 帯域の探査を終えて 1 ラウンドトリップが過ぎ、状態が ProbeBW でサンプルがアプリケーション律速でないとき、サーバーは BBR.cycle_count を 1 進めなければならない。
  - note: 本文は周期ごとに必ず進めるとしますが、この項目は疑似コードの条件に従います。

## §5.5.8.2 QUIC のオフロードの見込み量

- [ ] BBR-153 (§5.5.8.2) サーバーは、BBR.offload_budget を C.send_quantum としなければならない。

## §5.5.9 BBR.extra_acked

- [ ] BBR-154 (§5.5.9, 付録 A.12) ACK を受信したとき、サーバーは、計測区間で配送されたデータ量から BBR.bw と区間の長さの積を引いた値を、余分に確認応答されたデータ量のサンプルとしなければならない。
- [ ] BBR-155 (§5.5.9) 計測区間で配送されたデータ量が BBR.bw から期待される量以下の場合、サーバーは BBR.extra_acked_delivered を 0 に、BBR.extra_acked_interval_start を現在の時刻に戻さなければならない。
- [ ] BBR-156 (§5.5.9) サーバーは、余分に確認応答されたデータ量のサンプルを C.cwnd で頭打ちにしなければならない。
- [ ] BBR-157 (§5.5.9, 付録 A.12) BBR.full_bw_reached が偽の間、サーバーは BBR.extra_acked を直近 1 ラウンドのサンプルの最大値としなければならない。
- [ ] BBR-158 (§5.5.9, 付録 A.13) BBR.full_bw_reached が真の間、サーバーは BBR.extra_acked を直近 10 ラウンドのサンプルの最大値としなければならない。

## §5.5.10.2 ProbeBW での帯域の探査

- [ ] BBR-159 (§5.5.10.2) サーバーは、RS.lost が RS.tx_in_flight の 2% を超えるときに限り、C.inflight が多すぎたと判定しなければならない。
- [ ] BBR-160 (§5.5.10.2) 帯域の探査で C.inflight が多すぎたと判定したとき、サーバーは BBR.prev_probe_too_high を真、BBR.check_probe_loss を偽にし、1 回の探査で 1 度だけ反応しなければならない。
- [ ] BBR-161 (§5.5.10.2, 付録 A.21) アプリケーション律速でないサンプルで C.inflight が多すぎたと判定したとき、サーバーは BBR.inflight_longterm を、RS.tx_in_flight と min(BBR.bdp, C.cwnd) の 0.7 倍の大きいほうに設定しなければならない。
- [ ] BBR-162 (§5.5.10.2) C.inflight が多すぎたと判定したサンプルがアプリケーション律速の場合、サーバーは BBR.inflight_longterm を変更してはならない。
  - note: 付録 A.6 は、アプリケーション律速かどうかにかかわらず更新するとしていて、疑似コードと食い違います。この項目は疑似コードと本文に従います。
- [ ] BBR-163 (§5.5.10.2) 損失で ProbeBW_UP を終えるとき、サーバーは BBR.undo_state を ProbeBW_UP に設定しなければならない。
  - note: 疑似コードのとおりに実行すると、同じ ACK で続けて損失と宣言したパケットが、この値を None に戻します。BBR-178 の読み方では戻りません。
- [ ] BBR-164 (§5.5.10.2) ラウンドで最初の損失を検出したとき、サーバーは BBR.loss_round_delivered を C.delivered に設定しなければならない。
  - note: 疑似コードはここで取り消し用の状態も保存しますが、BBR-178 のとおり、保存は損失回復の始まりに 1 回だけとします。
- [ ] BBR-165 (§5.5.10.2) パケットを損失と宣言したとき、サーバーは BBR.is_loss_in_round を真にし、BBR.loss_events_in_round を 1 増やさなければならない。
- [ ] BBR-166 (§5.5.10.2) BBR.check_probe_loss が偽の場合、サーバーは損失と宣言したパケットを BBR.inflight_longterm の引き下げに使ってはならない。
- [ ] BBR-167 (§5.5.10.2) 帯域の探査中のパケットを損失と宣言したとき、サーバーはそのパケットの P.tx_in_flight、C.lost - P.lost、P.is_app_limited で損失率を判定しなければならない。
- [ ] BBR-168 (§5.5.10.2) 損失と宣言したパケットで C.inflight が多すぎたと判定したとき、サーバーは、損失率が 2% を超えた時点の送信中のデータ量を inflight_prev + (0.02 * inflight_prev - lost_prev) / (1 - 0.02) として求め、RS.tx_in_flight の代わりに使わなければならない。

## §5.5.10.3 帯域を探査していないとき

- [ ] BBR-169 (§5.5.10.3) ACK を受信したとき、サーバーは BBR.bw_latest と BBR.inflight_latest を、それぞれ RS.delivery_rate と RS.delivered で更新する最大値としなければならない。
- [ ] BBR-170 (§5.5.10.3) RS.prior_delivered が BBR.loss_round_delivered 以上のとき、サーバーは BBR.loss_round_start を真、BBR.loss_round_delivered を C.delivered に設定し、それ以外の ACK では BBR.loss_round_start を偽にしなければならない。
  - note: 疑似コードは BBR.loss_round_delivered の初期値を定めていません。
- [ ] BBR-171 (§5.5.10.3) 損失ラウンドが始まった ACK の処理の終わりに、サーバーは BBR.bw_latest を RS.delivery_rate、BBR.inflight_latest を RS.delivered、BBR.loss_events_in_round を 0 に設定しなければならない。
- [ ] BBR-172 (§5.5.10.3) ACK を受信したとき、サーバーは BBR.max_bw を更新し、損失ラウンドの始まりのときだけ短期モデルを調整して BBR.is_loss_in_round を偽に戻さなければならない。
- [ ] BBR-173 (§5.5.10.3) 状態が Startup、ProbeBW_REFILL、ProbeBW_UP のいずれかの場合、サーバーは損失で短期モデルを引き下げてはならない。
- [ ] BBR-174 (§5.5.10.3) 帯域を探査していない状態で損失のあったラウンドが終わり、短期モデルの値が無限大であるとき、サーバーは BBR.bw_shortterm を BBR.max_bw、BBR.inflight_shortterm を C.cwnd に設定してから引き下げなければならない。
- [ ] BBR-175 (§5.5.10.3, 付録 A.16, 付録 A.17) 帯域を探査していない状態で損失のあったラウンドが終わったとき、サーバーは BBR.bw_shortterm を BBR.bw_latest と BBR.bw_shortterm の 0.7 倍の大きいほうに設定しなければならない。
- [ ] BBR-176 (§5.5.10.3, 付録 A.17) 帯域を探査していない状態で損失のあったラウンドが終わったとき、サーバーは BBR.inflight_shortterm を BBR.inflight_latest と BBR.inflight_shortterm の 0.7 倍の大きいほうに設定しなければならない。
- [ ] BBR-177 (§5.5.10.3) ACK の処理でモデルを更新したとき、サーバーは BBR.bw を BBR.max_bw と BBR.bw_shortterm の小さいほうに設定しなければならない。

## §5.5.11 不要だった損失回復を検出したときのモデルの更新

- [ ] BBR-178 (§5.5.11.1, 付録 A.18, 付録 A.19) 損失回復が始まったとき、サーバーは C.cwnd、BBR.bw_shortterm、BBR.inflight_shortterm、BBR.inflight_longterm を保存し、BBR.undo_state を None にしなければならない。
  - note: 付録 A.18 と A.19 は BBR.state も保存するとしますが、疑似コードは BBR.undo_state を None にします。疑似コードの NoteLoss() は、同じ損失回復の中でもラウンドごとに保存し直しますが、この項目は本文に従い、損失回復ごとに 1 回だけ保存すると読みます。
- [ ] BBR-179 (§5.5.11.2, 付録 A.18, 付録 A.19) 損失回復が不要だったと判明したとき、サーバーは保存した値まで C.cwnd を戻さなければならない。
- [ ] BBR-180 (§5.5.11.2) 損失回復が不要だったと判明したとき、サーバーは BBR.is_loss_in_round を偽、BBR.loss_events_in_round を 0 に戻し、帯域到達の推定をやり直さなければならない。
- [ ] BBR-181 (§5.5.11.2, 付録 A.18, 付録 A.19) 損失回復が不要だったと判明したとき、サーバーは BBR.bw_shortterm、BBR.inflight_shortterm、BBR.inflight_longterm を、それぞれ現在の値と保存した値の大きいほうに設定しなければならない。
- [ ] BBR-182 (§5.5.11.2, 付録 A.18, 付録 A.19) 不要だった損失回復で Startup を終えていて、現在の状態が Startup でも ProbeRTT でもないとき、サーバーは BBR.full_bw_reached を偽にして Startup に戻らなければならない。
- [ ] BBR-183 (§5.5.11.2, 付録 A.18, 付録 A.19) 不要だった損失回復で ProbeBW_UP を終えていて、現在の状態が ProbeBW_UP でも ProbeRTT でもないとき、サーバーは ProbeBW_REFILL に入らなければならない。
- [ ] BBR-184 (§5.5.11.2) Startup を終えた損失回復が不要だったと ProbeRTT の間に判明した場合、サーバーは BBR.full_bw_reached を偽にし、ProbeRTT にとどまらなければならない。
- [ ] BBR-185 (§5.5.11.2) 不要だった損失回復の処理を終えたとき、サーバーは BBR.undo_state を None に設定しなければならない。

## §5.6.1 状態機械での制御の動作のまとめ

- [ ] BBR-186 (§5.6.1, 付録 A.10) ProbeBW_DOWN、ProbeBW_CRUISE、ProbeBW_REFILL の間、サーバーは BBR.cwnd_gain を 2 にしなければならない。
  - note: 疑似コードは EnterProbeBW() でしか BBR.cwnd_gain を 2 にしないので、ProbeBW_UP か ProbeRTT のあとに戻す処理がありません。値は表と付録 A.10 にあります。

## §5.6.2 ペーシングレート

- [ ] BBR-187 (§5.6.2) パケットの送信を予定するとき、サーバーは P.send_time を現在の時刻と C.next_send_time の遅いほうにし、C.next_send_time をそこからパケットの大きさ / C.pacing_rate だけ進めなければならない。
- [ ] BBR-188 (§5.6.2) 接続を初期化するとき、サーバーは C.pacing_rate を 2.77 * C.InitialCwnd / C.srtt(C.srtt がまだなければ 1 ms)に設定しなければならない。
  - note: 本文は最初の 0 でない RTT サンプルの後の C.srtt を使うとしますが、疑似コードには初期化のあとで計算し直す処理がありません。
- [ ] BBR-189 (§5.6.2, 付録 A.14) ACK を受信したとき、サーバーはペーシングレートを BBR.pacing_gain * BBR.bw から 1% を引いた値として計算しなければならない。
- [ ] BBR-190 (§5.6.2) BBR.full_bw_reached が偽の場合、サーバーは C.pacing_rate を下げてはならない。

## §5.6.3 送信単位

- [ ] BBR-191 (§5.6.3) ACK を受信したとき、サーバーは C.send_quantum を C.pacing_rate の 1 ms 分とし、64 KB を上限、2 * C.SMSS を下限としなければならない。
- [ ] BBR-192 (§5.6.3) サーバーは、実現できる最も小さい送信単位を使うよう努めるべきである。

## §5.6.4.1 初期の cwnd

- [ ] BBR-193 (§5.6.4.1) 接続を初期化するとき、サーバーは C.cwnd をトランスポートの初期輻輳ウィンドウ C.InitialCwnd としなければならない。

## §5.6.4.2 BBR.max_inflight の計算

- [ ] BBR-194 (§5.6.4.2) 有効な RTT サンプルがまだない場合、サーバーは推定 BDP の倍数の代わりに C.InitialCwnd を使わなければならない。
- [ ] BBR-195 (§5.6.4.2) 有効な RTT サンプルがあるとき、サーバーは BBR.bdp を BBR.bw * BBR.min_rtt とし、その利得倍を推定 BDP の倍数としなければならない。
- [ ] BBR-196 (§5.6.4.2) サーバーは、Inflight() と BBR.max_inflight を BBR.offload_budget 以上にしなければならない。
- [ ] BBR-197 (§5.6.4.2) ProbeBW_UP の間、サーバーは Inflight() と BBR.max_inflight に 2 * C.SMSS を加えなければならない。
- [ ] BBR-198 (§5.6.4.2, 付録 A.12, 付録 A.13) ACK を受信したとき、サーバーは BBR.max_inflight を、BBR.cwnd_gain * BBR.bdp に BBR.extra_acked を加えた値から計算しなければならない。

## §5.6.4.3 パイプライン処理のための最小の cwnd

- [ ] BBR-199 (§5.6.4.3, 付録 A.14) サーバーは、BBR.max_inflight を BBR.MinPipeCwnd(4 パケット、4 * C.SMSS)以上にしなければならない。

## §5.6.4.4 損失回復での cwnd の調整

- [ ] BBR-200 (§5.6.4.4) 再送タイムアウト(RTO)が起きたとき、サーバーは状態を保存し、C.cwnd を C.inflight に 1 * C.SMSS を加えた値に設定しなければならない。
  - note: 疑似コードは C.inflight + 1 としますが、本文は 1 * C.SMSS を送れる値とします。この項目は本文に従います。仕様は QUIC の PTO や永続的な輻輳との対応を定めていません。
- [ ] BBR-201 (§5.6.4.4) 高速回復に入るとき、サーバーは C.cwnd と取り消し用の状態を保存しなければならない。
- [ ] BBR-202 (§5.6.4.4) 損失回復を終えるとき、サーバーは C.cwnd を現在の値と BBR.prior_cwnd の大きいほうに設定しなければならない。
- [ ] BBR-203 (§5.6.4.4) 損失回復中でも ProbeRTT でもない状態で C.cwnd を保存するとき、サーバーは BBR.prior_cwnd を C.cwnd に設定しなければならない。
- [ ] BBR-204 (§5.6.4.4) 損失回復中か ProbeRTT の状態で C.cwnd を保存するとき、サーバーは BBR.prior_cwnd を現在の値と C.cwnd の大きいほうに設定しなければならない。

## §5.6.4.5 ProbeRTT での cwnd の調整

- [ ] BBR-205 (§5.6.4.5) サーバーは、ProbeRTTCwnd() を推定 BDP の 0.5 倍と BBR.probe_rtt_cwnd の小さいほうとし、4 * C.SMSS を下回らないようにしなければならない。
- [ ] BBR-206 (§5.6.4.5, 付録 A.10) ProbeRTT の間、サーバーは C.cwnd を ProbeRTTCwnd() 以下に制限しなければならない。

## §5.6.4.6 cwnd の調整の仕組み

- [ ] BBR-207 (§5.6.4.6) BBR.full_bw_reached が真の間、サーバーは ACK ごとに C.cwnd を RS.newly_acked だけ増やし、BBR.max_inflight で頭打ちにしなければならない。
- [ ] BBR-208 (§5.6.4.6) BBR.full_bw_reached が偽の間、サーバーは C.cwnd が BBR.max_inflight より小さいか C.delivered が C.InitialCwnd より小さいときに限り、C.cwnd を RS.newly_acked だけ増やさなければならない。
- [ ] BBR-209 (§5.6.4.6, 付録 A.14) ACK で C.cwnd を更新するとき、サーバーは C.cwnd を 4 * C.SMSS 以上にしなければならない。
- [ ] BBR-210 (§5.6.4.6) ACK で C.cwnd を更新するとき、サーバーは増減と下限の適用のあとで ProbeRTT の制限、モデルの制限の順に適用しなければならない。

## §5.6.4.7 最近の輻輳に基づく cwnd の制限

- [ ] BBR-211 (§5.6.4.7) ProbeBW_DOWN、ProbeBW_REFILL、ProbeBW_UP の間、サーバーは C.cwnd を BBR.inflight_longterm 以下に制限しなければならない。
  - note: §5.6.1 の表は Drain にも BBR.inflight_longterm の制限を挙げますが、疑似コードは Drain に適用しません。この項目は疑似コードに従います。
- [ ] BBR-212 (§5.6.4.7) ProbeBW_CRUISE と ProbeRTT の間、サーバーは C.cwnd を InflightWithHeadroom() 以下に制限しなければならない。
- [ ] BBR-213 (§5.6.4.7) サーバーは、C.cwnd を BBR.inflight_shortterm 以下に制限しなければならない。
- [ ] BBR-214 (§5.6.4.7) サーバーは、モデルによる C.cwnd の制限値を 4 * C.SMSS 以上にしなければならない。

## 付録 A テストケースの例

- [ ] BBR-215 (付録 A.1) 帯域が一定の経路で Startup の帯域が頭打ちになったとき、サーバーの BBR.max_bw は経路の帯域との差が 2% 以内でなければならない。
- [ ] BBR-216 (付録 A.7) 損失がなく、すべてのラウンドがアプリケーション律速である間、サーバーは ProbeBW_UP か Startup にとどまらなければならない。
  - note: 疑似コードには、BBR.prev_probe_too_high が真で C.inflight が BBR.inflight_longterm に達したときの遷移があります。この要件が当てはまるのは BBR.prev_probe_too_high が偽の場合だけだと読みます。
- [ ] BBR-217 (付録 A.12) 確認応答の集約が大きい経路での Startup の間、サーバーは C.cwnd を推定 BDP の 2 倍より大きくし、送信速度を倍にしながらボトルネックの帯域をすべて見つけなければならない。
- [ ] BBR-218 (付録 A.13) 確認応答の集約が大きい経路での ProbeBW_CRUISE の間、サーバーは ACK の途切れで送信を止めず、経路の帯域を使い切り続けなければならない。
- [ ] BBR-219 (付録 A.14) BDP が 1 パケットに満たない経路での ProbeBW の間、サーバーは遅延 ACK で送信を止めずに、ペーシングレートを経路の帯域に合わせなければならない。
- [ ] BBR-220 (付録 A.15) ProbeBW の間にボトルネックの帯域が 10 倍に増えたとき、サーバーは O(log(BDP)) 回のラウンドトリップで新しい帯域に達しなければならない。
- [ ] BBR-221 (付録 A.16) ProbeBW の間にボトルネックの帯域が 10 分の 1 に減ったとき、サーバーの BBR.max_bw は ProbeBW の 2 周期の後に新しい帯域まで下がらなければならない。
- [ ] BBR-222 (付録 A.17) トークンバケットのポリサーがある経路では、サーバーは過度の損失を続けずに、トークンの速度に合った安定した動作点に達しなければならない。

## 対象外

このサーバー SDK が実装しない要件と、要件ではない記述です。カバレッジの分母から除きます。

- (§2.2) C.SMSS を TCP の Eff.snd.MSS にする推奨: TCP だけの規則。
- (§2, §2.2, §5.5.7.2, §5.6.3) バイト以外の単位、C.SMSS に含めるヘッダー、汎用の最小値フィルター、C.send_quantum の別の選び方についての MAY: 実装者への許可で、要件ではない。
- (§3, §5.1, §5.3.4.2, §5.4.2) 高レベルの設計目標、状態機械の戦術、値を選んだ根拠、以前の方式との比較: 背景の説明。
- (§4.1.2.1.2, §4.1.3.1) パケットの状態を TSO/GSO の集約ごとに記録する推奨: サーバーは送信をまとめる場合もパケットごとに記録する。
- (§4.1.3.3) ACK の頻度の調整(BBR の状態ごとの要求、ProbeRTT での即時の確認応答の要求): サーバーは ACK-FREQUENCY 拡張を実装しない。
- (§4.1.3.3) 受信タイムスタンプで ack_rate を補正する許可: サーバーは受信タイムスタンプ拡張を実装しない。
- (§4.1.3.5) 再送の ACK があいまいなときにサンプルを捨てるか作らない許可: QUIC の ACK はあいまいでない。
- (§4.1.3.5.1) SACK とタイムスタンプを使う推奨と、重複 ACK からの配送速度の推定: TCP だけの規則。
- (§5.3.1.3, §5.5.10.2) C.has_selective_acks が偽の接続で、損失 1 つで Startup を終えるか C.inflight が多すぎたと判定する規則: QUIC の接続は常に選択的確認応答を使う。
- (§5.5.8.1) BBR.offload_budget を 3 * C.send_quantum とする計算: TCP だけの規則。
- (§5.5.8.2) ペーシングのオフロードの分だけ BBR.offload_budget を増やす推奨: サーバーはペーシングをオフロードしない。
- (§5.5.8.2) ACK の遅延の分だけ BBR.offload_budget を増やす計算: サーバーは ACK-FREQUENCY 拡張を実装しない。
