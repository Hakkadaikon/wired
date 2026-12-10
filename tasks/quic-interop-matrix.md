closed (2026-11-20), successor: tasks/fix-plan-2026-11-20.md(残りの作業は全部この台帳へ移した)

# QUIC interop 全ケース実走マトリクス

quic-interop-runner の QUIC テストケースを全て実走し、未実行/失敗を潰す台帳。
(2026-07-19 起票。実走環境: runner @ ~/.cache/wired-interop/quic-interop-runner、
server=wired (examples/word_list/wired_server, interop/Dockerfile), client=quic-go)

背景: interop/run_endpoint.sh が `http3|handshake|transfer` 以外を exit 127
(UNSUPPORTED 宣言) にしていたため、残り19ケース+測定2種は一度も走っていない。

凡例: `[x]` PASS 確認 / `[ ]` 未達 / 行末に状態メモ。

残ケース(#14 以降)の実装手順書: `tasks/quic-interop-remaining-plan.md`(2026-07-20 作成)。

## CI 常時実行(2026-08-20 から)

- interop.yml(workflow_dispatch)が quic-go-green の 17 ケースを一括実走+
  result.json を artifact 化する構成に拡張(コミット c80d351)。
- 初回実走: run 32386480435 (2026-08-20) — 17/17 PASS
  ✓(H,DC,3,LR,M,C20,U,B,L1,L2,C1,C2,A,S,R,Z,6)、?()・✕() とも空、6分で完走。
- 除外(理由は workflow 内コメントに固定): rebind-port/addr(tshark 制約)、
  connectionmigration(quic-go が migration しない)、ecn/v2(quic-go 非対応)、
  versionnegotiation(サーバー未実装)、goodput/crosstraffic(測定系・CI 分散)。

## 既に緑(参考)

- [x] handshake — PASS (quic-go, 2026-07-16)
- [x] transfer — PASS (quic-go, 2026-07-16)
- [x] http3 — PASS (quic-go, 2026-07-16)

## A群: 追加サーバーモード不要の見込み → 宣言拡大して実走

- [x] longrtt — PASS (quic-go, 2026-07-19)
- [x] multiplexing — PASS (quic-go, 2026-08-04, ✓M, logs_2026-08-04T15:28:48 /
      tasks/perf-parity/s5-interop.txt。goodput のペーシング修正後の再走で
      60秒制限内に完走、CI run 32386480435 でも再確認)。
      (旧記載 2026-07-19: 機能実装は完了・実機で動作確認済みだが、interop
      runner側の60秒 timeout に対して性能面でわずかに届かず FAIL のまま。根本原因: サーバーが RFC 9000 4.6/19.11 MAX_STREAMS
      を一切送信しておらず(grep で srvrun/srvloop 層に呼び出しゼロ件を
      確認)、初期上限100本を使い切ったクライアントが STREAMS_BLOCKED を
      送っても応答がなく永久ブロックしていた。WIRED_SRVLOOP_MAX_STREAMS
      (=4、同時reassembly容量)は変更せず、srvrun_resp_reap でのスロット
      解放ごとに広告 limit を1つずつ引き上げる設計(srvrun_grant_one_
      more_stream)+ STREAMS_BLOCKED 受信時は現在の limit を再送するのみ
      で新規計算しない設計(srvrun_reannounce_stream_limit、ピアの申告値
      は信用しない)を実装。実機で MaxStreamNum が100→2003まで正しく
      段階発行されることを確認、1999ファイル中1957件(98%)の転送完了
      (StreamFrame Fin:true 3914件/2)を確認したが、runner の
      TestCaseMultiplexing.timeout()が60秒固定(オーバーライドなし)で
      わずかに届かず切断。機能的には解決、残るのはこのSDKの純粋なスル
      ープット改善(今回のスコープ外、別途調査が必要)
- [x] chacha20 — PASS (quic-go, 2026-07-19)。cipher suite 折衝実装後も
      Key Update 発生時点で停止する別バグが残っていた: quic_kuswitch_
      next_keys が常に固定16バイト(AES-128-GCM分)しか鍵を導出しておらず、
      ChaCha20-Poly1305(32バイト鍵)の Key Update で鍵の後半16バイトが
      不定のまま — Key Update 後の全パケットが復号できずサーバーが沈黙
      していた。quic_kuswitch_next_keys_suite(suite毎の鍵長で導出)を追加
      し srvloop 側2箇所(送信鍵追従・次世代プローブ)を接続。回帰確認:
      keyupdate(AES系)/transfer/handshake/http3/amplificationlimit は
      引き続きPASS
- [x] keyupdate — PASS (quic-go, 2026-07-19)
- [x] blackhole — PASS (quic-go, 2026-07-19、2回連続再現)。真因は2つ:
      (1) srvrun_pump_round_gated のペーシングゲート(srvrun_pace_ok)が
      PTOプローブかどうかを区別せず全送信に無条件適用されていた。cwnd側
      は既にRFC 9002 7.5のバイパス実装(srvrun_pump_gate_ok)があったが、
      その手前のペーシングゲートで先にブロックされていた。off区間中の
      遅延ACKでRTT推定(srtt_ms)が肥大化し、ペーシング間隔が実時間で長時間
      に達すると、PTO発火でrequeueされたプローブすら送信できず、cwnd側の
      バイパスが無意味になっていた。srvrun_pace_or_probe_ok(プローブが
      requeueにあればペーシングもバイパス)を追加。(2) SRVRUN_PTO_MAX=5
      が2秒のoff区間からの回復に対して短すぎ、ペーシング修正後もプローブ
      予算(5回)を使い切って接続解体していた。10へ倍増。回帰確認:
      transfer/handshake/http3/amplificationlimit/chacha20/keyupdate/
      transferloss/transfercorruption は引き続きPASS
- [x] handshakeloss — PASS (quic-go, 2026-07-20, ✓L1)。Got 12→1→6→10→12→50。
      真因は3つの独立したロス回復欠陥(いずれも修正・回帰テスト固定済み):
      (1) srvrun_resend_boot_flight が「未送信 tail のみ」送る設計で、一度
      送った Handshake フライトのロスが永久デッドロック化(565fe3f)。
      (2) confirm パケット(SETTINGS+NST+HANDSHAKE_DONE)が一度きりで、
      ロス時に再送されず client が Finished を PTO し続けて idle 死
      (3c91601/3053b47: ペイロードをキャッシュし、confirm 後の Handshake
      長ヘッダー受信で新 pn 再シール再送)。
      (3) 分割 ClientHello が未完成の間サーバーが完全沈黙し、client の
      5秒 handshake idle timer が先に切れる(2863192/19046de: 部分 CH への
      ACK-only Initial、pn2+ で flight の pn1 と衝突させない)。さらに
      partial ACK で client が DCID を server scid へ切替えるため、rekey
      でなく boot-scid fallback 検索で同一スロットへ回送(29016d5、rekey
      方式は ODCID 再送が競合スロットを作り TP 不一致 0x8 close を起こした)。
      付随修正: PTO 2スライス probe(bfd5555)、confirm 時 boot RTT シード
      (a376c79)
- [x] transferloss — PASS (quic-go, 2026-07-19)
- [x] handshakecorruption — PASS (quic-go, 2026-07-20, ✓C1)。handshakeloss と
      同一修正で解決
- [x] transfercorruption — PASS (quic-go, 2026-07-19)
- [x] amplificationlimit — PASS (quic-go, 2026-07-19)。段階的に6箇所のバッファ/上限不足を発見・修正: (1) certreload の cert_pem/chain_der/WIRED_CERTRELOAD_CHAIN_MAX (2) QUIC_TLS_CERT_CHAIN_MAX + sdrv_flight.c emit_cert の msg[4096] (3) srvboot.c flight[4096] + WIRED_SRVBOOT_FLIGHT_MAX=4(1100B チャンク×4=4400B 上限) (4) 真因: wired_server.tr[4096] のトランスクリプト切り詰めで client Finished 検証が全部失敗しサーバーが沈黙 (5) RFC 9000 8.1 anti-amplification 自体が boot flight 送信経路に未実装で quic-go に違反判定される。srvrun_conn に boot_rx_bytes/boot_tx_bytes/boot_dgram_sent を追加、quic_antiamp_budget/can_send を通す送信ゲート+受信ごとの解放トリガ(クライアント再送 Initial に限らず任意の受信)を実装。回帰確認: transfer/handshake/http3 は引き続き PASS

## B群: TESTCASE 別サーバー動作の結線確認/追加が必要

- [x] retry — PASS (quic-go, 2026-07-20, ✓(S))。--force-retry で全 Initial に
      Retry を強制するモードを実装(retrytoken の案A wire形式: odcid_len(1)
      || odcid || HMAC-SHA256、srvrun_retry_gate で無トークン→Retry送信/
      有効トークン→ODCID復元して受理/不正トークン→drop の3分岐、
      original_destination_connection_id TP へ鍵導出用DCIDでなく
      token復元した真のODCIDを配線)。runner ログで
      "Check of Retry succeeded"・"Check of downloaded files succeeded"
      を確認
- [x] resumption — PASS (quic-go, 2026-07-20, ✓(R))。2回連続PASS確認。原因は
      3層のバグ: (1) resumption_master_secretの計算に使うtranscript範囲が
      誤り(RFC 8446 7.1でres masterだけがclient Finishedまでのtranscript
      を使うとGoのcrypto/tls実装で裏付け確認)、(2) ServerHelloに
      pre_shared_key拡張(selected_identity)を送っていなかった(RFC 8446
      4.1.3/4.2.11違反)、(3) PSK受理時にCertificate/CertificateVerifyを
      省略していなかった(RFC 8446 4.4違反)。3点修正後PASS。既存の
      handshake/transfer/retry/http3への回帰なし確認済み
- [x] zerortt — PASS (quic-go, 2026-07-20, ✓(Z))。2回連続PASS確認。
      resumptionのPSK/鍵導出配線に加え4点の追加修正が必要だった:
      (1) srvboot.cが0-RTT鍵確定前に届く0-RTTデータグラムを常に
      握りつぶしていた→wired_srvboot_accにzerortt_dgバッファを追加し
      鍵確定後に再生、(2) note_app_rxが0-RTT(ロングヘッダ)のPNオフセット
      を1-RTT(ショートヘッダ)と同じ式で計算し不正なACKを生成していた
      →byte0のform bitで分岐、(3) srvrun_pump_sessが1-RTT送信鍵確定前
      に送信を試みて毎回失敗→confirm前ガードを追加、(4)
      quic-interop-runnerが40リクエスト同時送信するがWIRED_SRVLOOP_
      MAX_STREAMS=4で5本目以降が握りつぶされていた→40へ引き上げ
      (ユーザー承認済み、既存のWT_STREAMS=6拡張と同じトレードオフ)。
      既存のhandshake/transfer/retry/resumption/http3への回帰なし確認済み
- [~] v2 — 実装済み・ユニット担保済みだが E2E 判定不能(2026-07-20)。RFC 9369
      の鍵導出(salt/label prefix)・type bit・RFC 9368 の VN accept list を
      実装(quic_initial_derive/quic_packet_long_type の version 引数化、
      quic_initpkt_*_ver/quic_srvwire_seal_initial_ver/wired_srvloop_send_
      initial_ver の配線、wired_srvboot_vneg の accept list を v1+v2 化)。
      サーバーは能動的な version 切替を一切行わず、届いた Initial の version
      をそのまま使って鍵導出・応答する設計(RFC 9368 2 の「サーバーが同一
      接続内で compatible switch する」は本SDKでは構造的に不要と判断 —
      クライアントが最初から v2 で来ればそのまま v2 で応答するため)。
      実機で `-t v2` を実行したところ、quic-go クライアント自体が
      `unsupported test case: v2` で exit 127(ecn と同一パターン、runner
      判定は `?(V2)`=UNSUPPORTED)。ログで確認: runner の TestCaseV2.check
      は「クライアントは v1 Initial で開始し、**サーバーが compatible
      version negotiation で能動的に v2 へ切り替える**」ことを検証する
      設計になっており(testcases_quic.py 該当箇所参照)、本SDKの「クライ
      アントが最初から v2 で来た場合のみ v2 で応答する」設計とは前提が
      異なる可能性がある。ただし quic-go クライアント自体がこのテストケース
      を実行しないため、この差異が実際に PASS/FAIL の分かれ目になるかは
      未検証(client 側の対応が無い限り検証不能)。ユニットテスト
      (tests/app/srvboot_version_test.c)で v2 Initial の受理・v2 での応答
      は実証済み。v2 実装後の回帰確認(handshake/transfer/http3/retry/ipv6)
      は全PASS(✓(H,DC,3,S,6)、2026-07-20)、v1経路への悪影響なし。
      v2 Initial 鍵(key/iv/hp)は RFC 9369 Appendix A の公式ベクタで
      pin 済み(2026-07-21、tests/tls/initial_test.c
      test_initial_v2_client/test_initial_v2_server)。WebFetch取得値は
      HKDF-Extract(v2 salt, DCID)からの手計算で独立に再現・一致確認して
      から pin(R-26 完了)
- [ ] rebind-port — FAIL (quic-go, 2026-07-19)。srvrun_rebind_peer(受信データ
      グラムの送信元アドレスが確立済み接続の記録済み peer と異なれば追従する、
      PATH_CHALLENGE 無しの素朴な実装)を実装・実機で受信側の追従動作は確認済み
      (`Server saw these client addresses` に4個の異なるアドレスが記録され、
      サーバーは正しく応答できていた)。しかし runner 側の判定
      (testcases_quic.py TestCasePortRebinding.check)は「新しい経路での最初の
      サーバー送信パケットに PATH_CHALLENGE フレームが含まれること」を RFC
      9000 9.3 準拠で厳密に要求しており、素朴な追従だけでは PASS 条件に届か
      ない。PATH_CHALLENGE/PATH_RESPONSE 往復(RFC 9000 8.2/9.3)を実装
      (quic_migrate 状態機械への配線 + gather_path_response + 定数時間比較
      quic_ct_diff8、コミット f4a77e5/b8655cc/94c6264/af7b1d9)。実機再走した
      ところ FAIL のまま(改善せず)。生パケット解析(tshark 手動デコード)で
      深掘りした結果、**サーバーは実際に新パス最初のパケットとして
      PATH_CHALLENGE を正しく送信している**ことを確認(フレーム受信直後の
      応答パケットの中身を server keylog で復号し、type=0x1a のPATH_CHALLENGE
      が入っていることを目視確認)。しかし runner 側の判定ツール
      (pyshark/tshark)がこのパケットを「Unknown QUIC connection」として
      復号できておらず、判定不能→FAIL 扱いになっている。真因: QUIC の短
      ヘッダーパケットは DCID 長を含まないため、wireshark は同一 UDP
      conversation で先に見た Initial/Handshake パケットから DCID 長を学習
      する必要があるが、rebind-port/rebind-addr はクライアントが**新しい
      UDP ソケット(新しい送信元ポート)**を使うため、wireshark 視点では
      「Initial/Handshake を一度も見ていない新しい conversation」になり、
      短ヘッダーパケットの復号に必要な DCID 長が不明なまま。これはこの SDK
      の実装バグではなく、**quic-network-simulator + tshark の解析ツール
      チェーン側の構造的制約**と判断(SDK 側の追加修正では回避できない
      可能性が高い)。実装自体は正しいと判断し、このまま維持。真にPASSさせる
      には runner 側のツールチェーンの制約を回避する何らかの工夫が必要だが
      深追いは保留、他の未着手ケースを優先
- [ ] rebind-addr — FAIL (quic-go, 2026-07-19)。同上、真因は rebind-port と共通
      (runner 側ツールチェーンの復号制約)
- [ ] rebind-port/rebind-addr 再開条件確認(2026-07-20): interop.seemann.io の
      公開結果ダッシュボードは結果テーブルが JS で動的レンダリングされており、
      WebFetch(静的HTML取得)では他実装の BP/BA 列を読み取れなかった。実装側の
      再検証ではなく外部ダッシュボードの定点観測が目的のため、これ以上の追跡は
      深追いしない(この SDK 側の実装は上記の通り正しいと判断済み、真因は
      runner 側ツールチェーンの構造的制約)。再開判断は本項目のみに留め、
      保留のまま維持
- [ ] connectionmigration — FAIL (quic-go, 2026-07-20, ✕(CM))。run_endpoint.sh
      へ宣言追加(追加のサーバーモード不要、rebind-port/addr と同じ
      PATH_CHALLENGE/PATH_RESPONSE 部品を再利用)してスモークラン。
      rebind-port/addr と異なる真因: runner ログで
      `client | Test case: transfer` と表示されており、quic-go クライアント
      自体が connectionmigration シナリオでパス変更を一切起こしていない
      (`Server saw only a single path in use; test broken?`)。ファイル転送
      自体は `Check of downloaded files succeeded` で成功しており、サーバー
      側の応答自体に問題は見られない。tshark 復号制約ではなく、クライアント
      側がこのテストケースで実際に migration を試みていないことが真因の
      可能性が高い(SDK 側の実装で解決できる問題ではない)。深追いは保留

## C群: 実装が存在しない/大きい

- [x] ipv6 — PASS (quic-go, 2026-07-20, ✓6)。AF_INET6 デュアルスタック化(4a47350 系)で初回 PASS。
      既存12ケース(handshake/transfer/http3/longrtt/chacha20/keyupdate/
      blackhole/handshakeloss/transferloss/handshakecorruption/
      transfercorruption/amplificationlimit)への回帰確認を実施、全12件
      引き続き PASS(✓(H,DC,3,LR,C20,U,B,L1,L2,C1,C2,A)、2026-07-20)
- [~] ecn — 実装済み・ユニット担保済みだが E2E 判定不能(2026-07-20 訂正)。
      quic-go interop client 自体が "unsupported test case: ecn" で exit 127
      し(2026-07-11/2026-07-18 の両イメージで確認)、runner 判定は ?(E)
      (UNSUPPORTED)。過去の「PASS (2026-07-19)」記録に対応する実走ログは
      どの logs_* にも存在せず、?(E) を ✓ と誤読した可能性が高い。実装内容
      (送信 ECT(0) マーキング、cmsg パース、累積カウント、ACK ECN Counts、
      srvloop init バグ修正)は下記の通り有効でユニットテスト済み。E2E は
      ecn 対応 client(ngtcp2/picoquic 等)の導入時に再走する:
      (旧記載) 送信側 ECT(0) マーキング(wired_udp_ect0_enable、setsockopt
      IP_TOS)、受信側 cmsg 読み取り、接続ごとの累積カウント、1-RTT ACK への
      ECN Counts 添付、CE 増加時の輻輳応答を実装。srvrun への実配線中に既存
      バグ(wired_srvloop_init の未初期化フラグ)も発見・修正。

## 測定(参考値、pass/fail でなくスループット)

- [x] goodput — SUCCEEDED (quic-go, 2026-07-19)。10MB を 11.5s / 7.3Mbps で
      転送完走(2回連続再現)。下記「転送停止クラスの深掘り」で特定した
      ペーシング/ポーリング周期の不整合を修正して解決
- [x] crosstraffic — SUCCEEDED (quic-go, 2026-07-20)。25MB を TCP cubic 競合下で
      3269 (± 157) kbps、5回とも 180 秒制限内に完走。実装変更なしの再走のみ

## 転送停止クラスの深掘り(goodput で実施、2026-07-19)

デバッグビルド(cwnd/LOSS/pn 単位のログ計装)で実機 interop を計 8 回実走し、
3 件の実バグを特定・修正・コミット済み:

1. **`srvrun_pace_next` の 1ms 床上げが同一 step 内の複数ラウンド送信を
   ブロック**(コミット 157536d)。cwnd が育ち理論ペーシング間隔が
   1ms 未満になっても `quic_u64_max(ms,1)` の床で next_send_ms が
   1ms 先に進み、`srvrun_serve_batch` が 1 バッチ内で time を凍結して
   いるため、その step の残り送信が全部ブロックされていた。
2. **`WIRED_SENDSESS_LOG=32` が BDP(37500B) 直下で容量不足**(コミット
   6d57259)。ログ満杯中に送ったパケットが in-flight 会計から漏れ、後で
   記録された瞬間に大量 "ロスト" 誤判定(n=22〜35)。64 へ拡大。
3. **RFC 9002 6.1 の前提条件欠落**(コミット 9987e18、根本的)。
   「そのパケットより新しいパケットが既に ACK されている」ことを
   time threshold 判定前に確認していなかった。バースト送信直後、
   まだ何も ACK されていない状態でも経過時間だけでロスト判定していた。
   IETF 一次ソース(RFC 9002 6.1)で文言を確認して特定・修正。

3 件とも実コード上のバグとして正当、テスト済み、三点ゲート緑でコミット
済み。効果はあった(ロスの大量誤爆(n=22〜35)は解消、n=1〜9 程度の小規模
ロスに縮小、転送量 3.99MB→4.62MB/58s)が、その後も **goodput 自体はまだ
FAIL** のまま持ち越された。

### 真の根本原因(2026-07-19、後続セッションで特定・修正)

実機デバッグログ(cwnd/ssthresh/inflight/rounds/srtt を `srvrun_pump_sess`
に一時計装)で判明: ロス・輻輳は一切起きていなかった(ssthresh=u64最大値
=未設定、in_recovery=0 を確認)。真因は輻輳制御ロジックではなく**送信
タイミング制御**にあった。

- `srvrun_pump_sess` は `while (srvrun_pump_round_gated(...)) {}` で
  cwnd に余裕がある限りラウンドを繰り返す設計。しかし
  `srvrun_pump_round_gated` → `srvrun_pace_ok`/`srvrun_pace_next` の
  ペーシング(RFC 9002 7.7、5*packet_size*srtt/(4*cwnd))が、cwnd が
  まだ小さい slow start 初期段階で理論間隔が数ms(観測値: cwnd=12000,
  srtt=34ms で約4ms)になると、既存の sub-ms 判定(`==0`)には引っかから
  ず `next_send_ms` を未来に設定してしまい、同じ step 内でのループが
  即座に打ち切られる。
- `srvrun_pump_sess` が呼ばれるのは「データグラム受信時(1回のACKにつき
  1回)」と「`SRVRUN_PTO_MS`=25ms 周期の固定ポーリング」の2箇所のみ
  (真のタイマー駆動送信ループが存在しない socket-free 設計のため)。
- 結果: ペーシング間隔がどれだけ短くなっても、次の送信機会は「次の
  ACK」か「次の25msポーリング」のどちらか早い方まで来ない。cwnd が
  4MB超まで育っても「response slice sent」が25-30ms周期に張り付き、
  本来のslow start(1RTTごとに倍増)よりはるかに遅いペースでしか
  cwnd が育たなかった。3MB/10MB のファイル転送が goodput の60秒制限
  を超過していた(chacha20/multiplexing/blackhole も同じ症状で失敗)。

修正: ペーシングのfast path判定を「理論間隔が0ms(sub-ms)」から「理論
間隔がポーリング周期(SRVRUN_PTO_MS=25ms)未満」に拡張。この範囲では
次の送信機会が最悪でもポーリング周期以内に来るため、ペーシングで
先延ばしにする意味がなく、その場でcwnd上限まで送り切ってよい。
効果: 10MBファイル転送が60秒制限内(11.5秒、7.3Mbps)で完走、goodput
SUCCEEDED を2回連続再現。回帰確認: transfer/handshake/http3/
amplificationlimit は引き続きPASS。

multiplexing は同一修正後も一部ファイルの取得漏れ(Missing files)が
残り FAIL のまま — 転送停止クラスの主要因(cwnd成長不良)は解消したが、
multiplexing 固有の並列ストリーム処理に別要因が残っている可能性があり
別途調査が必要。chacha20/blackhole の再検証は未実施。

## 実走手順メモ

```sh
just gen-ninja && ninja examples/word_list/wired_server
docker build -t wired-interop -f interop/Dockerfile .
cd ~/.cache/wired-interop/quic-interop-runner
./.venv/bin/python run.py -s wired -c quic-go -t <case>
```

## デバッグ計装の再現手順(転送停止クラスの追加調査用)

```sh
# 1. srvrun.c の srvrun_feed_acks に一時ログ追加(cwnd/largest_acked/lost数)
# 2. sendsess.c の wired_sendsess_detect_lost をループ展開して
#    sendsess_lost_by_packet/_by_time を個別に呼び、P/T 内訳 + elapsed をログ
# 3. デバッグビルド:
just gen-ninja
DBGSRCS=$(grep -A1 "^build examples/word_list/wired_server_debug" build.ninja | tail -1 | sed 's/^    examples\/word_list\/wired_server\.c //')
cat >> build.ninja <<EOF

build examples/word_list/wired_server_debug2: cc_freestanding_bin \$
    examples/word_list/wired_server.c \$DBGSRCS
  extra = -DQUIC_DEBUG
EOF
ninja -f build.ninja examples/word_list/wired_server_debug2
# 4. Dockerfile は /tmp/wt-dbg2/ に用意(martenseemann/quic-network-simulator-endpoint
#    ベース、wired_server_debug2 を wired_server としてコピー)。
#    implementations_quic.json に "wired-debug" エントリを追加して
#    ./.venv/bin/python run.py -s wired-debug -c quic-go -t goodput
```

## 作業ログ

- 2026-07-19: 台帳起票。
- 2026-07-19: run_endpoint.sh の宣言を A群+測定に拡大(コミット 9d1c8f8)。
  batch 実走: keyupdate/longrtt/transferloss/transfercorruption PASS。
  chacha20/multiplexing/blackhole FAIL。5ケースは runner の tshark
  クラッシュ(pcap 途中切れ)で判定不能、単体再走へ。
- 2026-07-19: multiconnect 宣言追加(コミット 49d8611)で handshakeloss/
  handshakecorruption が実走可能に(結果は上記 FAIL)。goodput/crosstraffic
  も実走、時間超過 FAIL。A群+測定の全実走完了、PASS 6 / FAIL 7。
  失敗クラス分類: (1)転送停止 multiplexing/blackhole/goodput/crosstraffic、
  (2)握手ロス耐性 handshakeloss/handshakecorruption、(3)suite 折衝 chacha20、
  (4)チェーン容量 amplificationlimit。まず (1) を goodput で根本調査。
- 2026-07-19: goodput の実機デバッグ調査で輻輳制御の実バグ3件を特定・修正・
  コミット(157536d/6d57259/9987e18、詳細は上記「転送停止クラスの深掘り」)。
  大量ロス誤爆は解消したが goodput 自体は依然 FAIL、multiplexing/blackhole
  も再走したが再現。根本原因は未特定のまま次セッションへ持ち越し。
- 2026-07-20: 計画書(tasks/quic-interop-remaining-plan.md)起票、R 台帳
  (tasks/todo.md)で消し込み開始。crosstraffic 再走のみで SUCCEEDED。
  handshakeloss 再走で Got 12→1 の退行を発見: 真因は antiamp 対応で
  srvrun_resend_boot_flight が「未送信 tail のみ」送る設計になり、一度
  送った Handshake フライトのロスが永久デッドロック化していたこと
  (client は SH 保持のまま Initial 再送、server は Initial pn1 の verbatim
  replay のみ返し続ける、client qlog+server qlog で確認)。修正 565fe3f
  (boot_dgram_sent 巻き戻し)+ PTO 2スライス化 bfd5555 + confirm 時
  boot RTT シード a376c79 を投入。
- 2026-07-20: handshakeloss/handshakecorruption 両方 PASS(詳細は各エントリ)。
  回帰確認: handshake/transfer/http3 PASS 維持。ecn は quic-go client 側
  非対応(?(E))と判明し PASS 記録を [~] に訂正(誤読の疑い、上記エントリ)。
  quic-go interop イメージを 2026-07-18 版へ更新。valgrind(unit 全走)で
  quic_ec_mul/quic_p256sign_k に test_server 起点スタック値由来の未初期化
  分岐 29 コンテキスト を検出 — interop とは独立の追跡課題として記録(cert 生成
  経路、サーバー起動時のみ)。
- 2026-07-20: ipv6 PASS(✓6、初回)。ソケット層を AF_INET6 デュアルスタック化
  (quic_sockaddr_in→quic_sockaddr=sockaddr_in6、v4 は v4-mapped、ECN は
  IP_TOS/IPV6_TCLASS 両対応、peer 比較は 16B 全幅、XDP は addr4 アクセサ経由)。
  コミット 4a47350/ae8a795/2e51af8。全12ケース回帰を実行中。
- 2026-08 更新(perf epoch: goodput/CC ラウンド、詳細 tasks/goodput-cc-plan.md):
  - transfer regression: 8068749 時点の実走で FAIL(root cause: srvrun の
    送信スライスバッファが DPLPMTUD 最大 MPS に未対応で溢れ)→ 8c45b6f
    (fix(srvrun): size the slice buffer for the DPLPMTUD-maximum MPS)で修正
    → 72914d2 まで再検証 PASS。回帰確認 logs_2026-08-09T14:56:41(transfer ✓)、
    handshake/http3/multiplexing も同時刻帯で ✓
    (logs_2026-08-09T14:56:34 / 14:57:02 / 14:57:09)
  - goodput(測定): 9372±14 kbps(5 run pooled、Cubic 既定、72914d2)。
    logs_2026-08-09T14:33:02〜14:53:13 の連続 run。qlog 診断起点は
    logs_2026-08-09T12:41:05(根因: pacing 無効化 + ラウンド ACK ドレイン、
    修正 f33e3ac / fef2652..82ccdb0 / BBR 72914d2)
- 2026-08-10 最終検証(perf epoch3、cert キャッシュ + ECDSA mod-n 高速化、
  台帳 tasks/perf-epoch3-plan.md): 3d84412 で handshake ✓(H) 17:46:28 /
  transfer ✓(DC) 17:46:35 / http3 ✓(3) 17:46:53 / multiplexing ✓(M)
  17:47:00 / blackhole ✓(B) 17:47:12 / retry ✓(S) / resumption ✓(R) /
  zerortt ✓(Z)(17:00:31〜17:01:01)— logs_2026-08-09T* の各ディレクトリ。
  goodput 9394±50(logs_2026-08-09T17:43:09)

## interop FAILED セル緑化エポック(2026-08-21、多クライアント)

4クライアント(quic-go/ngtcp2/picoquic/mvfst)×22ケースのスイープで確定した
failed セルをサーバー側修正で緑化。詳細な根因は tasks/todo.md(当該エポック)。

- picoquic 系(根因: HRR 未配線 — picoquic は P-256 を先頭 key_share で送る):
  - 修正: 86b5845(CRYPTO offset 版 API)/ a4c73ac(supported_groups ゲート+
    pinned CH テスト)/ f3b80d4(server.c HRR 分岐)/ 91236ba(srvboot/srvrun
    配線)/ 8472a3d(HRR の cipher_suite echo)
  - ✓ 緑化 10: handshake/transfer/longrtt/chacha20/retry/http3/blackhole/
    transferloss/transfercorruption/ipv6(logs_2026-08-21T05:5x〜06:0x 台)
  - ✓ zerortt(Z): 根因は Initial に coalesce された 0-RTT を boot acc が
    破棄(「Out of 9 zero RTT packets, 8 were acked」)→ af6fada で buffer。
    pinned テスト test_bootacc_zerortt_coalesced_with_initial_buffered。
    実走 logs_2026-08-21T08:17:30 ✓(Z)
- picoquic handshakeloss ✓(L1)(logs_2026-08-21T09:18:34)/
  handshakecorruption ✓(C1)(logs_2026-08-21T09:2x)— 根因は2バグ+回帰1:
  - HRR-pending slot(up==0)で boot 再送3ゲート全滅 → 1a4b232
    (srvrun_hrr_pending/boot_probe_armed、free_slot の boot_ini_len クリア)
    + pinned テスト c2b8630
  - RFC 8446 7.1 違反: srv_complete が crecv 連続プレフィックス全体を
    transcript に折り込み、ロス下の混成 datagram で CH 再送バイトが
    Finished 後方に滲んで RMS だけ狂った ticket を発行(以降の resumption
    が全部 binder 不一致 alert 40)→ ffafd06(折り込みを
    HS_HEADER+TLS_VERIFY_DATA に固定)
  - 1a4b232 の回帰: fresh CH1 でも partial ack が飛び acc_allow が走らず
    CH2 拒否 → HRR 無限ループ → d9f1002(到着前 HRR-pending で分岐)
  - 回帰確認(d9f1002 時点、CAP=16 イメージ sha d5272c42…): picoquic
    handshake ✓(H)/zerortt ✓(Z)、quic-go handshake ✓(H)/handshakeloss
    ✓(L1)/handshakecorruption ✓(C1)、ngtcp2 handshakeloss ✓(L1)/ecn ✓(E)
    (logs_2026-08-21T09:3x〜10:0x、単発直列)
- ngtcp2 系:
  - ✓ ecn(E): Initial ACK に ECN counts が無く即 not-capable 判定 →
    0836a58 + 30ef88c。pinned テスト
    test_srvboot_initial_ack_carries_ecn_counts
  - ✓ amplificationlimit(A)/ handshakeloss(L1)/ handshakecorruption(C1):
    根因3つ — fire_ptos が poll timeout 時しか評価されない / RFC 9001 8.1
    アドレス検証(hs_rx_seen)未実装で antiamp 永久窒息 / 全ブロック probe が
    PTO 予算を消費し slot teardown → 24c9804 + ac5957e。
    ユニットテスト test_srvrun_boot_pto_blocked_probe_keeps_budget
- v2(ngtcp2 ✓(V2) / picoquic ✓(V2)、logs_2026-08-21T12:0x/12:2x):
  RFC 9368/9369 互換バージョンネゴを5点配線(0cb4ac6/cbe8fed/3afbbd1)。
  picoquic(-U 6b3343cf、v1 開始)は post-HRR CH2 が CH1 の
  version_information を verbatim 再送するため、Chosen の検証相手を
  現在の wire version でなく first-flight version に修正(c01a245)。
  pinned テスト test_srvboot_v1_initial_with_vi_switches_to_v2 /
  test_srvboot_hrr_v2_switch_accepts_ch2_with_v1_chosen。
  回帰: quic-go H/DC/3/Z/C20 + picoquic handshake 全緑
- rebind-port/addr(ngtcp2 ✓(BP)/✓(BA)、logs_2026-08-21T12:1x):
  根因は PATH_CHALLENGE の 1200B パディングが AEAD 封印の外
  (short header は Length 無し → 受信側 checktag 失敗で全 challenge
  破棄。旧「tshark 制約」判定は誤診)→ a987976 で平文 PADDING 化。
  quic-go rebind は「新パス初弾に challenge なし」判定が残る(challenge
  自体は届いて PATH_RESPONSE も返っている — runner の tshark が本 run の
  server 1-RTT を途中から復号できない事象と絡む、要層別)
- connectionmigration ✓(CM)(ngtcp2、logs_2026-08-21T13:4x/14:2x、
  「DCID changed during active migration」まで完全検証)。積み上げ実装:
  spare CID 発行+NCID フレーム(f3ba4e1)/ preferred_address TP
  (d38bf16、RFC 9000 9.6)/ 同一アドレス別ポート 4433 広告(67f9bfc、
  ngtcp2 server と同型)/ :4433 実ソケット fd2+パス別送信(ca05e28、
  NAT REDIRECT は conntrack 応答書き換えが不定で断念 9a17346)/
  移行後の片方向固着+peer PATH_CHALLENGE への PATH_RESPONSE 応答
  (0772a1d、RFC 9000 8.2.2 — 未実装でクライアントのパス検証が失敗して
  いた)/ GSO 送信の path fd 化(09317c9)/ spare CID の accept 時
  ルーティング登録(8433019、conntable 2-alt 化 — quic-go は pref TP の
  CID を受領直後から DCID に使うため confirm 縁登録では全落ち)。
  quic-go connectionmigration は handshake/転送成功まで回復した上で
  「single path」= quic-go client が preferred_address migration 未実装
  (クライアント起因、公開マトリクスと整合)
- 運用メモ: runner の TestCasePortRebinding.check は稀に pyshark の
  KeyError('udp' 層なしパケット)で abort する(再走で解消する flake)
- quic-go handshakecorruption flake: interop イメージが CONNTABLE_CAP=4 で
  ビルドされ残存 slot で CONNECTION_REFUSED → 08daaae(CI/README を CAP=16 化)。
  CAP=16 で 3/3 安定 ✓(C1)
- mvfst(SDK 対応なし、クライアントイメージ起因で確定):
  - zerortt/resumption: run_endpoint.sh の `INVOCATIONS=$(${INVOCATIONS//,/ })`
    シェルバグ(上流 proxygen main にも同一行を確認)
  - handshakeloss/handshakecorruption: multiconnect 非対応
    (50 接続を1接続に多重化、「Expected 50 handshakes. Got: 1」)

## WebTransport interop(webtransport-go client、7ケース)

- 2026-08-21 全7ケース PASS(単発直列実走、イメージ = 8b3951f):
  - handshake ✓(H) logs_2026-08-20T19:19:49
  - transfer-unidirectional-receive ✓(UR) logs_2026-08-20T19:20:10
  - transfer-unidirectional-send ✓(US) logs_2026-08-20T19:20:35
  - transfer-bidirectional-receive ✓(BR) logs_2026-08-20T19:21:31
  - transfer-bidirectional-send ✓(BS) logs_2026-08-20T19:21:56
  - transfer-datagram-receive ✓(DR) logs_2026-08-20T19:22:51
  - transfer-datagram-send ✓(DS) logs_2026-08-20T19:23:17
- 2026-07-17 の transfer 系 FAIL(unidirectional-send 512000 中 290154 の部分
  転送)は WT 送信系実装 29 項目(tasks/wt-pin-poll-progress.md)完了後の
  2026-08-20T18:34:04 実走で解消を確認(H/UR/US/BR/BS ✓)。
- datagram 2ケースの根因と修正(2026-08-21):
  1. DR/DS 共通: interop example の on_datagram が qsid varint を二重に剥がし
     'G'/'P' を食って全 parse 失敗(SDK 側 srvrun_deliver_rx_datagram が剥がして
     から届ける契約)→ d2c9a08 で修正 → DR ✓ logs_2026-08-20T18:38 台
  2. DS: 200 datagram GET の一斉送信が simple-p2p の 25 パケット queue を溢れ
     させ、応答(~1KB×200 ≒ 26Mbps 相当)も 10Mbps ボトルネックで落ちる。
     datagram は再送されない(RFC 9221 5)ので落ちた分は永久欠損。
     - SDK: dgring drain を時間ペーシング化(16 entries / 5ms。ステップ上限
       だけでは ACK クロックで増幅されて 160pkt/10ms を実測)3ff99aa + 63d1f63
     - example: GET を応答駆動ウィンドウ(DG_WINDOW=8)化 8b3951f
     → DS ✓
- 実行環境の既知の罠: run.py で複数ケースを一括実行すると後半ケースが
  「>60s」または「dial 失敗(CH 再送ストーム、サーバー無応答)」で落ちる
  (logs_2026-08-20T18:59:17 / 19:03:17 / 19:15:43)。同じイメージで単発
  実行なら全ケース安定 ✓(DR/BS は 2 連走で確認)。コミットのビットセクト
  (d2c9a08/3ff99aa/63d1f63/8b3951f 全部単発緑)でイメージ起因を否定済み。
  ローカル docker compose の連続 churn による環境劣化 — 記帳は単発実走の
  ログで行うこと。

### 2026-12-10 draft-17 コードポイント広告後の再走(5 クライアント × 7 ケース)

- 変更: c8132c511(SETTINGS_WT_ENABLED を -16 0x2c7cf000 と -17 0x20b8933b の
  両方で広告)。イメージ = HEAD 0927b2dda、wired-interop-wt
  sha256:df3af943e91e…、コンテナ内 sha256(wired_server) =
  84c2c29271c378208d0e487f880d76e66334ba02f7ad384179d13568af0f026c
- 実走: 単発直列(1 invocation = 1 ケース)。verdict は tasks/wt17/verdicts.tsv、
  経過は tasks/wt17/run-log.md、クライアントの digest と -17 対応は
  tasks/wt17/peers.md。ログは ~/.cache/wired-interop/quic-interop-runner/ 配下
  (全 41 ディレクトリの存在を確認済み)
- 回帰チェック: ngtcp2(-17 を話す唯一のクライアント)の制御ストリーム SETTINGS
  を tests/app/wt17_peer_golden.h に固定、
  test_srvrun_wth3_peer_settings_select_d17(-17 の id を 0x3b→0x3c に変異させると
  wt_draft の検査で FAIL)。webtransport-go の qlog
  (logs_2026-12-10T03:50:30/wired_webtransport-go/handshake/client/qlog/
  31e71858e240c13bd365.sqlog)で、こちらの SETTINGS に 0x20b8933b=1 と
  0x2c7cf000=1 の両方が載ることを確認
- **webtransport-go 7/7 PASS**:
  - handshake ✓(H) logs_2026-12-10T03:50:30
  - transfer-unidirectional-receive ✓(UR) logs_2026-12-10T03:50:46
  - transfer-unidirectional-send ✓(US) logs_2026-12-10T03:51:04
  - transfer-bidirectional-receive ✓(BR) logs_2026-12-10T03:51:15
  - transfer-bidirectional-send ✓(BS) logs_2026-12-10T03:51:33
  - transfer-datagram-receive ✓(DR) logs_2026-12-10T03:51:43
  - transfer-datagram-send ✓(DS) logs_2026-12-10T03:52:00
- **ngtcp2 7/7 PASS**(-17 クライアント):
  - handshake ✓(H) logs_2026-12-10T03:52:10
  - transfer-unidirectional-receive ✓(UR) logs_2026-12-10T03:52:54
  - transfer-unidirectional-send ✓(US) logs_2026-12-10T03:53:06
  - transfer-bidirectional-receive ✓(BR) logs_2026-12-10T03:53:23
  - transfer-bidirectional-send ✓(BS) logs_2026-12-10T03:53:34
  - transfer-datagram-receive ✓(DR) logs_2026-12-10T03:53:51
  - transfer-datagram-send ✓(DS) logs_2026-12-10T03:54:06
- **flupke-webtransport 初回 5/7、再走込みで 7/7**(イメージは 2026-11-28 で
  2026-11-17 基準より新しい):
  - handshake ✓(H) logs_2026-12-10T03:54:21
  - transfer-bidirectional-receive ✓(BR) logs_2026-12-10T03:56:43
  - transfer-bidirectional-send ✓(BS) logs_2026-12-10T03:57:01
  - transfer-datagram-receive ✓(DR) logs_2026-12-10T03:57:18
  - transfer-datagram-send ✓(DS) logs_2026-12-10T03:57:32
  - transfer-unidirectional-receive: 初回 ✕(UR) logs_2026-12-10T03:55:08
    (5 ファイル中 2 欠落、client IdleTimeout)。再走 3 回 ✓(UR)
    logs_2026-12-10T03:57:50 / 03:58:28 / 03:59:03
  - transfer-unidirectional-send: 初回 ✕(US) logs_2026-12-10T03:55:57
    (envious-huge-queen 欠落)。再走 3 回 ✓(US)
    logs_2026-12-10T03:58:07 / 03:58:46 / 03:59:20
  - 4 回中 1 回 ✕ の flake として記帳。**根因未特定(open)**。2026-11-17 基準は
    初回 7/7 だったので、その点は基準より弱い
- **firefox 6/7**(基準と同じ):
  - handshake ✕(H) logs_2026-12-10T03:59:44(negotiated protocol: None)
  - transfer-unidirectional-receive ✓(UR) logs_2026-12-10T04:00:01
  - transfer-unidirectional-send ✓(US) logs_2026-12-10T04:00:38
  - transfer-bidirectional-receive ✓(BR) logs_2026-12-10T04:01:13
  - transfer-bidirectional-send ✓(BS) logs_2026-12-10T04:01:49
  - transfer-datagram-receive ✓(DR) logs_2026-12-10T04:02:24
  - transfer-datagram-send ✓(DS) logs_2026-12-10T04:02:52
- **chrome 0/7**(基準と同じ、ChromeDriver 146 vs Chrome 151 のイメージ不整合):
  ✕(H/UR/US/BR/BS/DR/DS) logs_2026-12-10T04:11:39 / 04:11:49 / 04:11:58 /
  04:12:07 / 04:12:15 / 04:12:24 / 04:12:32
- MoQT over WebTransport(moq-interop-runner、~/repos/hakkadaikon/
  moq-interop-runner/results/ 配下):
  - HEAD 0927b2dda: 7/14 results/2026-12-10_131339(fail: moq-rs-draft-18、moqx、
    moxygen、xquic-draft-18、moqtopus、moq-playa、quic-zig)
  - 基準コミット ed23f1470 のリレー + 同じクライアントイメージ: 8/14
    results/2026-12-10_131733(fail: moqx、moxygen、xquic-draft-18、moqtopus、
    moq-playa、quic-zig)
  - 差は moq-rs-draft-18 のみ。初回は test 5 以降
    "server refused to accept a new connection" で fail(リレーの拒否 14 回)、
    HEAD で再走 2 回 PASS(results/2026-12-10_132018、132039、拒否 0 回)
  - quic-zig: HEAD 再走 2 回とも test 9 のみ fail(= 基準コミット)
    (results/2026-12-10_132115、132132、拒否は各 1 回)。初回は test 13
    data-two-subgroups-eog も "could not open a data stream: StreamLimitError"
  - 事後記帳(実走時に未記帳、リレーイメージ不明): moxygen 単独 2 回、どちらも
    fail。results/2026-12-10_131632(not ok 1 件: test 6、拒否 2 回)、
    results/2026-12-10_131716(not ok 2 件: test 6、7、拒否 3 回)
  - **2026-11-17 基準(12/14)より弱い**: 基準コミット + 同じクライアント
    イメージでも 8/14 なので、-17 の広告は原因ではない。11-17 の CI が 12/14
    だった理由は未特定(その実走のクライアントイメージの digest は未記録)
  - fail した実走すべてで、リレーのログに wired 自身の
    `conn refused: table full`(src/app/http3/server/srvrun/srvrun_ghost.c)が
    出る。回数(grep -c、<client>_to_wired_docker.log):
    - HEAD 131339: moqx 2、moxygen 2、moq-playa 4、quic-zig 1、
      moq-rs-draft-18 14
    - ed23f1470 131733: moqx 2、moxygen 2、moq-playa 4、quic-zig 1、
      moq-rs-draft-18 0
    - PASS したクライアントはどちらも 0
    - クライアント側の記録: moqx / moxygen "Server busy"、moq-rs-draft-18
      "the server refused to accept a new connection"、quic-zig
      "transport error 0x2"
  - **open(wired 側の調査項目)**: 接続テーブルが埋まる原因。moqx、moxygen、
    moq-playa、quic-zig(test 9)の fail と、moq-rs-draft-18 の初回 fail が
    これに当たる。**open(根因未特定)**: quic-zig test 13 の
    StreamLimitError。xquic-draft-18 と moqtopus は raw QUIC 専用で従来どおり

## 2026-08-21/22 最終スイープ(エポック完了記帳)

- イメージ: CONNTABLE_CAP=16、コミット 8433019 時点、コンテナ内
  sha256(wired_server) = 85f3a3c9ce587e4e97bf81f1c54d7b4c4b447773c416e8db695bde53b08122e7
  (docs コミット 6fc6c3d はコメントのみでバイナリ不変)
- 実走: 全ケース単発直列(1 invocation = 1 ケース)、verdict は
  scratchpad/final_sweep.tsv(9ae0dcdf セッションの scratchpad)に追記式で採取
- **quic-go 17/17 全緑**(CI セット完全一致): H/DC/LR/C20/M/S/R/Z/3/B/U/6/A/
  L1/L2/C1/C2(logs_2026-08-21T14:xx〜19:xx 台)
- **ngtcp2 22/22 全緑**: 上記 + E/V2/BP/BA/CM(logs_2026-08-21T12:xx〜14:xx 台)
- **picoquic 22/22 全緑**: H/DC/LR/C20/M/S/R/Z/3/B/U/6/V2/E/A/L1/L2/C2
  (logs_2026-08-21T20:xx〜22:29 台)+ 最終回収分:
  - handshakecorruption ✓(C1) logs_2026-08-21T22:42:47
    (初回 22:23:28 は 300s タイムアウトの flake — 33% corruption 下で
    接続確立まで到達済み、転送が間に合わず。再走一発で緑)
  - rebind-port ✓(BP) logs_2026-08-21T22:47:10
  - rebind-addr ✓(BA) logs_2026-08-21T22:48:01
  - connectionmigration ✓(CM) logs_2026-08-21T22:49:57
- mvfst sanity 3/3 緑: handshake ✓(H) logs_2026-08-21T22:50:22 /
  transfer ✓(DC) logs_2026-08-21T22:50:28 / http3 ✓(3) logs_2026-08-21T22:50:54
- 残 failed はクライアント/ツール起因のみ(全て本文の各節で根因確定済み):
  - mvfst: zerortt/resumption(run_endpoint.sh シェルバグ、上流にも同一行)、
    handshakeloss/handshakecorruption(multiconnect 非対応)、
    multiplexing(quic-go サーバー相手でも ✕、環境/クライアント起因)
  - quic-go: rebind-port/addr(ゼロ長 client SCID で tshark が追跡不能 —
    challenge 送出+PATH_RESPONSE は pcap 実証済み)、
    connectionmigration(client が preferred_address migration 未実装 —
    handshake/転送は成功、「single path」判定のみ)
- push 後の CI 実走(2026-08-21T23:05Z、workflow_dispatch): interop.yml
  quic-go **✓(H,DC,3,LR,M,C20,U,B,L1,L2,C1,C2,A,S,R,Z,6) = 17/17 全緑**、
  ✕/? なし(run 32535566069、artifact interop-logs)。ci.yml/docs.yml/
  examples.yml も HEAD 03c5cdf で全緑(fuzz harness の 3 引数化追随
  7690dd2 を含む)

## fork CI 全クライアント matrix(2026-08-21T23:29、run 32537048701)

Hakkadaikon/quic-interop-runner の interop-wired.yml は server=wired で
**15 クライアント全部**を回す(前節までの「残り11クライアント未実行」は
本体リポジトリ視点の誤り)。修正入りイメージ(push 後 pull)での結果:

- 全緑: ngtcp2 22/22
- 実質全緑(fail はクライアント起因確定分のみ): quic-go(CM のみ fail、
  E/V2 unsupported)、mvfst(Z/L1/C1 = 既知クライアントバグ)
- picoquic 21/22: C1 のみ fail — ローカルで確認済みの 300s flake と同型
  (ローカル再走 ✓(C1) logs_2026-08-21T22:42:47)
- **修正の波及効果**(02:49 の修正前 run 32441181710 との diff):
  s2n-quic +12 セル、ngtcp2 +9、neqo +5、msquic +5、quinn +5、quiche +3、
  quic-go +3(C1/BP/BA)、picoquic +21
- **残 fail(server 起因の疑い、次エポックのバックログ)**:
  - handshake 自体が落ちる: kwik(全滅)/ aioquic(全滅)/ xquic(全滅)/
    lsquic(全滅)/ go-x-net(全滅)/ msquic(H/LR/C20/R/U/C1/V2/CM)
  - loss/corruption 系: neqo L1/C1、quiche L1/C1、quinn L1/L2/C1/C2、
    s2n-quic L1/L2/C1/C2(+R)
  - V2: neqo/quinn/msquic で fail(ngtcp2/picoquic は緑 — クライアント毎の
    v2 ネゴ差分の疑い)
  - chrome: 3(http3)のみ実行され fail、他 unsupported
- **⚠ aioquic 回帰疑い**: 修正前 run では H/DC/LR/C20/M/S/R/B/U/L2/C2/6 が
  succeeded、修正後 run で**全部 fail に転落**(V2 だけ fail→succ)。今日の
  修正群(preferred_address TP 常時広告 or spare CID/NCID 発行あたり)が
  aioquic の TP/フレーム検証に当たった可能性。**最優先で層別すること**
  (per-client artifact: results-quic-wired-aioquic-tests)
