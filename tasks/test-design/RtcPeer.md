# テスト設計: WebRTC ピアの 1 スロットのライフサイクル(M9)

対象: src/app/webrtc/peer/(rtcpeer_)。出典: tasks/loopeng/RtcPeer.tla(TLA+ で検査した設計)と
tasks/loopeng/RtcPeer.feature(受け入れシナリオ)。テスト名は test_rtcpeer_<名前>。

用語: a1、a2 は正規クライアントのアドレス、x は攻撃者が偽装するアドレス。g1、g2 はスロットの世代。c1、c2 は ICE の資格情報。
「不変」は、スロットの構造体、送信したデータグラム、コールバックの回数の 3 つを比べて確かめる。
「新しい」は、未使用のトランザクション ID、またはリプレイ窓を通る SRTP/DTLS レコード。

改訂 2(2027-01-02): up の後に「認証済みデータで追従」する規則を、サーバーからのプローブに替えた。変わった行は「改」、増えた行は「新」(T-52 以降)、印のない行は改訂 1 と同じ。

up の前の切り替えもプローブにした。「up の前はすぐ切り替える」規則では、a1 でフライトを受けたクライアントが x を指名し、
送信元 x の Finished を送ると、x に対して up になりメディアが x へ出る(TLC の反例、8 状態)。

## 設計の決定(モデルが前提にするもの)

1. 状態は free → ice(未選択)→ dtls(選択済み)→ up → free。逆戻りは新しい世代だけ。閉じる処理は 1 回の呼び出しで終え、途中の状態を持たない。
2. すべての入口(データグラム、タイマー、アプリの送信、ICE 再開)は、最初に同意と期限の満了を調べる。満了していれば閉じて、ほかは何もしない。
3. on_close は、受理したすべての offer について 1 回だけ報告する(on_open の前に終わった場合も)。アプリが offer で確保したものを解放できるようにするため。on_open は最大 1 回で、on_close の後には来ない。
4. 【変更】最初の指名だけが、すぐに経路を選ぶ。2 つ目以降のアドレスは、dtls でも up でも pending にして、サーバーから STUN の Binding リクエスト(プローブ)を送る。
   期限内に、そのアドレスから、そのトランザクション ID の、正しい MESSAGE-INTEGRITY の成功応答が届いたときだけ移る。それまでは前のアドレスを使い続ける。
   ID は提案ごとに新しい乱数。再送と、同じアドレスの再指名では ID を変えない。別のアドレスの指名、選択中のアドレスの再指名、ICE 再開、エラー応答、期限切れで提案は終わる。
   プローブの期限は 30 s より短くする。pending からの認証済みデータは配信するが、経路は動かさない。
   【追加】up の間は、USE-CANDIDATE のない新しい認証済みチェックもプローブを始めてよい(Firefox は指名を繰り返さない)。条件は 2 つ。
   選択中のアドレスから、新しい認証済みのもの(チェック、SRTP、SRTCP、DTLS)が 2 s 届いていないこと。ほかのプローブが動いていないこと。
   この提案は、指名が来れば指名に従う(同じアドレスなら ID を保って指名扱い、別のアドレスなら置き換え)。選択中のアドレスから新しい認証済みのものが届いたら取り消す。
5. 【変更】同意の時刻は選択中のアドレスだけが持つ。選択中のアドレスの新しいチェックと、プローブの成功応答(移った時点)で更新する(RFC 7675 §5.1 の応答に当たる)。
6. DTLS のハンドシェイクの失敗では閉じない。dtls_init をやり直し、offer からの期限で終わる。平文のメッセージを偽造してもピアを落とせないようにするため。up の後の、保護された close_notify と致命的アラートでは閉じる。
7. ICE 再開は資格情報だけを替え、pending を消す。DTLS、鍵、選択中のアドレス、同意の時刻、期限は残る。フィンガープリントが変わった offer は再開ではなく置き換え。
8. アプリのハンドルは世代を含み、古いハンドルの呼び出しは拒否する。
9. close_notify は、up で同意が有効なときだけ送る。

`src/tls/dtls/` への要求: 未完のハンドシェイク中に異なる ClientHello が来たら置き換える。同じ ClientHello ならフライトを再送する。
up の後の ClientHello は無視する。クライアントの Finished の再送には最終フライトを返す。復号できないレコードと平文のアラートは無視する。
レコードがリプレイ窓を通り認証されたことを、呼び出し側へ返す(【変更】経路を動かすためではなく、選択中のアドレスの 2 s の無音を測るため)。srtp_unprotect の成功も同じ意味で使う。
`src/app/webrtc/ice/` への要求: 処理済みのトランザクション ID のリング、【変更】プローブの作成(相手の pwd を使う)、再送、応答の検証(ID、送信元、MESSAGE-INTEGRITY、期限)、pending の期限。

## テスト(モデルのガードと 1 対 1 以上)

| ID | 版 | given | when | then | ガード | テスト名 |
|---|---|---|---|---|---|---|
| T-01 |  | offer を受理した直後(g1、資格情報 c1) | a1 から USE-CANDIDATE なしの認証済みチェック、次に付きのチェック | 1 つ目は応答だけで未選択。2 つ目で a1 を選択し DTLS 待ちになる | M29 M73 | [ ] open_selects_on_nomination |
| T-02 |  | a1 を選択済み、ハンドシェイク実行中 | 正しい証明書のハンドシェイクが完了 | 鍵を入れ、on_open が 1 回、最終フライトが a1 へ出る | M48 | [ ] open_reports_once |
| T-03 |  | 未選択(ice) | ClientHello が届く | 破棄。送信 0、DTLS の状態なし。指名後の再送で確立する | M34 | [ ] hello_before_nomination_dropped |
| T-04 |  | a1 を選択済み | x と a2 から ClientHello | どこにも送らず、ハンドシェイクの状態は不変 | M35 M36 | [ ] hello_from_other_address_dropped |
| T-05 |  | フライト送信済み、喪失 | 再送タイマー。別に、同じ ClientHello の再着 | 選択中のアドレスへ同じフライトを再送 | M41 | [ ] flight_resent |
| T-06 |  | クライアントがフライトを受理済み | 同じ ClientHello の重複 | ハンドシェイクを作り直さず、続く Finished で確立する | M70 | [ ] repeated_hello_keeps_handshake |
| T-07 |  | up、最終フライトは喪失 | クライアントが Finished を新しいレコードで再送 | 最終フライトを再送。on_open は増えない | M67 M47 | [ ] final_flight_resent_open_once |
| T-08 |  | 偽の ClientHello で始まったハンドシェイク | 本物の(異なる)ClientHello | 未完のハンドシェイクを置き換えて確立する | M39 | [ ] other_hello_replaces_unfinished |
| T-09 |  | up | 選択中のアドレスから ClientHello(同じもの、異なるもの) | 無視。鍵、送受信、状態は不変 | M37 | [ ] hello_while_up_ignored |
| T-10 |  | a1 を選択済み | 別の証明書(攻撃者、前の世代)でハンドシェイクを完了 | 鍵なし、on_open なし、配信なし。DTLS を初期化し直す | M42 M43 M46 | [ ] wrong_fingerprint_never_opens |
| T-11 |  | ハンドシェイク実行中 | DTLS が DTLS_FAILED になる | スロットは残り on_close なし。新しい ClientHello で確立でき、期限は元のまま | M76 M72 | [ ] handshake_failure_rearms |
| T-12 |  | Finished より先に SRTP/DTLS データが届く | そのデータを処理 | 配信しない。その後の Finished で確立する | M52 | [ ] early_media_not_delivered |
| T-13 |  | ice、および dtls | アプリが RTP とデータを送る | 拒否(0 を返す)。送信 0 | M63 | [ ] send_before_open_refused |
| T-14 |  | 各状態(free、ice、dtls、up) | MESSAGE-INTEGRITY なし、不正、未知の ufrag のチェックを a1、a2、x から | 応答は送信元へ最大 1 個。状態、選択、pending、同意の期限は不変 | M21 M22 M23 | [ ] unauth_stun_inert |
| T-15 |  | 各状態 | 復号できない DTLS、平文のアラート/close_notify、タグ不正の RTP/RTCP を選択中のアドレスと x から | 送信 0、状態は不変、close しない | M49 M50 M51 | [ ] garbage_inert |
| T-16 | 改 | dtls と up のそれぞれ、a1 を選択中 | 新しいトランザクション ID の、正しい HMAC の USE-CANDIDATE 付きチェックを x から(複製が先着) | x は pending になり、プローブ 1 個だけが x へ出る。フライト、RTP、データ、close_notify は a1 へ出る。応答がなければプローブの期限で pending が消える | M28 M79 | [ ] copied_nomination_only_pending |
| T-17 |  | チェックを処理済み | 同じトランザクション ID を同じアドレスと別アドレスから。ice で唯一処理済みが指名なしの場合も | 選択、pending、同意は不変。応答は最大 1 個 | M25 M26 M74 | [ ] replayed_stun_inert |
| T-18 | 改 | up(a1)、x が pending | 受信済みの SRTP/DTLS レコードを a1 と x から再送 | 配信なし | M54 | [ ] replayed_record_inert |
| T-19 | 改 | up(a1)、pending なし | a2 から正しい新しい SRTP | 配信なし。経路は動かない | M55 | [ ] unnominated_source_dropped |
| T-20 | 改 | ハンドシェイク中(a1)、フライトは受理済み | a2 から新しい指名、a2 から Finished、プローブの正しい応答、もう一度 Finished | 応答の前の Finished は破棄。応答で a2 を選択し、同じハンドシェイクが続いて up になる | M45 M89 | [ ] address_change_mid_handshake |
| T-21 | 改 | up(a1) | a2 から指名、a2 から新しい SRTP と Finished の再送、次にプローブの正しい成功応答 | SRTP は配信するが経路は動かない。最終フライトの再送も a1 へ。応答の後は a2 へ送り、pending は空 | M60 M59 M61 M85 | [ ] path_follows_probe_answer |
| T-22 | 改 | up(a1)、a2 が pending | a1 から新しい指名、次に a2 からプローブの応答 | pending は消え、経路は a1 のまま | M33 | [ ] renominated_path_clears_pending |
| T-23 | 改 | up、a1 の最後のチェックが 25 s 前、a2 をプローブ中 | a2 から応答。以後チェックなしで 29999 ms と 30000 ms 経過 | 29999 ms では送信でき、30000 ms で満了(応答の時刻から数える) | M32 | [ ] confirmed_path_starts_consent |
| T-24 | 改 | a2 が pending、プローブの期限の 1 ms 前と期限ちょうど | 正しい応答 | 1 ms 前は追従。期限ちょうどは無視し、経路は a1 のまま | M57 | [ ] expired_probe_not_followed |
| T-25 | 改 | a2 が pending、プローブ中 | a2 からの新しい指名を 2 回、次に最初のプローブへの応答 | トランザクション ID は変わらず、応答で追従する | M78 | [ ] renominated_pending_keeps_probe |
| T-26 |  | up(a1) | a2 からのチェックだけを続ける。別に、a2 を pending にする、ICE を再開する | a1 の同意は a1 の最後のチェックから 30 s で満了 | M30 M31 M18 M75 | [ ] consent_only_from_selected |
| T-27 |  | up、最後のチェックから 29999 ms と 30000 ms。tick は未実行 | アプリが RTP とデータを送る | 29999 ms は送信。30000 ms は拒否し送信 0 | M64 | [ ] send_at_consent_boundary |
| T-28 |  | 同意が満了、tick は未実行 | ClientHello、再送タイマー、SRTP、Finished が来る | 送信 0、配信 0。スロットを閉じる | M38 M40 M56 | [ ] expired_slot_processes_nothing |
| T-29 |  | 同意が満了した up | tick | close_notify を送らず、on_close が 1 回、スロットは free | M12 M68 | [ ] consent_expiry_closes_silently |
| T-30 |  | 同意が満了、tick は未実行 | 認証済みチェック。別に ICE 再開の offer | 復活せず閉じる。再開は拒否 | M27 M19 | [ ] late_check_does_not_revive |
| T-31 |  | up(a1、c1) | ICE 再開(同じフィンガープリント) | answer は新しい ufrag/pwd。DTLS、鍵、a1、送受信は継続 | M15 M20 | [ ] restart_keeps_transport |
| T-32 |  | 再開後(c2) | c1 のチェック(指名あり、なし)を a1 と a2 から | 未認証として扱う。選択、pending、同意は不変 | M24 | [ ] retired_credentials_rejected |
| T-33 | 改 | a2 が c1 で pending、プローブ中 | ICE 再開、次に古いプローブの応答 | pending は消えており追従しない。c2 の指名とその応答の後なら追従する | M16 | [ ] restart_clears_pending |
| T-34 |  | ice または dtls で止まったピア | ICE 再開を繰り返す | 最初の offer からの期限で閉じる | M17 | [ ] restart_keeps_setup_deadline |
| T-35 |  | offer を受理、チェックなし。別に、ハンドシェイクが止まったまま | 期限の 1 ms 前と期限の tick | 期限で free、on_close が 1 回、on_open なし、送信 0 | M69 M71 M77 | [ ] setup_timeout_frees |
| T-36 |  | 期限ちょうど、tick は未実行 | 正しい Finished | 確立しない。閉じる | M44 | [ ] finished_after_deadline_refused |
| T-37 |  | up | クライアントの close_notify。別に、保護された致命的アラート | on_close が 1 回、free。以後の送信 0 | M62 M06 | [ ] peer_close_closes |
| T-38 |  | ice、dtls、up のそれぞれ | アプリが閉じる | on_close が 1 回。close_notify は up のときだけ、選択中のアドレスへ | M13 | [ ] app_close_by_phase |
| T-39 |  | 閉じたスロット | 同じハンドルで close と send、g1 の SRTP/DTLS/チェック | コールバックも送信もなし | M07 M66 | [ ] closed_slot_silent |
| T-40 |  | 各状態 | サーバー停止、続けて offer | on_close が 1 回。offer は拒否しスロットを使わない | M10 M11 | [ ] shutdown_refuses_offers |
| T-41 |  | 各状態の g1 | 同じ参加者の新しい offer(フィンガープリント変更を含む) | g1 の on_close が 1 回。g2 は新しい資格情報と新しい期限 | M09 M14 | [ ] replace_closes_old_once |
| T-42 |  | up で pending ありの g1 を閉じる | 同じスロットを g2 で使う | 選択、pending、DTLS、鍵、SCTP、期限が初期値。鍵のバイト列は 0 に消去済み | M01 M02 M03 M04 M05 | [ ] reused_slot_is_clean |
| T-43 |  | g2 が g1 と同じアドレスで up | g1 のチェック、ClientHello、SRTP、Finished、close_notify | 配信なし、close なし。応答は STUN のエラー最大 1 個 | M53 | [ ] old_generation_datagrams_inert |
| T-44 |  | スロットは g2 のもの、アプリは g1 のハンドルを持つ | g1 のハンドルで send と close | 拒否。g2 は不変 | M08 M65 | [ ] stale_handle_refused |
| T-52 | 新 | a2 が pending、プローブか応答が喪失 | プローブのタイマー | 同じトランザクション ID で再送。どの複製への応答でも追従する。再送の回数は上限まで | M84 | [ ] lost_probe_resent |
| T-53 | 新 | a2 のプローブが期限切れ | a2 から新しい指名 | 新しいトランザクション ID でプローブを始める | M87 | [ ] expired_probe_renewed |
| T-54 | 新 | a2 をプローブ中 | 第三のアドレスから新しい指名、次に古い ID の応答を a2 とそのアドレスから | pending は第三のアドレスだけで、ID は別。古い応答は無視 | M80 M83 | [ ] newer_nomination_supersedes_probe |
| T-55 | 新 | a2 をプローブ中 | 正しい応答の複製を x と a1 から、次に a2 から、さらに a2 からもう一度 | x と a1 からは無視。a2 からの 1 個目で追従し、2 個目は何もしない | M58 | [ ] answer_source_must_match |
| T-56 | 新 | a2 をプローブ中 | a2 から、ID の違う応答、MESSAGE-INTEGRITY なし、不正な応答 | 無視し、プローブは続く。その後の正しい応答で追従する | M81 | [ ] unauth_answer_inert |
| T-57 | 新 | a2 をプローブ中 | a2 から、正しい ID と MESSAGE-INTEGRITY のエラー応答 | pending が消え、経路は a1 のまま | M82 | [ ] error_answer_ends_proposal |
| T-58 | 新 | a1 の同意が満了、tick は未実行、a2 をプローブ中 | プローブのタイマー。別に、正しい応答 | プローブを送らず追従もせず、閉じる | M86 M88 | [ ] expired_slot_ends_probe |
| T-59 | 新 | up(a1)、正しい資格情報を持つクライアントが送信元を x に偽装 | 新しい指名と新しい SRTP/DTLS を x から繰り返す | x へ出るのは STUN の応答と、上限つきのプローブだけ | M61 M79 | [ ] spoofing_client_cannot_aim_media |
| T-60 | 新 | a1 でフライトを受理済み | x からの指名の直後に、送信元 x の正しい Finished | 破棄。x に対して up にならない | M79 M45 | [ ] address_swap_before_finished |
| T-61 | 新 | up(a1)、a1 から最後の正しい受信(チェック、SRTP、DTLS のそれぞれ) | USE-CANDIDATE なしの新しいチェックを a2 から、1999 ms 後と 2000 ms 後 | 1999 ms では応答だけ。2000 ms で a2 を pending にしてプローブを送る。正しい応答で追従。a1 の同意は不変 | M90 M93 M94 M99 | [ ] silent_path_probes_unnominated |
| T-62 | 新 | up で a1 が 2 s 無音 | a2 から SRTP、次に a2 から指名なしのチェック | a2 の SRTP では無音の計測は戻らず、プローブを始める | M95 | [ ] silence_counts_selected_only |
| T-63 | 新 | ice、dtls で長く無音 | a2 から指名なしのチェック | 応答だけ。選択もプローブもしない | M92 | [ ] unnominated_probe_needs_up |
| T-64 | 新 | up で a1 が 2 s 無音 | 処理済みのトランザクション ID の、指名なしのチェックを x から | プローブしない | M100 | [ ] replayed_check_starts_no_probe |
| T-65 | 新 | 無音のため a2 をプローブ中 | a1 から新しいチェック(別に SRTP)、次に a2 の応答 | pending は消え、応答は無視。無音の計測は 0 から。指名による提案なら消えず、応答で追従する | M98 | [ ] heard_path_ends_silent_probe |
| T-66 | 新 | 指名、または無音により a2 をプローブ中 | x から指名なしのチェック | a2 の提案と ID は変わらない | M91 | [ ] unnominated_never_supersedes |
| T-67 | 新 | 無音のため a2 をプローブ中 | a2 から指名。次に a1 から SRTP。別に、第三のアドレスから指名 | 同じ ID のまま指名扱いになり、a1 の受信では消えない。第三のアドレスの指名なら新しい ID で置き換わる | M96 M97 | [ ] nomination_upgrades_silent_probe |

## モデルの外のテスト(1 スロットの抽象では見えないもの)

| ID | 版 | given | when | then | テスト名 |
|---|---|---|---|---|---|
| T-45 |  | on_open、on_msg の中 | アプリが同じハンドルを close する | 二重 close なし、on_close は 1 回、戻った後に閉じたピアのバッファを触らない | [ ] reentrant_close |
| T-46 |  | on_close の中 | アプリが同じ参加者で新しい offer を受理させる、または close と send をする | 新しい世代が壊れない。古いハンドルの呼び出しは拒否 | [ ] reentrant_offer_in_close |
| T-47 |  | ピアの表が満杯 | 新しい参加者の offer | 拒否。既存のピアとコールバックは不変 | [ ] table_full_refuses |
| T-48 |  | 2 つのスロット A、B。A は a1 を選択中 | B の資格情報で、送信元 a1 の指名(B のクライアントが A を偽装) | a1 からのデータグラムは、そのアドレスが選択中または pending の全スロットで認証を試し、A への配信が続く。先に一致したスロットだけに渡さない | [ ] shared_address_tries_all_slots |
| T-49 |  | トランザクション ID のリングが一周 | リングの容量 N のうち N-1 個後と N 個後に古いチェックを再送 | N-1 個後は無視。容量の根拠(30 s に届く最大数)を定数の横に書く | [ ] txid_ring_boundary |
| T-50 |  | 時計 | now_ms が前回と同じ、および大きく飛ぶ(停止からの復帰) | 差の計算が負にならず、飛んだ分で満了する | [ ] clock_edges |
| T-51 |  | 1 データグラムの STUN 応答 | 最小の未認証リクエスト | 応答の長さが計画の上限(リクエストの 3 倍)以内 | [ ] stun_answer_size_bounded |
| T-68 | 新 | プローブのバイト列 | a2 を pending にして最初のプローブを取り出す | USERNAME は「相手の ufrag:自分の ufrag」、MESSAGE-INTEGRITY は相手の pwd、ICE-CONTROLLED と PRIORITY と FINGERPRINT あり、USE-CANDIDATE なし。ID は乱数で、提案ごとに違う。独立した実装で検算する | [ ] probe_wire_format |
| T-69 | 新 | up の前、確かめていないアドレス x | x への DTLS フライトとプローブの合計 | x から受けたバイト数の 3 倍以内。再送も数える | [ ] unconfirmed_output_capped |

## 既知の限界(テストで直せないもの)

- 【変更】送信元を偽装するだけの相手(正しい資格情報があっても x で受信できない)には、NoVictim が成り立つ(RtcPeer_steal.cfg)。
  x で受信もできる相手なら経路は x へ移る(RtcPeer_relay.cfg は想定どおり違反)。x は到達性を示しているので、被害者ではない。
- x へは、up の前の最初の選択で DTLS のフライトが、提案のたびにプローブが出る。どちらも unconfirmed_output_capped の上限に従う。
- 送信元を x に偽装した新しい指名を続けると、正規クライアントの提案を取り消し続けられる。前の経路は動き続け、同意が切れれば閉じる。
- ハンドシェイク中に、選択中のアドレスを偽装した別の ClientHello が、クライアントのフライト受理の後に届くと、そのハンドシェイクは失敗する。
  クライアントは ClientHello を送り直さないので、期限で閉じて offer からやり直す。モデルの活性は、偽の ClientHello が先に届く場合だけを保証する。
- 指名を繰り返さないクライアント(Firefox)がハンドシェイク中にアドレスを変えると、追従しない。setup の期限で閉じる。
- トランザクション ID のリングからあふれた古いチェックの再送は、新しいチェックと区別できない。
- クライアントがプローブに応答しなければ追従しない。元のアドレスの同意が切れると閉じる。
- サーバーからのプローブは、lite エージェントは確認を送らないという RFC 7675 §1 と RFC 8445 §2.5 から外れる。台帳の 7675-002 の書き換えが要る。
  Chrome と Firefox が lite の相手からのリクエストに応答することは、実機で確かめる(M13)。

## 検査の結果(2027-01-02、TLC 1.8.0、2 ワーカー、2 GB)

| cfg | 内容 | 結果 |
|---|---|---|
| RtcPeer.cfg | 安全性。2 世代、ICE 再開 1 回、提案 1 回、偽装する有資格クライアントあり | 違反なし。208,453 状態 |
| RtcPeer_steal.cfg | 安全性。2 世代、提案 2 回(置き換え)、偽装する有資格クライアントあり。NoVictim を含む | 違反なし。193,543 状態 |
| RtcPeer_gen3.cfg | 安全性。3 世代 | 違反なし。261,285 状態 |
| RtcPeer_timers.cfg | 安全性。1 世代、ICE 再開 1 回、細かい時計 | 違反なし。107,687 状態 |
| RtcPeer_relay.cfg | x でも受信できる攻撃者で NoVictim | 違反(想定どおり) |
| RtcPeer_free.cfg | 活性。クライアントの協力なし | 違反なし。56,205 状態 |
| RtcPeer_silent.cfg | 活性。チェックを送らないクライアントは free になる | 違反なし。32 状態 |
| RtcPeer_up.cfg | 活性。喪失、アドレス変更、再開、先着の偽 ClientHello があっても両端が up | 違反なし。9,441 状態 |
| RtcPeer_once.cfg | 活性。指名を 1 回しかしないクライアントが up の後に移動しても経路が追従する | 違反なし。735 状態 |

## ガードを 1 つずつ外した結果

| ID | 外したガード(モデルの変更) | 検出した性質 |
|---|---|---|
| M01 | a closed slot is not wiped (keys) | KeysOfGeneration |
| M02 | handshake state survives a close | HandshakeShape |
| M03 | selected address survives a close | SelectedShape |
| M04 | pending address survives a close | PendingShape |
| M05 | setup timer survives a close | FreeIsClean |
| M06 | on_close is not reported | Callbacks |
| M07 | close of a free slot reports again | Callbacks |
| M08 | close with an old handle closes the new peer | HandleChecked |
| M09 | replacement does not report on_close of the old peer | Callbacks |
| M10 | offer accepted after shutdown | StopIsFinal |
| M11 | shutdown leaves the peer running | StopIsFinal |
| M12 | close_notify sent after consent expired | ConsentToSend |
| M13 | close_notify sent before DTLS is up | MediaVerified |
| M14 | new generation reuses the ICE credentials | NewGenClean |
| M15 | ICE restart keeps the credentials | RestartKeeps |
| M16 | ICE restart keeps a pending address of the old credentials | ProbeTarget |
| M17 | ICE restart restarts the setup timer | SetupBounded |
| M18 | ICE restart refreshes consent | ConsentTrue |
| M19 | ICE restart accepted in an expired slot | LapsedOnlyCloses |
| M20 | ICE restart drops DTLS | RestartKeeps |
| M21 | an unauthenticated check selects its address | ConsentTrue |
| M22 | an unauthenticated check refreshes consent | ConsentTrue |
| M23 | two answers to one unauthenticated request | StunBounded |
| M24 | retired credentials still nominate | ConsentTrue |
| M25 | a repeated check refreshes consent | ConsentTrue |
| M26 | a repeated nomination from another address is taken | InjectedIsInert |
| M27 | a check revives expired consent | ProbeTarget |
| M28 | a nomination while up moves the path at once | PathMoves |
| M29 | a check without USE-CANDIDATE selects | PathMoves |
| M30 | a check from any address refreshes consent | ConsentTrue |
| M31 | a nominated proposal refreshes consent of the old address | ConsentTrue |
| M32 | the confirmed address inherits the old consent age | ConsentTrue |
| M33 | nominating the selected address leaves a nominated proposal | LatestNominationWins |
| M34 | ClientHello answered before a nomination | HandshakeShape |
| M35 | ClientHello taken from an address that is not selected | InjectedKeepsPhase |
| M36 | ClientHello answered to its source, not the selected address | SilentToStrangers |
| M37 | ClientHello while up restarts DTLS | HandshakeShape |
| M38 | ClientHello processed in an expired slot | ConsentToSend |
| M39 | a different ClientHello is ignored while one is running | HonestGetsUp |
| M40 | handshake retransmission after consent expired | ConsentToSend |
| M41 | no handshake retransmission at all | HonestGetsUp |
| M42 | fingerprint not checked | Verified |
| M43 | certificate of an older generation accepted | Verified |
| M44 | Finished taken in an expired slot | SetupBounded |
| M45 | Finished taken from an address that is not selected | HandshakeOnPath |
| M46 | keys of generation 1 kept when a new handshake completes | KeysOfGeneration |
| M47 | on_open reported again for a repeated Finished | Callbacks |
| M48 | on_open never reported | Callbacks |
| M49 | plaintext alert closes the peer | InjectedIsInert |
| M50 | garbage DTLS during the handshake closes the slot | InjectedIsInert |
| M51 | garbage answered with an alert | SilentToStrangers |
| M52 | media delivered before the handshake is complete | MediaVerified |
| M53 | datagrams of an old generation accepted | MediaVerified |
| M54 | replayed records accepted | DeliveredFromPath |
| M55 | protected records taken from any address | DeliveredFromPath |
| M56 | records processed in an expired slot | ConsentToSend |
| M57 | an answer after the probe expired is accepted | PathMoves |
| M58 | an answer from another source address moves the path to that source | PathMoves |
| M59 | following keeps the proposal set | PendingShape |
| M60 | the answer to the probe does not move the path | HonestGetsUp |
| M61 | authenticated media moves the path without an answer (the earlier rule) | PathMoves |
| M62 | close_notify of the peer ignored | PeerCloseCloses |
| M63 | send before up | MediaVerified |
| M64 | send after consent expired | ConsentToSend |
| M65 | send with an old handle | HandleChecked |
| M66 | send on a closed slot | SilentToStrangers |
| M67 | a lost final flight is not repeated | HonestGetsUp |
| M68 | consent expiry never closes | ConsentEnds |
| M69 | setup timeout never closes | NeverConnectsFreed |
| M70 | ClientHello resets the handshake also when it is a repeat | RepeatedHelloKeeps |
| M71 | setup timer not checked in the DTLS phase | SetupBounded |
| M72 | hostile handshake failure closes the slot silently (no on_close) | SelectedShape |
| M73 | first nomination while ice does not leave ice | SelectedShape |
| M74 | a repeated nomination makes the first selection | InjectedIsInert |
| M75 | consent does not age | ConsentTrue |
| M76 | a failed handshake closes the slot | CloseCauses |
| M77 | setup timer does not run | NeverConnectsFreed |
| M78 | a repeated nomination of the pending address starts a new probe | ProbeIdentity |
| M79 | a nomination during the handshake moves the path at once | PathMoves |
| M80 | an answer to an older probe is accepted | PathMoves |
| M81 | an answer without a valid MESSAGE-INTEGRITY or transaction id is accepted | InjectedIsInert |
| M82 | an error answer confirms the address | PathMoves |
| M83 | a new proposal reuses the transaction id | PendingShape |
| M84 | a lost probe is not sent again | HonestGetsUp |
| M85 | the final flight is answered to the source, not the selected address | NoVictim |
| M86 | the probe timer runs in an expired slot | ProbeTarget |
| M87 | a nomination after the probe expired does not start a new one | ProbeIdentity |
| M88 | an answer is processed in an expired slot | LapsedOnlyCloses |
| M89 | the running handshake is forgotten when the path moves | HandshakeOnPath |
| M90 | a check without nomination probes before the 2 s of silence | QuietProbe |
| M91 | a check without nomination supersedes a running probe | QuietProbe |
| M92 | a check without nomination probes before DTLS is up | QuietProbe |
| M93 | a proposal without nomination refreshes consent of the old address | ConsentTrue |
| M94 | datagrams of the selected address do not end the silence | QuietTrue |
| M95 | data from another address ends the silence | QuietTrue |
| M96 | a nomination does not supersede a probe without nomination | NominationWins |
| M97 | nominating the address probed without nomination does not count | NominationWins |
| M98 | a probe without nomination survives when the selected address is heard again | SilenceEnds |
| M99 | a check without nomination never probes | PathFollows |
| M100 | a repeated check without nomination starts a probe | InjectedIsInert |
