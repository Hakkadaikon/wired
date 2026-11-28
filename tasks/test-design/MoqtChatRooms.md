# 台帳: moqt_chat のサーバー側ルーム(P6)

対象: examples/moqt_chat/server の room*.c(ルーム表、入室判定、ID の確保、
名前空間の制限、NIP-05 の非同期判定、寿命、ホストによる終了)。
出典: tasks/loopeng/MoqtChatRooms.feature(TLA+ で検査した設計の受け入れ
シナリオ)と tasks/moqt-chat-rooms.md の P6 チェックリスト。
テストは tests/app/chatroom_test.c(unity TU に example の .c を取り込む)。

用語: p1 は鍵 1(ドメイン d1)、p2 は鍵 2(d2)、pX は鍵 3(ドメインなし)。
「判定層」= chatroom_decide/enter(トークン検証済みの who を受ける)、
「トークン層」= chatroom_admit(NIP-98 の検証からリプレイ記録まで)。

| ID | 出典シナリオ | 振る舞い | テスト名 |
|---|---|---|---|
| T-01 | Create a room and go live after NIP-05 | 作成者は即入室、ルームは verifying、(slot, nonce) 付きの NIP-05 要求が出る。ok で live | [x] test_chatroom_create_goes_live |
| T-02 | Two rooms coexist on one hub | 別の鍵・ドメインの 2 ルームが別 id で並ぶ | [x] test_chatroom_two_rooms |
| T-03 | No free slot | 全スロット使用中の作成は no-room-slots、表は不変 | [x] test_chatroom_no_free_slot |
| T-04 | No such room | 無い id(未作成、終了後)への入室は no-such-room | [x] test_chatroom_no_such_room |
| T-05 | Room full | 4 人のルームへの 5 人目は room-full | [x] test_chatroom_room_full |
| T-06 | An auth room refuses a session without a token | auth ルームはトークン無しを unauthorized、pX の正規トークンは入室 | [x] test_chatroom_auth_room_needs_token |
| T-07 | A verifying room admits only its creator | verifying のルームへの他人の入室は no-such-room | [x] test_chatroom_verifying_only_creator |
| T-08 | The creator reconnects while verifying | 作成者の再接続は作成タグ付きでも参加として入室 | [x] test_chatroom_creator_rejoins_verifying |
| T-09 | NIP-05 failure or timeout ends the room | fail、または 3 s で判定なし → 全員 nip05-unverified で終了 | [x] test_chatroom_nip05_fail_or_timeout |
| T-10 | A late NIP-05 verdict is ignored | 古い nonce の ok は捨てる。同じスロットの新ルームは verifying のまま。終了済みルームは live に戻らない | [x] test_chatroom_late_verdict_ignored |
| T-11 | The host ends the room | ホストの 30313 ended(作成秒以降、最新 open 以上)で room-ended。open と同じ created_at の ended も終了 | [x] test_chatroom_host_end |
| T-12 | Old host events are ignored | 作成秒より前の ended、最新 open より古い ended は無視(P6 の最初のテスト) | [x] test_chatroom_host_end_ignores_ended_older_than_open |
| T-13 | Lifetime ends the room | 寿命に達した tick で終了しスロットを解放 | [x] test_chatroom_lifetime |
| T-14 | Alone timeout, restarted by a join | 1 人タイマーは 2 人目の参加で止まり、1 人に戻ると 0 から。上限に達した tick で終了 | [x] test_chatroom_alone_restarts |
| T-15 | Empty grace | 最後の 1 人が抜けて猶予内に誰も来なければ終了 | [x] test_chatroom_empty_grace |
| T-16 | Ending closes every member with the reason | ending で全員を理由付きで閉じ、切り離して ID を解放 | [x] test_chatroom_end_closes_members |
| T-17 | The slot is freed once, after the last member is detached | スロット解放は 1 回だけ。切り離し済みセッションの close は何もしない | [x] test_chatroom_slot_freed_once |
| T-18 | No join into an ending room | ending のルームへの入室は拒否 | [x] test_chatroom_no_join_while_ending |
| T-19 | Invalid tokens are refused and spend nothing | 署名・u・method 不正、壊れた本文、時刻外は拒否、リプレイ表は不変、正規トークンは後で入室 | [x] test_chatroom_invalid_token_spends_nothing |
| T-20 | A refused admission does not spend the token | 判定で拒否したトークンは記録しない | [x] test_chatroom_refused_token_not_spent |
| T-21 | A token is admitted only once | 同じトークンの 2 回目は unauthorized | [x] test_chatroom_token_once |
| T-22 | A full replay cache refuses with server-busy | 表が満杯なら server-busy、id は入れない | [x] test_chatroom_replay_full_busy |
| T-23 | Host mismatch is refused | リンクの host がルームと違えば unauthorized。他人を host にした作成も同じ | [x] test_chatroom_host_mismatch |
| T-24 | Participant ids are unique and released | 確保済み ID の確保は id-taken で閉じる。2 個目は拒否。退室で解放 | [x] test_chatroom_id_claims |
| T-25 | Namespace confinement | 他ルーム・他人 ID は拒否。退室後・ending・スロット再利用後も全拒否 | [x] test_chatroom_ns_confinement |
| T-26 | One verifying-or-live room per key and per domain | 同じ鍵・同じドメイン(大小文字無視)の 2 つ目は no-room-slots。許可リスト外は unauthorized | [x] test_chatroom_squat_key_domain |
| T-27 | A refused or closed session never comes back | 拒否・切断されたセッションには何も許可しない | [x] test_chatroom_closed_session_stays_out |
| T-28 | Room clocks run from creation and are never reset by other events | 他のルームの出来事で寿命・確認時間は戻らない | [x] test_chatroom_clocks_from_creation |
| T-29 | (P6) SETUP timeout / ルーム無し | ?room= 無しは即切断、SETUP を 5 s 送らないセッションは切断 | [x] test_chatroom_setup_timeout |
| T-30 | (P6) 検証の上限 | 1 tick の BIP-340 検証上限を超えたら server-busy | [x] test_chatroom_verify_cap |
| T-31 | (P6) 閉じる理由の対応表 | 壊れたトークン 0x16 malformed-auth、時刻外 0x18 expired-auth | [x] test_chatroom_token_codes |
| T-32 | (P6) ホスト終了のタップ | タップ経由の署名済み ended で終了、署名者がホスト以外なら無視 | [x] test_chatroom_tap_host_end |
| T-33 | (P6) NIP-05 補助プロセス | 応答行を順に (slot, nonce) へ対応付け、ok 以外は失敗 | [x] test_chatroom_nip05_lines |
| T-34 | (P6) --goaway-uri | GOAWAY の URI に room と host を付ける | [x] test_chatroom_goaway_uri |
| T-35 | (review M1) NIP-05 の文字 | LF・空白・`@` 2 個・空の部分・許さない文字(NUL、非 ASCII、`%` を含む)は unauthorized、要求行は書かない。正しい名前で 1 行だけ書く | [x] test_chatroom_nip05_chars |
| T-36 | (review) wired-room のモード | open / auth 以外は unauthorized | [x] test_chatroom_bad_mode |
| T-37 | (review) パスの境界 | id 21/23 文字、host 63 文字・大文字、257 バイトは no-such-room、256 バイトは受ける。保留表が満杯なら server-busy | [x] test_chatroom_path_bounds |
| T-38 | (review M2) 検証の予算を分ける | タップはルームごとに 1 tick 1 回。使い切っても正規トークンは入室 | [x] test_chatroom_tap_budget_apart |
| T-39 | (review) ホストのイベントの時刻の上限 → A host event dated too far ahead is ignored(T-53 とは別のテスト) | now + 30 s より先の open は記録しない。now + 30 s ちょうどの open は記録し、それより 1 s 先の ended は無視、ちょうどの ended で終了(B5a で open の丸めをやめて無視に変えた。定数は CHATROOM_HOST_SKEW_S = 30 s) | [x] test_chatroom_host_future_ignored(旧名 test_chatroom_open_clamped、781d824c3 で改名と書き換え。3f619c894 で just test-fast 通過、reviewer 実行) |
| T-40 | (review) nip05d の接続維持 | EAGAIN・EINPROGRESS・0 は保つ。ECONNREFUSED と EOF は fd -1 でキューを空に | [x] test_chatroom_nip05_fail_table |
| T-41 | (review) nip05d のキュー | 満杯なら要求を捨てる | [x] test_chatroom_nip05_queue_full |
| T-42 | (review) --nip05 の解析 | ポート 1..65535、127/8 のみ | [x] test_chatroom_port_parse |
| T-43 | (review) auth ルームのトークン参加 | p2 が作成、pX がトークンで参加、トークンなしは unauthorized | [x] test_chatroom_auth_room_token_join |
| T-44 | An auth-room member's own reconnect takes its id over | auth ルームで同じ鍵の新セッションが ID を引き継ぎ、古い方は replaced(コード 0)。別の鍵と open ルームは id-taken。引き継いだ側が同じ Track を PUBLISH でき、古い側は拒否される | [x] test_chatroom_id_takeover |
| T-47 | An ended room id cannot be re-created at once | 終えた ID の作成は 60 秒間 room-ended で断る。NIP-05 の失敗で終えた ID は除く | [x] test_chatroom_no_resurrect |
| T-46 | (P8 round 3) 満員の auth ルームへの同じ鍵の再参加 | 入室時に古いセッションを replaced で入れ替え、人数は 4 のまま。別の鍵と open ルームは room-full | [x] test_chatroom_full_takeover |
| T-45 | (P8 review) --public-url | 末尾の / を 1 つ落とす。パス、`?`、`#` があれば拒否 | [x] test_chatroom_public_url |
| T-48 | An ended room id cannot be re-created at once(60 s の境界) | ホストの終了と同じ ms の作成は room-ended。59.999 s は拒否、60.000 s で許可。記録の時刻は終了の時刻(tick での終了も同じ) | [x] test_chatroom_tombstone_timing |
| T-49 | A room that never went live can be re-created at once | verifying のうちに終わった部屋は記録を残さず、すぐ作り直せる。live を経て終わった id は、記録が残る間、作成タグの有無や署名者にかかわらず room-ended | [x] test_chatroom_tombstone_all |
| T-50 | A full recently-ended ring forgets its oldest id (accepted residual) | 記録は 2 x MAX_ROOMS 件。満杯なら最も古いものを上書きし、上書きされた id はすぐ作り直せる | [x] test_chatroom_tombstone_ring |
| T-51 | Refusals carry the reason of the rule that refused | 拒否の close token は効いた規則の名前: 時刻外 expired-auth、偽造・再送・host 違い・トークン無しの auth ルーム unauthorized、満杯の replay cache server-busy、空き無し・鍵/ドメインの重複 no-room-slots、無い・ending・未確認の部屋 no-such-room、満員 room-full、最近終わった id room-ended | [x] test_chatroom_token_codes, test_chatroom_admit_ended_closes(規則ごとの拒否は T-03..T-07, T-21..T-23, T-26 の各テスト) |
| T-52 | A closed session's transport goes away | 閉じたセッションには以後何も許可しない(chatroom 側)。トランスポートが閉じ終わること自体は SDK の close の担当で、chatroom のテストでは見ていない | [~] test_chatroom_closed_session_stays_out, test_chatroom_slot_freed_once(トランスポート側は未対応付け) |
| T-53 | A host event dated too far ahead is ignored | 作り直した同じ id の部屋に、前の部屋のホストが署名した未来日付の ended を再送しても終わらない(now + 30 s を超える ended は無視。CHATROOM_HOST_SKEW_S = 30 s は記録の 60 s より短い) | [x] test_chatroom_future_ended_replay、境界は test_chatroom_host_end と test_chatroom_host_future_ignored(781d824c3、CI 緑) |
