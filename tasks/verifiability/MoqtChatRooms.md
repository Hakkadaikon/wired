# 検証容易性台帳: MoqtChatRooms

検証の手段: TLA+(tasks/loopeng/MoqtChatRooms.tla)。
要件の台帳: tasks/loopeng/MoqtChatRooms.extract.md

経緯: 2026-11-24 は「対象コード無し」(P5 の設計検証、部屋表は未実装)で通した。実装が HEAD 50ca33aae に入ったので、2026-11-27(round 6)に対象を書き直して計測した。2026-11-28、HEAD 3f619c894(B5a は 781d824c3、コメント整理は aa85a07bf と 3f619c894)で、reviewer の不合格(対象の選び方)を受けて対象を足し、測り直した。

## 対象

- examples/moqt_chat/server/room_rules.c::chatroom_decide
- examples/moqt_chat/server/room_rules.c::chatroom_join_rule
- examples/moqt_chat/server/room_rules.c::chatroom_create_rule
- examples/moqt_chat/server/room_rules.c::chatroom_slot_rule
- examples/moqt_chat/server/room_rules.c::chatroom_squats
- examples/moqt_chat/server/room_life.c::chatroom_due
- examples/moqt_chat/server/room_life.c::chatroom_tick
- examples/moqt_chat/server/room_life.c::chatroom_awaits
- examples/moqt_chat/server/room_life.c::chatroom_verdict
- examples/moqt_chat/server/room_life.c::chatroom_host_dated
- examples/moqt_chat/server/room_life.c::chatroom_host_news
- examples/moqt_chat/server/room_life.c::chatroom_host
- examples/moqt_chat/server/room_life.c::chatroom_note_gone
- examples/moqt_chat/server/room_life.c::chatroom_recently_gone
- examples/moqt_chat/server/room_hooks.c::chatroom_free_for
- examples/moqt_chat/server/room_hooks.c::chatroom_same_key
- examples/moqt_chat/server/room_hooks.c::chatroom_claim
- examples/moqt_chat/server/room_enter.c::chatroom_end
- examples/moqt_chat/server/room_enter.c::chatroom_detach
- examples/moqt_chat/server/room_admit.c::chatroom_spend
- examples/moqt_chat/server/room_rules.c::chatroom_find
- examples/moqt_chat/server/room_rules.c::chatroom_named
- examples/moqt_chat/server/room_rules.c::chatroom_seat
- examples/moqt_chat/server/room_rules.c::chatroom_seat_for
- examples/moqt_chat/server/room_rules.c::chatroom_pre_live
- examples/moqt_chat/server/room_rules.c::chatroom_live_rule
- examples/moqt_chat/server/room_rules.c::chatroom_tags_ok
- examples/moqt_chat/server/room_rules.c::chatroom_creator_ok
- examples/moqt_chat/server/room_rules.c::chatroom_same_creator
- examples/moqt_chat/server/room_rules.c::chatroom_holds
- examples/moqt_chat/server/room_life.c::chatroom_verify_due
- examples/moqt_chat/server/room_life.c::chatroom_alone_due
- examples/moqt_chat/server/room_life.c::chatroom_empty_due
- examples/moqt_chat/server/room_life.c::chatroom_count_due
- examples/moqt_chat/server/room_life.c::chatroom_timer_due
- examples/moqt_chat/server/room_life.c::chatroom_gone_is
- examples/moqt_chat/server/room_hooks.c::chatroom_id_index
- examples/moqt_chat/server/room_hooks.c::chatroom_take_id
- examples/moqt_chat/server/room_enter.c::chatroom_make_seat
- examples/moqt_chat/server/room_enter.c::chatroom_enter
- examples/moqt_chat/server/room_admit.c::chatroom_admit_who
- examples/moqt_chat/server/room_enter.c::chatroom_end_reason
- examples/moqt_chat/server/room.c::chatroom_open
- examples/moqt_chat/server/room.c::chatroom_free_slot
- examples/moqt_chat/server/room_hooks.c::chatroom_holder
- examples/moqt_chat/server/room_hooks.c::chatroom_keyed
- examples/moqt_chat/server/room_hooks.c::chatroom_key_is
- examples/moqt_chat/server/room_hooks.c::chatroom_key_index
- examples/moqt_chat/server/room_enter.c::chatroom_seat_of
- examples/moqt_chat/server/room_enter.c::chatroom_open_seat
- examples/moqt_chat/server/room_enter.c::chatroom_locate
- examples/moqt_chat/server/room_enter.c::chatroom_member_of
- examples/moqt_chat/server/room_enter.c::chatroom_create
- examples/moqt_chat/server/room_enter.c::chatroom_replace
- examples/moqt_chat/server/room_enter.c::chatroom_remove
- examples/moqt_chat/server/room_enter.c::chatroom_kick_last

## 例外

- examples/moqt_chat/server/room_rules.c::chatroom_decide 副作用: C は測れない。部屋表は const で読むだけだが、2 つ目の戻り値として *slot(対象のスロット)を書く。モデルでは判定を CreateAllowed / JoinKind / CreateRefused の guard に、*slot を SlotOf(既存の部屋)と Create の CHOOSE(空きスロット)に写す
- examples/moqt_chat/server/room_rules.c::chatroom_decide エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason の列挙(許可 / 拒否の種類ごと)で、真偽値に畳まない。モデルの sreq.k に 1 対 1
- examples/moqt_chat/server/room_rules.c::chatroom_join_rule 副作用: C は測れない。const の部屋と参加者情報だけを読む純粋関数。モデルの JoinKind に写す
- examples/moqt_chat/server/room_rules.c::chatroom_join_rule エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason の列挙。モデルの JoinKind に 1 対 1
- examples/moqt_chat/server/room_rules.c::chatroom_create_rule 副作用: C は測れない。表は const、*slot に空きスロットを書く(slot_rule 経由)。モデルの CreateAllowed / CreateRefused の kind と Create の CHOOSE に写す
- examples/moqt_chat/server/room_rules.c::chatroom_create_rule エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason の列挙
- examples/moqt_chat/server/room_rules.c::chatroom_slot_rule 副作用: C は測れない。表は const、*slot に WIRED_MOQT_CHAT_MAX_ROOMS(未定)を書き、作成時のスロットは chatroom_create が選ぶ。モデルの CreateAllowed の空きスロットと一人一部屋の項、Create の CHOOSE に写す
- examples/moqt_chat/server/room_rules.c::chatroom_slot_rule エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason の列挙
- examples/moqt_chat/server/room_rules.c::chatroom_squats 副作用: C は測れない。const の表を読むだけ。モデルの OnePerHostAndDomain が守る guard に写す
- examples/moqt_chat/server/room_rules.c::chatroom_squats エラーを真偽値に畳む: C は測れない。「同じ鍵か同じドメインの部屋が開いている」の真偽で、エラーの経路を持たない
- examples/moqt_chat/server/room_life.c::chatroom_due 副作用: C は測れない。const の部屋と引数の now を読むだけ。モデルの Due に写す
- examples/moqt_chat/server/room_life.c::chatroom_due エラーを真偽値に畳む: C は測れない。戻り値は終了理由の列挙(none / life / alone / empty / nip05)
- examples/moqt_chat/server/room_life.c::chatroom_tick 副作用: 表の時刻を進め、期限の来た部屋を終わらせる配管。時刻は引数で受け取る。モデルの Tick と End* に写し、期限の判定そのものは chatroom_due が担う
- examples/moqt_chat/server/room_life.c::chatroom_tick エラーを真偽値に畳む: C は測れない。void で、エラーの経路を持たない
- examples/moqt_chat/server/room_life.c::chatroom_awaits 副作用: C は測れない。const の表を読むだけ。モデルの Matches に写す
- examples/moqt_chat/server/room_life.c::chatroom_awaits エラーを真偽値に畳む: C は測れない。「スロットが範囲内で、検証中で、nonce が一致」の真偽で、エラーの経路を持たない
- examples/moqt_chat/server/room_life.c::chatroom_verdict 副作用: 判定(chatroom_awaits)の結果で部屋を live にするか終わらせる配管。モデルの VerdictOk / VerdictFail / VerdictIgnored に写す
- examples/moqt_chat/server/room_life.c::chatroom_verdict エラーを真偽値に畳む: C は測れない。ok は resolver の応答行が "ok" かどうか(room_nip05.c:54)。"unknown" などそれ以外の行も ok = 0 の判定として届き、部屋を終わらせる(モデルの VerdictFail)。応答が来なければ VerifyTimeout が担う
- examples/moqt_chat/server/room_life.c::chatroom_host_dated 副作用: C は測れない。const の表と部屋を読むだけ。モデルの HostOpenSeen / HostEnded の ts >= born と ts <= epoch + Skew に写す
- examples/moqt_chat/server/room_life.c::chatroom_host_dated エラーを真偽値に畳む: C は測れない。時刻の範囲の真偽で、エラーの経路を持たない
- examples/moqt_chat/server/room_life.c::chatroom_host_news 副作用: C は測れない。const の部屋と created_at を読むだけ。モデルの HostOpenSeen / HostEnded の guard に写す
- examples/moqt_chat/server/room_life.c::chatroom_host_news エラーを真偽値に畳む: C は測れない。署名や a タグの不正は呼ぶ前に落ちる(マトリクス注 b)。ここは時刻の比較だけ
- examples/moqt_chat/server/room_life.c::chatroom_host 副作用: chatroom_host_news の結果で終了か open_at の記録をする配管。モデルの HostEnded / HostOpenSeen の効果に写す
- examples/moqt_chat/server/room_life.c::chatroom_host エラーを真偽値に畳む: C は測れない。void で、エラーの経路を持たない
- examples/moqt_chat/server/room_life.c::chatroom_note_gone 副作用: 終了した live の部屋の id をリングへ書く。モデルの NoteGone(StartEnding の中)に写し、GoneRecorded が書き込み先を固定する
- examples/moqt_chat/server/room_life.c::chatroom_note_gone エラーを真偽値に畳む: C は測れない。void で、エラーの経路を持たない
- examples/moqt_chat/server/room_life.c::chatroom_recently_gone 副作用: C は測れない。const の表を読むだけ。モデルの Recently に写す
- examples/moqt_chat/server/room_life.c::chatroom_recently_gone エラーを真偽値に畳む: C は測れない。「リングに若い同じ id がある」の真偽で、エラーの経路を持たない
- examples/moqt_chat/server/room_hooks.c::chatroom_free_for 副作用: 保持者が同じ鍵なら chatroom_replace で閉じて外す(副作用あり)。判定部分は chatroom_same_key。モデルの Claim / ClaimTaken の guard と Replace の効果に写す
- examples/moqt_chat/server/room_hooks.c::chatroom_free_for エラーを真偽値に畳む: C は測れない。空き(1)/ 同じ鍵の保持者を置き換えた(1)/ 他人が保持(0)の 3 通り。0 は呼び出し側で id-taken として閉じる(fail closed、モデルの ClaimTaken)
- examples/moqt_chat/server/room_hooks.c::chatroom_same_key 副作用: C は測れない。読むだけ。モデルの SameKey に写す
- examples/moqt_chat/server/room_hooks.c::chatroom_same_key エラーを真偽値に畳む: C は測れない。鍵が無い参加者は一致しない側に倒れ、id-taken(fail closed)になる
- examples/moqt_chat/server/room_hooks.c::chatroom_claim 副作用: 判定(chatroom_free_for)の結果で id を割り当てるか閉じる配管。モデルの Claim / ClaimTaken / Replace に写す
- examples/moqt_chat/server/room_hooks.c::chatroom_claim エラーを真偽値に畳む: C は測れない。拒否は 0 を返して呼び出し側が閉じる。モデルの ClaimTaken(閉じる理由 id-taken)に写す
- examples/moqt_chat/server/room_enter.c::chatroom_end 副作用: live なら id を記録し、ending にして参加者を理由付きで閉じ、同じ呼び出しの中でスロットを解放する配管。モデルはこれを StartEnding / CloseMember / FreeSlot の 3 段に分けて写す(コードの 1 呼び出しはモデルの 1 つの到達可能な実行列に当たる)
- examples/moqt_chat/server/room_enter.c::chatroom_end エラーを真偽値に畳む: C は測れない。void で、エラーの経路を持たない
- examples/moqt_chat/server/room_enter.c::chatroom_detach 副作用: 参加者を部屋から外し、人数とタイマーの起点(since_ms)を更新する配管。モデルの Leave(SetMem / Release)に写す
- examples/moqt_chat/server/room_enter.c::chatroom_detach エラーを真偽値に畳む: C は測れない。void で、エラーの経路を持たない
- examples/moqt_chat/server/room_admit.c::chatroom_spend 副作用: replay cache へ挿入する(認可の後だけ)。モデルの Accept と CacheFullRefused に写し、RefusalSpendsNothing が拒否時に使わないことを検査する
- examples/moqt_chat/server/room_admit.c::chatroom_spend エラーを真偽値に畳む: C は測れない。満杯は server-busy の拒否理由として返り、「未使用」に畳まれない
- examples/moqt_chat/server/room_rules.c::chatroom_find 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの SlotOf(占有スロットのうち id が一致するもの)に写す
- examples/moqt_chat/server/room_rules.c::chatroom_find エラーを真偽値に畳む: C は測れない。見つからないときは 0(無い)を返し、呼び出し側が作成規則か room-ended に進む。エラーの経路は無い
- examples/moqt_chat/server/room_rules.c::chatroom_named 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの SlotOf の条件(free でなく RoomId が一致)に写す
- examples/moqt_chat/server/room_rules.c::chatroom_named エラーを真偽値に畳む: C は測れない。真偽のみ。エラーの経路は無い
- examples/moqt_chat/server/room_rules.c::chatroom_seat 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの CanJoin の人数の項(Cardinality(mem) < MaxMembers)に写す
- examples/moqt_chat/server/room_rules.c::chatroom_seat エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason(room-full / なし)
- examples/moqt_chat/server/room_rules.c::chatroom_seat_for 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの CanJoin の人数の項に写すが、auth ルームで同じ鍵の参加者がいれば満員でも通す分岐はモデルに無い(## モデル外のコード経路)
- examples/moqt_chat/server/room_rules.c::chatroom_seat_for エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason
- examples/moqt_chat/server/room_rules.c::chatroom_pre_live 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの CanJoin / JoinKind の verifying(作成者だけ)と ending(no-such-room)に写す
- examples/moqt_chat/server/room_rules.c::chatroom_pre_live エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason
- examples/moqt_chat/server/room_rules.c::chatroom_live_rule 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの CanJoin の live(auth ならトークン必須)と JoinKind の auth に写す
- examples/moqt_chat/server/room_rules.c::chatroom_live_rule エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason
- examples/moqt_chat/server/room_rules.c::chatroom_tags_ok 副作用: C は測れない。const の入力を読むだけで書き込みは無い。署名者 = リンクの host(S-042)はモデルの Create の guard Tok(t).host = Tok(t).pk と CreateRefused の kind create-host に写す。NIP-05 の書式と mode の値はモデル外(P2/P6 TDD)
- examples/moqt_chat/server/room_rules.c::chatroom_tags_ok エラーを真偽値に畳む: C は測れない。真偽のみ。偽は呼び出し側で unauthorized(fail closed)
- examples/moqt_chat/server/room_rules.c::chatroom_creator_ok 副作用: C は測れない。const の入力を読むだけで書き込みは無い。chatroom_tags_ok と許可リスト(モデル外、S-043)の連言。モデルには tags_ok の host = signer の項だけが写る
- examples/moqt_chat/server/room_rules.c::chatroom_creator_ok エラーを真偽値に畳む: C は測れない。真偽のみ。偽は unauthorized
- examples/moqt_chat/server/room_rules.c::chatroom_same_creator 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの CreateAllowed の Host(r) = pk \/ Dom(r) = dom に写す
- examples/moqt_chat/server/room_rules.c::chatroom_same_creator エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_rules.c::chatroom_holds 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Active(r) /\ (同じ鍵 \/ 同じドメイン) に写す(OnePerHostAndDomain が守る)
- examples/moqt_chat/server/room_rules.c::chatroom_holds エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_life.c::chatroom_verify_due 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Due の verifying /\ vage = VerifyTO に写す。時刻は引数 now で受け取る
- examples/moqt_chat/server/room_life.c::chatroom_verify_due エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_life.c::chatroom_alone_due 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Due の alone = Alone(人数 1)に写す
- examples/moqt_chat/server/room_life.c::chatroom_alone_due エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_life.c::chatroom_empty_due 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Due の empty = Grace(人数 0)に写す
- examples/moqt_chat/server/room_life.c::chatroom_empty_due エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_life.c::chatroom_count_due 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Due の alone / empty の項に写す(alone が先)
- examples/moqt_chat/server/room_life.c::chatroom_count_due エラーを真偽値に畳む: C は測れない。戻り値は終了理由の列挙
- examples/moqt_chat/server/room_life.c::chatroom_timer_due 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Due の age = Life と count_due に写す(lifetime が先)
- examples/moqt_chat/server/room_life.c::chatroom_timer_due エラーを真偽値に畳む: C は測れない。戻り値は終了理由の列挙
- examples/moqt_chat/server/room_life.c::chatroom_gone_is 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Young(j) /\ gid[j] = q に写す
- examples/moqt_chat/server/room_life.c::chatroom_gone_is エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_hooks.c::chatroom_id_index 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの PIds(user1..userN)の範囲に写す。範囲外は 0
- examples/moqt_chat/server/room_hooks.c::chatroom_id_index エラーを真偽値に畳む: C は測れない。0 は「プールの id でない」で、呼び出し側が拒否する
- examples/moqt_chat/server/room_hooks.c::chatroom_take_id 副作用: すでに id を持つなら、同じ id の取り直しは 1(成功)、別の id は 0(拒否、S-038、モデルの Claim の guard spid = NoId)、保持者が他人なら detach して id-taken で閉じる(モデルの ClaimTaken)、空きなら割り当てる(Claim)配管
- examples/moqt_chat/server/room_hooks.c::chatroom_take_id エラーを真偽値に畳む: C は測れない。拒否は 0 を返し、閉じる理由は id-taken。真偽に畳んだ結果を否定する箇所は無い
- examples/moqt_chat/server/room_enter.c::chatroom_make_seat 副作用: 満員の auth ルームに同じ鍵で入るとき、その鍵の古いセッションを replaced で閉じて席を空ける。モデルに無い経路(## モデル外のコード経路)
- examples/moqt_chat/server/room_enter.c::chatroom_make_seat エラーを真偽値に畳む: C は測れない。void
- examples/moqt_chat/server/room_enter.c::chatroom_enter 副作用: 作成(chatroom_create)か着席の配管。make_seat の置き換えを含む。モデルの Create / JoinTok / JoinOpen の効果に写す(置き換えはモデル外)
- examples/moqt_chat/server/room_enter.c::chatroom_enter エラーを真偽値に畳む: C は測れない。void。満員なら何もしない(decide が席の空く場合だけ通す)
- examples/moqt_chat/server/room_admit.c::chatroom_admit_who 副作用: decide → spend → enter の順の配管。モデルとは順序が違う(## モデル外のコード経路の 2 つ目)。拒否なら spend しない(S-048、RefusalSpendsNothing)、spend の結果は表 chatroom_by_replay で拒否理由に変換(S-019)
- examples/moqt_chat/server/room_admit.c::chatroom_admit_who エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason。spend の三値(OK / SEEN / FULL)は表で none / unauthorized / server-busy に写す

- examples/moqt_chat/server/room_enter.c::chatroom_end_reason 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの EndToken(nip05 → nip05-unverified、それ以外 → room-ended、S-028)に写す
- examples/moqt_chat/server/room_enter.c::chatroom_end_reason エラーを真偽値に畳む: C は測れない。戻り値は chatroom_reason
- examples/moqt_chat/server/room.c::chatroom_open 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Active(r)(verifying か live)に写す
- examples/moqt_chat/server/room.c::chatroom_open エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room.c::chatroom_free_slot 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの Create の CHOOSE x \in Slots : rst[x] = "free" と CreateAllowed の空きスロットの項(S-002)に写す。空きが無ければ WIRED_MOQT_CHAT_MAX_ROOMS
- examples/moqt_chat/server/room.c::chatroom_free_slot エラーを真偽値に畳む: C は測れない。範囲外の値が「空き無し」で、呼び出し側が no-room-slots にする
- examples/moqt_chat/server/room_hooks.c::chatroom_holder 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの claim[r][i](id i の保持者)に写す(S-021 / S-054)
- examples/moqt_chat/server/room_hooks.c::chatroom_holder エラーを真偽値に畳む: C は測れない。見つからなければ 0(保持者なし)
- examples/moqt_chat/server/room_hooks.c::chatroom_keyed 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの SameKey の「両方がトークンを持つ」の項に写す
- examples/moqt_chat/server/room_hooks.c::chatroom_keyed エラーを真偽値に畳む: C は測れない。真偽のみ。鍵の無い側は一致しない側に倒れる
- examples/moqt_chat/server/room_hooks.c::chatroom_key_is 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの stok の鍵の一致に写す
- examples/moqt_chat/server/room_hooks.c::chatroom_key_is エラーを真偽値に畳む: C は測れない。真偽のみ
- examples/moqt_chat/server/room_hooks.c::chatroom_key_index 副作用: C は測れない。const の入力を読むだけで書き込みは無い。その鍵の参加者の位置。モデルの SameKey と、モデル外の S-057(chatroom_seat_for / chatroom_make_seat)で使う
- examples/moqt_chat/server/room_hooks.c::chatroom_key_index エラーを真偽値に畳む: C は測れない。見つからなければ CHATROOM_PEOPLE(範囲外)
- examples/moqt_chat/server/room_enter.c::chatroom_seat_of 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの s \in mem[r] に写す
- examples/moqt_chat/server/room_enter.c::chatroom_seat_of エラーを真偽値に畳む: C は測れない。見つからなければ 0
- examples/moqt_chat/server/room_enter.c::chatroom_open_seat 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの s \in mem[r] /\ Active(r) に写す(ending の部屋の席は数えない)
- examples/moqt_chat/server/room_enter.c::chatroom_open_seat エラーを真偽値に畳む: C は測れない。見つからなければ 0
- examples/moqt_chat/server/room_enter.c::chatroom_locate 副作用: C は測れない。const の入力を読むだけで書き込みは無い。モデルの sroom[s](開いている部屋の席)に写す。*r に部屋を書く
- examples/moqt_chat/server/room_enter.c::chatroom_locate エラーを真偽値に畳む: C は測れない。見つからなければ 0(どの部屋の参加者でもない)
- examples/moqt_chat/server/room_enter.c::chatroom_member_of 副作用: C は測れない。const の入力を読むだけで書き込みは無い。chatroom_locate の包み。モデルの sroom[s] と MemberConsistent が保つ事実に写す。room が非 0 なら部屋を書く
- examples/moqt_chat/server/room_enter.c::chatroom_member_of エラーを真偽値に畳む: C は測れない。見つからなければ 0
- examples/moqt_chat/server/room_enter.c::chatroom_create 副作用: 最初の空きスロットに verifying の部屋を作り、NIP-05 の照会を出す(S-004)。モデルの Create(pend に要求を足す)に写す
- examples/moqt_chat/server/room_enter.c::chatroom_create エラーを真偽値に畳む: C は測れない。void の効果。スロットは decide が空きを確かめた後にだけ呼ばれる
- examples/moqt_chat/server/room_enter.c::chatroom_replace 副作用: セッションを detach して replaced で閉じる。モデルの Replace(id の取得時、S-054)の効果に写す。入室時の置き換え(S-057)はモデル外
- examples/moqt_chat/server/room_enter.c::chatroom_replace エラーを真偽値に畳む: C は測れない。void
- examples/moqt_chat/server/room_enter.c::chatroom_remove 副作用: 席を最後の参加者で詰め、人数と since_ms を更新する。モデルの SetMem / Release に写す
- examples/moqt_chat/server/room_enter.c::chatroom_remove エラーを真偽値に畳む: C は測れない。void
- examples/moqt_chat/server/room_enter.c::chatroom_kick_last 副作用: 最後の参加者を外して理由付きで閉じる。モデルの CloseMember に写す
- examples/moqt_chat/server/room_enter.c::chatroom_kick_last エラーを真偽値に畳む: C は測れない。void

## 判定の在り処

| 判定(要件の ID) | 担う関数 | 備考 |
|------------------|----------|------|
| S-001 / S-002 / S-024 部屋の作成可否、空きスロット、一人一部屋 | chatroom_decide → chatroom_find / chatroom_named(SlotOf)→ chatroom_create_rule → chatroom_slot_rule → chatroom_squats / chatroom_holds(chatroom_open)/ chatroom_same_creator、chatroom_free_slot | モデル: CreateAllowed, CreateRefused(kind slots / create-host) |
| S-003 / S-005 / S-007 / S-017 / S-020 / S-029 / S-035 参加可否 | chatroom_decide → chatroom_join_rule → chatroom_live_rule / chatroom_pre_live → chatroom_seat_for / chatroom_seat | モデル: JoinKind, CanJoin。満員の auth ルームへの同じ鍵の参加(S-057、chatroom_seat_for → chatroom_make_seat)はモデル外のコード経路 |
| S-055 最近終わった id の再作成拒否(作成・参加の規則より前) | chatroom_decide, chatroom_recently_gone → chatroom_gone_is(Young) | モデル: Recently, JoinKind の gone |
| S-055 / S-056 終了した live の部屋の記録、リングの上書き | chatroom_note_gone | モデル: NoteGone, GoneRecorded, RingEvictsOnlyWhenFull |
| S-008 / S-012..S-014 期限 | chatroom_due → chatroom_verify_due / chatroom_timer_due → chatroom_count_due → chatroom_alone_due / chatroom_empty_due(呼ぶのは chatroom_tick) | モデル: Due, Tick, End* |
| S-009 / S-010 / S-044 verdict を自分のインスタンスにだけ当てる | chatroom_awaits, chatroom_verdict | モデル: Matches, Verdict* |
| S-011 host の 30313(作成後、最新、now + skew 以内) | chatroom_host_dated(作成後かつ now + skew 以内), chatroom_host_news(最新), chatroom_host | モデル: HostOpenSeen, HostEnded |
| S-042 作成トークンの署名者 = リンクの host | chatroom_creator_ok → chatroom_tags_ok | モデル: Create の guard、CreateRefused kind create-host、HostQueryIsCreator |
| S-043 許可リスト、NIP-05 の書式・mode の値 | chatroom_creator_ok → chatroom_allowed / chatroom_listed、chatroom_tags_ok → chatroom_nip05_ok | モデル外(状態を持たない入力の判定、P6 / review の TDD: T-26, T-35, T-36) |
| S-004 作成 | chatroom_enter → chatroom_create(free_slot、照会)、chatroom_replace / chatroom_remove / chatroom_kick_last(席の出入り) | モデル: Create, Replace, SetMem / Release, CloseMember |
| S-018 / S-037 トークンの検証(署名、u、method、時刻、壊れた本文) | chatroom_admit_path → chatroom_token_who → chatroom_check → chatroom_signed、表 chatroom_by_nip98 | モデル外: 状態を持たない入力の判定。モデルは ForgedRefused / ExpiredRefused で「拒否して replay cache に触れない」だけを写す(マトリクス注 c)。担保は T-19, T-31, T-35..T-37 と P2 の nip98 テスト、fuzz_nip98 |
| S-015 / S-016 / S-028 終了と解放、退出、席の置き換え | chatroom_end(終了と解放)→ chatroom_end_reason / chatroom_kick_last、chatroom_detach(退出)→ chatroom_locate / chatroom_remove、chatroom_enter → chatroom_make_seat(満員時の置き換え、モデル外) | モデル: StartEnding, CloseMember, FreeSlot |
| S-021 / S-038 / S-054 id の取得、id-taken、replaced | chatroom_claim → chatroom_member_of / chatroom_id_index, chatroom_take_id → chatroom_free_for → chatroom_holder / chatroom_same_key → chatroom_keyed、chatroom_replace | モデル: Claim, ClaimTaken, Replace |
| S-019 / S-048 認可の後だけ replay cache に入れる | chatroom_admit_who(decide → spend → enter の順)、chatroom_spend、表 chatroom_by_replay(OK / SEEN / FULL → none / unauthorized / server-busy、モデルの ReplayRefused / CacheFullRefused の kind として写す対象) | モデル: Accept, CacheFullRefused |

## モデル外のコード経路

- 満員の auth ルームへの同じ鍵の参加(入室時の引き継ぎ): chatroom_seat_for は auth ルームでその鍵の参加者がいれば満員でも通し、chatroom_enter → chatroom_make_seat がその鍵の古いセッションを replaced で閉じて席を空ける。モデルはこの経路を含まない。モデルの CanJoin / JoinKind は満員の部屋を無条件に room-full で断り、Replace は id の取得時(S-054)にしか無い。ユーザーの止め方の線引き(2026-11-27)に従い、いまはモデル化しない。担保はユニットテスト tests/app/chatroom_test.c test_chatroom_full_takeover(T-46: 人数は 4 のまま、別の鍵と open ルームは room-full)。e2e の s5-reconnect-churn と s9-survivor-hears-rejoin は鍵の再参加で replaced が出ることを見るが、満員の部屋でかどうかは確かめていない。抽出台帳では S-057 と設計メモ 23 に同じことを書いた(ユーザーの判断 2026-11-28: 記録のみ、モデル化しない)。
- 入室の判定の順序: コードは トークンの検証 → chatroom_decide(部屋の規則)→ chatroom_spend(replay cache への記録、表 chatroom_by_replay)→ chatroom_enter。モデルは TokenOk(fresh、未記録、cache に空き)を部屋の規則より先に見る。そのため、再送のトークンや cache が満杯のときのトークンが部屋の規則にも当たると、コードは部屋の規則の理由で、モデルは replay / busy で断る。どちらでも断られ、cache は増えない(コードは decide が通った後にだけ spend する。モデルは RefusalSpendsNothing)。振る舞いの不具合ではないが、この重なりでの閉じる理由はモデルとコードで一致しない。抽出台帳の設計メモ 24。

## 振る舞いの保全

この段では切り出しをしていない(関数の形は HEAD 3f619c894 のコード)。特性テストは tests/app/chatroom_test.c(test-design 台帳 tasks/test-design/MoqtChatRooms.md の T-ID)。2026-11-28、HEAD 3f619c894 で reviewer が `just test-fast` を回し、exit 0、all tests passed(この台帳の作成者は自分では回していない)。

## 指標の記録

`verifiability.py tasks/verifiability/MoqtChatRooms.md` を 2026-11-28、HEAD 3f619c894 でリポジトリ直下から実行(88918f071 で reviewer が再計測、同じ結果)、exit 0、対象 56 件すべて合格(2 回目の reviewer 指摘で 15 件追加後)。副作用とエラーの畳み込みは C なので「測れない」で、例外の理由で外した。

```
合格 examples/moqt_chat/server/room_rules.c::chatroom_decide  [CCN 3, NLOC 11, 引数 3]
合格 examples/moqt_chat/server/room_rules.c::chatroom_join_rule  [CCN 3, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_create_rule  [CCN 3, NLOC 8, 引数 3]
合格 examples/moqt_chat/server/room_rules.c::chatroom_slot_rule  [CCN 3, NLOC 10, 引数 3]
合格 examples/moqt_chat/server/room_rules.c::chatroom_squats  [CCN 3, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_life.c::chatroom_due  [CCN 3, NLOC 8, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_tick  [CCN 3, NLOC 14, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_awaits  [CCN 3, NLOC 5, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_verdict  [CCN 3, NLOC 11, 引数 4]
合格 examples/moqt_chat/server/room_life.c::chatroom_host_dated  [CCN 2, NLOC 5, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_host_news  [CCN 3, NLOC 7, 引数 4]
合格 examples/moqt_chat/server/room_life.c::chatroom_host  [CCN 3, NLOC 10, 引数 4]
合格 examples/moqt_chat/server/room_life.c::chatroom_note_gone  [CCN 2, NLOC 10, 引数 2]
合格 examples/moqt_chat/server/room_life.c::chatroom_recently_gone  [CCN 3, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_free_for  [CCN 3, NLOC 14, 引数 4]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_same_key  [CCN 3, NLOC 7, 引数 3]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_claim  [CCN 3, NLOC 9, 引数 3]
合格 examples/moqt_chat/server/room_enter.c::chatroom_end  [CCN 3, NLOC 12, 引数 3]
合格 examples/moqt_chat/server/room_enter.c::chatroom_detach  [CCN 2, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_admit.c::chatroom_spend  [CCN 2, NLOC 5, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_find  [CCN 3, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_named  [CCN 2, NLOC 3, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_seat  [CCN 2, NLOC 3, 引数 1]
合格 examples/moqt_chat/server/room_rules.c::chatroom_seat_for  [CCN 3, NLOC 6, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_pre_live  [CCN 3, NLOC 7, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_live_rule  [CCN 3, NLOC 5, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_tags_ok  [CCN 3, NLOC 4, 引数 1]
合格 examples/moqt_chat/server/room_rules.c::chatroom_creator_ok  [CCN 2, NLOC 3, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_same_creator  [CCN 2, NLOC 4, 引数 2]
合格 examples/moqt_chat/server/room_rules.c::chatroom_holds  [CCN 2, NLOC 3, 引数 2]
合格 examples/moqt_chat/server/room_life.c::chatroom_verify_due  [CCN 2, NLOC 4, 引数 2]
合格 examples/moqt_chat/server/room_life.c::chatroom_alone_due  [CCN 2, NLOC 4, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_empty_due  [CCN 2, NLOC 4, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_count_due  [CCN 3, NLOC 9, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_timer_due  [CCN 2, NLOC 7, 引数 3]
合格 examples/moqt_chat/server/room_life.c::chatroom_gone_is  [CCN 3, NLOC 5, 引数 3]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_id_index  [CCN 3, NLOC 5, 引数 1]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_take_id  [CCN 3, NLOC 14, 引数 4]
合格 examples/moqt_chat/server/room_enter.c::chatroom_make_seat  [CCN 3, NLOC 7, 引数 3]
合格 examples/moqt_chat/server/room_enter.c::chatroom_enter  [CCN 3, NLOC 15, 引数 4]
合格 examples/moqt_chat/server/room_admit.c::chatroom_admit_who  [CCN 3, NLOC 15, 引数 4]
合格 examples/moqt_chat/server/room_enter.c::chatroom_end_reason  [CCN 2, NLOC 3, 引数 1]
合格 examples/moqt_chat/server/room.c::chatroom_open  [CCN 2, NLOC 3, 引数 1]
合格 examples/moqt_chat/server/room.c::chatroom_free_slot  [CCN 3, NLOC 7, 引数 1]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_holder  [CCN 3, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_keyed  [CCN 2, NLOC 3, 引数 2]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_key_is  [CCN 2, NLOC 4, 引数 2]
合格 examples/moqt_chat/server/room_hooks.c::chatroom_key_index  [CCN 3, NLOC 8, 引数 2]
合格 examples/moqt_chat/server/room_enter.c::chatroom_seat_of  [CCN 3, NLOC 9, 引数 2]
合格 examples/moqt_chat/server/room_enter.c::chatroom_open_seat  [CCN 2, NLOC 4, 引数 2]
合格 examples/moqt_chat/server/room_enter.c::chatroom_locate  [CCN 3, NLOC 11, 引数 3]
合格 examples/moqt_chat/server/room_enter.c::chatroom_member_of  [CCN 1, NLOC 7, 引数 3]
合格 examples/moqt_chat/server/room_enter.c::chatroom_create  [CCN 2, NLOC 16, 引数 2]
合格 examples/moqt_chat/server/room_enter.c::chatroom_replace  [CCN 1, NLOC 4, 引数 2]
合格 examples/moqt_chat/server/room_enter.c::chatroom_remove  [CCN 1, NLOC 7, 引数 3]
合格 examples/moqt_chat/server/room_enter.c::chatroom_kick_last  [CCN 1, NLOC 7, 引数 3]
```

## レビュー

- [x] レビュー合格: 合格: MoqtChatRooms 2026-11-28 指標・対象・例外・振る舞いの保全を確認(verifiability-reviewer、HEAD 88918f071 で再計測 exit 0・test-fast 通過。残る整合性/体裁の指摘 N1-N5 は再レビュー不要と判定)
