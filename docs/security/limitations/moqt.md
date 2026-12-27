# 既知の制限: MoQT

[ドキュメント](../../README.md) › [セキュリティ設計](../README.md) › [既知の制限](README.md) › MoQT

| 項目 | 内容 |
|---|---|
| 目的 | MoQT のハブ(リレー)の制限を示す |
| 読む人 | ハブを変更するコントリビューター、ハブを本番に入れる人 |
| 前提文書 | [既知の制限](README.md) |
| 関連文書 | [既知の制限: MoQT のドラフトと raw QUIC](moqt-drafts.md)、[既知の制限: MoQT の Track 切り替え](moqt-switching.md)、[容量の上限](capacity.md)、[draft-22 の台帳](../../features/draft-moq-transport-22.md) |

## 1. 用語

MoQT のデータモデルの用語(Track、Group、Subgroup、Object)は guide の「[MoQT へのメディアの載せ方](https://hakkadaikon.github.io/wired/guide/ja/concepts/media-mapping/)」に従う。

| 語 | 意味 |
|---|---|
| ハブ | wired に組み込んだ MoQT のリレー。パブリッシャーから Object を受け取り、購読者へ転送する([MoQT ハブ](https://hakkadaikon.github.io/wired/guide/ja/moqt/hub/)) |
| d18 / d19 / d22 | draft-ietf-moq-transport-18 / -19 / -22 |
| 上流 SUBSCRIBE | 購読者が求めた Track を得るために、ハブがパブリッシャーへ送る SUBSCRIBE(d18/d19 9.4、d22 7.4) |
| ランデブー | その Track のパブリッシャーが現れるまで、ハブが断らずに保留する SUBSCRIBE |
| 信頼リング | 遅れて参加した購読者にストリームを再送するため、ハブが Track ごとに持つバッファー |
| カーソル | 信頼リングの中の、購読者ごとの読み出し位置 |
| 到着マーク | 配送のタイムアウトを適用するために信頼リングが持つタイムスタンプ |
| フィル | SUBSCRIBE が求める履歴 |
| FETCH | 過去の Object の範囲を求めるリクエスト([過去の Object の取得](https://hakkadaikon.github.io/wired/guide/ja/moqt/fetch/)) |
| レッグ | FETCH 1 つのために、ハブが上流へ出す FETCH |

## 2. MoQT リレー(ハブ)

ハブは 1 つの部屋の参加者に合わせた大きさの、単一プロセスのリレーである。上流のリレーも兄弟のリレーも持たない。

### 2.1 Track ごとのパブリッシャーは既定で 1 つ

影響: `wired_moqt_init` の既定値のハブ(moqt_chat)で、複数のパブリッシャーが同じ Track を告知する場合。

既定では Full Track Name ごとに Track を 1 つ持ち、最も新しいセッションが所有する。d22 7.6 の「一致するすべてのパブリッシャーに SUBSCRIBE メッセージを送らなければならない (MUST)」が成り立つのは、`wired_moqt_hub.multi_publisher = 1` のとき(examples/moqt_interop が設定)だけである。

`multi_publisher = 1` では、あとから告知したものを含め、一致するパブリッシャーすべてを購読し、各 Object を各購読へ合流させる。最初のパブリッシャーが途中で終えた Subgroup を、もう一方のコピーで補うことはしない。

重複の除去は Subgroup のストリーム単位とデータグラム単位で行う。記録は `WIRED_MOQTRUN_DD_MAX`(64)項目の FIFO で、購読ごとに分けずハブ全体で共有する。記録が上書きされたあとに届いた重複は、再び転送する。

参照: `moqtrun_supersede_name`、`moqtrun_mpub.c`、`moqtrun_mpub_dd.c`、`moqtrun_up_fan.c`、`WIRED_MOQTRUN_DD_MAX`(shortcut)

### 2.2 フェイルオーバーで待つのは最大 1.5 秒

影響: Track のパブリッシャーが切れ、その名前空間の別のパブリッシャーが告知されている場合の、その Track の購読者。

1. 上流 SUBSCRIBE がパブリッシャー側で終わる。GOING_AWAY か INTERNAL_ERROR の PUBLISH_DONE、ハブのストリームのリセット、パブリッシャーのセッションの終了のいずれかである。
1. 下流の購読は最大 `WIRED_MOQTRUN_RDV_MAX_MS`(1.5 秒)待つ。
1. その間に、ハブはその名前空間を告知している別のパブリッシャーへ 1 つずつ SUBSCRIBE を送る。
1. 最初の SUBSCRIBE_OK で、待っていた購読を、すでに持っている Track Alias(購読者が Track を指す短い番号)のまま通知せずにつなぎ直す。期限までにどこも応答しなければ、各購読に終了時のステータスを付けた PUBLISH_DONE を送る。

ほかのステータスの PUBLISH_DONE と、Malformed Track(Track の規則を破ったパブリッシャー。[2.24](#224-malformed-track-の検出は一部だけ))は、購読をすぐに終わらせる。

参照: `moqtrun_track_ended`

### 2.3 新しい経路を待つ購読はランデブーのテーブルを共有する

影響: パブリッシャーが切れたときに購読者の多い Track。

待っている購読はそれぞれ、ハブ全体の `WIRED_MOQTRUN_MAX_RDV`(16。moqt_chat のプロファイル では 24)のテーブルのスロットを 1 つ使う。セッションあたりは最大 `WIRED_MOQTRUN_RDV_PER_SESSION`(4。moqt_chat のプロファイル では 6)で、各スロットが Track の期限のコピーを持つ。

待っている購読者が空きスロットより多い Track は、一部だけがフェイルオーバーする。残りには終了時のステータスを付けた PUBLISH_DONE をすぐに送る。テーブルが埋まっている間(最大 1.5 秒)は、新しいランデブーの保留をすべて EXCESSIVE_LOAD で断る。待機と Track 切り替えの関係は [Track 切り替え](moqt-switching.md) にある。

参照: `moqtrun_rp_wait`

### 2.4 SUBSCRIBE_OK の前に保持する SUBGROUP ストリームは 1 本

影響: ハブの SUBSCRIBE に応答する前に送り始めるパブリッシャー。

上流の SUBSCRIBE_OK より先に届いた SUBGROUP ストリームは、パブリッシャーのセッションごとに 1 本、`WIRED_MOQTRUN_EARLY_BUF` = 2048 バイトまで保持し、OK が届いた時点で中継する。2 本目のストリームと、バッファーに収まらないストリームは捨てる。

参照: `moqtrun_early_stash`

### 2.5 信頼リングからの遅れた再送には限りがある

影響: ストリームの途中で参加する購読者。

リングがストリームを保持している間に来た購読者には、そのストリームを再送する。再送は購読者の開始 Object 以降で最初のそのストリームの Object から始める。条件は次の 3 つで、満たさなければそのストリームは購読者に送らない。

- リングが一周していない。
- そのストリームのヘッダーより先まで回収されていない。
- 開始 Object 以降の Object がすでに届いている。

参照: `moqtrun_rel_replay_ok`、`moqtrun_rel_replay`(ponytail)

### 2.6 最初の配送が分断されたストリームを、遅れて参加した購読は飛ばす

影響: ヘッダーが Subgroup ID モード 0b01(Subgroup ID がストリームの最初の Object の ID になる)を使うストリームに参加する購読者。

「分断」は、1 つの Object が 2 回の配送に分かれて届くことを指す。こうしたストリームの最初の配送が最初の Object の途中で終わると、ハブはストリームのヘッダーを保存しない。そのため、あとから参加した購読者にはそのストリームを送らない。

参照: `moqtrun_relay_save_hdr`(ponytail)

### 2.7 リングがパブリッシャーを止める

影響: 信頼 Track のパブリッシャーと、同じストリームを受け取る購読者。

どのカーソルも参加していないリングは、パブリッシャーを最大 `WIRED_MOQTREL_STALL_MS`(10000 ミリ秒)止めることがある。

購読者がいるリングでは、順番を待つ 1 人の購読者が、送信を受け付けないまま `WIRED_MOQTREL_WAIT_MAX_MS`(60000 ミリ秒)たつまでパブリッシャーを止める。時間は送信を受け付けるたびに数え直すので、少しずつ受け取る購読者はこれより長く止めることがある。同じストリームのほかの購読者も、その間は続きを受け取れない。

QMux のセッションでは、接続の進みをソケットが受け取った全バイト数で判定する。DATAGRAM と、QX_PING などの制御フレームも数える。そのため、フロー制御のクレジットを出さない購読者も、これらを受け取っている間は 10 秒ではなく 60 秒待つことがある。

また、ソケットは応答のなくなった相手の分も、送信バッファーが埋まるまで受け付ける。その間は接続が進んだものとして数える。

参照: `moqtrun_rel_drain_one`(ponytail)、`moqtrel_stalled`

### 2.8 リングの到着マークが追記をまとめる

影響: 配送のタイムアウトを使う Track。

`WIRED_MOQTREL_MARKS`(8)を使い切ると、以降の追記は最新のマークにまとめる。そのため、配送のタイムアウトはそのマークからの経過時間を上限として早く発火することがある。

参照: `moqtrel_mark`(ponytail)

### 2.9 フィルと FETCH は容量を超えると断る

影響: 多くの購読者が同時に履歴を求める部屋。

`fetches[]` + `fetch_waits[]`(8 + 8。moqt_chat のプロファイル では 16 + 16。どちらも `WIRED_MOQTRUN_MAX_FETCHES` で決まる)を超えたフィルは、OK を送る前に REQUEST_ERROR INTERNAL_ERROR で断る。通知なしに捨てることはない。

参照: `moqtrun_fill_room`、`moqtrun_fill_wait_put`(ponytail)

### 2.10 FETCH 自身の Subscriber Priority は使わない

影響: 複数の FETCH の間で優先度を付けるクライアント。

フィルはその購読の Subscriber Priority を使い、Standalone FETCH は既定値を使う。

参照: `moqtrun_fetch_sub_prio`(ponytail)

### 2.11 上流への FETCH は FETCH 1 つにつき 1 回で、そのまま中継する

影響: ハブのキャッシュがすべては持っていない範囲への FETCH。

FETCH の範囲の先頭がキャッシュにないと、ハブは上流に 1 回だけ問い合わせる。上流はその Track のパブリッシャーで、いなければその Track を含む名前空間の告知元である。届いた Object は順にそのまま中継し、まとめも再試行もキャッシュもしない。

| 場面 | 動作 |
|---|---|
| 同じ範囲への 2 つの FETCH | 1 つの上流 FETCH にまとめない |
| 上流のリクエストストリームで GOAWAY を受ける | 出し直さずにレッグを終える |
| 中継した Object | キャッシュしない |
| レッグの持ち時間 | `WIRED_MOQTRUN_UPFETCH_BUDGET_MS`(2000 ミリ秒)に固定。FILL_TIMEOUT のほうが短ければそちら |
| Object の途中で終わったレッグ | 下流の fetch ストリームを INTERNAL_ERROR でリセット(キャッシュ側は Object の途中から再開できない) |
| d19 の Joining FETCH(進行中の購読を基準に始まる FETCH) | キャッシュだけから応える |
| ハブが持っていない Track への Descending FETCH(新しい Group から順に返す FETCH) | 上流 FETCH が失敗するとリセット(ハブはその範囲を知らず、印を付けられない) |

レッグが Object の途中で終わるのは、上流が Object を途中で切ったとき、一部が書き込み待ちのうちに持ち時間が尽きたとき、保持していた末尾が収まらなかったときである。

キャッシュ側は FETCH の Range Filter を Object ID だけで適用する。キャッシュは Subgroup、優先度、Properties を保持しないので、それらのどれかを指定したフィルターの組はキャッシュ済みの Object を 1 つも通さず、印のない(不明の)欠落を残す。

Joining FETCH は Range Filter を適用しない(`moqtrun_fsel_skip`、MQ22-137。`moqtrun_live.c` の `moqtrun_fetch_joining` が捨てる)。

バッファリングの詳細は次のとおりである。

- `WIRED_MOQTRUN_RELAY_FRAG_MAX`(16 KiB)より小さい Object は、分断されている間は丸ごと保持する。
- それより大きい Object のペイロードは届いた順に流し、トランスポートが拒んだ書き込みは次の tick か次の配送で再試行する。
- レッグが保持するものはハブ全体で 1 つのバッファーに置く。同時にそれを必要とした 2 本目のレッグは上流 FETCH を諦める。
- FETCH_HEADER が複数の配送に分かれて届き、相手の早着スロット(1 つ)がすでに使われていると、その相手への上流 FETCH のうちデータストリームを待っているものはすべて終わる。

参照: `moqtrun_upf_*`。要件は [draft-moq-transport-22.md](../../features/draft-moq-transport-22.md) の MQ22-213 から MQ22-219 と MQ22-137。

### 2.12 Object キャッシュの走査は通るレコードの数に比例する

影響: FETCH のキャッシュが大きいハブ。

キャッシュは、アプリケーションが渡すアリーナ(1 つのメモリブロック)に置く。検索は、レコードを Track、Group、Object の順に並べた索引を使う。追い出しは全レコードを 1 回たどってアリーナを詰め、索引を付け直す。この 1 回を多くの追記で分け合うために、アリーナとレコード数の 1/16(`MOQCACHE_SPARE`)が空くまで古い Group をまとめて消す。Group は丸ごと消すので、最後の Group が大きいと 1/16 より多く空く。

追い出しは、各 Track の新しい Group をアリーナの 1/64(全 Track の合計で 1/4)まで残す。1 つの Group がこれを超える添付ファイルや映像は、古い順に消える。2 MiB のアリーナでは、映像の合計が毎秒約 4 Mbit から 7 Mbit のとき、添付ファイルは約 1 秒から 4 秒で消える。

FETCH と FETCH_OK の走査のコストは、通るレコードの数に比例する。Range Filter に合う Object がない FETCH は、範囲のレコードをすべて通る。送信を断られた FETCH は、次の tick でもう一度通る。

1 つのキャッシュが持つレコードは、索引の大きさ(1 つにつき 4 バイト、合計 32 KiB)で決めた `MOQCACHE_MAX_RECS`(8192)個までである。小さい Object が多いと、アリーナに空きがあっても古い Group から追い出す。1 秒に 50 Object の音声の Track 4 本なら、38 秒から 41 秒ぶんを保持する。

Group は Track ごとに昇順で届く前提なので、古い Group の Object は新しいものとしてキャッシュする。キャッシュできるペイロードの最大は `MOQCACHE_OBJ_MAX`(65472 バイト)である。

参照: `moqcache.h` の先頭のコメント、`moqtrun_fetch_last`

### 2.13 発見の同期は 2 乗のコスト

影響: 名前空間の購読が多いハブ([名前空間の発見](https://hakkadaikon.github.io/wired/guide/ja/moqt/discovery/))。

SUBSCRIBE_NAMESPACE の追いつきはイベントごとに O(reqs^2) の走査、SUBSCRIBE_TRACKS の同期は O(sessions x tracks x reqs) である。上限は固定の容量で決まる。

参照: `moqtrun_disc_sync`、`moqtrun_subtracks_sync_track`

### 2.14 Object ごとに絞り込む購読は信頼リングに乗らない

影響: OBJECTID_FILTER か OBJECT_PROPERTY_FILTER を付けた購読者。

Object を 1 つずつ落とす購読者には、ハブがストリームを購読者ごとに組み直して送る。信頼リング(2.5)は全員に同じバイト列を送るので、信頼リングで中継する Track でもこの購読者はリングに乗らず、配送の回ごとに受け取る。送信を断られた回は再送せず、その購読者のストリームをリセットし、次に通る Object で新しいストリームを開く。

| 場面 | 動作 |
|---|---|
| リングで受け取っている購読が、途中で Object のフィルターを得た | そのストリームが終わるまで、絞り込まずにリングから受け取る |
| 絞り込む購読者へのストリームのヘッダー | END_OF_GROUP のビットを外す。末尾の Object を落とした FIN が、Group の最後の Object を誤って伝えないようにするため |
| Object Status だけの Object(END_OF_GROUP、END_OF_TRACK) | ほかの Object と同じく Object ID と Properties で絞る。落としたときは、上のビットも外れているので、購読者はストリームから Group の終わりを知れない |
| データグラム | Subgroup ID を持たないので、SUBGROUP_FILTER を含む組はどのデータグラムも通さない。PRIORITY_FILTER はデータグラムの Publisher Priority(省略時は Track の既定値)で絞る |
| SUBSCRIBE_TRACKS の複数の組 | ある組の TRACK_PROPERTY_FILTER が通らず別の組がその Track を通したとき、通らなかった組の Object のフィルターも Object を通す |

参照: `moqtrun_sub_rides_ring`、`moqtrun_ofilt_refused`、`moqtrun_sub_dg_pass`、`moqtrun_subtracks_tp_pass`

### 2.15 エイリアスによる認可トークンのキャッシュはない

影響: エイリアスで認可トークンを送るクライアント([購読者の認可](https://hakkadaikon.github.io/wired/guide/ja/moqt/authorize/))。

認可トークンはエイリアスで送れる(REGISTER で登録、USE_ALIAS で参照、DELETE で削除)。ハブは MAX_AUTH_TOKEN_CACHE_SIZE を広告しないので、キャッシュは 0 バイトである。

REGISTER はセッションを AUTH_TOKEN_CACHE_OVERFLOW で、DELETE と USE_ALIAS は UNKNOWN_AUTH_TOKEN_ALIAS で閉じる(d22 8.9)。FETCH と SETUP のトークンは検査しない。

参照: `moqtrun_take_tok_or_close`

### 2.16 OBJECT_DELIVERY_TIMEOUT は Object のヘッダーが揃った時点から数える

影響: 最初のペイロードのバイトからタイムアウトを測る相手(d18、d19)。

d22 と draft-23 は Object のヘッダーの最後のバイト、d18 と d19 は最初のペイロードのバイトで時計を始める。ハブはどのドラフトでも、Object のヘッダーが揃った配送の時刻から数える。2 つの時点が異なるのは、配送がヘッダーの末尾ちょうどで終わったときだけである。

参照: `moqtrun_relay_born`(shortcut)、[draft-moq-transport-22.md](../../features/draft-moq-transport-22.md) MQ22-070a

### 2.17 優先度によるスケジューリング

影響: 購読の途中で優先度を変える購読者([優先度と GOAWAY](https://hakkadaikon.github.io/wired/guide/ja/moqt/priority-goaway/))。

- 送信ポンプは Object のストリームを Subscriber Priority、Publisher Priority、Group の順序の順で並べる。
- 1 つの購読の中では、フィルを進行中の配信より先に送る。
- キューに入った単発のストリームは、REQUEST_UPDATE で優先度を付け直さない。
- データグラムはストリームの区分を通らず、すぐに送る。
- 購読をまたいで優先度が等しいものは、待ちが長いストリームから順に 1 スライスずつ送る。
- 優先度の高いストリームが送り続けている間も、16 スライスに 1 スライスは、最も長く待っているストリームへ優先度に関係なく回す(`SRVRUN_WT_SHARE`、RFC 9218 10.1)。待っているストリームが複数あれば、この分を順に分け合う。数えるのはスライスの数で、バイト数ではない。接続のクレジットの残りが 16 スライス分に満たない間は回さないので、相手がクレジットを少ししか渡さないと、優先度の低いストリームは待ち続けることがある。

参照先は次のとおり。

- `moqtrun_upd_resched`(ponytail)
- MoQT の台帳の対象外の節(7 節 / 5 節)([d19](../../features/draft-moq-transport.md)、[d18](../../features/draft-moq-transport-18.md)、[d22](../../features/draft-moq-transport-22.md))。

### 2.18 Properties は中身を見ない

影響: リレーが Properties に従って動くと期待するアプリケーション。

次の Properties は解釈せずにそのまま中継する。

- DEFAULT_PUBLISHER_GROUP_ORDER、DYNAMIC_GROUPS、Immutable Properties、Prior Group/Object ID Gap
- d22 の TIMESTAMP、VIDEO_FRAME_MARKING、AUDIO_CONFIG、ENCRYPTED_LIST、PADDING

MAX_CACHE_DURATION はキャッシュの期限として使う(2.32)。

参照: MoQT の台帳の対象外の節

### 2.19 FILL_TIMEOUT と EXPIRES は復号するが、それに従って動かない

影響: これらのパラメーターに頼るクライアント。

FILL_TIMEOUT はあるかどうかで、欠けた範囲に「End of Timed-Out Range」(d22: ハブが時間内に取得できなかった範囲)の印を付けるかを決めるだけである。上流 FETCH の持ち時間([2.11](#211-上流への-fetch-は-fetch-1-つにつき-1-回でそのまま中継する))を短くすることもある。EXPIRES は解析して無視する。

一方、NEW_GROUP_REQUEST は上流へ中継する(d18 10.2.13、d19 10.2.18。ハブ自身の SUBSCRIBE に入れるか、Track が Established になったあとは REQUEST_UPDATE で送る。`moqtrun_ngr.c`)。

RENDEZVOUS_TIMEOUT にも従う([ドラフトと raw QUIC](moqt-drafts.md#13-意図した逸脱-ランデブーの保留は-15-秒が上限))。

参照: MoQT の台帳の対象外の節


### 2.20 Track Properties は SUBSCRIBE_OK でだけ転送し、96 バイトまで

影響: Track Properties を読む購読者。

パブリッシャーの Track Properties は、購読者が INCLUDE_PROPERTIES(0x35、d22 9.20.21)= 0 を送っていない限り、その購読者への SUBSCRIBE_OK に入る。

`WIRED_MOQTRUN_TRACK_PROPS_MAX`(96)より長いブロックは空にして転送する。TRACK_STATUS_OK、FETCH_OK、SUBSCRIBE_TRACKS による PUBLISH には入れない。

参照: `moqtrun_queue_subscribe_ok`

### 2.21 Padding Datagram は送らない

影響: トラフィックのパディングが必要な運用。

参照: MoQT の台帳(11.5 節)

### 2.22 Session Migration と REDIRECT の動作はない

影響: 別のリレーへ移されることを期待するクライアント。

ハブは REDIRECT を送らず、受けても反応しない。要求元を移す先の上流のリレーも兄弟のリレーもない。

参照: MoQT の台帳の対象外の節

### 2.23 SUBSCRIBE_TRACKS の REQUEST_UPDATE

影響: SUBSCRIBE_TRACKS を更新するクライアント。

TRACK_NAMESPACE_PREFIX と FORWARD は、その後に生成する PUBLISH に適用する。更新に入っている TRACK_PROPERTY_FILTER は受け付けるが適用せず、リクエストは元のものを使い続ける。

参照: `moqtrun_upd_ns_forward`、`moqtrun_upd_ns_prefix`

### 2.24 Malformed Track の検出は一部だけ

影響: Track の規則を破るパブリッシャーの購読者。

復号時の未知の Object Status と Object ID のオーバーフローのほかに、リレーが検出するのは次のものだけである。

- END_OF_TRACK の Object より後ろの Object と、その Group の最新の END_OF_GROUP の Object より後ろの Object。Status で判定し、END_OF_GROUP のストリームの FIN では判定しない。
- 同じ Subgroup の最新の Subgroup ヘッダーと Publisher Priority が異なる Subgroup ストリーム。交互に届いた古い Subgroup は覚えていない。
- Subgroup ストリームから来た Object をキャッシュがまだ持っているときの、同じ Object のデータグラム。データグラムは記録しないので、データグラムのあとにストリームで同じ Object が来ても検出しない。

購読の経路では、最終位置の食い違いと、ペイロードの異なる重複 Object は確認しない(確認には Object ごとのキャッシュ検索が要る)。検出のきっかけになった回の配送は、PUBLISH_DONE より先に購読者へ届くことがある。

参照: `moqtrun_track_obj`、`moqtrun_sgprio_gate`、`moqtrun_dg_mode_gate`(d22 12.1)

### 2.25 2^56 を超える Request ID は別の ID と重なる

影響: 2^56 を超えるリクエストを送るセッション。

ハブは各リクエストの流れを、セッションのスロットと Request ID の下位 56 ビットで識別する。

参照: `moqtrun_flow_of`(ponytail)

### 2.26 終わらせるセッションの猶予は固定

影響: GOAWAY の最中の遅い相手。

`WIRED_MOQTRUN_GOAWAY_GRACE_MS`(1000 ミリ秒)がPUBLISH_DONE の送り出しと GOAWAY_TIMEOUT による切断の間隔になる。確認応答を待たず、決まった時間だけ待つ。

参照: `WIRED_MOQTRUN_GOAWAY_GRACE_MS`(ponytail)

### 2.27 使用済みの Request ID の窓は 64 個

影響: リクエストを 64 個以上追い越して送るセッション。

ハブは使用済みの Request ID を、セッションごとに 64 個の窓で覚える。窓より先の ID が届くと窓を進め、通り過ぎた ID は未使用でも使用済みとして扱う。

通り過ぎた ID のリクエストがあとから届くと重複と判定し、セッションを INVALID_REQUEST_ID で閉じる。

参照: `moqtrun_rid_slot`(shortcut)、`moqtrun_rid_fresh`

### 2.28 終わった上流の SUBSCRIBE と FETCH のストリームは、項目が使われるまで覚えている

影響: 終わった上流のリクエストストリームへ送り続けるパブリッシャー。

ハブは、終わった上流の SUBSCRIBE と FETCH のストリーム ID を、その項目が次のリクエストに使われるまで覚えている。項目が使われたあとにそのストリームへ届いたバイトは、応答を返さずに捨てる。そこに届いた REQUEST_UPDATE でセッションを閉じる動作(draft-23 9.5)も行わない。

参照: `moqtrun_dispatch_other`(shortcut)、`moqtrun_up_rx_ended`、`moqtrun_upf_rx_ended`

### 2.29 SUBGROUP_DELIVERY_TIMEOUT のタイマーはハブ全体で 32 個

影響: 確認応答されない Subgroup のストリームが多く残るハブ。

SUBGROUP_DELIVERY_TIMEOUT のタイマーは、上流の FIN が届いた下流の Subgroup のストリームごとに 1 つ使う。タイマーの表はハブ全体で `WIRED_MOQTRUN_MAX_SGT`(32)個である。

表が埋まっているときに届いた FIN ではタイマーを始めない。そのストリームはこのタイムアウトではリセットされない。

参照: `moqtrun_sgt_put`、`WIRED_MOQTRUN_MAX_SGT`(shortcut)

### 2.30 最初の配送に FIN が付いたストリームは、存在しない Object の手前までを中継する

影響: ハブが存在しないと記録した Object を含むストリームを、1 回の配送で FIN まで送るパブリッシャーの購読者。

存在しない Object は、閉じた Group の中で、ハブのキャッシュが存在しないと記録した Object である(d18/d19 9.1)。最初の配送に FIN が付いたストリームは、最初の存在しない Object の手前までを中継する。

それより後ろの Object は、存在するものも中継しない。ストリームの最初の Object が存在しない Object なら、そのストリームを中継しない。

参照: `moqtrun_relay_object_cut`(shortcut)、`moqtrun_gone_head_cut`

### 2.31 ハブの REQUEST_UPDATE は専用のリクエストストリームの PUBLISH にだけ送る

影響: 従来の単一の双方向の制御ストリームで PUBLISH を送るパブリッシャー。

ハブは、一時停止した PUBLISH の再開(d22 7.6)と NEW_GROUP_REQUEST の中継に REQUEST_UPDATE を使う。送る先は、専用のリクエストストリームで届いた PUBLISH だけである。従来の単一の双方向の制御ストリームで届いた PUBLISH には送らない。

参照: `moqtrun_pub_req`、`moqtrun_pubupd.c`(shortcut)

### 2.32 キャッシュの期限は直前の tick の時計から数える

影響: MAX_CACHE_DURATION を付けた Track の Object を FETCH する購読者。

キャッシュした Object は、届いた時刻から Track の MAX_CACHE_DURATION が過ぎると期限が切れる。届いた時刻には直前の `wired_moqt_tick` の時計を使い、Object の最初のバイトが届いた時刻は使わない。そのため期限は、直前の tick から Object が届くまでの時間だけ早く切れる。

参照: `moqtrun_cache_exp`(shortcut)
