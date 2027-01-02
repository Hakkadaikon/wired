# MoQT の使い方

[wired](../../README.md) › [moqt_chat](README.md) › MoQT の使い方

| 項目 | 内容 |
|---|---|
| 目的 | moqt_chat のクライアントとハブがワイヤーで交わすメッセージと Object の形を示す |
| 読む人 | フロントエンドの MoQT の処理とハブを変更するコントリビューター |
| 前提文書 | [moqt_chat](README.md)、[MoQT draft-23 の要件台帳](../../docs/features/draft-moq-transport-23.md) |
| 関連文書 | [MoQT Track 切り替え](../../docs/features/moqt-track-switching.md)、[サーバー](server.md) |

節番号は draft-ietf-moq-transport-23 の節である。

## 1. ドラフトの選択

| 側 | 動作 |
|---|---|
| サーバー | `wired_moqt_wt_protocols` の `moqt-23 moqt-22 moqt-19 moqt-18` を `opt.run.wt_protocols` で提示する |
| サーバー(raw QUIC) | TLS の ALPN で同じ 4 つを受ける(`chatsrv_raw_alpns`)。セッションの扱いは 2.5 節 |
| クライアント | `new WebTransport(...)` に `protocols: ["moqt-23"]` を渡す |
| クライアントの拒否 | `wt.protocol` が `moqt-23` でなければ `connect` を `hub did not negotiate moqt-23` で拒否し、画面に "Could not connect" を出す |

## 2. セッションとリクエスト

両側が単方向の制御ストリームを開き、SETUP(ストリーム型 0x2F00、9.1、セッションの初期化は 6.3)を送る。サーバーの制御ストリームは終了時に GOAWAY(9.2)も運ぶ。

PUBLISH、SUBSCRIBE、PUBLISH_NAMESPACE、SUBSCRIBE_NAMESPACE は、クライアントが開く双方向ストリームを 1 つずつ使う(6.4.2)。リクエストの返答は同じストリームで返る。リクエストを取り消すときは、そのストリームをリセットする。

```mermaid
sequenceDiagram
    participant C as client (user1)
    participant H as hub
    C->>H: SETUP (uni control stream)
    H->>C: SETUP (uni control stream)
    C->>H: PUBLISH user1, user1/audio (one bidi stream each)
    C->>H: PUBLISH_NAMESPACE wired/moqt_chat/<room>/user1
    C->>H: SUBSCRIBE_NAMESPACE wired/moqt_chat/<room>
    H->>C: NAMESPACE user2 (suffix)
    C->>H: SUBSCRIBE user2 (NextObject + FILL_PARAMETERS)
    C->>H: SUBSCRIBE user2/audio
    H->>C: fill fetch stream (FETCH_HEADER)
```

### 2.1 SETUP の AUTHORIZATION TOKEN

Nostr でログインしたクライアントは、接続のたびに NIP-98 のイベント(kind 27235)を署名し、SETUP の AUTHORIZATION TOKEN(Option Type 0x03、9.1.4)で送る(`moqtAuthWire.ts`、`roomAuth.ts`)。ログインしていなければ、この Option を送らない。Option Type 0x03 と Token の形(8.9)は draft-18、19、22 でも同じである。クライアントが話すのは draft-23 だけである。

| 項目 | 値 |
|---|---|
| Option | Type 0x03(奇数なので Length + bytes)。Type の小さい順に並べるので、SSTS_ALGORITHMS(0x3F01、差分 0x3EFE)より前に置く |
| Token | Alias Type USE_VALUE(0x3)、Token Type 0(帯域外で決めた型)、Token Value はイベントの JSON(UTF-8)を Option の終わりまで |
| 例 | Value が `ab` なら `03 04 03 00 61 62`。600 バイトのイベントなら Length は 602 = `82 5a` |
| `u` タグ | WebTransport に渡した URL そのもの。"Server URL" に `?room=<id>&host=<hex>` を足したもので("Server URL" が moqt:// の URI なら、scheme を https に替えて `:443` を省いた `URL.href` の形に足す)、CONNECT の `:path` にルームとホストが入る。ハブは `--public-url` に `:path` をつないだ文字列と 1 バイトずつ比べる。`--public-url` はブラウザーの URL の形に合わせる。末尾の `/` を付けず(`:path` が `/` で始まる)、既定のポート(`:443`)を書かず、ホスト名は小文字にする。例は `https://chat.example:4433`。`moqt://host[:port]` を渡したときは、ハブがこの形の https の URL に直してから比べる(`moqt://Chat.Example:4433` は `https://chat.example:4433` になる)。ハブが直すのはホスト名の大文字、ポートの形、末尾の `.` だけで、ブラウザーの URL の正規化はしない。https で渡すときと同じく、ホストはブラウザーが示す形(IPv6 は短縮形、IPv4 は 10 進の 4 つ組、ホストに `%XX` を書かない)で書く。違うと NIP-98 の確認が誰に対しても失敗する |
| `method` タグ | `CONNECT` |
| 作成のタグ | ルームを作ったページだけが、ログインした鍵がルームの `host` と同じときに `["nip05", "<name@domain>"]` と `["wired-room", <id>, "open" か "auth"]` を足す |
| JSON | `id`、`pubkey`、`created_at`、`kind`、`tags`、`content`、`sig` の 7 つだけを、この順で |
| 大きさ | 1 KiB(1024 バイト)まで。超えるならクライアントは署名を頼まずに接続をやめる。固定の部分(作成のタグを含む)が 435 バイト、`?room=&host=` が 98 バイトなので、"Server URL" と `nip05` で 491 バイトまで使える。`nip05` は 100 文字までしか受け付けないので、"Server URL" が 391 バイトまでなら必ず収まる |
| content | 空 |

トークンは 1 回しか使えないので、クライアントは作成、参加、自動の再参加のどれでも署名し直す。ハブはセッションの入室を認めてから、自分の SETUP を送る。

イベントの `nip05` を NIP-05 として確かめるのはハブの側である。`/.well-known/nostr.json` を取りに行く先の制限(SSRF の対策: 443 番の https だけ、私的なアドレスを拒むなど)もハブが受け持つ([サーバー 5.4](server.md#54-nip-05-の確認))。

**NIP-98 との違い:** NIP-98 は HTTP の要求の認証である。ブラウザーは WebTransport の CONNECT に `Authorization` ヘッダーを付けられないので、同じイベントを SETUP で送り、`u` を WebTransport の URL、`method` を `CONNECT` とする。

### 2.2 閉じるときの理由

ハブは参加を断るときとルームを終えるときに、WebTransport のセッションを閉じ、理由(reason)に次のトークンを入れる。クライアントは `WebTransport.closed` が解決したときの理由を、参加の前と後のどちらでも読む(`MoqtChatClient` の `onCloseReason`)。

| 場合 | コード | 理由 | クライアント |
|---|---|---|---|
| トークンを読めない | MALFORMED_AUTH_TOKEN 0x16 | `malformed-auth` | 終わりの画面 |
| `created_at` が許す幅の外 | EXPIRED_AUTH_TOKEN 0x18 | `expired-auth` | 終わりの画面 |
| 署名、`u`、`method`、再利用、ホストの不一致、トークンのない参加(Login required のルーム) | UNAUTHORIZED 0x2 | `unauthorized` | 終わりの画面 |
| NIP-05 を確かめられない | UNAUTHORIZED 0x2 | `nip05-unverified` | 終わりの画面 |
| 満員 / 参加者 ID が使用中 | UNAUTHORIZED 0x2 | `room-full` / `id-taken` | 終わりの画面 |
| ルームの空きがない | UNAUTHORIZED 0x2 | `no-room-slots` | 終わりの画面 |
| ルームがない | UNAUTHORIZED 0x2 | `no-such-room` | 終わりの画面 |
| ルームが終わった | NO_ERROR 0x0 | `room-ended` | 終わりの画面 |
| 参加者 ID を同じ鍵の新しいセッションに引き継いだ古いセッションに、さらに同じ鍵のセッションが入った、または ID を引き継いだ新しいセッションが先に閉じた | NO_ERROR 0x0 | `replaced` | 終わりの画面 |
| `?room=&host=` のない接続、混雑(照合の上限・リプレイ表が満杯) | UNAUTHORIZED 0x2 | `no-such-room` / `server-busy` | 終わりの画面 / しばらく待って再参加 |
| SETUP を 5 秒以内に送らない | UNAUTHORIZED 0x2 | (空) | 自動で再参加 |

クライアントはコードを見ず、理由のトークンだけで分ける。表にない理由と、`closed` が拒否で終わったとき(ネットワーク)は、これまでどおり自動で再参加する。

ルームの終わりは GOAWAY でもドレインでもなく、この直接の close で伝える。GOAWAY やドレインを受けたクライアントは再接続するからである。

raw QUIC のセッションの参加を断るときのコードと理由は 2.5 節にある。

### 2.3 ルームへの閉じ込め

ハブはセッションを、入ったルームの名前空間 `wired/moqt_chat/<room>/...` の中に閉じ込める(`server/gate/chatauth.c`)。どの許可の判定も、まずそのセッションが作成中か開いているルームの今のメンバーかを確かめ、ルーム ID はそのメンバーの記録から取る。

| リクエスト | 許す名前 |
|---|---|
| PUBLISH_NAMESPACE | 4 つ以上のフィールドで `wired/moqt_chat/<room>/<id>[/...]`。`<id>` はそのセッションの参加者 ID か、まだだれも使っていない ID(使うと決まる) |
| SUBSCRIBE_NAMESPACE | 3 つ以上のフィールドで、3 つ目がそのセッションのルーム |
| PUBLISH | 名前空間がちょうど `wired/moqt_chat/<room>`(3 フィールド)で、Track の名前が `<id>` か `<id>/<種類>`。`<id>` は PUBLISH_NAMESPACE と同じ |
| SUBSCRIBE、FETCH、TRACK_STATUS | 名前空間が `wired/moqt_chat/<room>/` の下で、Track の名前が `status` でない。`<from>/signal/<to>` は、参加者 ID が `<to>` のメンバーにだけ許す(5.5 節) |

メンバーは `status` という名前の Track を購読できない。ハブが自分で配信するロビーの Track(2.4 節)は名前だけで照らすので、ルームの名前空間の `status` でもロビーのイベントが返るからである。

参加者 ID は、そのセッションが最初に PUBLISH か PUBLISH_NAMESPACE で使ったときに決まる。1 つのセッションが使える ID は 1 つで、閉じると空く。ほかのセッションがルームで使っている ID を名乗ると、ハブはそのセッションを `id-taken` で閉じる。ただし ID を持つセッションと NIP-98 の公開鍵が同じなら(Open のルームでも)、新しいセッションが ID を引き継ぐ。トランスポートの切り替えと、強制終了したブラウザーの古いセッションがアイドルタイムアウト(30 秒)まで ID を持ち続ける場合のためである。古いセッションは閉じられず、閉じるまでどの ID も名乗れない。新しいセッションも、古いセッションが ID を持つ間はその ID しか名乗れず、ほかの ID では `id-taken` で閉じる。古いセッションは、同じ鍵の 3 つめのセッションが入ったときと、新しいセッションが先に閉じたときに `replaced` で閉じる。ほかの参加者には退室も NAMESPACE_DONE も見えない([サーバー](server.md) 5.1 節)。鍵のないゲストは引き継がない。クライアントは `id-taken` を受けると、空いている次の ID で自動で参加し直す([フロントエンド](frontend.md) 2.1 節)。

ホストが送る 30313(`nostr-30313` の Track)はハブも読む。署名がホストのもので、`a` がそのルームの space、`status` が `ended` で、ルームを作ったあとの最新の 30313 なら、ハブはルームを終える(`room-ended`)。読むのは、ホストの鍵で入室したセッションが送る Subgroup のストリームの Object だけで、データグラムは読まない。署名の検証はルームごとに 25 ms に 2 回までで、超えた分は読まない。

**計画との違い:** 設計の初期案では、PUBLISH の名前空間を `wired/moqt_chat/<room>/<id>` としていた。フロントエンドは名前空間 `wired/moqt_chat/<room>` と Track の名前 `<id>[/<種類>]` で PUBLISH するので、ハブはこの形を許す。また、PUBLISH_NAMESPACE だけでなく PUBLISH でも参加者 ID が決まる。

### 2.4 ロビー

ロビーは、ルームの外のページがハブの使用状況(開いているルームの数と話している人数)を読む受け口である。ハブは `--lobby-port` のポートでロビーのセッションだけを受ける([サーバー 2](server.md#2-設定))。コードは `server/gate/chatlobby.c` にある。

| 項目 | 値 |
|---|---|
| 接続先 | `https://<ホスト>:<ロビーのポート>/?lobby=1`。ロビーのポートは `:path` がちょうど `/?lobby=1` の接続だけを受け、ほかは `no-such-room` で閉じる。メインのポートの `/?lobby=1` はルームの接続として扱い、`?room=&host=` がないので `no-such-room` で閉じる |
| SETUP | AUTHORIZATION TOKEN は要らない。ハブはロビーのセッションのトークンを読まない |
| 名前空間と Track | 名前空間 `wired/moqt_chat/lobby` の Track `status`。ルーム ID は 22 文字なので、5 文字の `lobby` と重ならない |
| 許すリクエスト | `status` を指す SUBSCRIBE と TRACK_STATUS。ほかの名前と、PUBLISH、PUBLISH_NAMESPACE、SUBSCRIBE_NAMESPACE は UNAUTHORIZED で拒む。`status` の FETCH は許可の判定を通るが、ハブは自分の Track(`status` もその 1 つ)を FETCH で返さないので、REQUEST_ERROR の DOES_NOT_EXIST で断る(`src/app/moqt/run/moqtrun_upf_nt.c` の `moqtrun_upf_nt_refusal`) |
| TRACK_STATUS | ハブは Track を探す前に許可を判定する。許さない名前には、Track があってもなくても UNAUTHORIZED を返す |
| Track Alias | 1000(`CHATLOBBY_ALIAS`)。参加者の Track Alias(0〜53)と重ならない |
| Object | 1 本の Subgroup のストリームに Object 1 つ。ペイロードは下のイベントの JSON |
| 配信し直し | ルームの数か人数が変わると、ハブは次のステップで新しいイベントを配信する。すでに受け取ったセッションには送り直さず、同じセッションが SUBSCRIBE し直しても 2 度目は届かない |
| 時間 | ハブはセッションを開いてから 10 秒(`CHATLOBBY_MS`)で閉じる。コードは NO_ERROR 0x0 で、理由は空 |

イベントは Nostr のイベントの形を借りた JSON である。ハブが作るので `id` と `sig` はなく、`pubkey` と `content` は空である。

```json
{"kind":20312,"created_at":1764800000,"pubkey":"","content":"","tags":[["rooms","1","3"],["people","2","12"]]}
```

| フィールド | 値 |
|---|---|
| `kind` | 20312(`CHATLOBBY_KIND`) |
| `created_at` | ルームの数か人数が最後に変わったときのハブの時計(UNIX 時刻の秒)。イベントはそのとき作られるので、セッションに届けた時刻ではない |
| `rooms` のタグ | 確認中か開いているルームの数と、ルームの上限 3。どちらも 10 進の文字列 |
| `people` のタグ | それらのルームの人数の合計と、人数の上限 12(4 人 × 3 ルーム) |

### 2.5 raw QUIC のセッション

raw QUIC のセッションには CONNECT がない。クライアントは接続先を SETUP の 2 つの Option で送る(draft-ietf-moq-transport-22 9.1.1、9.1.2)。ハブが比べる値と入れるルームの条件は [サーバー 5.5](server.md#55-raw-quic-の参加) にある。

| Option | 値 | ハブの扱い |
|---|---|---|
| AUTHORITY(Type 0x05) | `<host>:<port>` | `--public-url` の authority と正規形で比べる |
| PATH(Type 0x01) | `/?room=<id>&host=<hex>` | クエリーを CONNECT の `:path` と同じ読み方で読む(`chatpend_query`)。キーの順序は問わず、余分なキーは無視し、`%XX` は戻さない。`room` は 22 文字の base64url、`host` は 64 桁の小文字の hex でなければならない |
| AUTHORIZATION TOKEN(Type 0x03) | — | 読まない。raw QUIC のセッションは身元を示さない参加者として扱う |

ハブは入室を認めてから自分の SETUP を送る。ハブの SETUP は AUTHORITY も PATH も持たない。

ハブ(`server/gate/chatadmit_raw.c`、`server/gate/chatpend.c`)は次のように断る。コードは QUIC の接続を閉じるときのアプリケーションのエラーコードである。

| 場合 | コード | 理由 |
|---|---|---|
| SETUP に AUTHORITY がない | INVALID_AUTHORITY 0x19 | `invalid-authority` |
| PATH がない、PATH が空、クエリーが上の形でない | INVALID_PATH 0x8 | `invalid-path` |
| PATH が `CHATPEND_PATH_MAX` バイトより長い | INVALID_PATH 0x8 | `invalid-path` |
| ルームがない、終わった、まだ開いていない、Login required である、満員である、`host` がルームのホストと違う | INVALID_PATH 0x8 | `invalid-path` |
| ロビーのポートへの接続 | INVALID_PATH 0x8 | `invalid-path` |
| SETUP を 5 秒以内に送らない | UNAUTHORIZED 0x2 | (空) |
| SETUP を待つセッションの記録に空きがない | UNAUTHORIZED 0x2 | `server-busy` |

PATH とルームによる拒否は、どれも同じコードと同じ理由にしている。raw QUIC のクライアントは身元を示さないので、入れないルームについて、あるかどうかも含めて何も伝えない。PATH によらない拒否(AUTHORITY、時間切れ、混雑)は、それぞれのコードのままである。AUTHORITY がないときは、PATH を見る前に断る。

次の 3 つは、SDK のハブがこの判定より前に閉じる。

| 場合 | コード |
|---|---|
| AUTHORITY が `--public-url` の authority と一致しない(別の host、別の port、正規形を作れない値)。理由は空 | INVALID_AUTHORITY 0x19 |
| AUTHORITY か PATH が RFC 3986 の形でない | MALFORMED_AUTHORITY 0x1A、MALFORMED_PATH 0x9 |
| SETUP が PATH か AUTHORITY を繰り返す | PROTOCOL_VIOLATION 0x3 |

ハブが raw QUIC のメンバーへ開く単方向ストリームは、WebTransport のストリームの合図を持たず、ハブのバイト列から始まる(`chatlive_prefix`)。データグラムにも Quarter Stream ID を付けない。

要件とテストの対応は [draft-jennings-moq-uri の台帳](../../docs/features/draft-jennings-moq-uri.md) にある。

### 2.6 WebRTC の参加

MoQT を話さないブラウザーは、HTTPS の POST でオファーを送って参加する。ブリッジがハブの中に MoQT のセッションを作り、音声、映像、チャットをこの文書の Object と変換する。動かし方と上限は [サーバー 5.6](server.md#56-webrtc-の参加) にある。

```
POST /rtc?room=<22 characters>&host=<64 hex digits>&id=user1
Content-Type: text/plain

<token JSON, or nothing>\n<SDP offer>
```

| 項目 | 内容 |
|---|---|
| クエリー | `room` と `host` は CONNECT の `:path` と同じ値。`id` は `user1`〜`user4` のどれか。キーの順序は問わず、余分なキーは無視する |
| body の 1 行目 | 2.1 節のイベントの JSON(改行を含まない)。身元を示さないときは空の行にする。`u` は `<--public-url>/?room=<room>&host=<host>`、`method` は `CONNECT` で、`/rtc` は入れない |
| body の残り | オファーの SDP。候補を足す手段はない。ブラウザーの候補は入れなくてもよく、ブリッジは ICE のチェックから相手のアドレスを知る(RFC 8445 7.3.1.3) |
| m= セクション | 種類ごとに、現れた順に数える。音声は `a0 a1 a2`、映像は `c0 c1 c2`(カメラ)、`s0 s1 s2`(画面共有)になる。止めたセクション(ポート 0)も数える。データチャネルはどこに置いてもよい。後ろのものは省ける。音声が 3 つ、映像が 6 つを超えるオファーは断る |
| 向き | 自分の音声、カメラ、画面は `a0`、`c0`、`s0` で送る。ブリッジは、ブラウザーの向きが受信を含む(sendrecv か recvonly)セクションにだけ送る |
| 受け取る相手 | j 番のセクションは、自分を除いた `user1`〜`user4` の j 番目(0 から数える)の参加者 |
| コーデック | Opus(20 ms のフレーム)と VP8 |

答えは次のとおりである。200 以外の body は下の語 1 つで、SDK が返すもの(404、408、411、413、431)は空である。どれも返したあとに接続を閉じる。

| 状態 | body | 場合 |
|---|---|---|
| 200 | 1 行目がセッションの値(小文字の 16 進数 32 桁)、2 行目からアンサーの SDP(`text/plain`) | 参加を認めた、または 2 回目以降のオファーを受けた |
| 400 | `bad-query` / `bad-offer` | クエリーの長さや形が違う / SDP を読めない、m= が多すぎる、1 行目がない。2 回目以降のオファーでは、今の接続を変えられない内容も含む |
| 403 | 2.2 節の理由(`no-such-room`、`room-full`、`id-taken`、`unauthorized` など) | ルームの確認が断った。Origin が許可した一覧にないときは空 |
| 404 | 空 / `no-session` | パスが `/rtc` でない / 2 回目以降のオファーの値に当たるセッションがない |
| 408 | 空 | body が時間内に届かない |
| 411、413、431 | 空 | Content-Length がない、body が大きい、ヘッダーが大きい |
| 429 | `rate-limited` | オファーが多すぎる |
| 503 | `no-slot` | WebRTC の枠が空いていない、オファーにアンサーを作れない、またはセッションの値に使う乱数を得られない |

参加したブラウザーは、同じ接続についてオファーを何度でも送り直せる(RFC 9429 4.1.10)。ICE の再起動、セクションの追加と停止、向きの変更に使う。席、参加者 ID、チャットの履歴はそのままで、ルームの確認もやり直さない。

```
POST /rtc?again=1
Content-Type: text/plain

<session value>\n<SDP offer>
```

| 項目 | 内容 |
|---|---|
| セッションの値 | 最初の 200 の 1 行目。セッションの間は変わらない。これを知っている者だけが、その接続のオファーを送れる。ログに残りやすい URL には入れず、body に書く |
| 変えられるもの | ICE のユーザー名とパスワード、映像と音声のセクションの追加と停止、止めたセクションの再利用、向き、データチャネルの追加と停止 |
| 変えられないもの | 証明書、SDP のセッション(o= の行)、動いているセクションの種類と mid、セクションの数を減らすこと。`bad-offer` を返す |
| 断ったとき | 400 と 429 では何も変わらず、前のオファーのまま続く。404 のときは、最初から参加し直す |
| 相手と m= の対応 | 新しいオファーで数え直す。動いているセクションの順を保つので、後ろに足す限り対応は変わらない |
| 向き | ブリッジからオファーは送らない。ブラウザーが必要になったとき(`negotiationneeded`、回線の切り替え)に送る |

データチャネルのメッセージは次のとおりである。ラベルとチャネルの数はブラウザーが決める。

| 向き | 形 | 中身 |
|---|---|---|
| ブラウザーから | テキスト、1〜4096 バイト | チャットのメッセージ。ブリッジが 5 節の本文の部分の Object にする。次のものは捨てる: バイナリ、長さの外れたもの、先頭(バイト順マークがあればその直後)が NUL のもの |
| ブラウザーへ | バイナリ。`kind`(1 バイト)、`from`(1 バイト、1〜4)、ペイロード | `kind` 0 はチャットの Object のペイロードそのまま(5 節)、1 は `from` の入室、2 は退室(どちらもペイロードなし) |

次のチャットの Object はブラウザーに渡さない。

- 添付ファイルのチャンクと、8192 バイトを超えるもの
- 本文の先頭が NUL のもの。フロントエンドが内部の連絡に使う印で、今あるのはニックネームの告知 `\0nick:<name>`(`NICKNAME_MARKER`、`moqtClient.ts`)だけである。ブラウザーから送れないのも同じ理由で、ほかの参加者のニックネームを騙る告知を作らせない

ブリッジが PUBLISH する Track と変換は次のとおりである。Nostr の Track、`screen-lo`、`signal/<to>` は PUBLISH しない。

| Track | ブラウザーから | ブラウザーへ |
|---|---|---|
| `<id>` | データチャネルのテキスト | 途中参加の履歴(fill)も渡す |
| `<id>/audio` | RTP のパケット 1 つが 1 つの OBJECT_DATAGRAM。0x79 の写しも付ける | 欠けたフレームは、届いた写しから戻す |
| `<id>/camera`、`<id>/screen` | VP8 のキーフレームで新しい Group。2 秒ごとと NEW_GROUP_REQUEST を受けたときに、PLI(RFC 4585)でキーフレームを頼む | チャンク 1 つが RTP のパケット 1 つ。欠けたら次のキーフレームまで送らず、NEW_GROUP_REQUEST で頼む |

`<id>/camera` と `<id>/screen` は、最初のキーフレームで告知し、3 秒フレームが来なければ告知を取り消す。

## 3. 名前空間の発見(4.1〜4.2)

ルームの ID はページの URL の `?room=` で決まる(`roomLink.ts`)。ルームの Track と告知は、すべて `wired/moqt_chat/<room>` の下に置く(`MoqtChatClient` の `roomNamespace`)。

| 名前空間 | 用途 |
|---|---|
| `wired/moqt_chat/<room>` | Track の名前空間(PUBLISH、SUBSCRIBE)。発見の SUBSCRIBE_NAMESPACE の接頭辞 |
| `wired/moqt_chat/<room>/<id>` | 参加者の告知(PUBLISH_NAMESPACE) |
| `wired/moqt_chat/<room>/<id>/screen`、`.../<id>/camera` | 画面共有とカメラの告知 |

NAMESPACE と NAMESPACE_DONE が運ぶ接尾辞は接頭辞 `wired/moqt_chat/<room>` のあとの部分で、`["user2"]` や `["user2", "screen"]` になる。ルームが違えば名前空間も違うので、別のルームの参加者、Track、履歴は届かない。ハブもセッションをそのルームの名前空間に閉じ込める(2.3 節)。

| 受け取るもの | クライアントの動作 |
|---|---|
| ピアの NAMESPACE | ピアを参加者の一覧に加え、チャット、Nostr の 4 つ(5.2 節)、音声の Track を購読する |
| ピアの NAMESPACE_DONE | ピアを一覧から外し、その購読を取り消す |

画面共有の間は、送る側が `wired/moqt_chat/<room>/<id>/screen` も告知する。カメラの間は `wired/moqt_chat/<room>/<id>/camera` を告知する。クライアントはポーリングしない。

## 4. 履歴と途中参加(3.4〜3.5)

| Track | SUBSCRIBE のフィルター | FILL_PARAMETERS の LOCATION_FILTER | 受け取る履歴 |
|---|---|---|---|
| チャット | NextObject(0x05、9.19.9) | RelativeStart 65(`CHAT_HISTORY_GROUPS` 64 + 1) | 最新の Group と、その前の 64 Group |
| 画面共有、カメラ | NextObject | RelativeStart 1 | 最新の Group |
| `nostr-presence`、`nostr-30312`、`nostr-30313` | NextObject | RelativeStart 1 | 最新の Group。置き換え型のイベントの、いまの状態だけ |
| `nostr-react` | NextObject | RelativeStart 65 | チャットと同じ深さ |

FILL_PARAMETERS(0x23、9.19.15)は、Length を持たない Parameter の数と Parameter の並びである。fill はサーバーが開く単方向ストリームで届き、その FETCH_HEADER(11.4.1)が SUBSCRIBE の Request ID を指す。

画面共有とカメラは、キーフレームごとに新しい Group を始める。途中参加した購読者は最新の Group をキーフレームから受け取るので、最初のフレームをすぐにデコードできる。

画面共有とカメラの Group ID は 0 からではなく、送る側がセッションを始めた時刻(1970 年からのミリ秒)から 1 ずつ増える。同じ参加者が再読み込みや別のタブで始めた次のセッションの Group は、前のセッションの Group より新しくなる。

Group ごとにストリームが違うので、前の Group の残りが新しい Group のキーフレームのあとに届くことがある。購読する側は、新しい Group のキーフレームが全部そろうまで前の Group を再生し、そろったら前の Group の残りを捨てる。別の端末の時計が遅れていて次のセッションの Group ID が小さくなったときは、再生中の Group が 3 秒(`SCREEN_STALL_MS`)止まったあとに届いた小さい Group のキーフレームから、その番号に合わせ直す。

キーフレームは 2 秒ごとに送る(`screenSharePipeline.ts` の `KEYFRAME_INTERVAL_MS`)。それより早くキーフレームが必要になった購読者は、新しい Group を頼む(9.19.19)。

- 送る側は、画面共有とカメラの Track を Track Property の DYNAMIC_GROUPS(0x30)= 1 を付けて PUBLISH する(10.6)。この Property がない Track には頼まない。
- 購読する側は、SUBSCRIBE のストリームで REQUEST_UPDATE(9.5)を送り、NEW_GROUP_REQUEST(0x32)を付ける。値は、受け取った最新の Group の ID + 1 である。最新の Group のストリームが終わっても次のキーフレームが届かないときは、値を 0(どの Group でもよい)にする。
- ハブは、その値を REQUEST_UPDATE で送る側の PUBLISH のストリームに送る。送る側は REQUEST_UPDATE ごとに REQUEST_OK を 1 つ返す。もう始めた Group を頼まれたときは、REQUEST_OK だけを返す。
- 購読する側が頼むのは、デコードに失敗したとき、フレームが抜けたとき、最新の Group のストリームが終わって 500 ms たっても次のキーフレームが届かないときである。
- 画質が Auto(6.2 節)の購読者は、共有の途中で参加すると、両方の別版の履歴を受け取り終えたときにも頼む。ハブは、履歴と同じ Group の続きを転送しないか、もう一方の別版の続きだけを転送することがある。そのままでは、次の Group が届くまで画面が止まる。
- 購読する側が頼む回数は、手動の画質の切り替え(6.2 節)を除いて、相手 1 人につき 2 秒に 1 回までである。頼んだ Group が届かないときは、2 秒ごとのキーフレームを待つ。
- 送る側がこの頼みに応じるのは、全員の分を合わせて 1 秒に 1 回までである。次の 2 秒ごとのキーフレームまで 500 ms 以下のときは応じず、そのキーフレームに任せる。

### 4.1 fill の枠が足りないとき

ハブの fill の表は 41 スロット(`WIRED_MOQTRUN_MAX_FETCHES`)と待ちの 41 スロットである(SDK の既定は 8 と 8。moqt_chat のサーバーは `-DWIRED_PROFILE_MOQT_ROOM` でビルドする)。4 人のルームに途中参加すると、ほかの 3 人 × 9 Track で最大 27 の fill を同時に頼む。両方が埋まると、ハブは履歴付きの SUBSCRIBE 全体を REQUEST_ERROR INTERNAL_ERROR で拒否する。受け付けた fill には fill のストリームを開く必要があるので(3.4.1)、ハブは返答の前に判断する。

クライアントはその SUBSCRIBE を FILL_PARAMETERS なしで 1 回だけ再送する。ピアのメッセージは履歴なしで届く。draft-23 が定めていない REQUEST_ERROR のコードは、INTERNAL_ERROR として扱う(13)。

## 5. Object

| 中身 | Object の形 | 中継 |
|---|---|---|
| チャットのメッセージ | 1 つの Group に 1 つの Object | 確実に中継する |
| 添付ファイル | 1 つの Group に、15 KiB(`MAX_ATTACHMENT_CHUNK_BYTES`)ずつの Object | 確実に中継する |
| 音声 | Opus の 1 フレームを 1 つの OBJECT_DATAGRAM。直前のフレームの写しを Object Property 0x79 に付ける。データグラムに入らないフレームはストリーム | 送れないときは捨てる |
| 画面共有、カメラ | VP8 のフレーム。キーフレームで新しい Group | 送れないときは捨てる |
| WebRTC のシグナリング | 1 つの Group に 1 つの Object(5.5 節) | 送れないときは捨てる |

ハブは SUBGROUP のバイト列をそのまま購読者全員に送る(`moqtrun.c` の `moqtrun_relay_object`)。ハブが 1 つの Object に持つのは 16384 バイト(`WIRED_MOQTRUN_RELAY_FRAG_MAX`)までである。

音声の Object Property 0x79 の値は、Object ID が 1 つ前のフレームの Opus のバイト列である(`moqtVoiceWire.ts` の `encodePreviousOpus`)。型はアプリケーション用の範囲 0x78〜0x7F から選んだ。受け取る側は、1 つ前のフレームが届いていないときだけこの写しを使う。続けて 2 つ以上のデータグラムを失うと、戻せるのは最後のフレームだけである。送る側は次のときに写しを付けない(`moqtVoiceClient.ts` の `#copyFor`)。

- 最初のフレーム、または 1 つ前のフレームをデータグラムで送っていないとき
- 1 つ前のフレームの書き込みが終わってから 40 ms を超えたとき(消音のあとなど)。書き込みがまだ終わっていないときは、その始まりから数える
- 写しを付けると `maxDatagramSize` を超えるとき
- QMux over WebSocket で送るとき

写しは話す人 1 人につき約 24 kbps を、送る側の上りと、聞く側それぞれの下りに足す。送る側には聞く側の下りの空きが見えないので、下りが詰まっていても写しは減らない。その分、同じ下りの映像が遅れたり欠けたりする。

チャットのメッセージ(鍵なしのゲストのもの、と添付付きのもの)は、本文の部分(text part)の Object で送る(`moqtAttachmentWire.ts` の `encodeTextPartMessage`)。形は `0xFE`(1 バイト)、messageId(u32 BE)、添付の数(u8)、本文の長さ(u16 BE)、本文の UTF-8 である。messageId は送る側のクライアントごとに乱数から始めて 1 ずつ増やし、添付の Object も同じ messageId を持つ。受け取る側は `<送信者 ID>:<messageId>` をメッセージのキーにして、同じキーの 2 つ目を捨てる(`moqtChatStore` の `addMessage`)。トランスポートを切り替えたクライアントは、直近 5 秒に送った添付なしのメッセージを、新しいセッションで同じ messageId のままもう一度送る([フロントエンド](frontend.md))。本文の部分を使わない古いクライアントの、印のない UTF-8 の本文もそのまま表示する。キーがないので重複は捨てない。ハブはチャットのペイロードを読まずに中継する。

添付ファイルは専用の Group に入れる。ハブは購読の Location Filter を、確実な中継の途中参加の再送にだけ当てる。そのため、添付ファイルの Group は全体が再送されるか、まったく再送されないかのどちらかになる。

### 5.1 添付ファイルの上限

| 項目 | 値 | 場所 |
|---|---|---|
| 1 ファイルの上限 | 50 MiB | `ATTACHMENT_MAX_BYTES`(`attachmentValidation.ts`) |
| 新しいチャンクを待つ時間 | 30 秒 | `ATTACHMENT_IDLE_MS`(`moqtAttachmentWire.ts`) |
| 待つ転送の下限の速さ | 2 KiB/秒 | `ATTACHMENT_MIN_BYTES_PER_MS`(同) |
| 送信者 1 人あたりの、組み立て中と組み立て済みの添付ファイル | 8 つ | `MAX_HELD_ATTACHMENTS`(同) |
| 送信者 1 人あたりの、待っているメッセージ | 64 件。超えたら古いものから捨てる | `MAX_WAITING_MESSAGES`(同) |

受信側は、次のどちらかになった添付ファイルを捨てる。同じチャンクの再送と、拒否したチャンクは数えない。

- 新しいチャンクが 30 秒届かない。
- 最初のチャンクから「30 秒 + 届いたバイト数 ÷ 2 KiB/秒」が過ぎた。

本文は、同じ送信者のどれかの添付ファイルが増えている間は待つ。ハブは 1 人の送信者の添付ファイルを Group の順に 1 つずつ送るが、本文は添付ファイルを追い越すからである。どれも 30 秒増えないか、本文が届いてから「30 秒 + そのメッセージの添付ファイルと、それより前の添付ファイルの宣言されたサイズの合計 ÷ 2 KiB/秒」が過ぎると、メッセージを捨てる。

タイマーは使わない。どの送信者のものでも、本文かチャンクが届いたときに、全員の期限を調べる。何も届かない間は、期限の過ぎたものも残る。送信者が退出したときは、その人の分をすぐに捨てる。ルーム全体の上限は別に設けていないので、ほかの 3 人がそれぞれ 50 MiB を 8 つ送ると、合計は 1200 MiB になる。50 MiB はこのアプリケーションの上限で、プロトコルの上限ではない。

### 5.2 Nostr のイベント

Nostr のイベントはルームの名前空間 `wired/moqt_chat/<room>` の、参加者の Track で運ぶ。1 つのイベントが 1 つの Group の 1 つの Object になる。ペイロードは、拡張機能が署名して返したイベントの JSON そのものである。どの Track に載せるかは kind で決まる(`moqNostr.ts` の `NOSTR_TRACKS`、`trackForKind`)。

| Track 名 | kind | Track Alias | 途中参加の fill |
|---|---|---|---|
| `<id>`(チャット) | 1311 | 0〜3 | 64 Group 前まで |
| `<id>/nostr-presence` | 10312(presence) | 22〜25 | 最新の Group だけ |
| `<id>/nostr-30312` | 30312(meeting space) | 26〜29 | 最新の Group だけ |
| `<id>/nostr-30313` | 30313(meeting) | 30〜33 | 最新の Group だけ |
| `<id>/nostr-react` | 7(リアクション)、5(削除) | 34〜37 | 64 Group 前まで |

Track Alias はカメラの範囲(18〜21)の上に、Track ごとに参加者 4 人分を並べる(`nostrTrackAlias`)。Nostr の 4 Track は音声の Track のあと、名前空間の告知の前に PUBLISH する(`publishNostrTracks`)。ハブの Track の枠が足りないときに、拒否されるのが音声ではなく Nostr の Track になるようにするためである。チャットの Track では、添付の印(0xFD、0xFE)とニックネームの印(0x00)のどれでもなく、`{` で始まるペイロードを Nostr のイベントとして扱う(`classifyChatPayload`)。

`moqNostr.ts` の `MoqNostr` は NIP-01 の操作を次のように MoQ に写す。

| NIP-01 | MoQ |
|---|---|
| EVENT(送信) | 自分の、その kind の Track の Object 1 つ(`publish`)。どの Track にも載らない kind は拒否する |
| OK | Object の送信が受け付けられた(`publish` の Promise が解決する)。接続していないとき(`sendNostrEvent` が "not connected" で reject)やストリームの失敗は、理由付きの reject |
| REQ のフィルター | ピアの Track の購読と、その履歴の fill(4 節)。kind、`#a`、`authors`、`since` はクライアントで照らし、`limit` は履歴にだけ当てる。`#a` のないフィルターは、どの `a` にも当たる |
| EOSE | `onHistoryEnd`。NIP-01 の EOSE と違い、`subscribe` を呼んだその場で、それまでに受け取った分を渡した直後に呼ぶ。ピアの購読の fill はたいていそのあとに届き、ライブのイベントとして渡る |
| CLOSE | `subscribe` が返す関数で購読を外す |

受け取ったペイロードはすべて `verifyEvent`(id と BIP-340 の署名)を通し、不正なものは数えて捨てる。届いた Track が運ぶ kind でないもの、64 KiB を超えるペイロード、`created_at` が 10 分より先のもの、セッションの開始より 1 日以上前のライブのイベントも捨てる。fill(`live` が false)は古くてもよい。同じ id は 2 度目から無視するので、fill の再送で履歴と `limit` がふくらまない。

| kind の範囲(NIP-01) | MoQ の写し方 | 状態 |
|---|---|---|
| regular(1、2、4〜44、1000〜9999) | イベントごとに 1 つの Group。履歴にすべて残す | 実装済み(1311、7、5) |
| replaceable(0、3、10000〜19999)、addressable(30000〜39999) | 専用の Track で、fill は最新の Group だけ。受け取る側も鍵(kind、pubkey、addressable は `d`)ごとに最新の 1 つだけを残す。`created_at` が新しい方、同じなら id が小さい方を残す。最新の印は履歴の上限(512)と別に持つので、古いイベントを再送されても勝たない | 実装済み(10312、30312、30313) |
| ephemeral(20000〜29999) | 履歴を残さない(データグラム) | 未実装。`publish` は拒否する |

ハブはイベントを確かめずに中継する。不正なイベントはクライアントが捨てるが、履歴(fill)の枠は占める。

### 5.3 NIP-53 の meeting space

ルームは NIP-53 の meeting space である。座標は `30312:<host>:<room>` で、ページの URL の `?host=`(hex か npub。hex に直す)と `?room=` で決まる(`roomLink.ts` の `activeRoom`)。ホストが参加していないルームでも座標は決まり、画面は `Room <ルーム ID の先頭 6 文字>` を出す。ホストが送る space の `room` タグも同じ名前である。どのイベントも公開リレーには送らない。

| kind | 送る人 | タグ | 受け取る側の確認(`nostrRoom.ts`) |
|---|---|---|---|
| 30312 space | ホスト。参加したとき | `d`、`room`、`status`(open。Login required のルームを作ったページなら private)、`service`(ページの URL)、`["p", ホスト, "", "Host"]` | pubkey と `d` が座標と一致し、`room`、`service`、Host の `p` があり、`status` が open、private、closed のどれか |
| 30313 meeting | ホスト。参加したとき(セッションごとに新しい `d`、status live)、参加者が変わったとき(2 秒まとめて `current_participants` を更新)、退出したとき(status ended、`ends` は退出した時刻) | `d`、`a`(space の座標)、`title`、`starts`、`status`、`current_participants`、`ends`(live ではルームが終わる時刻 = 作った時刻 + 5 時間) | ホストの pubkey、`a` が自分の space、`d`、`title`、数字の `starts`、`status` が planned、live、ended のどれか |
| 10312 presence | ログインした全員。参加したとき、60 秒ごと、挙手かマイクの消音を切り替えたとき | `["a", space, "", "root"]`、挙手中は `["hand", "1"]`、消音中は `["muted", "1"]`、`["wired-participant", <参加者 ID>]` | `a` が自分の space で、3 分以内のもの |
| 7 リアクション(NIP-25) | ログインした人。同じ投稿に同じ内容は 1 回だけ送る | `e`(対象の id)、`p`(対象の作者)、`k` 1311。content は `+`、`-`、絵文字 | 最後の `e` と最後の `p` が対象の投稿と作者に一致する。content は 1〜32 文字。(pubkey、content)ごとに 1 回だけ数え、1 人あたり 4 種類まで、1 つの数は 999 まで |
| 5 削除(NIP-09) | 投稿の作者 | `e`(対象の id)、`k` 1311 | 削除の pubkey が対象の作者と同じときだけ従う。対象の投稿は「<名前> deleted this message」(削除した本人の画面では「You deleted this message」)の行になる |

同じ秒に 2 回送っても新しい方が勝つように、送る側は `created_at` を前回より必ず大きくする。拡張機能が返したイベントの `created_at` が頼んだ値と違えば送らない。

presence と kind 1311 には、署名した人の参加者 ID を `["wired-participant", <ID>]` で入れる。このタグは NIP-53 にない、このアプリケーションのタグである。参加者 ID と pubkey を対応付けるのは、イベントを運んだ Track の持ち主の ID とこのタグが一致するときだけである。ほかの人の署名済みイベントを自分の Track で運び直しても、その人の pubkey にはならない。presence は fill で届いたものも 3 分以内なら使うので、まだ投稿していない人の名前も一覧に出る。

30312 と 30313 はホストの pubkey のものだけを最新の印(`MoqNostr` の `#latest`)に入れる。最新の印と presence はそれぞれ 512 件までで、古いものから捨てる。退出時の ended はセッションを閉じる前に最大 1.5 秒待って送る。ページを閉じたとき(pagehide)にも送ろうとするが、たいてい届かない。

削除はクライアントの表示を変えるだけで、ハブの履歴には元のイベントが残る。あとから参加した人は元の投稿と削除の両方を fill で受け取り、削除を当てて表示する。受け取った削除はリアクションの上限(512 件)とは別に、投稿 4096 件分まで覚える。ただし削除は `nostr-react` でリアクションと同じ fill(65 Group)に入るので、それより古い削除はあとから参加した人に届かないことがある。

ホストが ended を送れずに去ると、最後の live の 30313 が fill で残る。あとから参加した人には、それが最大 24 時間ほど LIVE と出る。ただし、`starts` が受け取った最新の 30312 の `created_at` より前の live は、前のセッションのものとして表示しない。ホストは参加するたびに 30312 を送り、新しい meeting の `starts` をその `created_at` にそろえる。

ハブが Nostr の Track の PUBLISH を 1 つでも拒んだときは、presence も space も meeting も送らない(拒まれた Track では送らない)。ルームの見出しに "Room events unavailable" と出る。ピアの Nostr の Track の SUBSCRIBE が拒まれたときは、3 秒後に 1 回だけ送り直す。それも拒まれると、そのピアの Nostr のイベントは次の参加まで届かない。30312 はホストの参加ごとに 1 回しか送らないので、この場合は space の名前が出ない。

**NIP-53 との違い:** NIP-53 の `private` は招待した人だけが入れる space を指すが、ここでは Nostr でのログインが要るルーム(だれでも鍵を作れるので、身元の表示であって招待の一覧ではない)を指す。NIP-53 は meeting space のチャットも定めていない。ここでは kind 1311 に `["a", "30312:<ホスト>:<d>", "", "root"]`(space)を付け、meeting が live のときは `["a", "30313:<ホスト>:<meeting の d>"]` も付ける。受け取る側は、`a` が自分の space に一致する 1311 を受け入れる。

### 5.4 送る順

帯域が足りないときに先に送る順は、`moqtTransport.ts` の `TRACK_PRIORITY` で決める。下りでは番号の小さいものから、上りでは行の順に送る。

| 中身 | 番号(下り) | 上りの順 |
|---|---|---|
| チャットの本文、Nostr のイベント、WebRTC のシグナリング | 16 | 1 |
| 音声のストリーム | 32 | 2 |
| カメラ | 128 | 3 |
| 画面共有(hi、lo) | 128 | 4 |
| 添付ファイル | 192 | 5 |

下りでは、カメラと画面共有が同じ番号で帯域を分け合う。カメラを先にすると、400 kbps の下りで画面共有が 12〜15 秒止まる(`s32-video-latency` の `down400`)。

下りの順は、送信者が SUBGROUP_HEADER(Type 0x50)の Publisher Priority に書く番号で決まる(11.3.1)。SUBSCRIBE には SUBSCRIBER_PRIORITY を付けないので、購読の側はすべて既定の 128 になる。ハブは、番号の小さいストリームに送るバイト列がある間、大きいストリームを送らない(5.1.2)。

カメラと画面共有が下りを使い切る間、添付ファイルは待つ。ハブは、添付ファイルのストリームに 10 秒(`WIRED_MOQTREL_STALL_MS`)続けて何も送れないと、そのストリームをリセットする。その受信者には、本文も含めてメッセージが表示されない。同じ送信者の前の添付ファイルを待つ間も、この 10 秒に数える。ただし、残りがすべてストリームごとの送信バッファ(128 KiB、`SRVRUN_WTSEND_BUF`)に入っていれば数えない。届くのが遅くても、5.1 の期限の中でチャンクが届き続ければ表示される。新しいチャンクが 30 秒届かなければ、受信側が捨てる(5.1)。

途中で参加した人に送る fill は、中身によらず Publisher Priority が 128 で、カメラと画面共有と同じになる。Publisher Priority を書かないクライアントのストリームも、既定の 128 になる。どちらも添付ファイルより先に送る。

上りでは、ストリームを `createUnidirectionalStream({ sendOrder })` で開く。W3C の WebTransport は `sendOrder` の大きいストリームを先に送るので、上りの順の符号を反転した値を使う。カメラと画面共有では、新しい Group を先に送る。制御ストリームとリクエストは既定の 0 のままで、どの中身よりも先になる。データグラムには `sendOrder` がない。ブラウザがストリームより先に送ると見込んでいるが、確かめていない。QMux のセッションでは `sendOrder` を渡さない。

上りが足りない間は、次のものが待つ。

- 画面共有は、カメラが上りを使い切る間。
- 添付ファイルは、カメラと画面共有が上りを使い切る間。
- カメラと画面共有の前の Group の残りは、新しい Group に送るものがある間。Group を閉じてから 5 秒(`SCREEN_TAIL_TIMEOUT_MS`、`moqtScreenClient.ts`)で送り終わらなければ、そのストリームをリセットする。

カメラと画面共有のビットレートは、映像ごと(画面共有は hi と lo も別)に下げる。閉じた Group が 1 秒(`SCREEN_WRITE_TIMEOUT_MS`)で送信と到達確認が終わらないときか、送信が失敗したときである。新しい Group を先に送るので、上りが足りなくても書き込みは失敗しないことがあり、送り残しは前の Group にたまる。

### 5.5 WebRTC のシグナリング

直接の接続([フロントエンド 6](frontend.md#6-直接の接続))を作るための SDP と、経路の通知を運ぶ。参加者は、ほかの参加者 1 人につき 1 つの Track を PUBLISH する(`moqtSignalClient.ts`)。

| 項目 | 値 |
|---|---|
| Track 名 | `<送り手の ID>/signal/<宛先の ID>`。名前空間は `wired/moqt_chat/<room>` |
| Track Alias | 38 + 4 × 送り手の添字 + 宛先の添字(`signalAlias`)。自分宛てを除く 12 個を使う |
| PUBLISH する時点 | 名前空間の告知の前。直接の接続がオフなら PUBLISH しない |
| 購読 | 告知した参加者の、自分宛ての Track。FILL_PARAMETERS は付けない |
| 読める人 | 宛先の ID を持つ参加者だけ。ハブはほかのメンバーの購読を拒む(2.3 節) |
| MAX_CACHE_DURATION(Track Property 0x04) | 10 秒(`SIGNAL_CACHE_MS`)。空いた参加者 ID を次に使う人に、前の人宛ての SDP を渡さないためである |
| Object | 1 つのメッセージを、1 つの Group の 1 つの Object にする。Group ごとに単方向ストリームを開く |
| Group ID | 1970 年からのミリ秒。前の値以下なら、前の値 + 1 |

ペイロードは UTF-8 の JSON で、16 KiB(`MAX_SIGNAL_BYTES`)までである。

```json
{"v":1,"sid":"0123456789abcdef","to":"fedcba9876543210","n":3,"ack":2,"t":"offer","gen":1,"sdp":"v=0\r\n..."}
```

| フィールド | 値 |
|---|---|
| `v` | 1 |
| `sid` | 送り手のページのセッション。参加のたび、または直接の接続をオンにするたびに乱数から作る 16 桁の小文字の hex |
| `to` | 宛先の `sid`。まだ知らなければ空 |
| `n` | 送り手が送ったメッセージの番号。`ack` では 0 |
| `ack` | 宛先から受け取った `n` の最大値 |
| `t` | メッセージの種類(下の表) |

| `t` | ほかのフィールド | 意味 |
|---|---|---|
| `hello` | — | `sid` を知らせる |
| `offer`、`answer` | `gen`(1 以上の整数)、`sdp`(`v=0` で始まる文字列) | SDP。`gen` は接続の世代で、接続を作り直すと大きくなる |
| `path` | `audio`、`camera`、`screen`。値は `direct` か `hub` | 送り手が、宛先の中身をどちらの経路から再生しているか |
| `bye` | — | 接続を閉じる。1 回だけ送り、`ack` を待たない |
| `ack` | — | `ack` の値だけを知らせる |

受け取る側は、次の規則で読む。

- 表の形でないメッセージは捨てる。
- `to` が自分の `sid` でないメッセージと、知らない `sid` からのメッセージは、`hello` のほかは捨てる。前のセッションに宛てた SDP は使わない。
- 新しい `sid` の `hello` を受けると、その相手との接続を最初からやり直す。知っている `sid` でも、`n` が新しく、`to` が自分の `sid` でない `hello` なら同じである。
- 受け取り済みの `n` は無視し、`ack` だけを送り直す。

ハブはこの Track の Object を捨てることがあるので、送る側は再送する。送信中のメッセージは相手ごとに 1 つで、`ack` が届くまで 1 秒ごとに送り直す。合わせて 5 回送っても `ack` がなければ、30 秒待ってから `hello` で始め直す。相手の Track の購読が拒まれたときも 30 秒待つ。

### 5.6 Track Alias と送り手

ルームの Track には、Track 名ごとに決まった Track Alias がある(`trackAlias.ts`)。添字は `user1`〜`user4` の順に 0〜3 である。

| Track 名 | Track Alias |
|---|---|
| `<id>`(チャット) | 添字 |
| `<id>/audio` | 4 + 添字 |
| `<id>/screen` | 10 + 添字 |
| `<id>/screen-lo` | 14 + 添字 |
| `<id>/camera` | 18 + 添字 |
| `<id>/nostr-*` | 22〜37(5.2 節) |
| `<from>/signal/<to>` | 38〜53(5.5 節) |

Track Alias を選ぶのは、Track を PUBLISH する側である(3.1.3)。ハブは、その番号が購読者のセッションで空いていればそのまま伝え、使用中なら別の番号に替える。そのため、受け取る側は番号だけで送り手を決めてはならない。

受け取る側の規則は次のとおりである(`trackGate.ts`)。

- Track Alias は、そのセッションで Track を指す番号にすぎない。SUBSCRIBE_OK が示した番号を、どの番号であっても、その SUBSCRIBE で求めた Track に結び付ける。Object の送り手は、結び付けた Track の Track 名で決める。
- ほかの有効な購読が持っている番号を SUBSCRIBE_OK が示したら、後から答えが来たほうの購読を取り消す。先の購読は変えない。
- SUBSCRIBE_OK を待つ購読がある間は、どの Track にも結び付いていない番号のストリームとデータグラムを待たせる。1 つの番号に合わせて 32 個(`HELD_MAX`)、番号は 64 個(`HELD_ALIASES_MAX`)までで、超えた分は捨てる。番号が Track に結び付けばその Track の Object として扱い、待つ購読がなくなれば捨てる。以前に別の Track が持っていた番号で待つものは、渡さずに捨てる。
- どの購読の番号でもないストリームは取り消し、データグラムは捨てる。
- fill のストリームは、番号ではなく SUBSCRIBE の Request ID で結び付ける(4 節)。

Track を PUBLISH するクライアントは、表の番号を使う。違う番号の Track も再生できるが、チャットの Track は 0〜3 でないとハブが確実に中継しない。

## 6. Track 切り替え(実験的)

画面共有の高レートと低レートの別版を、ハブの Track 切り替えで選ぶ。使うのは moqtail 互換の SWITCH_FROM(0x24)と SSTS(SWITCHING_SET_ASSIGNMENT 0x41、Setup Option SSTS_ALGORITHMS 0x3F01)の拡張である。どのコードポイントも draft-23 にはない。draft-23 の Setup Option 0x09 は MAX_CONTROL_MESSAGE_SIZE である。

ワイヤーの形式とハブの規則は [MoQT Track 切り替え](../../docs/features/moqt-track-switching.md)、足りない点は [既知の制限](../../docs/security/limitations/moqt-switching.md) に書く。

### 6.1 別版

| 別版 | Track 名 | 上限 | Track Alias |
|---|---|---|---|
| hi | `<id>/screen` | なし | 10〜13(添字 + 10) |
| lo | `<id>/screen-lo` | 幅 640 px、350 kbps(`screenSharePipeline.ts`) | 14〜17(添字 + 14) |

両方の別版を同じ取り込みのフレームから作り、キーフレームの判断も 1 回で共有する。そのため hi の Group g と lo の Group g は同じフレームから始まる。ハブが lo の PUBLISH を拒否したときは、送る側は lo のエンコーダーを動かさない。

### 6.2 画質の選択

| 選択 | 購読 | 切り替え |
|---|---|---|
| Auto(既定) | 両方の別版を 1 つの switching set で購読する。ハブが Group ごとにどちらかを転送する | ハブがネゴシエーションしたアルゴリズムで選ぶ |
| High / Low | 1 つの別版だけを購読する | SWITCH_FROM {Soft, Publish Done} と NEW_GROUP_REQUEST(値 0)付きの SUBSCRIBE 1 つ |
| Auto との間 | — | 購読を取り消して購読し直す |

Auto の switching set の値は次のとおりである。

| 値 | 内容 |
|---|---|
| Set ID | 送る側の参加者 ID の添字 |
| しきい値 | hi 2000 kbps、lo 400 kbps |
| Weight | 1 |
| Activate | 2 |
| アルゴリズム | backpressure(0xff01)を優先し、なければ default(0)。どちらもネゴシエーションされなければ hi だけを購読する |

Auto では両方の別版が参加者ごとの 1 つのデコーダーに入る。デコーダーの手前で、もう一方の別版の同じ Group と、切り替え前の別版の残りを捨てる。

High と Low の間の切り替えでは、ハブが古い購読を Group の境界で PUBLISH_DONE TRACK_ENDED(0x2)で終える。タイルの表示は、その SUBSCRIBE が受け付けられてから変わる。画面共有の各タイルにはデコード中の別版を HI か LO のバッジで出す。

トランスポートを切り替えたとき、新しいセッションは画面の Track をパラメーターなしで購読し直す。画質を選ぶための購読のパラメーター(switching set や SWITCH_FROM)は引き継がない。タイルの画質の選択を操作すると、選んだ画質の購読に戻る。

### 6.3 ハブの設定

ハブは、サーバーが拡張を有効にするまで何も提示しない。設定は `wired_moqt_init` のあとに行う。

| フィールド | 内容 | `server/srv/chatsrv_hub.c` の値 |
|---|---|---|
| `wired_moqt_hub.switch_track` | SWITCH_FROM を有効にする | 1 |
| `ssts_algs`、`ssts_alg_n` | SSTS のアルゴリズムの一覧 | {0xff01(backpressure)、0(default)} |
| `ssts_cap_kbps` | default のアルゴリズムの帯域 | 0(上限なし) |

クライアントは、ハブの SETUP に SSTS_ALGORITHMS があるときだけ別版を使う。ないときは `<id>/screen` だけを配信・購読し、switching set は使わない。画質の選択と HI / LO のバッジも出さない。デコーダーの手前での Group の選別(4 節)は、別版を使わないときの画面共有にも、カメラにも働く。
