# フロントエンド

[wired](../../README.md) › [moqt_chat](README.md) › フロントエンド

| 項目 | 内容 |
|---|---|
| 目的 | moqt_chat のフロントエンドの使い方、開発、デプロイ、カメラと動画の送信、直接の接続、Nostr のログイン、添付の送信の進捗、通知を示す |
| 読む人 | フロントエンドを動かす・変更するコントリビューター |
| 前提文書 | [moqt_chat](README.md)、[サーバー](server.md) |
| 関連文書 | [MoQT の使い方](wire.md)、[e2e テスト](e2e.md) |

## 1. 構成

| 項目 | 内容 |
|---|---|
| フレームワーク | Next.js と React。スタイルシートは独自のもの |
| 出力 | `output: "export"`(`next.config.ts`)。静的ファイルだけを出力し、配信に Node のサーバーを使わない |
| デプロイ先 | GitHub Pages だけ |

## 2. ルームに入る

1. サーバーを起動し、ログからフィンガープリントを写す([サーバー 2.2](server.md#22-自己署名の証明書のフィンガープリント))。
2. ルームのリンク(`?room=<id>&host=<pubkey>`)でページを開く。リンクがなければ、ルームを作る(2.1 節)。
3. "Server URL" にサーバーの URL、"Certificate hash (SHA-256)" にフィンガープリントを入れる。
4. "Participant ID" で `user1`〜`user4` から 1 つ選び、接続する。
5. ブラウザーのマイクの許可を承認する。

接続すると音声の送信が始まる。マイクのトグルで消音できる。別の参加者 ID のタブ(またはプライベートウィンドウ)を開くと、2 つのタブの間でチャットできる。

ページの URL に `?ns=0` を付けると、RNNoise のノイズ抑制を切った状態で始まる。e2e のハーネスはこれを使う。

参加の画面の見出し "Join the room" の下に、ハブの使用状況を "Rooms 1/3" と "Talking 2/12" の形で出す(`lobbyStats.tsx`)。値はハブのロビーから読む([MoQT の使い方 2.4](wire.md#24-ロビー))。

| 項目 | 動作 |
|---|---|
| 接続先 | `NEXT_PUBLIC_LOBBY_URL`(3 章)に `?lobby=1` を足した URL。この URL は "Server URL" とは別で、パスを付けない |
| 証明書ハッシュ | ロビーの URL のホスト名が "Server URL" のホスト名と同じで、"Certificate hash (SHA-256)" が 32 バイトの正しい値のときだけ、そのハッシュを使う |
| 読む間隔 | 表示した直後、30 秒ごと(`LOBBY_POLL_MS`)、ページが見える状態に戻ったとき。ページが隠れている間は読まず、前の読み込みが終わるまで次を始めない。使うピン(上の行の条件を満たしたときのハッシュ。満たさなければピンなし)が変わったときだけ読み直しを最初から始める。ハッシュの入力が変わっても、使うピンが変わらなければ始め直さない |
| 1 回の読み込み | WebTransport のセッションを 1 つ開き、SETUP のあとに `status` を SUBSCRIBE して、最初の Object のイベントを読んで閉じる(`lobbyClient.ts`)。5 秒(`LOBBY_TIMEOUT_MS`)で打ち切る |
| 読めないとき | 失敗、タイムアウト、不正なイベント(kind が 20312 でない、数が上限を超える、上限が 0)では、数の代わりに "—" を出す |

### 2.1 ルームを作る、リンクで入る

ルームはページの URL で決まる(`roomLink.ts`)。ビルドの設定は要らない。

| URL | 参加の画面 |
|---|---|
| `room` も `host` もない | "Create room" と、参加の条件("Open" か "Login required"。既定は "Open")を出す。押せるのは Nostr でログインし、kind 0 のプロフィールに `nip05`(`name@domain` の形)があるときだけで、ログインした公開鍵がホストになる。`nip05` がなければ "A NIP-05 address is required to create a room" を出す。押すと、16 バイトの乱数(`crypto.getRandomValues`)を base64url にした 22 文字のルーム ID を作り、`history.replaceState` で URL に `room` と `host` を足す。そのあとは下の行と同じ |
| `room` と `host` が正しい | "Joining room <ルーム ID>" と、共有のリンク `<ページの URL>?room=<id>&host=<hex>&relay=<URI>`("Copy share link" で写す)を出し、ふだんどおり参加できる |
| どれかが不正 | "Invalid room link: ..." を出す。"Join" は押せず、接続しない。"Create room" は出る |

ルーム ID は base64url の 22 文字で、16 バイトを表す形(最後の文字が `A`、`Q`、`g`、`w` のどれか)だけを受け付ける。`host` は 64 桁の小文字の hex か npub で、npub は hex に直す。共有のリンクにはページの URL のほかの引数(`?relays=` など)を入れない。

共有のリンクの `relay` は "Server URL" を moqt:// の正規形に直した URI である(`https://h:4433/` なら `moqt://h:4433`)。ユーザー情報を含む https の URL は moqt:// に直せないので、https の URL のまま入れる。"Server URL" が不正なときは `relay` を付けない。リンクの `relay` は省いてよく、あれば "Server URL" と同じ規則で確かめ、不正なら上の表の "Invalid room link" になる。正しい `relay` は保存した "Server URL" より優先して入力欄に入る。"Server URL" には moqt:// の URI も書け、接続のときは https の URL に直す。参加の画面は "Server URL" のホストとポートを "Relay: <ホスト>:<ポート>" と出す。証明書のハッシュはリンクに入れず、入力欄の値を使う。

ルームは名前空間 `wired/moqt_chat/<room>` と NIP-53 の space の座標 `30312:<host>:<room>` を決める([MoQT の使い方](wire.md) 3 節、5.3 節)。クライアントは自分のルームの名前空間だけを使い、ハブもセッションをそのルームの名前空間に閉じ込める([MoQT の使い方](wire.md) 2.3 節)。

ページはどの接続でも、"Server URL" に `?room=<id>&host=<hex>` を足した URL に WebTransport でつなぐ(`roomAuth.ts` の `roomSession`)。"Server URL" が moqt:// の URI なら、https の URL に直したもの(scheme を替え、`:443` を省いた `URL.href` の形)に `?room=` 以下を足す。ハブの CONNECT の `:path` に、ルームとホストが入る。Nostr でログインしていれば、接続のたびに NIP-98 のイベントを拡張機能に署名させ、SETUP の AUTHORIZATION TOKEN で送る([MoQT の使い方](wire.md) 2.1 節)。トークンは 1 回しか使えないので、作成、参加、自動の再参加のどれでも署名し直す。署名を拒まれたとき(拡張機能がない場合を含む)は接続が失敗し、"Could not connect" に理由を出す。自動では試し直さず、"Join" か "Rejoin" を押すと署名からやり直す。ログインしていなければトークンを送らない。"Open" のルームにはそのまま入れ、"Login required" のルームはハブが `unauthorized` で断る。ルームを作ったページは、ログインした鍵がルームの `host` と同じときだけ、接続のたびにイベントへ `nip05` と `["wired-room", <id>, "open" か "auth"]` を入れる。"Leave" か最終画面でこの作成の情報を捨てる。トークンは 1 KiB までで、超える長さの "Server URL" では署名を頼まずに接続をやめる([MoQT の使い方](wire.md) 2.1 節)。

`nip05` は kind 0 から読むだけで、ページは `/.well-known/nostr.json` を取りに行かない。NIP-05 を確かめるのはハブの側で、問い合わせ先の制限(SSRF の対策)もそちらが受け持つ([サーバー 5.4](server.md#54-nip-05-の確認))。

ハブがセッションを閉じたときの理由が下の表のトークンなら、ページは自動で再参加せず、"Room closed" の画面に表のメッセージを出す。参加の前(SETUP を断られたとき)も参加の後も同じである。この画面が出た時点で "Leave" と同じ後片付けをする。セッションを閉じ、マイク、カメラ、画面共有を止め、上の操作の列を消す。見出しにフォーカスを移すので、スクリーンリーダーは画面が変わったことを読み上げる。"← Back" で参加の画面に戻る。理由のない終わり方(ネットワークが切れた、ハブが落ちた)は、これまでどおり自動で再参加する。

| 理由 | 画面のメッセージ |
|---|---|
| `malformed-auth` | The hub could not read this client's sign-in token. |
| `expired-auth` | The sign-in token was too old when the hub checked it. Check this computer's clock. |
| `unauthorized` | The hub refused the sign-in. This room may need a Nostr login. |
| `nip05-unverified` | Your NIP-05 address could not be verified, so the room was not created. |
| `room-full` | The room is full: it holds 4 participants. |
| `id-taken` | Someone in this room already uses your participant ID. Pick another one and join again. |
| `no-room-slots` | The hub has no free room. Try again later. |
| `no-such-room` | This room does not exist. Check the link; the hub may have restarted. |
| `room-ended` | The room has ended. |
| `replaced` | Your participant ID was taken over by a newer session of your Nostr key. |

ルームは作ってから 5 時間で終わる(`ROOM_LIFETIME_S`。終わらせるのはハブ)。ホストは live の meeting(kind 30313)に `ends`(作った時刻 + 5 時間)を入れ、ルームの見出しは状態の横に残り時間("4:59:12 left")を 1 秒ごとに出す。`ends` が過ぎたとき、または今から 5 時間 5 分(時計のずれの分)より先のときは出さない。ルームを作ったページでないホスト(作ったあとに再読み込みした場合など)は、その meeting の開始から数える。"Login required" のルームの space(kind 30312)は `status` を `private` にする。作ったページでないホストはモードを知らないので `open` を送る。ハブはモードも作成の時刻もクライアントに知らせないので、再読み込みしたホストの残り時間と space の `status` は正しくないことがある。

`id-taken` だけは終わりの画面をすぐには出さない。一覧で見かけた ID と試した ID を飛ばして、次の空いている ID で参加し直し、「user2 is in use in this room: joined as user3」のように知らせる(`roomStatus.tsx` の `useIdTakenRetry`)。4 つすべてを試しても入れないときに、終わりの画面を出す。試した ID の記録は、接続が保たれたときと部屋が変わったときに消す。入り直しでは退出の後片付けをせず、セッションだけを差し替える。ハブの SETUP を 5 秒待っても来なければ、接続を閉じて通常の再接続に移る(`moqtClient.ts` の `HUB_SETUP_TIMEOUT_MS`)。Nostr でログインしているときは、一覧で見かけた ID でも、前に接続を保てた自分の ID を最初に試す(ルームごとに sessionStorage に残すので、再読み込みのあとも試す)。自分の古いセッションがその ID を持っていれば、ハブが同じ鍵の新しいセッションに引き継ぐ([MoQT の使い方](wire.md) 2.3 節)。

QMux over WebSocket では、"Server URL" と同じ host、port、パス(ふつうは `/`)の `wss://` の URL につなぐ(`moqtTransport.ts` の `wssUrlFor`)。そのため、ブラウザーから QMux で参加させるサーバーでは、`--qmux-port` を公開 URL のポートと同じにし、`--qmux-ws-path` は既定の `/` のままにする([サーバー](server.md) の引数の表)。

トランスポートが Auto のときは、まず WebTransport でつなぎ始める。750 ms たっても準備ができなければ QMux でもつなぎ始め、WebTransport が失敗したときは待たずにすぐ始める。WebTransport は、始めてから 1250 ms までに準備ができれば、QMux が先に準備できていても使われる。1250 ms を過ぎたあとは先に準備できたほうを使うので、それより遅い WebTransport は準備のできている QMux に負ける。使わないほうは閉じる(`moqtTransport.ts` の `QMUX_FALLBACK_DELAY_MS` と `QMUX_HOLD_MS`)。QMux でつながったあと、Auto が自分から WebTransport に戻ることはない。戻すには、通話中にトランスポートを選び直すか、参加し直す。

通話中にトランスポート(WebTransport と QMux over WebSocket)を切り替えると、新しいセッションは古いセッションの購読をすべて張り終えてから使われる(`transportSwitch.ts` の `switchTransport`、`useMoqtChat.ts` の `switchSession`)。古いセッションが Nostr の鍵で参加していた(トークンを送った)ときは、新しいセッションでチャット、音声、画面、カメラ、Nostr の Track を PUBLISH して名前空間を告げてから、古いセッションを NO_ERROR で閉じる。ハブが参加者 ID を新しいセッションに引き継ぐので、ほかの参加者には退室が見えない。音声は新しいセッションの PUBLISH を送るまで古いセッションで送り続け、PUBLISH の応答を待つ間は直近 5 フレーム(100 ms。`VOICE_SWITCH_HELD_FRAMES`)だけ手元に残し、通ってから新しいセッションへ順に送る(ハブは新しい PUBLISH を処理した時点で古い Track の転送を止めるので、その間に古いセッションへ書くと失われる)。チャットも同じ窓で失われるので、PUBLISH しない接続(切り替えの接続)では、チャットの PUBLISH に応答が来るまで送信ストリームを待たせる(断られたセッションへは書かない。書くと、その close と競走して送れたことになり得る)。待たせていた送信は、PUBLISH が断られた・接続が落ちたときに「not connected」で失敗する。チャットの送り直しは、署名したチャット(Nostr イベント)とゲストの(鍵なしの)添付なしのチャットに同じ決まりで行う。まず、書き込みが失敗したとき、送っている間に切り替えでセッションが入れ替わっていれば、失敗にせずその時点のセッションでもう一度送る(ハブは新しい PUBLISH で ID が移ると、古いセッションで書きかけのストリームに STOP_SENDING を返す。`useMoqtChat.ts` の `openMoqNostr`、`hooks/guestSend.ts` の `sendGuest`)。次に、切り替え前に古いセッションへ書いたチャットは、書き込みの到達を確認する手段が WebTransport の API にないので、切り替えが済んだら直近 5 秒(`REPUBLISH_CHAT_MS`)に送った自分のチャットを新しいセッションでもう一度送る(`MoqNostr` の `republishRecent`、`hooks/guestSend.ts` の `republishGuest`)。ゲストのチャットは元と同じ messageId で送る。受け取る側は、署名したチャットをイベント ID で(`moqtChatStore` の key、`MoqNostr` の既読 ID)、ゲストのチャットを本文の部分の messageId で(`<送信者 ID>:<messageId>`。[MoQT の使い方 5 節](wire.md#5-object))重複を捨てるので、二重には見えない。画面の Retry に委ねるのは、添付付きのメッセージ(どちらの送り直しもせず、送信ストリームの待たせだけで守られる)と、セッションが入れ替わらないまま(退室したときも)失敗した書き込みだけである。画面とカメラの名前空間の告知は取り消さずに古いセッションの close に任せる(先に取り消すと、ほかの参加者にはタイルが一度消える)。新しいセッションのチャットの PUBLISH が断られたとき(ID はまだ移っていない)は、古いセッションに戻して続ける。ただし、断りの応答を待つ間に古いセッションも切れていたときは、戻らずにセッションを失ったものとして「Lost the session while switching: rejoining」と知らせ、自動で再参加する。ゲストは ID を引き継げないので、古いセッションを閉じてから PUBLISH し、ハブが `id-taken` で断ったときは同じ ID で 1 回だけやり直す。鍵で参加したセッションの切り替えが、チャットの PUBLISH のあとで途切れたとき、または PUBLISH と告知が 5 秒(`HUB_SETUP_TIMEOUT_MS`)で済まないときは、残りの手順を止めて自動で再参加する。切り替えの途中で古いセッションが先に切れたときは、古いセッションと同じトランスポートでつなぎ直し、「Reconnected over WebTransport: what was sent in the gap may be missing」のように、切れていた間に送ったものが届いていないかもしれないと知らせる。満員のルームで新しいセッションが `room-full` で断られたときは、古いセッションのまま続け、「Kept WebTransport: <理由>」のように知らせる。切り替えの途中で別の接続(Rejoin など)が始まったときは、その接続が自分の状態を知らせるので、切り替えをやめるだけで知らせは出さない。状態は新しいセッションの PUBLISH が通ってから接続中に戻り、使っているトランスポートの表示は切断と再接続の間は消える。切り替えの途中に届いた GOAWAY は、切り替えが済んでから扱う。GOAWAY の URI のスキームがトランスポートを指すとき(wss:// は QMux over WebSocket、https:// は WebTransport)、切り替えができない・失敗したあとの再参加はそのトランスポートで行う。スキームが指すトランスポートはその再参加 1 回だけに使い、保存される設定(セレクタの値)は変えない — 変えると、Auto のまま https:// の GOAWAY を 1 回受けただけで、以後の自動再参加が WebTransport に固定されてしまう。トランスポートの設定はシームレスな切り替えにも効く: 設定が許さない向きの GOAWAY は切り替えずに知らせを出し、これまでどおり保存した設定で再参加する。切り替えで離れた(または離れようとしている)セッションに届いた `replaced` は終わりの画面にしない。切り替えに失敗して古いセッションに残ったときは、その後の `replaced` を終わりの画面にする。新しいセッションが生きていればそのまま続け、そうでなければ切断として自動で再参加する。

ハブはトークンを確かめ、上の理由のトークンで閉じる([サーバー](server.md) 5 節)。1 つのハブは 3 つのルームに 4 人ずつを受け入れる([サーバー](server.md) 3 節)。

### 2.2 Nostr でログインする

参加の画面の右上にある紫の "Log in with Nostr" を押すと、NIP-07 の拡張機能(nos2x、Alby など)の `window.nostr` から公開鍵を受け取る。秘密鍵はページに渡らず、署名は拡張機能が行う。拡張機能は document_end で注入されるので、ページは最大 1.5 秒待つ。失敗は「拡張機能がない」「拒否された」「公開鍵が不正」を分けて表示する。ログイン後は同じ場所にアイコンと名前と "Log out" が出て、ルームの画面では上の操作の列の右端にアイコンと名前が出る。"Log out" でログインをやめる。

"Nickname (optional)" の欄には、自分で入れた名前だけが入る。ログインしても、ページは欄に書き込まない。ほかの参加者に送る名前は、次のうち最初に空でないものである(`nickname.ts` の `effectiveNickname`)。

1. 欄に入れた名前(前後の空白を除く)
2. kind 0 のプロフィールの `display_name`(なければ非推奨の `displayName`)
3. プロフィールの `name`
4. ログインした公開鍵の短い npub

入れた名前は、プロフィールの名前より優先する。前回の訪問で保存した名前も同じである。欄が空のときは、送る名前をプレースホルダーに出す。プロフィールの名前があれば "Alice (from your Nostr profile)" の形、まだ届いていなければ短い npub に " (your Nostr key)" を付けた形である。ログインしていなければ "Shown instead of your participant id" を出す。ログイン中に名前を入れていて、プロフィールにも名前があるときは、欄の下に "Your typed name is used; clear it to use Alice." の形の一行を出す。欄を空にすると、プロフィールの名前に戻る。

参加したあとでプロフィールが届くと、送る名前が変わるので、ページは名前を送り直す。自動の再参加でも、そのときの名前を送る。localStorage に保存するのは入れた名前だけである。前のビルドが欄に書いた短い npub が保存されていれば、読み込むときに捨てる。ログアウトしても、ほかの参加者の画面には前の名前が残る。空の名前はワイヤーで送れないためである。

| 項目 | 動作 |
|---|---|
| 送信 | ログイン中、添付のないテキストは NIP-53 の kind 1311 のイベントとして拡張機能が署名し、チャットの Track の Object で送る。タグは space の `a`(root)と、meeting が live のときはその `a` である([MoQT の使い方](wire.md) 5.3)。送る前に、拡張機能が返したイベントの署名、公開鍵、本文、kind、`a` タグを確かめる。1 つでも違えば送らず、送信の失敗として表示する。添付付きのメッセージは従来の形式で送る。ルームのほかのイベント(presence、space、meeting、リアクション、削除)も同じように確かめてから送る(`signOwnEvent`) |
| 受信 | Nostr のイベントの Object は、id と BIP-340 の署名を `verifyEvent` で確かめる。kind 1311 で space の `a` タグを持つものだけを表示し、不正なものは捨てる。拡張機能のない参加者も従来の形式で送受信でき、Nostr のメッセージも見える |
| 送り手の表示 | 1 行目に kind 0 のプロフィールの `display_name`(NIP-24。なければ非推奨の `displayName`)を太字で、2 行目に `@` と `name` を灰色で小さく出す。`display_name` がなければ 1 行目に `name` だけを、どちらもなければ短い npub だけを出す。名前は 64 文字までで、長ければ末尾を省略し、テキストとして表示する。完全な npub はツールチップに出す。時刻はイベントの `created_at` を右上に出す。本文は名前から半行あけて始まる |
| 検証の印 | 投稿の下に ✓ を出す。マウスを重ねるかキーボードで選ぶと「Verified Nostr event: id and BIP-340 signature checked」を出す。名前や従来のニックネームで Nostr の送り手になりすませないよう、検証したイベントにだけ付く |
| ルームの一覧 | 参加者の Nostr の公開鍵は、その参加者の Track に届いた検証済みのイベントのうち、`["wired-participant", <その参加者の ID>]` を持つものの公開鍵とする。チャットの Track ならライブのもの、presence の Track なら 3 分以内のもの(fill でもよい)である。ほかの人のイベントを運び直しても対応付かない。そのため、まだ投稿していない人も参加してすぐに名前で出る。対応する参加者は一覧にアイコンと `display_name`(なければ `name`、なければ短い npub)で出る。自分で名乗れるニックネームからは対応付けない |
| アイコン | kind 0 の `picture` を名前の左に小さく出す。`https:` の URL(2048 文字まで)だけを使い、`referrerpolicy="no-referrer"` で読み込む。`picture` がない、不正、読み込めないときは、公開鍵から色を決めた丸を代わりに出す |
| 古いクライアント | この機能より前のビルドは、Nostr のメッセージをその参加者からの生の JSON の 1 行として表示する |
| 元のイベント | Nostr のメッセージの右下の "⋯" で、Object で運ばれたイベントの JSON(検証済みと id)を投稿の下に開く。"Copy raw" は受け取った文字列をそのまま写す |
| ルームの座標 | NIP-53 の meeting space `30312:<host>:<room>`。ルームのリンクの `host` と `room` で決まる(2.1 節)。space の名前(`room` タグ)は `Room <ルーム ID の先頭 6 文字>`、meeting の題は `Open session` |
| ホスト | ルームのリンクの `host` の公開鍵でログインした人。参加すると space(kind 30312)と live の meeting(kind 30313。`ends` 付き、2.1 節)を送り、参加者が変わると meeting を更新し、"Leave" で ended を送る |
| ルームの見出し | メッセージの上に space の名前(届く前は `Room <ルーム ID の先頭 6 文字>`)、meeting の題、状態(LIVE、ENDED など)、live の meeting に `ends` があれば残り時間を出す。meeting が届いていなければ "No meeting announced" を、ハブが Nostr の Track を拒んだときは "Room events unavailable: the hub refused the Nostr tracks" を出す |
| 挙手 | ログイン中は上の操作の列に "Raise hand"(`aria-pressed`)が出る。押すと `hand` 付きの presence を送り、一覧の自分と、ほかの人の画面のその人に "HAND" の札が出る。送れなければ押す前に戻す。presence は 60 秒ごとに送り直し、3 分より古いものは使わない。札は 30 秒ごとに古さを確かめ直す |
| リアクション | Nostr の投稿の ✓ の右に、内容ごとの数(`+ 1` など)を出す。ログイン中は "React" で `+`、❤️、😂、🎉 を開き、選ぶと kind 7 を送る。数の札を押すと同じ内容を送る。自分が送った内容のボタンは押せなくなる。同じ人の同じ内容は 1 回だけ、1 人 4 種類まで数え、数は 999 で止める。従来の形式の投稿には付かない |
| 削除 | 自分の Nostr の投稿の "⋯" の左に "Delete" が出る。押すと kind 5 を送り、投稿は全員の画面で「<名前> deleted this message」(自分の投稿なら「You deleted this message」)の行になり、行の高さは保たれる。削除の作者と投稿の作者が違えば従わない。ハブの履歴には元のイベントが残る |

#### プロフィールのリレー

プロフィール(kind 0)は、参加の画面の "Profile relays" の一覧から読む。1 行に 1 つの `wss://` の URL を書く(`ws://` は localhost だけ)。重複を除き、10 個までを使い、参加の設定と一緒に localStorage に保存する。"Reset relays to defaults" で既定に戻す。

既定のリレーは `wss://relay-jp.nostr.wirednet.jp`、`wss://yabu.me`、`wss://r.kojira.io`、`wss://relay.damus.io`、`wss://relay.primal.net`(`DEFAULT_NOSTR_RELAYS`)である。ページの URL の `?relays=a,b` は一覧より優先し、`?relays=` は 1 つも使わない(e2e はこれで公開のリレーにつながない)。

公開のリレーは読むだけである。送るのは kind 0 の REQ だけで、EOSE か 3 秒で閉じる。EVENT も AUTH も送らない。チャットのイベントはハブだけを通る。

捨て鍵を使う参加者 1 人がすべてのブラウザーに公開のリレーへの問い合わせを繰り返させないよう、問い合わせを絞る(`ProfileResolver`)。

| 項目 | 値 |
|---|---|
| まとめ方 | 300 ms の間に現れた公開鍵を 1 つの REQ(`authors: [...]`)にまとめる。1 つの REQ に 50 人まで |
| 頻度 | 1 分に 6 REQ まで。超えた分は次の 1 分に回す |
| キャッシュ | 256 人まで(古いものから捨てる)。見つからなかったときと失敗は、5 分たつかリレーの一覧が変わると問い合わせ直す |

ログインするか Nostr のメッセージが届くと、ページはこれらの公開のリレーに WebSocket でつなぎ、送り手の公開鍵を問い合わせる。リレーの運用者には、接続元の IP アドレスと、このルームで話した人の公開鍵が見える。

アイコンを出すと、ブラウザーは参加者がプロフィールに書いたホストから画像を取りに行く。そのホストには、メッセージを見た人の IP アドレス、ブラウザーの種類、画像を表示した時刻が見える。そのホストの Cookie も送られうる。

### 2.3 添付の送信

添付付きのメッセージを送ると、自分の吹き出しの添付の下に進捗バーと 1 行の数字が出る(`sendProgressBar.tsx`)。たとえば左に `12.3 / 48.0 MB · 26%`、右端に `18.4 Mbps` を出す。

| 表示 | 意味 |
|---|---|
| `12.3 / 48.0 MB` | 送った量と添付の合計。単位は合計に合わせる。10 進の単位で、1 MB は 1,000,000 バイトである |
| `26%` | 送った割合。端数は切り捨てる。100% になるのは全部を送ったときだけである |
| `18.4 Mbps` | 直近およそ 1 秒の速さ。10 進の単位(`kbps`、`Mbps`、`Gbps`。1 Mbps は毎秒 1,000,000 ビット)で、有効数字 3 桁で出す。最初の測定が済むまでは出さない。3 秒の間 1 バイトも送れなければ `0 bps` になる |

ここでの「送った」は、ブラウザーがバイトを受け取ったという意味である。相手に届いたことは示さない。100% になってから送信が終わるまでに、少し間があることもある。バーは送信が終わるか失敗すると消える。1 回の書き込みで送り終わる小さい添付には、バーを出さない。テキストだけのメッセージは、これまでどおり回る印だけを出す。

送れなかったメッセージの吹き出しには "Not sent" と "Retry" が出る。同時に、原因を書いたエラーの通知(2.4 節)が出る。

| 通知の文 | 原因 |
|---|---|
| `Not sent: not connected` | 送ろうとした時点で接続がない |
| `Not sent: connection closed after 0.37 of 50.0 MB` | 送信の途中で接続が切れた。数字はそこまでに送った量と合計 |
| `Not sent: connection closed before the upload was confirmed` | 全部をブラウザーに渡したあと、送信が終わる前に接続が切れた |
| `Not sent: <理由>` | そのほかの失敗。理由が空か 80 文字を超えるときは `Not sent` だけを出す |

"Retry" を押すと、同じメッセージを送り直す。失敗した吹き出しは消え、送り直しの吹き出しが新しく出る。接続が切れている間は "Retry" を押せない。ツールチップに "Retry once reconnected" を出す。

選んだファイルを受け付けないときは、送らずに警告の通知を出す。文は `Attachment too large (max 50 MB)`、`Too many attachments (max 4)`、`Unsupported attachment type` のどれかである。

### 2.4 通知

ページの出来事は通知として出す(`notifications.ts`)。通知には info、warning、error の 3 つの重さがある。

| 重さ | 例 | トースト | トーストが残る時間 |
|---|---|---|---|
| info | `Reconnected`、`<名前> raised their hand`、ID が使われていて次の ID で入り直したこと | 出す | 5 秒 |
| warning | `5 minutes left in this room`、受け付けない添付 | 出す | 8 秒 |
| error | 送信の失敗(2.3 節)、Nostr の操作の失敗(`Could not raise your hand` など) | 出す | 15 秒 |
| error | `Connection lost`、`Could not connect: <理由>`、マイク、画面共有、カメラのエラー | 出さない | — |

トーストを出さない通知は、画面のパネルや欄のメッセージがそのまま残る。`Connection lost` のパネルには "Rejoin" がある。

トーストは 3 つまで重なる。4 つ目が来ると、いちばん古いものが消える。幅が 64em より広い画面では右下に出す。それより狭い画面では、送信欄の上の中央に出す。スマートフォンの幅ではタブの上に出す。マウスを重ねている間とフォーカスがある間は消えない。× のボタン("Dismiss notification")で閉じられる。info は `role="status"` の領域、warning と error は `role="alert"` の領域に入るので、スクリーンリーダーが読み上げる。

通知は、トーストを出さないものも含めて履歴に残る。履歴の開き方は画面の幅で変わる。

| 幅 | 開き方 | 開く場所 |
|---|---|---|
| 40em 以下(スマートフォン) | 下のタブの "Notices" | タブの画面 |
| 40em より広く 64em 以下(タブレット) | ルームの見出しのベルのボタン | 右から出る引き出し |
| 64em より広い(デスクトップ) | ルームの見出しのベルのボタン | チャットの右の列 |

"Close" か Esc で閉じる。一覧は新しい順で、時刻(`HH:MM:SS`)、重さのアイコン、通知の全文を出す。開いたときに未読だった行と、開いている間に届いた行には `new` の語が付く。通知がまだなければ "No notices yet" を出す。

"Notices" のタブとベルには、未読の数のバッジが付く。99 を超えると `99+` になり、0 のときは出さない。一覧を開いている間、未読は 0 である。参加の前に記録した通知(接続の失敗など)は、ルームを開いたときに未読として数える。

`Connection lost` は接続が切れるたびに 1 件、`Reconnected` は自動の再参加で戻るたびに 1 件を記録する。再参加の試みが失敗すると、その理由を `Could not connect: <理由>` で記録する。最初の接続、"Leave"、ルームの終わりでは、どちらも記録しない。GOAWAY や ID の重複で新しい接続に移るときも、途中で切断の状態にならなければ記録しない。ハブが止まっていて切断の状態になったときは、ふつうの切断と同じに記録する。マイクのエラーなど状態のエラーは、同じ文がもう一度出ても、いったん消えるまでは 2 件目を記録しない。

履歴はこのページを開いている間だけ残る。再読み込みすると消える。100 件を超えると、古いものから消える。

## 3. 開発とデプロイ

| 用途 | 方法 | URL |
|---|---|---|
| 開発 | `just dev-frontend`(`pnpm dev`)。ホットリロードする | `http://localhost:3000/` |
| 静的エクスポート | `just build-frontend`(`pnpm build`)。`frontend/out/` に出力する | — |
| 公開 | `.github/workflows/docs.yml` が `main` への push ごとにビルドし、GitHub Pages にデプロイする | `https://hakkadaikon.github.io/wired/moqt_chat/` |

`http://localhost` はスキームによらず secure context なので、開発サーバーからも WebTransport で接続できる。

GitHub Pages のサイトはルートに Doxygen の API リファレンス、`/guide/` にガイド、`/moqt_chat/` にこのフロントエンドを置く。ビルドでは `NEXT_PUBLIC_BASE_PATH=/wired/moqt_chat` を渡す。GitHub Pages は静的ファイルだけを配信するので、`wired_server` は別のホストで動かす。参加画面のサーバー URL の初期値は `NEXT_PUBLIC_DEFAULT_URL` で決まり、未指定なら `https://localhost:4433/` になる。使用状況を読むロビーの URL(2 章)は `NEXT_PUBLIC_LOBBY_URL` で決まり、未指定なら `https://localhost:4434/` になる。直接の接続(6 章)で使う STUN サーバーは `NEXT_PUBLIC_STUN_URL`(`stun:<ホスト>:<ポート>`)で決まり、未指定か空なら STUN を使わない。`docs.yml` は、公開しているサーバー自身(`stun:<MOQT_CHAT_HOST>:<MOQT_CHAT_PORT>`)を指定する。別の STUN サーバーを使うときだけ、リポジトリの変数 `MOQT_CHAT_STUN_URL` を設定する。`docs.yml` はサーバーとロビーの URL もリポジトリの変数から作る([サーバー 1.4](server.md#14-flyio))。値はビルド時に埋め込まれる。前回の訪問で保存した URL があれば、そちらが優先される。サーバーが CA 署名の証明書を使うなら、証明書ハッシュは空のままで参加できる。自己署名の証明書のフィンガープリントは UTC の日が変わると変わるので、その場合は公開ページからも毎回入れる。

## 4. フォーマット、リント、単体テスト

| コマンド | `frontend/` での同じコマンド | 動作 |
|---|---|---|
| `just check-frontend` | `pnpm check` | `biome ci --error-on-warnings`。フォーマット、リント、import の順序を書き換えずに検査する。警告も失敗にする |
| `just fix-frontend` | `pnpm fix` | Biome のフォーマットと安全な修正をその場で当てる |
| `just test-frontend` | `pnpm test` | vitest の単体テスト。`testvectors/moqt_golden.json` で固定する |

Biome の設定は `frontend/biome.json` にある。recommended のルールに、Next.js、React、テストのドメインを足す。フォーマッターは Biome の既定(タブ、ダブルクォート、80 桁)を使う。

1 か所に合わないルールは、その行だけ `// biome-ignore lint/<group>/<rule>: <reason>` で止める。設定は緩めない。

## 5. カメラと動画

画面の Video の欄から、参加者の `<id>/camera` の Track(Track Alias 18 + 添字)に 1 つの映像を送る。画面共有と同時に送れる。

| 項目 | 動作 |
|---|---|
| Camera | ブラウザーの既定のカメラを送る |
| Background | `None`、`Blur`、`Image`。ページとは別の Web Worker の中で、MediaPipe の selfie segmenter で人物を切り出し、アプリの WebGL2 のシェーダーで、ぼかしたフレームか同梱の画像に重ねてからエンコードする |
| Video file | 同梱の mp4(または選んだローカルの mp4)を、カメラの代わりにループで送る。映像だけを送り、音声は送らず再生もしない |

背景を変えてもカメラは再起動しない。背景を選んでいるときは、合成したフレームだけを送る。segmenter の読み込み中や切り出しの失敗時は、フレームを送らない。

カメラと動画ファイルは 1 つの Track を共有する。一方を送っている間にもう一方を選ぶと、Track を終えずに送る元を切り替える。送っている方をもう一度押すと止まる。

受け取る側はカメラのタイルに表示する。タイルは、送る側が止めたときか、フレームが届かなくなったときに消える。エンコーダーは画面共有と同じ VP8 のパイプラインである。

### 5.1 同梱のファイル

すべてアプリと同じ Origin から配信し、CDN は使わない。

| ファイル | 出所 |
|---|---|
| `public/mediapipe/selfie_segmenter.tflite` | MediaPipe の selfie segmenter(Apache-2.0)。`storage.googleapis.com/mediapipe-models/image_segmenter/selfie_segmenter/float16/latest/selfie_segmenter.tflite`、sha256 `191ac9529ae506ee0beefa6b2c945a172dab9d07d1e802a290a4e4038226658b` |
| `public/mediapipe/vision_wasm_internal.{js,wasm}` | `predev` と `prebuild` が `@mediapipe/tasks-vision`(Apache-2.0、`pnpm-lock.yaml` で固定)から写す。コミットしない |
| `public/worklets/rnnoise-sync.js` | `predev` と `prebuild` が `@jitsi/rnnoise-wasm` から写す。コミットしない |
| `public/videos/sample.mp4` | `ffmpeg -f lavfi -i mandelbrot=size=480x270:rate=15 -t 8 -c:v libx264 -profile:v baseline -pix_fmt yuv420p` で作る |
| `public/backgrounds/default.jpg` | `ffmpeg -f lavfi -i gradients=size=1280x720:c0=0x1d4e89:c1=0x3fa7d6:x0=0:y0=0:x1=1280:y1=720:nb_colors=2 -frames:v 1 default.jpg` で作る |

## 6. 直接の接続

音声、カメラ、画面共有は、参加者どうしの WebRTC の接続で直接送る。接続できない相手とは、ハブの中継を使う。接続は相手ごとに 1 つである。

チャット、添付、Nostr のイベントは、いつも MoQT でハブを通す。WebRTC の接続を作るためのメッセージもハブの Track で運ぶ([MoQT の使い方 5.5](wire.md#55-webrtc-のシグナリング))。

### 6.1 経路の順

| 順 | 経路 | 使う場合 |
|---|---|---|
| 1 | 直接(WebRTC) | 2 人の間の接続が `connected` で、中身が届いている |
| 2 | ハブ(WebTransport) | 1 が使えない |
| 3 | ハブ(QMux over WebSocket) | 1 が使えず、ハブに WebTransport でつながらない |

1 を使うかどうかは、相手ごと、中身の種類(音声、カメラ、画面共有)ごとに受け取る側が決める。切り替えの条件は `mediaPath.ts` にある。

| 中身 | ハブから直接へ | 直接からハブへ |
|---|---|---|
| 音声 | 300 ms の間にパケットが 10 個以上届いた | 直接のパケットが 150 ms 届かず、その間にハブから 5 フレーム以上届いた |
| カメラ | フレームをデコードした | フレームが 1.5 秒届かない |
| 画面共有 | フレームをデコードした | フレームが 2 秒届かない |

- `connected` でなくなると、どの中身もすぐにハブへ戻す。
- ハブへ戻したあと 3 秒(`PATH_HOLD_MS`)は、直接に切り替えない。
- 映像をハブへ戻すときは、ハブの Track に新しい Group を頼む([MoQT の使い方 4](wire.md#4-履歴と途中参加3435))。
- 接続を作り直したときは、どの中身もハブから始める。直接の音声と映像は、新しい接続で届いてから使う。直接で再生していた中身には、上の 3 秒も適用する。
- ミュートしたとき、送る側は直接の接続に 1 秒間(`MUTE_TAIL_MS`)無音を送ってから止める。ハブ経由の最後の声は直接より遅れて届く。直接が先に途切れると、受け取る側は接続が切れたと判断し、最後の声をハブからもう一度再生するためである。
- 止まった画面はフレームを出さない。送る側は最後のフレームを 500 ms ごとに送り直す。

参加者の一覧に、いまの経路を出す。ツールチップは "Direct connection: voice, camera" か "Through the server (WebTransport)" の形である。発話中の表示と音声の品質は、直接で再生している間は直接の接続の音量と、補間した音声の割合から出す(`hooks/voicePoll.ts`、`lib/linkVoice.ts`)。ハブから声が届かない相手にも出る。

### 6.2 ハブに送るもの

| 中身 | 直接の接続を使っている間 |
|---|---|
| 音声 | ハブにも送り続ける。受け取る側は、直接で再生している間はハブの音声を捨てる |
| カメラ、画面共有 | 全員が直接で再生していると知らせてきた種類だけ、ハブへの送信を止める。1 人でもハブから再生すれば再開する |

ハブへの送信が止まっている間、ハブからだけ受け取るクライアントには映像が届かない。送る側が数える相手は、名前空間を告知した参加者だけである。

直接の映像は相手ごとにエンコードする。ビットレートの上限は、カメラ 1.5 Mbit/s、画面共有 2.5 Mbit/s を、接続している相手の数で割った値である(`directRoom.ts` の `UPLINK_BPS`)。

回線の状態が悪いときの動作は、次のとおりである。

| 状態 | 動作 |
|---|---|
| 帯域か CPU が足りない | ブラウザーがまずビットレートを下げる。それでも足りないとき、カメラは解像度を下げてフレームレートを保つ(`degradationPreference`)。画面共有は指定しない。解像度を固定すると、Firefox が回線の帯域を大きく超えて送るためである |
| 直接の映像が相手に表示されない | その相手への、その種類の映像だけを休む(`videoTrial.ts`)。相手はハブの映像を見ている。休むのは、相手が 8 秒間「ハブで再生中」のままのとき、またはその間に送信量の半分以上が再送のとき(1 Mbit/s を超えれば 1 回、200 kbit/s を超えれば 2 回続けて。2 秒ごとに見る)である。30 秒後に再び送り、だめなら間隔を 2 倍ずつ、5 分まで延ばす。30 秒続けて表示されれば 30 秒に戻す。音声は止めない |
| 遠い相手(往復 150 ms 以上)へのパケットが 5 % 以上失われている | その相手へのカメラの上限を 2 秒ごとに 0.7 倍にする。下限は半分である。損失が止んで 4 秒たつと、2 秒ごとに 5 % ずつ戻す(`lossRelief.ts`)。近い相手では下げない。再送が間に合い、画質だけが落ちるためである。画面共有も、文字を読めるように下げない |
| 音声のパケットが失われた | 再送しない。RED(RFC 2198)で次のパケットに入れた前のフレームから補う。音声は 1 人あたり約 65 kbit/s になる。RED のないブラウザー(Firefox)では、Opus の FEC で補う |

### 6.3 接続の作り方

| 項目 | 動作 |
|---|---|
| オファーを送る側 | 2 人のうち、参加者 ID が文字列の順で小さい方。もう一方はアンサーを返す |
| m= セクション | 音声、カメラ、画面共有の 3 つを最初から両方向で作る。送る中身は `replaceTrack` で差し替え、ネゴシエーションをやり直さない |
| コーデック | Opus(両方のブラウザーにあれば RED で送る)と VP8 |
| 候補 | 最大 1 秒(`GATHER_CAP_MS`)集めて SDP に入れる。あとから追加で送ることはない |
| 接続を待つ時間 | 8 秒(`CONNECT_TIMEOUT_MS`)。つながっていた接続が切れたときも、回復を 8 秒待つ |
| やり直し | 新しい接続を作る。つながらなかったときは 30 秒後で、失敗するたびに間隔を 2 倍にし、5 分を上限とする。つながっていた接続を失ったときは 1 秒後である |
| 接続を作る回数 | 参加者 1 人につき、続けて 10 回(`LINK_BURST`)まで。そのあとは 5 秒(`LINK_EVERY_MS`)に 1 回である。相手が抜けて入り直しても、数え直さない。超えた分の接続は作らず、その相手とはハブを使う |
| STUN | `NEXT_PUBLIC_STUN_URL`(3 章)。空なら、候補は端末自身のアドレスだけになり、NAT をまたぐ 2 人はハブを使う |
| TURN | 使わない。中継はハブが受け持つ |

シグナルは、相手 1 人につき 1 本の Track で送る(全部で 3 本)。ハブが 1 つのセッションに許す Track は限られている。シグナル以外の Track をハブが断ったときは、シグナルの Track を取り下げてから、断られた Track を 1 回だけ送り直す(`moqtClient.ts` の `publishSpareTrack`)。そのセッションでは直接の接続を使わず、音声と映像をすべてハブに通す。相手には `bye` を送って知らせる。ハブに音声を送れないブラウザー(Firefox)だけは、シグナルの Track を残す。直接の接続をやめると、音声がだれにも届かなくなるからである。このときは、断られた Track(カメラなど)が使えない。設定は変えないので、次のセッションでは直接の接続を再び試す。

### 6.4 設定と IP アドレス

直接につなぐ参加者は、互いの IP アドレスを知る。IP アドレスは SDP の候補に入るので、接続できなかった相手にも伝わる。

| 知る人 | 知るもの |
|---|---|
| ルームのほかの参加者(直接の接続がオンの人) | 候補のアドレス。端末自身のアドレスと、STUN を使うときは NAT の外側のアドレス |
| ハブ | 中継する SDP の中の同じアドレス |
| STUN サーバー | 問い合わせ元のアドレス |

ハブは、SDP を宛先の参加者にだけ読ませる。

知らせたくないときは、"Direct connections" のチェックを外す。参加の画面の "Advanced" とルームの "Settings" にある。外すと、SDP を送らず、音声と映像をすべてハブに通す。通話中に外したときは直接の接続を閉じる。それまでに送った SDP は取り消せない。

設定は参加の設定と一緒に localStorage に保存する。通話中に切り替えたときも、すぐに保存する。既定はオンである。ページの URL に `?direct=0` を付けると、保存した設定によらずオフで始まる。URL に `direct` がある間は、設定を保存しない。

### 6.5 Firefox の制限

| 項目 | 動作 |
|---|---|
| 音声の送信 | 直接の接続だけで送る。`MediaStreamTrackProcessor` がなく、ハブに送る音声のフレームを取り出せないためである。"This browser can send voice over direct connections only" の通知を出す。ハブを通す相手には音声が届かない。"Direct connections" がオフのときは、声が誰にも届かないと通知する |
| カメラと画面共有の送信 | `<video>` 要素からフレームを読む。タブが隠れている間はフレームが取れず、映像が止まる |

### 6.6 モジュール

| ファイル(`frontend/src/`) | 役割 |
|---|---|
| `hooks/directSession.ts` | ページから見た入り口。マイク、カメラ、画面のフレームを渡し、届いた中身を既存のタイルと音量の操作につなぐ |
| `lib/directRoom.ts` | 全員分の接続。受け取る経路と、ハブに送る種類を決める |
| `lib/directLink.ts` | 相手 1 人との `RTCPeerConnection` |
| `lib/mediaPath.ts` | 経路の判定(6.1 節) |
| `lib/linkStats.ts` | 接続ごと、種類と向きごとの統計(損失、NACK、PLI、再送、映像の停止、ジッターバッファーの待ち時間)を `getStats()` から読む |
| `lib/lossRelief.ts` | 損失に応じたカメラの上限(6.2 節) |
| `lib/linkVoice.ts`、`hooks/voicePoll.ts` | 直接の音声の品質と、参加者の一覧に出す発話と品質の更新(6.1 節) |
| `lib/videoTrial.ts` | 表示されない直接の映像を休む時期と、再び送る時期(6.2 節) |
| `lib/directPlayback.ts` | 届いた音声を Web Audio に、映像を `VideoFrame` にする |
| `lib/videoTrackOut.ts` | 送る映像のフレームから `MediaStreamTrack` を作る。カメラは背景の処理(5 章)を終えたフレームだけを受け取る |
| `lib/moqtSignalClient.ts`、`lib/rtcSignal.ts` | シグナリングの送受信と、メッセージの形 |

```mermaid
flowchart LR
    S[directSession] --> R[directRoom]
    R --> L[directLink]
    R --> M[mediaPath]
    R --> F[lossRelief]
    R --> Q[videoTrial]
    L --> T[linkStats]
    S --> P[directPlayback]
    S --> V[videoTrackOut]
    S --> C[moqtSignalClient]
    C --> G[rtcSignal]
```
