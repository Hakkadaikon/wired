# e2e テスト

[wired](../../README.md) › [moqt_chat](README.md) › e2e テスト

| 項目 | 内容 |
|---|---|
| 目的 | moqt_chat の e2e テストの実行方法とシナリオの一覧を示す |
| 読む人 | サーバーかフロントエンドを変更し、ブラウザーを通して確かめるコントリビューター |
| 前提文書 | [サーバー](server.md)、[フロントエンド](frontend.md) |
| 関連文書 | [MoQT の使い方](wire.md) |

## 1. 準備

1. `cd examples/moqt_chat`
2. `just e2e-setup` を 1 回実行する。Node の依存、puppeteer の Chrome for Testing、最小のコンテナにない共有ライブラリ(`e2e/fetch-chrome-libs.sh`)を入れる。

## 2. レシピ

次の 3 つのレシピは `just build` と `just build-frontend` を先に実行する。

| コマンド | 動作 |
|---|---|
| `just e2e-load --clients=4 --messages=10 --max-loss-rate=0` | `e2e/run.sh`。サーバーと静的なフロントエンドを起動し、ヘッドレスの Chrome の参加者にチャットのメッセージを送らせ、損失と遅延を判定する |
| `just e2e-stability <id> [args]` | `e2e/run-stability.sh`。`e2e/scenarios/<id>.mjs` のシナリオを 1 つ実行する。結果は `tasks/voice-stability/<id>/` に出力する |
| `just e2e-screen [--load]` | `e2e/run-screenshare-check.mjs`。1 人が偽の画面を共有し、もう 1 人がフレームをデコードできるかを確かめる。`--load` では 4 人が同時に共有する |

### 2.1 `e2e-load` の引数

| 引数 | 既定値 | 内容 |
|---|---|---|
| `--clients=N` | 3 | 参加者の数。上限は `MAX_CLIENTS`(4、参加者 ID の数) |
| `--messages=N` | 5 | 参加者ごとのメッセージの数 |
| `--max-loss-rate=R` | 1 | 損失率の上限。1 は判定しない |
| `--max-p95-ms=N` | なし | 遅延の 95 パーセンタイルの上限 |

`e2e-load` が判定するのはチャットだけである。音声の中身は判定しない。

### 2.2 ポート

すべての e2e は `WIRED_E2E_PORT`(既定 4433)で待ち受け・接続し、自分が起動したハブだけを止める。サーバーは SO_REUSEPORT で bind するので、同じポートで別のハブが動いているとパケットを取り合う。ハブが動いているホストでは空いているポートを渡す。

```sh
WIRED_E2E_PORT=14833 just e2e-stability s21-sigterm-goaway
```

### 2.4 RNNoise

e2e は既定で RNNoise を切って(`?ns=0`)参加する。伝送の基準(損失・ジッター・PLC)をワークレットの CPU から切り離すためである。本番の既定(RNNoise を有効)で確かめるときは `E2E_RNNOISE=1` を付ける。

```sh
E2E_RNNOISE=1 just e2e-stability s9-survivor-hears-rejoin
```

4 コアのマシンで 4 人のシナリオを流すと、伝送の損失が 0 でも PLC の基準で落ちることがある。4 つのワークレットが CPU を取り合うためで、2 人のシナリオで判定する。

### 2.3 Chrome のバージョン

`run-stability.sh` は、`CHROME_PATH` が未設定で `~/.cache/puppeteer/chrome/linux-146.0.7680.153/` に Chrome があるとき、それを使う。Chrome 150 以降はこのサーバーの証明書のハッシュの固定(`serverCertificateHashes`)で `CERTIFICATE_VERIFY_FAILED` になる。

### 2.5 ルーム

ハブはルームを必ず確かめる([サーバー](server.md) 5 節)。`run-scenario.mjs` は毎回、次を起動してからハブを `--public-url https://localhost:<port> --nip05-ca <試験用の CA> --nip05-resolver 127.0.0.1:<DNS のポート> --nip05-e2e-pin 127.0.0.1:<HTTPS のポート>` で起動する(`e2e/lib/roomsE2e.mjs`)。

| 部品 | 内容 |
|---|---|
| NIP-05 のフィクスチャ | ループバックの HTTPS(Node の `https`)。`openssl` で試験用の CA と、その CA が署名した `*.e2e.test` の証明書を作る。`Host` が `k<n>.e2e.test` なら `{"names":{"user":<試験用の鍵 n の公開鍵>}}` を返す。`setNip05(n, mode)` で、別の鍵を返す(`wrong`)、302 を返す(`redirect`)、答えない(`hang`)、信頼しない CA の証明書を出す(`untrusted`)、`*.other.test` の証明書を出す(`wrong-name`)に切り替える。証明書は SNI で選ぶ |
| DNS の応答役 | ループバックの UDP(Node の `dgram`)。`*.e2e.test` の A の問い合わせに 127.0.0.1 を返す。ハブの `--nip05-e2e-pin` は e2e 専用で、ふだんの SSRF の制限はそのまま残る([サーバー 5.4](server.md#54-nip-05-の確認)) |
| NIP-07 の模擬 | `nostrE2e.mjs` の `nostrLogin`。署名は Node が試験用の鍵(`keyOf(n)`、32 バイトすべて n)で行う |
| プロフィールのリレーの模擬 | 作成者のページだけ、`window.WebSocket` を差し替え、kind 0(`nip05` = `user@k<n>.e2e.test`)を返す。ドメインを鍵ごとに分けるのは、ハブがドメインごとに 1 つのルームしか作らせないためである |

ルームを作るのは `stabilityClient.mjs` の `createRoomClient(opts, n, mode)` である。鍵 n でログインし、"Create room" を押して接続し、ハブのログに `moqt room: live` が出るまで待つ。`client.link` が参加者の使うリンクになる。ページの URL に `room` のないシナリオ(s1〜s23)は、最初の参加者が鍵 9 で既定のルームを作り(`args.mjs` の `defaultRoom`)、残りの参加者はそこに入る。

`e2e-load`、`run-voice.sh`、`e2e-screen` も同じように、最初の参加者が既定のルームを作る(`roomsE2e.mjs` の `defaultRoomJoin`)。`run.sh` と `run-voice.sh` は `node e2e/lib/roomsE2e.mjs` でフィクスチャを起動し、ハブのフラグを受け取る。

ハブを再起動するとルームが消える。s5b では作成者が新しいページで既定のルームを作り直してから、ゲストが入る。s12 と s21 では、作成者のタブが同じルームを作り直す。ゲストはそれより先に着けば `no-such-room` の画面から手で参加し直す(`roomsE2e.mjs` の `guestBack`)。

既定のルームはハブの寿命(5 時間)で終わる。長時間のシナリオ(s6、s11、s13)は `--room-lifetime 86400` を渡す。

`run-prod-conncheck.mjs` と `run-prod-screenshare-check.mjs` は運用中のハブにルームを作れないので、`--page-url` にルームのリンク(`?room=<id>&host=<hex>`)を渡す。

### 2.6 raw QUIC のクライアント

`s37-raw-quic-join` は、moq-go の `interop-client` のバイナリを 2 つの環境変数で受け取る。どちらかがないと、`s37: skipped, WIRED_E2E_MOQGO[_UPSTREAM] not set` と 1 行出して、何も確かめずに終了コード 0 で終わる。

| 環境変数 | 渡すもの |
|---|---|
| `WIRED_E2E_MOQGO` | パッチを当てた `interop-client`(<https://github.com/Hakkadaikon/moq-go> のブランチ `wired-moq-uri` から作る)。パッチの一覧は [相互運用性テストの結果 2.10](../../docs/verification/interop.md#210-moq-go-と動かした-moqt_chat-の-raw-quic) にある |
| `WIRED_E2E_MOQGO_UPSTREAM` | 上流のままの `interop-client`。PATH のない SETUP を送る場合にだけ使う |

```sh
WIRED_E2E_MOQGO=<interop-client> WIRED_E2E_MOQGO_UPSTREAM=<上流の interop-client> \
  just e2e-stability s37-raw-quic-join
```

ブラウザーとクライアントは `WIRED_E2E_PORT` に接続する。証明書の名前が合わないハブは `WIRED_E2E_PORT` + 1 で待ち受ける。

### 2.7 直接の接続

e2e のページは既定で直接の接続(WebRTC)を切って(`?direct=0`)参加する。ほかのシナリオが測るのはハブの経路だからである。使うシナリオ(s42 から s47、`s40-transport-switch --direct=1`)は `lib/directMedia.mjs` の `directOptions()` で有効にする。コンテナーの中では mDNS の名前を引けないので、候補を IP アドレスのまま出す Chrome のフラグも付く。

## 3. 安定性のシナリオ

`just e2e-stability <id>` で実行する。

| id | 確かめること |
|---|---|
| `s1-voice-clean` | 4 人のルーム、損失のないネットワークで音声の品質の基準をすべて満たす |
| `s2-chat-longevity` | 2 人が 120 件ずつ送り、1 つの接続で単方向ストリームが 100 本を超えてもチャットを失わない |
| `s3-voice-loss` | 4 人のルーム、UDP プロキシでランダムにパケットを落とし、音声の基準とチャットの損失 0 を満たし、写しから戻した音声のフレームが、損失の割合から見込む数の半分以上ある(`--loss-rate=0.01` など) |
| `s4-voice-outage-reconnect` | 3 人のうち 1 人の通信が途切れ、その間にブラウザーが落ちても、再参加して音声が戻る |
| `s5-reconnect-churn` | 3 人のうち 1 人がブラウザーの強制終了と再参加を繰り返しても、毎回音声のデコードが戻る |
| `s5b-server-restart` | 通話中にサーバーを SIGKILL して再起動し、クライアントが切断を 3 秒以内に検出して再接続する |
| `s6-voice-soak` | 2 人の音声だけを長時間流す。既定 5 分(`--talk-ms=1500000` で 25 分) |
| `s7-idle-mute` | 全員が 45 秒消音したあとも接続が残り、音声が戻る |
| `s8-late-join` | 3 人の通話に 4 人目が入り、接続から 2 秒以内に最初の音声をデコードする |
| `s9-survivor-hears-rejoin` | 2 人のうち 1 人が落ちて戻り、残った側が戻った側の音声をデコードする |
| `s10-voice-chat-longevity` | 4 人のルームで、チャットを流しながら 60 秒を超えて話す |
| `s11-voice-chat-longrun` | `s10` の長時間版(既定 5 分)。手で実行する |
| `s12-hub-restart-autorejoin` | ハブの SIGKILL と再起動のあと、ページが自分で再参加する。最後に各ページの Notices の履歴を `report.json` の `notices` に書く。判定には使わない |
| `s13-screen-longrun` | 4 人全員が画面を共有し、軽いパケットの損失の下で数分続く |
| `s14-screen-rejoin` | 画面共有の最中に抜けて戻った参加者に、共有とチャットが見える |
| `s15-image-send` | 添付ファイルとテキストのワイヤーの形式を、実際の接続で確かめる |
| `s16-history-join` | 後から入った参加者に、チャットの履歴が届く |
| `s17-video-join-keyframe` | 画面共有の途中から見た参加者が、次のキーフレームを待たずにデコードする |
| `s18-discovery` | 参加者の一覧が、ポーリングではなく名前空間の発見に従う |
| `s19-origin-403` | `WIRED_ALLOWED_ORIGINS` にない Origin からの CONNECT が 403 になる |
| `s20-attachment-1mb` | 既定 16 MB の画像がハブをバイト単位で一致して通り、送信側の進捗バーが途中の値を経て単調に増え、最後にファイルサイズに達して、届いたあとに消える |
| `s21-sigterm-goaway` | SIGTERM でハブが GOAWAY を送り、クライアントが移る。最後に各ページの Notices の履歴を `report.json` の `notices` に書く。判定には使わない |
| `s22-camera` | カメラ、背景のぼかしと画像、mp4、途中参加、停止を Chrome の偽のカメラで確かめる |
| `s23-voice-stream` | データグラムが使えないとき、音声を単方向ストリームで送って届く |
| `s24-nostr-chat` | NIP-07 の模擬の拡張機能でログインした 2 人が kind 1311 のメッセージを交わし、互いの短い npub で表示され、ルームの一覧にも出る。拡張機能のない 1 人も従来の形式で送受信できる。投稿に検証の印が付き、"⋯" で元のイベントを開閉できる。user1 がルームを作る。`?relays=` で公開のリレーにはつながない |
| `s25-nostr-room` | NIP-53 の meeting space。ホスト(user1)とゲスト(user2)が模擬の拡張機能でログインする。ゲストにホストの space の名前、meeting の題と LIVE が出て、投稿の前からホストが一覧に名前で出る(presence)。ゲストの挙手がホストに見え、ゲストの `+` がホストの投稿に `Like: 1` と数えられ、ホストの削除でゲストの画面の投稿が削除の行になる。最後にホストが退出すると、ハブがホストの 30313(ended)でルームを終え、ゲストは `room-ended` の終わりの画面を出す。ルームは user1 が自分の試験用の鍵で作る。`--shots=<dir>` で画面を保存する |
| `s26-rooms` | 1 つのハブの 2 つのルームが混ざらない。2 つの場合を順に確かめる。1 つ目は user1 と user2 がルーム A に、user3 と user4 がルーム B に入る。2 つ目は両方のルームに user1 と user2 が入る(同じ参加者 ID)。どの参加者も同じルームの相手を一覧に出してそのメッセージを受け取り、接続を保つ。別のルームのメッセージは出ず、1 つ目の場合は別のルームの参加者も出ない。各ルームの最初の参加者がホストの鍵でルームを作る。ホストの退出でルームが終わるのを待ってから、2 つ目の場合を流す |

| `s27-room-admission` | 入室の規則と終わりの画面。作成で `live` になり、参加でき、同じ参加者 ID は `id-taken`、5 人目は `room-full`、別のホストのリンクは `unauthorized`、Login required のルームへのログインなしの参加は `unauthorized`(ログインすれば入れる)、3 つのルームがあるときの 4 つ目の作成は `no-room-slots` |
| `s28-room-timers` | 短くした時間でルームが終わる。1 人だけ(`alone`)、全員が去ってからの猶予(`empty`。そのあとリンクで来た参加者は `room-ended`)、寿命(`lifetime`)。メンバーは `room-ended` の終わりの画面を出す |
| `s29-room-nip05` | ハブの HTTPS クライアントが Node と OpenSSL のフィクスチャで NIP-05 を確かめ、ルームが開く。別の鍵を返すドメイン、302 を返すドメイン、答えないドメイン、信頼しない CA の証明書のドメイン、名前の合わない証明書のドメインの作成は `nip05-unverified` で終わる。答えないときは 2.5 秒の打ち切りで終わる。ハブのログの `why` と `err` の語も確かめる。その間も、すでに開いているルームの 2 人は接続を保ち、メッセージが届く |
| `s30-lobby` | ハブを `--lobby-port 4434` で起動し、参加画面の Rooms と Talking を確かめる。空のハブで `Rooms 0/3` と `Talking 0/12` を出す。ルームを 1 つ作ってから `visibilitychange` を送ると、取り直して `Rooms 1/3` と `Talking 1/12` を出す。ハブの統計の行の `lobby=` が 2 以上になる |
| `s31-send-failure-notice` | 大きい添付の送信中にハブを SIGTERM すると、送信側に「Not sent:」のエラートーストと Notices の履歴の行、バブルの Retry が出て、進捗バーは残らない。トーストの表示中も、390・820・1280 px の各幅で「Not sent · Retry」の行はトーストに隠れない。再起動後の Retry で添付がバイト単位で一致して届く。送信中のタブを閉じると、その添付は受信側に届かない。受信側は接続を保ち、そのあとのメッセージが届く。3 人(user1〜user3)で、添付は既定で 50 MB(`--bytes=N`)。ハブの再起動を含めて 1 分ほどで終わる。`--shots=<dir>` で画面を保存する |
| `s32-video-latency` | 映像の遅れの測定で、合否の判定には使わない。user1 が画面とカメラを送り、user2 が見る。損失なし、片道 80 ms の遅延、1 % の損失、2 % の損失と 40 ms の揺らぎ、user1 の上りの帯域の制限(損失なしで測った上りの 70 %、待ち行列 100 ms と 500 ms)の各条件で `--profile-ms`(既定 75 秒)ずつ流す。送信から描画までの遅れ(p50/p95/p99/最大)、送ったフレームと描いたフレームの数、500 ms と 1000 ms を超える止まり、ストリームのリセット、ハブの中継の統計の差分、プロキシの通過量と帯域の制限による破棄を、`report.json` と `table.md` に書く。送ったフレームごとの Track、別版、seq、送信の時刻、描画の時刻(測定の終わりまでに描かれなければ `null`)は `frames-<条件>.json` に書く。送信と描画の記録がつながらないときは失敗にする。`--profiles=clean,loss1` で条件を選び、`--cap-bps=N` で制限の帯域を直接与える。`--attach-bytes=N`(既定 0、送らない)を与えると、user1 が測定の中ほどで N バイトの添付ファイルを 1 つ送る。user2 の画面に出るまでの時間を `attachmentMs` に書き、残りの時間で出なければ `null` にする |
| `s33-share-survives-rejoin` | 共有している本人が自動で再参加しても、画面共有とカメラが止まらない。user1 が画面とカメラを送り、user2 が描画する。user1 のページから WebTransport を閉じると、ページは 1 秒後に自分で再参加する。閉じてから `--resume-max-ms`(既定 8 秒)以内に user2 が user1 の画面とカメラの新しいフレームを描き、その間 user1 のボタンが「Start sharing」に戻らず、カメラも切れないことを確かめる。1 分ほどで終わる |
| `s34-voice-uplink-cap` | 上りが狭いときに音声が届くかを測る。user1 がカメラとマイクで送り、user1 の上りを `--cap-bps`(既定 300 kbps。偽のカメラは 450 kbps ほどしか出さず、800 kbps では詰まらない)、待ち行列 `--queue-ms`(既定 100 ms)に絞る。10 秒待ってから 30 秒の間、user2 が受けた user1 の音声のフレームの数を 1 秒ごとに数え、user1 の WebTransport の `getStats()`、カメラの目標のビットレート、ストリームのリセット、帯域の制限による破棄を 1 秒ごとに `report.json` に書く。同じ間、user1 は前のチャットの表示を待って 2 秒おきにチャットを送り、user2 の画面に出るまでの時間を `chatMs` に書く(合否には使わない)。5 秒で出なければ `null` にする。`chat` の百分位数では `null` を 5000 ms と数え、その数を `chatLost` に書く。user1 が送った音声の 90 % 以上が届き、カメラの目標が制限より 60 kbps 以上低いときに合格にする |
| `s35-camera-background` | カメラの背景の処理がページのメインスレッドを塞がないかを測る。user1 がカメラ、画像の背景、マイクで送り、user2 が見る。user1 のページに 20 ms の `setInterval` を仕込む。user2 のタイルが画像の青になってから 10 秒待ち、30 秒の間を 10 秒ずつに分けて、user1 の `setInterval` が呼ばれた回数、最も遅れた呼び出しの遅れ、user1 が `sendOpusFrame` に渡した音声のフレームの数を数える。10 秒ごとに呼び出しが 450 回以上、最も遅れた呼び出しの遅れが 50 ms 未満、音声が 475 フレーム以上で、user2 がその間に user1 のカメラを 30 フレーム以上描いたときに合格にする。背景の処理をメインスレッドで行うと 10 秒あたり 43〜46 回、遅れ 226〜261 ms、音声 21〜23 フレームで、Worker に移すと 500 回、4〜10 ms、500 フレームだった |
| `s36-moqt-relay-link` | moqt:// の `relay` を持つ招待のリンクで参加できるかを確かめる。user1 がハーネスの https の URL でルームを作り、共有のリンクを読む。user2 はそのリンクだけを開く(保存した URL は https のまま)。リンクに `relay=moqt%3A%2F%2F` があり、user2 の "Server URL" が `moqt://localhost:<ポート>`、"Relay:" の表示が `localhost:<ポート>` で、参加したあと 2 人が互いを参加者の一覧に見たときに合格にする |
| `s37-raw-quic-join` | ブラウザーでない MoQT のクライアント(moq-go の `interop-client`)が、WebTransport を使わずに `moqt://` の URI で raw QUIC の参加者として入る。ハブは実行ごとに作る CA が署名した証明書と `--public-url moqt://localhost:<ポート>` で起動し、クライアントは証明書を検証する。Open のルームへの参加(host を大文字にした URI を含む)、ホストのチャットと音声の購読、拒否の各場合(Login required のルーム、ないルーム、満員のルーム、PATH のない SETUP、空の PATH、AUTHORITY のない SETUP、別の host の URI)、証明書の名前が合わないハブへの接続を順に確かめる。場合ごとに、クライアントの出力と、ハブの `moqt rooms` の行の数の動きを照らす。クライアントのバイナリを 2 つ渡す(2.6) |
| `s41-join-transport` | 「Auto」での参加にかかる時間と、どちらの伝送でつながったかの測定。user1 が直接つないでルームを作り、user2 が `--joins` 回(既定 5)、毎回新しい Chrome で参加する。user2 の WebTransport は UDP のプロキシを、QMux は同じ番号のポートの TCP の遅延プロキシを通る。`--loss-rate=1` で UDP を黙って捨て、`--delay-ms=N` で片道の遅延を両方に、`--loss-rate=0.05` で損失を UDP だけに与える(実際の経路より QMux に有利になる)。参加ごとの時間、伝送、試行の回数を `report.json` に、伝送ごとの割合、2 回以上試した参加の数、p50/p95/最大を `table.md` に書く(`--evidence-dir` を渡したとき)。つながらない参加があれば失敗にする |
| `s42-direct` | 3 人が直接の接続(WebRTC)で話す。全員がマイクを、user1 がカメラと画面も送る。参加者の一覧の経路の表示が、全員の間で `--direct-max-ms`(既定 20 秒)以内に "Direct connection" になること、`--soak-ms`(既定 20 秒)の間、直接の音声の損失・補間・バッファーが基準(`lib/directMedia.mjs` の `DIRECT_VOICE_GATES`)に収まること、その間 user1 がハブ向けの映像を 1 フレームも符号化しないこと、あとから入る user4 のページに、つながってから `--first-video-ms`(既定 2 秒)以内に user1 のカメラと画面が出ることを確かめる。`report.json` の `links` は、ページが 2 秒ごとに残す直接の接続の数(損失、NACK、PLI、止まった時間など)を、相手と種類と向きごとに足したもの。s43 も同じものを残す |
| `s43-direct-loss` | 通話の途中で直接の経路だけを切る。両方のブラウザーの候補を `lib/udpProxy.mjs` の `startPeerRelay` のポートに書き換え、そこで `--outage-ms`(既定 12 秒)の間すべてを捨てる。ページを操作しなくても、音声の途切れが `--audio-gap-ms`(既定 300 ms)以内、映像が `--video-back-ms`(既定 3 秒)以内にハブ経由で戻り、切断が終わると `--return-ms`(既定 60 秒)以内に直接の経路へ戻る。時間の基準なので、CPU が空いているマシンで実行する。空きがなければ `--video=0` で音声だけを確かめる。`hubOnlyAudioGapMs` は、そのマシンでハブの音声だけのときの途切れ(判定には使わない) |
| `s44-direct-blocked` | 使える候補の組がなく、直接の接続ができない場合。user1 は WebTransport、UDP が届かない user2 は QMux over WebSocket でハブにつながり、`--hold-ms`(既定 25 秒)の間、経路の表示は 2 人とも "Through the server" のままになる。音声の基準(`voiceGates.mjs`)、user2 に出る user1 のカメラと画面が 3 秒以上止まらないこと、両方向のチャットを確かめる。`--video=0` は映像を送らない |
| `s45-rtc-only` | MoQT を話さないブラウザー(`lib/rtcOnlyClient.mjs`。製品の画面は使わない)が、ハブの WebRTC の橋渡しに `POST /rtc` で参加する。音声、カメラ、チャットが両方向に届くこと、Login required のルームがトークンなしを 403 `unauthorized` で断り、トークンありを通すこと、満員のルームが 403 `room-full` で断ることを確かめる。つないだままの 2 回目以降のオファーも試す。ICE の再起動で、アンサーの認証情報が新しくなり、接続が新しい候補ペアに移り、退室と入室に見えないこと、あとから足したカメラと受信のセクションに映像が届くこと、画面共有の受信を止めると接続全体の受信量が半分以下に落ち、再開すると映像が戻ることである。ホストに IPv6 があれば、1 人は IPv6 でつなぐ |
| `s46-rtc-capacity` | WebRTC だけの参加者が 1〜4 人のときの、ハブの CPU とメモリの計測。Fly の `shared-cpu-1x`(80 ms ごとに 5 ms)と同じ制限を cgroup でかけた場合も測る。`--seconds`(既定 20)、`--memory`(既定 512 MiB)、`--full`(ハブの表のページをはじめからすべて使った状態にする)。root が要る。品質の合否は出さない。結果は [docs/performance/webrtc-bridge.md](../../docs/performance/webrtc-bridge.md) |
| `s47-stun-nat` | 公開サーバーと同じ設定のハブ(`WIRED_WEBRTC_STUN=1`、`--webrtc` なし、`WIRED_BIND` は 1 つのアドレス、`WIRED_NO_DF=1`)。user1 と user2 を、別々の NAT の内側に置く(`lib/natLab.mjs`。ネットワーク名前空間と iptables の MASQUERADE)。2 人がハブの STUN で外側のアドレスを知って直接つながること、直接の音声が基準に収まること、QMux で入る user3 を含めた全員にチャットが届くことを確かめる。ハブへ毎秒 600 回の Binding リクエストを送り、答えが毎秒 200 回(と最初の 200 回分)までで 32 バイトであること、その間もチャットが届くことも見る。`--stun=off` は対照で、STUN を切ると 2 人はハブを使い続ける。root が要る。フロントエンドは `NEXT_PUBLIC_STUN_URL=stun:198.51.100.1:<ポート>` でビルドする(`--pages=<ディレクトリ>` で場所を渡せる) |

ハブが SETUP の時点でセッションを閉じたとき(`room-full`、`no-such-room`、`no-room-slots`)に Chrome 146 のレンダラーが SEGV で落ちる問題は、ハブが入室を決めるまで自分の SETUP を送らず、クライアントがハブの SETUP を待ってからリクエストを開くことで直した。いま残る失敗は Chrome のブラウザープロセスの起動の失敗で、ハーネスは 1 回だけ起動をやり直す(`stabilityClient.mjs` の `launchChrome`)。

`malformed-auth`、`expired-auth`、`server-busy` は、このフロントエンドからは起こせない。フロントエンドは拡張機能が返したイベントの `created_at` が頼んだ値と違えば送らない(`nostr.ts` の `signOwnEvent`)ので、Node の署名で時刻をずらしても `expired-auth` にはならない。ハブの単体テスト(`tests/app/chatgate_test.c`)とフロントエンドの単体テストで確かめる。

## 4. そのほかの確認

ローカルのサーバーを使うものは、先に `just build build-frontend` を実行する。

| コマンド | 動作 |
|---|---|
| `./e2e/run-voice.sh --clients=4` | 4 人のチャットと音声の負荷テスト |
| `node e2e/run-prod-screenshare-check.mjs --server-url=... --cert-hash=...` | 公開中のフロントエンドと、運用者が起動済みのサーバーで画面共有を測る。前提はファイルの先頭のコメントにある |
| `node e2e/run-prod-smoke.mjs --stun=<ホスト>:<ポート>` | 公開中のページとハブが動くかを、1 台の Chrome の 2 つのコンテキストで確かめる。STUN の応答、ロビーの数、WebTransport と QMux over WebSocket のそれぞれでのルームの作成・参加・チャット・音声・カメラ・画面共有、直接の接続、ページのエラーを 1 行ずつ出し、失敗があれば 1 で終わる。ルームを使う項目には、環境変数 `MOQT_CHAT_SMOKE_KEY`(hex か nsec)と、その鍵を名乗る `--nip05=<名前>@<ドメイン>` が要る。なければそれらを SKIP とし、代わりに、その場で作った鍵での作成をハブが `nip05-unverified` で断ることを両方の伝送で確かめる。2 人は同じマシンにいるので、NAT 越えは確かめられない。`moqt-chat-smoke.yml` が、ページかハブの公開のあとに走らせる |
| `cd e2e && npm test` | ハーネスの指標の計算の単体テスト(`node --test test/*.test.mjs`) |
