# サーバー

[wired](../../README.md) › [moqt_chat](README.md) › サーバー

| 項目 | 内容 |
|---|---|
| 目的 | moqt_chat の `wired_server` のビルド、起動、設定、上限を示す |
| 読む人 | サーバーを動かす・変更するコントリビューター |
| 前提文書 | [moqt_chat](README.md) |
| 関連文書 | [MoQT の使い方](wire.md)、[フロントエンド](frontend.md)、[moqt_chat のリソース監視](../../docs/performance/monitoring.md) |

## 1. ビルドと起動

レシピは `examples/moqt_chat/justfile` にある。

| コマンド | 動作 |
|---|---|
| `just build` | リポジトリのルートで `just build` を通し、`just ninja examples/moqt_chat/server/wired_server` でサーバーを作る |
| `just up` | `just build` のあと、Docker のイメージを作ってフォアグラウンドで動かす。Ctrl-C で止まる |
| `just up -d` | 同じ動作をデタッチして行う。ログは `server/` で `docker compose logs -f` で見る |
| `just down` | コンテナを止めて消す |

Docker を使わないときは、リポジトリのルートで次を実行する。

1. `just ninja examples/moqt_chat/server/wired_server` でバイナリを作る。
2. `examples/moqt_chat/server/wired_server --public-url https://<host>:4433` を実行する。`--public-url` がないと起動しない。NIP-05 の確認には、CA のバンドル(既定 `/etc/ssl/certs/ca-certificates.crt`)と `/etc/resolv.conf` のネームサーバーを使う([5.4](#54-nip-05-の確認))。

### 1.1 コンテナ

| 項目 | 内容 |
|---|---|
| ベースイメージ | `scratch`。イメージにあるのは `wired_server` と、NIP-05 の確認に使う CA のバンドル(ダイジェストで固定した `alpine:3.24` の `/etc/ssl/certs/ca-certificates.crt`)だけである |
| バイナリ | `-ffreestanding -nostdlib -static` でリンクした静的バイナリ |
| ファイルシステム | 起動のときに CA のバンドルと `/etc/resolv.conf`(Docker が用意する)を読む。読めないときは、パスと理由を出して起動しない。自己署名の証明書は起動ごとにメモリで作る |
| ネットワーク | `network_mode: host`(`server/docker-compose.yml`)。ホストの `4433/udp` と、ロビーの `4434/udp` で直接待ち受ける。`--qmux-port` を足したときは、その TCP のポートでも待ち受ける。`command:` には入れていないので、既定では TCP を開かない |
| 引数 | `--san-ipv4 ${WIRED_SAN_IPV4:-127.0.0.1} --public-url ${WIRED_PUBLIC_URL:-https://127.0.0.1:4433} --lobby-port 4434`。ロビーのポートはフロントエンドの `NEXT_PUBLIC_LOBBY_URL` の既定値(`https://localhost:4434/`)に合わせる。`just up` は `WIRED_PUBLIC_URL` を `https://<IP SAN>:4433` にする。ドメイン名で接続させるときは `WIRED_PUBLIC_URL` を渡す |

Docker のブリッジとポートの割り当て(`-p 4433:4433/udp`)では、QUIC のハンドシェイクが終わらない。そのためホストのネットワークを使う。

`docker-compose.yml` の `build:` はディスクにある `wired_server` をイメージに入れるだけである。ソースを変えたら `just up` を使う。

### 1.2 証明書の IP アドレス

`just up` は、このホストの既定の経路の送信元アドレスを、自己署名の証明書の IP SAN にする。起動時に `cert IP SAN: ...` と出力する。ブラウザーは `https://<そのアドレス>:4433/` に接続する。

| 接続先 | 結果 |
|---|---|
| `https://<IP SAN のアドレス>:4433/` | 接続する |
| `https://localhost:4433/` | 接続する。証明書は `localhost` も含む |
| ほかの IP アドレス(`--san-ipv4` を渡したときの `127.0.0.1` を含む) | 421 を返す(RFC 9110 7.4)。Chrome は `net::ERR_METHOD_NOT_SUPPORTED` を出す |

NAT の内側では、既定の経路のアドレスはプライベートアドレスになる。クライアントが接続するアドレスを `WIRED_SAN_IPV4=<公開 IP> just up` で渡す。

### 1.3 単一プロセス

ハブはピアの表、リクエストストリーム、Object のキャッシュを 1 つのプロセスのメモリに持つ。`--workers`、`--cores`、`--ifindex` は渡さない。ワーカーごとに別のルームができる。

### 1.4 Fly.io

公開しているサーバーは Fly.io のアプリ `wired-moqt-chat` で動く。`.github/workflows/moqt-chat-deploy.yml` がバイナリをビルドしてデプロイする。

| 項目 | 内容 |
|---|---|
| イメージ | `server/Dockerfile.fly`。`Dockerfile` と同じ `scratch` に、`wired_server` と CA のバンドルだけを入れる。シェルはない。引数なしで `wired_server` を起動する |
| 設定 | すべて環境変数で渡す。`fly.toml` の `[env]` に `WIRED_BIND=fly-global-services`、`WIRED_NO_DF=1`、`WIRED_CERT`、`WIRED_KEY`、`WIRED_ALLOWED_ORIGINS`、`WIRED_WEBRTC_STUN=1` を置く。`WIRED_PORT`、`WIRED_LOBBY_PORT`、`WIRED_PUBLIC_URL` はワークフローが `flyctl deploy --env` で渡す |
| リポジトリの変数 | `MOQT_CHAT_HOST`(公開するホスト名)、`MOQT_CHAT_PORT`(UDP のポート)、`MOQT_CHAT_LOBBY_PORT`(ロビーの UDP のポート)、任意の `MOQT_CHAT_STUN_URL`(`docs.yml` だけが使う、別の STUN サーバーの URL。なければこのサーバー自身を使う。[フロントエンド 3](frontend.md#3-開発とデプロイ))。ワークフローは 2 つのポートが 1〜65535 で互いに違うことを確かめ、`fly.toml` の 1 つ目の `[[services]]` の `internal_port` と `port` を `MOQT_CHAT_PORT` に、2 つ目を `MOQT_CHAT_LOBBY_PORT` に書き換える。Fly.io は UDP のポートを変換しないので、1 つのサービスの 2 つの値は同じにする。どちらのサービスも `auto_stop_machines = "off"` で、止めない。Fly.io の自動停止は UDP だけのサービスには働かない。2026-12-05 に `"stop"` と `min_machines_running = 0` で試したところ、接続が 1 つもない状態が 35 分続いてもマシンは止まらなかった。Pages のフロントエンドの既定の接続先とロビーの URL(`docs.yml`)も同じ変数から作る |
| シークレット | `FLY_API_TOKEN`(このアプリのデプロイ用トークン)。証明書は `moqt-chat-cert.yml` が `DUCKDNS_TOKEN` で発行し、Fly のシークレット `TLS_CERT_B64` / `TLS_KEY_B64` に入れる。`fly.toml` の `[[files]]` が `/certs` に書き出す |
| デプロイのきっかけ | `main` への push で、`src/**`、`examples/moqt_chat/server/**`、`justfile`、`scripts/just/**`、`scripts/gen_ninja.sh`、`flake.nix`、`flake.lock`、ワークフロー自身のどれかが変わったとき。手動の実行(`workflow_dispatch`)と、証明書の更新のあとにも走る。デプロイと証明書の更新は並べて走らせず、順に実行する |
| 証明書の更新 | `moqt-chat-cert.yml` は新しい証明書をシークレットに入れるだけで、マシンを再起動しない(`--stage`)。続けて `moqt-chat-deploy.yml` を呼び出してデプロイする。そのため再起動はいつも、変数を渡したデプロイになる |
| 公開のあとの確認 | `moqt-chat-smoke.yml` が、`docs.yml` か `moqt-chat-deploy.yml` の成功のあとに、公開中のページでハブに入って確かめる([e2e 4](e2e.md#4-そのほかの確認))。何もデプロイしない。ルームを作って音声と映像まで確かめるには、ほかに使わない Nostr の鍵をシークレット `MOQT_CHAT_SMOKE_KEY` に、その鍵を名乗る NIP-05 のアドレスを変数 `MOQT_CHAT_SMOKE_NIP05` に置く。なければ、接続とサインインの確認までになる |

Fly.io のネットワークは、UDP と TCP で扱いが違う([UDP と TCP](https://fly.io/docs/networking/udp-and-tcp/)、[サービスのハンドラー](https://fly.io/docs/networking/services/))。

| 項目 | UDP(QUIC、WebRTC) | TCP(QMux、`POST /rtc`) |
|---|---|---|
| 経路 | パケットをそのまま転送する。ポートは変換しない | Fly Proxy が接続を受け、マシンへ別の接続を開く |
| クライアントのアドレス | 送信元のアドレスとして見える | 見えない。ハンドラーなしの TCP では、どの接続もプロキシーのアドレスになる |
| 待ち受けるアドレス | `fly-global-services` に bind し、応答もそこから出す。専用の IPv4 が必要である | `fly-global-services` には bind できない。サーバーは `::` で待つ |
| IPv6 | 公開の IPv6 では UDP が届かない。`--webrtc-ip6` を渡しても候補は使われない | 届く |
| パケットの大きさ | 転送の途中で WireGuard などのヘッダーが付くので、イーサネットの 1500 バイトより小さい。大きさは保証されない。DF を付けた大きいデータグラムは消えるので、`WIRED_NO_DF=1` を渡す | TCP が合わせる |

クライアントのアドレスは、`POST /rtc` のオファーの数の上限と接続を待つ枠の上限([5.6](#56-webrtc-の参加))に使う。Fly.io で `--webrtc` を使うときは、次の 2 つを同じデプロイで行う。今の `fly.toml` はどちらもしていない。

1. TCP のサービスの `[[services.ports]]` に `handlers = ["proxy_proto"]` を足す。プロキシーが接続の先頭にクライアントのアドレスを書く。既定はバージョン 1 で、`proxy_proto_options = { version = "v2" }` を足すとバージョン 2 になる。サーバーはどちらも読む
2. `WIRED_QMUX_PROXY` に、プロキシーが接続してくるアドレスの範囲を渡す。Fly.io の文書はこの範囲を明記していないので、動いているマシンで確かめてから決める。`::/0` のような広い範囲は、プロキシーを通らない接続がアドレスを自由に名乗れるので渡さない

片方だけでは、TCP 側のすべての接続が失敗する。

リポジトリの変数を変えても、どちらのワークフローも走らない。変数(`MOQT_CHAT_LOBBY_PORT` を含む)を変えたあとは、`moqt-chat-deploy.yml` と `docs.yml` の両方を手動で実行する。Pages の接続先は `docs.yml` が作るので、`main` への push でも更新される。

## 2. 設定

| フラグ / 環境変数 | 既定値 | 動作 |
|---|---|---|
| `--port N` / `WIRED_PORT` | 4433 | UDP のポート。1 から 65535 の 10 進数でないと使い方のエラーで終了する |
| `--bind ADDR` / `WIRED_BIND` | なし(`::` で IPv4 と IPv6 の両方を受ける) | 待ち受けるソケットを、この IPv4 アドレスだけに bind する。応答もこのアドレスから出る。`a.b.c.d` の形でない値はホスト名として `/etc/hosts` で引き、名前が完全に一致する最初の IPv4 の行のアドレスを使う。Fly.io では `fly-global-services` を渡す。形式が正しくないときと、`/etc/hosts` に名前がないときは使い方のエラーで終了する |
| `--no-df` / `WIRED_NO_DF` | なし(DF を立てる) | 送る UDP の IPv4 の DF ビット(途中で分割するなという印)を下ろし、UDP のペイロードを 1200 バイト(IPv4 のパケットで 1228 バイト)より大きくしない。WebRTC のデータチャネルも同じで、経路 MTU を探索しない。MTU がそれより小さいパスでは途中で分割されて届く。RFC 9000 14 から外れる、明示して選ぶ設定。ICMP を返さずに大きな DF 付きのデータグラムを捨てるパスのために置く。Fly.io の UDP の出口がそうで、`fly.toml` が `WIRED_NO_DF=1` を渡す。`WIRED_NO_DF` は `1` で有効、`0` で無効、ほかの値は使い方のエラーになる。`--ifindex` と一緒に渡すと使い方のエラーで終了する |
| `--san-ipv4 a.b.c.d` / `WIRED_SAN_IPV4`(`just up` だけが読む) | 127.0.0.1(`just up` ではこのホストのアドレス) | 自己署名の証明書の IP SAN。ほかの IP アドレスへの WebTransport の CONNECT には 421 を返す |
| `--cc cubic\|bbr\|newreno` | `cubic` | 新しい接続の輻輳制御。ほかの値は使い方のエラーで終了する |
| `--cert PATH` / `WIRED_CERT` | なし(メモリの自己署名の証明書) | 送る証明書チェーンの PEM。リーフを先頭に置く |
| `--key PATH` / `WIRED_KEY` | なし | 証明書の P-256 の秘密鍵の PEM。`--cert` と一緒に必要 |
| `WIRED_ALLOWED_ORIGINS` | なし(すべての Origin を受ける) | カンマ区切りの Origin の一覧(例 `https://chat.example,https://hakkadaikon.github.io`)。ほかの Origin からの WebTransport の CONNECT には 403 を返す(draft-ietf-webtrans-http3-15 3.1) |
| `--lobby-port N` / `WIRED_LOBBY_PORT` | なし(ロビーを開かない) | ロビー([MoQT の使い方 2.4](wire.md#24-ロビー))を待ち受ける UDP のポート。両方あるときはフラグを使う。1 から 65535 の 10 進数で `--port` と違う値でないと、使い方のエラーで終了する。0 もエラーになるので、ロビーを開かないときはフラグも環境変数も渡さない。起動時に `moqt lobby: port N` と出力する |
| `--goaway-uri URI` / `WIRED_GOAWAY_URI` | なし(同じ URI に再接続する) | 終了時の GOAWAY に入れる New Session URI。8192 バイトまで。ルームにいないセッションには値をそのまま送り、ルームの参加者には `?room=&host=` を付けて送る。`moqt://` の URI も書け、フロントエンドが https の URL に直して再接続する。`wss://` の URI はブラウザーを QMux over WebSocket へ移し、`https://` の URI は WebTransport へ戻す |
| `--qmux-port N` / `WIRED_QMUX_PORT` | 0(TCP を開かない) | QMux(draft-ietf-quic-qmux-02)を待ち受ける TCP のポート。両方あるときはフラグを使う。TLS の ALPN で `moqt-NNqx` を選び、受けるドラフトは raw QUIC と同じである。0 から 65535 の 10 進数でないと、使い方のエラーで終了する。UDP と別のプロトコルなので `--port` と同じ値でもよい。起動時に `moqt qmux: tcp port N, ws path P` と出力する。同梱のフロントエンドは、公開 URL(`--public-url`)と同じ host と port の `wss://` に接続する。ブラウザーから QMux で参加させるときは、このポートを公開 URL のポートと同じにする |
| `--qmux-ws-path P` / `WIRED_QMUX_WS_PATH` | `/` | QMux over WebSocket(draft-lcurley-qmux-websocket-01)の Upgrade を受けるパス。`--qmux-port` なしで渡すと、使い方のエラーで終了する。ブラウザーは `wss://<host>:<qmux-port><P>` に接続する。同梱のフロントエンドはパス `/` に接続するので、ブラウザーから QMux で参加させるときは既定の `/` のままにする。`/` で始まらないときと、`?`、`#`、空白を含むときは使い方のエラーで終了する |
| `--qmux-proxy LIST` / `WIRED_QMUX_PROXY` | なし(プロキシーを使わない) | TCP のポートの手前に置いたプロキシーの、アドレスかプレフィックスのカンマ区切りの一覧(8 個まで。`10.0.0.1,fdaa::/16` など)。渡すと、TCP の接続をこの一覧のアドレスからだけ受け、TLS の前に PROXY protocol のヘッダー(バージョン 1 か 2、[仕様](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt))を必ず求める。ヘッダーにあるクライアントのアドレスを、WebRTC のオファーの上限に使う。ヘッダーは認証されないので、一覧のアドレスからはプロキシーだけが接続できるようにする。形の違う値では起動しない |
| `--qmux-h3` | オフ | HTTP/3 over QMux(draft-kazuho-httpbis-http3-over-qmux-00)の ALPN `h3qx-02` を TCP 側に足す。この接続の HTTP リクエストは SDK の `wired_srvrun_handler.http` に届き、ハンドラーがない chat サーバーでは 501 を返す。`--qmux-port` なしで渡すと、使い方のエラーで終了する |
| `--public-url URL` / `WIRED_PUBLIC_URL` | なし(必須) | ブラウザーが接続する URL の scheme と authority。`https://host[:port]`(例 `https://chat.example:4433`)か `moqt://host[:port]`(例 `moqt://chat.example:4433`)で渡し、パス、クエリー、フラグメントは付けない。`moqt://` の URI は正規形(`moqt://host:port`)をログに出し、https の形(`:443` は書かない)に直して使う。NIP-98 の `u` と比べる([MoQT の使い方 2.1](wire.md#21-setup-の-authorization-token))。raw QUIC のクライアントが SETUP の AUTHORITY で名乗る `host:port` も、この値の host と port で決まる([5.5](#55-raw-quic-の参加))。ないと起動しない |
| `--nip05-ca PATH` | `/etc/ssl/certs/ca-certificates.crt` | NIP-05 の確認で信頼する CA のバンドルの PEM。読めないときと、使えるルート証明書が 1 つもないときは起動しない |
| `--nip05-resolver a.b.c.d:port` | `/etc/resolv.conf` の最初の `nameserver`(IPv4 か IPv6、ポート 53) | NIP-05 のドメインを引く DNS サーバー。フラグは IPv4 だけを受け付ける。既定のネームサーバーが見つからないと起動しない |
| `--nip05-e2e-pin 127.x.x.x:port` | なし | e2e の試験専用。DNS が返したアドレスがこのアドレスと同じときだけ、確認の接続先をこのポートにする。ループバックだけを受け付け、警告をログに出す |
| `--room-lifetime S` | 18000(5 時間) | ルームを作ってから終えるまでの秒数 |
| `--room-alone-timeout S` | 1800(30 分) | 1 人だけの状態がこの秒数続くとルームを終える |
| `--room-empty-grace S` | 60 | だれもいない状態がこの秒数続くとルームを終える |
| `--room-allow LIST` | なし(だれでも作れる) | ルームを作れる NIP-05 のドメインか公開鍵(64 桁の hex)のカンマ区切りの一覧 |
| `--webrtc` / `WIRED_WEBRTC` | オフ | WebRTC のブリッジ([5.6](#56-webrtc-の参加))を動かす。`--qmux-port` が必要で、ないと起動しない。環境変数は `1` で有効、`0` で無効、ほかの値では起動しない(ほかの 2 つのスイッチも同じ) |
| `--webrtc-ip a.b.c.d` / `WIRED_WEBRTC_IP` | `--san-ipv4`、なければ `--bind` | ブラウザーが UDP のポートに届く IPv4 アドレス。アンサーの ICE 候補になる。IPv4 と IPv6 のどちらのアドレスも決まらないと起動しない |
| `--webrtc-ip6 ADDR` / `WIRED_WEBRTC_IP6` | なし | ブラウザーが UDP のポートに届く IPv6 アドレス。アンサーの ICE 候補になり、IPv4 の候補より優先される。`[ ]` は付けない。IPv4 だけで待ち受ける `--bind` と一緒に渡すと起動しない |
| `--webrtc-loopback` / `WIRED_WEBRTC_LOOPBACK` | オフ | 上の 2 つのアドレスに 127.x と `::1` を許す。届くのは同じホストのブラウザーだけなので、手元の試験にだけ使う |
| `--webrtc-stun` / `WIRED_WEBRTC_STUN` | オフ | UDP のポートで STUN の Binding リクエストに答える(全体で毎秒 200 回まで)。`--webrtc` がなくても使える |
| `--qlog PATH` | なし | qlog の出力先 |
| `--keylog PATH` | なし | NSS の鍵ログの出力先 |

### 2.1 証明書の再読み込み

`--cert` と `--key` を渡したときは、`kill -HUP <pid>` で両方のファイルを読み直す。`--cores` で起動したサーバーは読み直さず、停止する。

| 対象 | 使う証明書 |
|---|---|
| 再読み込みのあとに開いた接続 | 新しい証明書 |
| 開いている接続 | 変わらない |
| 読み込みに失敗したとき | 古い証明書のまま |

### 2.2 自己署名の証明書のフィンガープリント

起動時に、自己署名の証明書の SHA-256 フィンガープリントを出力する。

```
cert sha-256 fingerprint: b4:6d:57:7b:de:f6:70:d6:f1:f9:e9:91:c3:a3:6a:db:15:e8:7d:39:34:24:a4:54:89:ed:de:43:22:39:70:88
```

証明書の有効期間の起点は UTC の日の始まりである(`day_start_secs`、`main.c`)。同じ UTC の日に再起動してもフィンガープリントは変わらず、フロントエンドの自動再参加は同じハッシュを使い続ける。UTC の 0 時を過ぎるとフィンガープリントが変わるので、そのときは今の起動のログから写す。

## 3. ハブの上限

サーバーは SDK を `-DWIRED_PROFILE_MOQT_ROOM`(`src/common/profile/moqt_room.h`)でビルドしたものを使う(`just ninja examples/moqt_chat/server/wired_server`、オブジェクトは `build/profile/moqt_room/`)。下の値はこのプロファイルの値で、SDK の既定は Track 5、リクエストストリーム 128 / 32、fill 8 + 8、WebTransport の双方向 24 本と単方向 6 本である。

| 項目 | 値 | 上限を超えたとき |
|---|---|---|
| Object のキャッシュ | 2 MiB(`CHATSRV_CACHE_BYTES`)。全 Track で 1 つの領域を使い、古い Group から丸ごと捨てる | 2 MiB を超える Group(2 MiB を超える添付ファイル)はキャッシュしない。途中参加の履歴にも入らない |
| ルーム | 3(`WIRED_MOQT_CHAT_MAX_ROOMS`)、1 つのルームに 4 人 | 4 つ目の作成を `no-room-slots`、5 人目を `room-full` で断る |
| 接続 | 20(`scripts/just/flags.sh` のプロファイルのフラグ)。ロビーのポートがあると、ルームの接続が 16(3 ルーム × 4 人と予備 4)、ロビーが 4(`CHATLOBBY_CONNS`)を使う。ロビーのポートがないと、ルームの接続が 20 をすべて使う | 新しい接続を断る。ブラウザーには理由が届かず、再接続を続ける |
| ロビーのセッション | 1 つの接続に 1 つ。開いてから 10 秒で閉じる([MoQT の使い方 2.4](wire.md#24-ロビー)) | 2 つ目の WebTransport のセッションを断る |
| 名前空間 | セッションのルームの下だけ([MoQT の使い方 2.3](wire.md#23-ルームへの閉じ込め)) | 告知と購読を UNAUTHORIZED で拒否する |
| リクエストストリーム | ハブ全体で 640(`WIRED_MOQTRUN_MAX_REQS`)、セッションあたり 73(`WIRED_MOQTRUN_MAX_REQS_PER_SESSION`。46 と途中参加の fill 27) | 新しいリクエストストリームを EXCESSIVE_LOAD でリセットする |
| ハブが開く PUBLISH(SUBSCRIBE_TRACKS への応答。フロントエンドは使わない) | 上の 640 のうち、セッションあたり 73。クライアントが開くリクエストとは別に数える | その Track の PUBLISH を送らず、PUBLISH_SKIPPED を送る |
| 終わった購読のリクエストストリーム | PUBLISH_DONE と FIN を送れるまで 10 秒(`WIRED_MOQTREL_STALL_MS`) | ストリームを両方向とも止め、枠を空ける。そのあとに届いたデータは捨て、セッションは続く |
| fill | 41 スロットと待ちの 41 スロット(`WIRED_MOQTRUN_MAX_FETCHES`) | [MoQT の使い方 4.1](wire.md#41-fill-の枠が足りないとき) |
| 発行者を待つ SUBSCRIBE | ハブ全体で 90(`WIRED_MOQTRUN_MAX_RDV`)、セッションあたり 30(`WIRED_MOQTRUN_RDV_PER_SESSION`) | SUBSCRIBE を EXCESSIVE_LOAD で拒否する |
| 参加者あたりの Track | 12(`WIRED_MOQTRUN_MAX_TRACKS_PER_PEER`) | PUBLISH を拒否する |
| WebTransport のストリーム | 1 セッションでクライアントの双方向 47 本、単方向 9 本(`H3SETTINGS_WT_INIT_STREAMS_BIDI_VALUE`、`_UNI_VALUE`) | 超えたセッションを WT_FLOW_CONTROL_ERROR で閉じる |

キャッシュは全ルームの全 Track で共有する。各 Track の小さい Group は、新しいものから 32 KiB まで(全 Track の合計で 512 KiB まで)、映像があっても残る。チャットの文はこれに入る。ただし、各 Track の最新の Group(映像では送信中の 2 秒分)も同じ扱いなので、その合計が 2 MiB に収まらないと、この分も消える。1 Mbit/s のカメラ 4 本と 2.5 Mbit/s の画面共有 1 つなら残り、画面共有が 2 つになると約 3 秒で消える([計算の条件](../../docs/performance/tuning/moqt-hub.md#33-track-ごとに残す分))。添付ファイルと、枠を超えた古い履歴は映像に押し出される。あるルームの映像が、別のルームの分を押し出すこともある。リクエストストリームと fill の枠もハブ全体で 1 つなので、混んだルームはほかのルームの途中参加を遅らせることがある。

### 3.1 リクエストストリームの数

4 人のルームで、1 つのセッションが同時に開くリクエストストリームの最大は 46 である。fill は SUBSCRIBE のリクエストに乗るので、別の枠を使わない。

| リクエスト | 数 | 内訳 |
|---|---|---|
| PUBLISH | 12 | チャット、音声、`screen`、`screen-lo`、`camera`、`nostr-presence`、`nostr-30312`、`nostr-30313`、`nostr-react` と、ほかの 3 人それぞれに宛てた `signal/<to>` |
| PUBLISH_NAMESPACE | 3 | `<id>`、`<id>/screen`、`<id>/camera` |
| SUBSCRIBE_NAMESPACE | 1 | `wired/moqt_chat/<room>` |
| SUBSCRIBE | 30 | ほかの 3 人 × 10 Track(自分に宛てた `signal/<to>` を含む。Auto で `screen` と `screen-lo` の両方を購読するとき) |
| 合計 | 46 | 1 つのルームで 184 |

セッションあたりの上限 73 とハブ全体の上限 640(3 ルームで 552 と途中参加の fill 81)に収まる。参加者 ID を 4 つにしているのはこの上限のためである。

## 4. GOAWAY による再起動

SIGTERM(`docker compose stop`、`kill <pid>`)を受けると、サーバーは次の順に動く。

```mermaid
sequenceDiagram
    participant O as operator
    participant H as hub
    participant C as browser
    O->>H: SIGTERM
    H->>H: stop accepting connections
    H->>C: GOAWAY (WIRED_GOAWAY_URI, timeout 2 s)
    C->>H: reconnect (new URI if given)
    H-->>C: refused while draining
    H->>H: exit after ~5 s drain
    C->>H: reconnect with back-off until the new hub answers
```

| 項目 | 値 |
|---|---|
| GOAWAY のタイムアウト | 2000 ms(`CHATSRV_GOAWAY_TIMEOUT_MS`、`srv/chatsrv_goaway.c`)。過ぎても開いているセッションはハブが閉じる |
| SDK のドレイン | 5 秒(`SRVRUN_DRAIN_MS`) |
| 再接続の間隔 | 1、2、4、8、10 秒(`reconnectDelayMs`、`useMoqtChat.ts`)。5 回で止める |

ブラウザーは GOAWAY か WebTransport のドレインを受けるとすぐに再接続し、新しいセッションですべてを配信、告知、購読し直す。同じ UTC の日の再起動では、フィンガープリントが同じなので固定したハッシュがそのまま使える。

## 5. ルーム

ハブは最大 3 つのルームを持ち、1 つのルームに 4 人まで入れる。ルームは名前空間 `wired/moqt_chat/<room>/...` で、ハブはセッションをそのルームの中に閉じ込める([MoQT の使い方 2.3](wire.md#23-ルームへの閉じ込め))。コードは `server/room/`、`server/gate/`、`server/nip05/` にあり、`server/room/chatroom.h` の先頭にファイルの分担がある。

### 5.1 作成と参加

| 場合 | ハブの動作 |
|---|---|
| `?room=&host=` のない接続 | すぐに閉じる |
| SETUP を 5 秒以内に送らない | 理由なしで閉じる |
| 作成 | NIP-98 のトークンに `nip05` と `wired-room` のタグがあり、署名者がリンクの `host` と同じ。ルームは「確認中」で始まり、作成者だけが入れる。NIP-05 を確かめられると開く([5.4](#54-nip-05-の確認))。3 秒以内に確かめられなければ `nip05-unverified` で終える |
| 参加 | 開いているルームで、`host` がルームのホストと同じ。Login required のルームはトークンが要る |
| raw QUIC の参加 | トークンなしで、開いている Open のルームにだけ入れる([5.5](#55-raw-quic-の参加)) |
| 作成の制限 | 確認中か開いているルームは、作成者の公開鍵ごと、NIP-05 のドメインごとに 1 つ。`--room-allow` があれば、そこに載ったドメインか公開鍵だけが作れる |
| NIP-98 の確認 | BIP-340 の検証は 25 ms ごとに 8 回まで。超えたら `server-busy`。使ったトークンの id は、入室を認めたときだけ記録する |

参加者 ID の引き継ぎ: 鍵のある参加者が同じ鍵で 2 つめのセッションを開くと(WebTransport と QMux over WebSocket の切り替え、強制終了のあとの入り直し)、2 つめは重なりの席に入る。この席は人数、満員の判定、`moqt rooms` の数に入らないので、満員のルームでも入れる。2 つめのセッションが同じ参加者 ID で PUBLISH すると、ID は新しいセッションに移り、古いセッションはどの ID も名乗れなくなる。古いセッションは閉じるまで席に残り、閉じても `leave` は出ない。ハブは新しい PUBLISH に購読者を移し、古いセッションの名前空間を取り下げるだけで、NAMESPACE_DONE は送らないので、ほかの参加者には退室が見えない。重なりの席を持つ間、新しいセッションは古いセッションの ID しか名乗れず、ほかの ID を名乗ると `id-taken` で閉じる(古いセッションは残る)。新しいセッションが先に閉じると、古いセッションを `replaced` で閉じる。同じ鍵の 3 つめのセッションは、ID がもう移っていれば古いセッションを `replaced` で閉じて入れ替わり、切り替えの途中(ID がまだ移っていない)なら `room-full` になる。満員のルームの重なりの席は 1 つなので、切り替えられるのは一度に 1 人で、2 人めは `room-full` になる。そのクライアントは古いセッションのまま続ける。別の鍵と鍵のないゲストには `id-taken` を返す。

ログはトークンを出さない。出すのは次の行である。

```
moqt room: create qJ3AFX slot=0 mode=open
moqt room: nip05 qJ3AFX slot=0 ok=1 why=ok err=none status=200
moqt room: live qJ3AFX slot=0 nip05=ok
moqt room: end qJ3AFX slot=0 host
moqt rooms: admitted=5 refused malformed-auth=0 ... room-full=1 id-taken=1 ... lobby=12 lobby_busy=0
```

`nip05` の行は確認の結果である。`why` は判定の理由で、`ok`、`mismatch`(別の鍵)、`no-name`(名前がない)、`bad-json`(JSON として読めない)、`fetch`(200 の応答を得られない)のどれかである。`err` は `wired_https_err` の名前(`none`、`dns`、`connect`、`tls`、`cert`、`policy`、`http`、`too-large`、`timeout`、`status`)で、`status` は HTTP の状態コードである。`end` のあとの語は終えた理由で、`nip05`、`host`(ホストの 30313 の ended)、`lifetime`、`alone`、`empty` のどれかである。

`moqt rooms` の行の `lobby` は開いたロビーのセッションの数で、`admitted` には入らない。`lobby_busy` は、ロビーのポートで断った新しい接続の Initial のデータグラムの数で、接続の数とは違う。ロビーの枠が埋まっている間と、終了のドレインの間に断ったものが入る。

### 5.2 ルームの終わり

| 理由 | 条件 | 閉じるときの理由 |
|---|---|---|
| ホストが終える | ホストの鍵で入室したセッションが送る、ホストが署名した 30313 の `status=ended`(ホストが Leave を押したとき)。ほかの参加者が送ったものは読まない。`created_at` が部屋の作成より前のものと、ハブの時計より 30 秒(`CHATROOM_HOST_SKEW_S`)を超えて先のものは無視する | `room-ended` |
| 寿命 | 作成から `--room-lifetime`(5 時間) | `room-ended` |
| 1 人だけ | 1 人の状態が `--room-alone-timeout`(30 分)続く | `room-ended` |
| だれもいない | 0 人の状態が `--room-empty-grace`(60 秒)続く。作成者の回線が一瞬切れても終わらないための猶予 | (メンバーはいない) |
| NIP-05 | 3 秒以内に確かめられない | `nip05-unverified` |

ルームを終えるとき、ハブはメンバー全員のセッションを理由付きで直接閉じる。GOAWAY は送らない。クライアントは終わりの画面を出し、再参加しない。開いた(live になった)ルームの ID は、終えてから 60 秒間(`CHATROOM_GONE_MS`)作り直せない。閉じる知らせを受け取れずに再接続したホストのページが作成のタグ付きで来ても、`room-ended` で断る。この間は、作成のタグのない参加者(空になって終えたルームに遅れて来た参加者を含む)や、ホストが合わない作成も、ほかの確認より先に `room-ended` で断る。この確認は `?host=` を見ない。ルーム ID は招待を受けた人しか知らないので、終わったと伝えても漏れるものはない。確認中のまま終えたルーム(NIP-05 の失敗を含む)は記録せず、すぐに作り直せる。記録は 6 件(ルームの上限の 2 倍)までで、満杯なら最も古いものから消す。

ハブは、ホストの鍵で入室したセッションが送る 30313 だけを読む。ほかの参加者がホストの `ended` を流し直しても、ルームは終わらない。

ホストの 30313 も、ハブの時計より 30 秒を超えて先の日時なら無視する。この 30 秒は、作り直せない期間の 60 秒より短い。そのため、ハブが一度受け付けた `ended` をホストのセッションがもう一度送っても、同じ ID で作り直したルームは終わらない。

ホストの時計が 30 秒を超えて進んでいると、Leave を押してもルームは終わらない。ルームは「1 人だけ」、「だれもいない」、「寿命」のどれかの条件で終わる。

### 5.3 制限

| 制限 | 内容 |
|---|---|
| 再起動でルームが終わる | ルームはメモリにしかない。ハブを再起動すると、すべてのルームが消える。作成したページが同じタブのまま再接続すると、同じ ID のルームを作り直す。それより先に再接続した参加者は `no-such-room` の終わりの画面を出すので、ルームが開いてから参加し直す |
| 強制終了した参加者 | 強制終了したブラウザーのセッションは、QUIC のアイドルタイムアウト(30 秒。サーバーが広告する max_idle_timeout、`STP_DEFAULT_IDLE_TIMEOUT_MS`)まで残る。鍵のある参加者は、同じ鍵の新しいセッションで入り直すと参加者 ID を引き継ぐ([5.1](#51-作成と参加) の引き継ぎ)。さらに入り直すと、ID を手放した古いセッションを `replaced` で閉じて入れ替わる。鍵のないゲストは引き継がず、次の空いている ID で入り直す。満員のルームでは、古いセッションが消えるまで `room-full` になる |
| 容量とキャッシュの共有 | リクエストストリーム、fill の枠、Object のキャッシュはハブ全体で 1 つである。混んだルームがほかのルームの途中参加を遅らせ、履歴を押し出すことがある(3 章) |
| ドメインを多く持つ人 | 作成の制限はドメインごとに 1 つなので、ドメインを 3 つ持つ人は 3 つのルームを 5 時間ふさげる。ほかの人のドメインを名乗った作成は、照合の 3 秒の間そのドメインをふさぐ。運用者は `--room-allow` で作れる人を絞れる |
| NIP-05 への依存 | ルームの作成には、作成者のドメインの `/.well-known/nostr.json` が要る。届かないと、作成は `nip05-unverified` で終わる。すでに開いているルームには影響しない |
| NIP-05 のサーバー | TLS 1.3 で `TLS_AES_128_GCM_SHA256` と X25519 を受け付けるサーバーだけを確かめられる。TLS 1.2 だけのサーバーのドメインでは作成できない |
| 接続の上限 | ルームの接続は 16(ロビーのポートがないときは 20)である(3 章)。満杯の間に来た接続には理由を返せない |

### 5.4 NIP-05 の確認

ハブは作成のたびに、SDK の HTTPS クライアント(`wired_https_get`)で `https://<ドメイン>/.well-known/nostr.json?name=<ローカル部>` を 1 回取りに行く(`server/nip05/chatnip05.c`)。ローカル部とドメインは小文字にし、使える文字を限ってから URL に入れる(5.1)。

| 項目 | 内容 |
|---|---|
| 開く条件 | 状態コードが 200 で、本文の `names` のローカル部の値が作成者の公開鍵(小文字の hex)と同じ。リダイレクト(3xx)も含め、ほかはすべて失敗 |
| 時間 | DNS、TCP、TLS、HTTP を合わせて 2.5 秒。ルームの 3 秒より先に失敗として終える |
| 本文 | 64 KiB まで。`names` 以外のメンバーには RFC 8259 のどの値も置ける。文字列は正しい UTF-8 で、入れ子は 8 段までとする |
| 接続先の制限 | https で 443 番だけ。IP アドレスのリテラル、ポート、ユーザー情報は拒む。DNS が返した最初のアドレスが私的なアドレス(10/8、127/8、169.254/16 など)なら接続しない |
| 確認中にルームが終わったとき | 次のステップで確認を打ち切り、ソケットを閉じる |
| キャッシュ | なし。作成のたびに取りに行く |

### 5.5 raw QUIC の参加

ハブは WebTransport と同じ UDP のポートで、HTTP/3 を介さない raw QUIC の MoQT セッションも受ける。クライアントは TLS の ALPN で `moqt-NN` を提示する。受けるドラフトは WebTransport と同じである([MoQT の使い方 1](wire.md#1-ドラフトの選択))。コードは `server/cli/chatcfg_raw.c`、`server/gate/chatadmit_raw.c`、`server/room/chatroom_guest.c` にある。

| 項目 | 内容 |
|---|---|
| 接続先 | `moqt://<host>:<port>/?room=<id>&host=<hex>`。クライアントは `<host>:<port>` を SETUP の AUTHORITY で、`/?room=<id>&host=<hex>` を PATH で送る |
| authority | `--public-url` の host と port。scheme が https でも moqt でも同じで、port がなければ 443 になる。クライアントの AUTHORITY とは正規形で比べるので、host の大文字と小文字の違いは問わない |
| 入れるルーム | 開いていて(`live`)、Login required でなく、空席があり、`host` がルームのホストと同じルーム。ルームは作れない |
| トークン | 要らない。ハブは raw QUIC のセッションのトークンを読まない |
| 席 | WebTransport の参加者と同じ、ルームの 4 つの席を使う |
| ロビーのポート | raw QUIC の接続を `invalid-path` で断る |

起動時に、ハブは比べる authority を出力する。

```
raw QUIC authority: chat.example:4433
```

`--public-url` の port がクライアントの接続する port と違うと、raw QUIC のクライアントはすべて INVALID_AUTHORITY(0x19)で閉じられる。別の host を名乗ったクライアントも同じである。ハブはこの比較をルームの確認より先に行うので、`moqt rooms` の行の `admitted`、`invalid-path`、`invalid-authority` はどれも進まない。上の行で値を確かめる。

断るときのコードと理由は [MoQT の使い方 2.5](wire.md#25-raw-quic-のセッション) にある。ルームの確認で断った数は、`moqt rooms` の行の `invalid-path` と `invalid-authority` に入る。

次のものは実装していない。

- Login required のルームへの raw QUIC の参加
- SVCB、SRV、mDNS による発見と ECH。クライアントには host と port を URI で渡す
- 国際化ドメイン名の変換。非 ASCII の host を名乗る AUTHORITY は、設定した authority と一致しないものとして閉じる

moqt の URI の扱いの全体は [draft-jennings-moq-uri の台帳](../../docs/features/draft-jennings-moq-uri.md) にある。

### 5.6 WebRTC の参加

`--webrtc` を付けると、MoQT も WebTransport も話さないブラウザーが、標準の WebRTC(RFC 8825)だけで参加できる。オファーを HTTPS の POST で送ると、ブリッジがハブの中に MoQT draft-23 のセッションを 1 つ作る。ルームの確認、席、参加者 ID、ルームの終わりの規則は、ほかの参加者と同じである。送る形は [MoQT の使い方 2.6](wire.md#26-webrtc-の参加) にある。

```mermaid
sequenceDiagram
    participant B as browser
    participant R as bridge
    participant H as hub
    B->>R: POST /rtc (TCP, offer)
    R->>H: SETUP, PUBLISH
    H->>R: admitted
    R->>B: 200 (answer)
    B->>R: ICE, DTLS (UDP)
    R->>H: PUBLISH_NAMESPACE, SUBSCRIBE
    B->>R: RTP, data channel
```

| 項目 | 内容 |
|---|---|
| 開けるポート | TCP は `--qmux-port`、UDP は `--port`。UDP は QUIC と同じポートを使い、最初のバイトで見分ける(RFC 9443)。アンサーが示す候補は `--webrtc-ip` と `--webrtc-ip6` のアドレスと `--port` なので、途中でポートを変換してはならない |
| プロセス | 1 つだけ。1 つのブラウザーのデータグラムを同じプロセスが受ける必要があるので、`--workers` と `--cores` を一緒に渡すと起動しない |
| `WIRED_ALLOWED_ORIGINS` | POST の Origin にも同じ一覧を使う。一覧がないと、別の Origin のページはアンサーを読めない。フロントエンドを別の Origin から配るときは必ず渡す |
| 証明書 | DTLS は、起動のたびに作る P-256 の鍵と自己署名の証明書を使う。`--cert` は使わない。SDP が証明書をハッシュで示すので、発行者は要らない |
| ログ | 起動時に `moqt rtc: POST /rtc, udp port <port>, IPv4 <アドレス>, IPv6 <アドレス>`。渡していないほうのアドレスは出ない。`--webrtc-stun` も渡すと `POST /rtc, STUN` になり、`--webrtc-stun` だけなら `moqt rtc: STUN only, udp port <port>` になる。断った数や途切れた数は、変わったときだけ 10 秒ごとに `moqt rtc(10s):` の行に出る。この行は `--webrtc-stun` だけでも出る。値は起動からの累計で、`stun_answered` と `stun_dropped` は答えた STUN と上限を超えて捨てた STUN、`opus_bad` は 20 ms の Opus でないパケット、`msg_bad` は受け取れなかったデータチャネルのメッセージ、`breakers` は回線が詰まって止めた送信(RFC 8083)の数である。ブラウザーが抜けたときは、音声と映像ごとに `moqt rtc peer=N audio:` の行を出す。再送の要求(`nack_in`、`nack_out`)、キーフレームの要求(`pli_in`、`pli_out`)、再送したパケット(`rtx`)、届かなかったパケット(`lost`)の合計で、すべて 0 なら出さない |

上限は次のとおりである。

| 項目 | 値 | 上限を超えたとき |
|---|---|---|
| WebRTC の参加者 | 全ルームで 4(`CHATRTC_PEERS`)。ルームの席も 1 つずつ使う | 503 `no-slot` |
| オファー(全体) | 毎秒 4 回、続けて 8 回まで | 429 `rate-limited` |
| オファー(1 つのアドレス) | 毎秒 2 回、続けて 4 回まで。IPv6 は /64 を 1 つと数える。超えた分は全体の数に入れない | 429 `rate-limited` |
| アンサーを返したあとの接続 | 10 秒 | 席と枠を空ける |
| 接続を待つ枠(1 つのアドレス) | 2。3 つ目は、アンサーを返せるときだけ、2 秒以上待っている自分の最も古い枠を置き換える | 503 `no-slot` |
| 枠がすべて埋まったとき | 2 秒以上接続を待っている最も古い枠を、アンサーを返せる新しいオファーに渡す。ルームの確認では、外す枠の席と参加者 ID を空きとして数える。403 や 503 で断ったオファーは、だれの枠も空けない。接続済みの参加者は外さない | 503 `no-slot` |
| ブラウザーが黙って消えたとき | 30 秒(RFC 7675)で席を空ける。ページを閉じたときは通知が届き、すぐに空ける | なし |
| POST の body | 65536 バイト(`H1POST_BODY_MAX`) | 413 |
| HTTP/3 で送る POST | ヘッダーと合わせて 10240 バイト(`BODYWIN_CAP`)。ブラウザーのオファーは入らないことがあるので、TCP 側に送る | 413 |
| 2 回目以降のオファー | 上の 2 つの毎秒の上限を、最初のオファーと一緒に使う | 429 `rate-limited`。参加は続く |
| メモリー | 4 人分と、確認中のオファー 1 つ分で約 20 MB の BSS。`--webrtc` がなくても確保するが、使うまで物理メモリーは増えない。`--webrtc` も `--webrtc-stun` もなければ、UDP のポートのデータグラムはすべて QUIC が受け、`POST /rtc` の口も開かない(`test_chatsrv_rtc_off_changes_nothing`) | なし |

1 つのアドレスの上限は全体の半分である。TCP のプロキシーの後ろ(Fly.io の TCP の入口など)では、全員が同じアドレスに見える。そのままでは全員で毎秒 2 回を分け合い、1 人の送りすぎでほかの人が 429 になる。プロキシーが PROXY protocol を話すなら、`--qmux-proxy` でクライアントのアドレスを受け取る([1.4](#14-flyio))。

映像の量は回線に合わせる。

| 場面 | 動作 |
|---|---|
| 見ているブラウザーの回線が遅い | 音声を先に送り、映像は次のキーフレームまで止める。回線に余裕が戻るまで、キーフレームも頼まない |
| 送っているブラウザー | 見ている人のうち最も速い回線に収まる量まで、映像を減らすよう頼む(REMB)。遅い人に合わせて全員の画質を下げることはしない。0.5 秒ごとに見直し、1 割を超えて変わったときだけ送る。300 kbit/s より下げるようには頼まない。キーフレームは、使える人が 1 人でもいるときだけ 2 秒ごとに頼む |
| ルームに MoQT で参加した人がいる | 頼まない。その人の回線はブリッジから見えない |

できないことは次のとおりである。

- 署名した Nostr のチャット。チャットは参加者 ID だけの文として届く
- 添付ファイルの送受信。相手が送った添付ファイルは、本文だけが届く
- ブラウザーどうしの直接の接続。音声と映像はすべてハブを通る
- ブリッジからのオファー。あとから必要になった変更は、ブラウザーが新しいオファーを送る

## 6. アーキテクチャ

コードは `server/` の下で層に分かれる。層の規則は `just chat-layers`(`scripts/chat_layers.sh`)が機械検査する。検査するのは、下の表の「include してよい層」(`../` を含む include パスはそれ自体違反)、各層の `_impl.h` をその層の外から include しないこと、argv と環境変数(`argc`・`argv`・`wired_cliargs_*`・`wired_envp_*`)を読むのが `main.c` と `cli/` だけであること、`wired_moqt_hub` と `wired_srvrun_opt` を名乗るのが `srv/` と `main.c` だけであること、`room/` のコード行(コメント行は除く)が上の層の名前(`wired_moqt_*`、`moqctl_*`、`nip98*`、`nostrev*`、`wired_https*`、`wired_log_*`)を含まないこと、`server/` 直下に置ける .c と .h が `main.c` だけであることである。

| 場所 | 接頭辞 | 持つもの | include してよい層 |
|---|---|---|---|
| `main.c` | なし | 構成ルート。`chatcfg_parse` と `chatsrv_init` を呼び、`chatsrv` の実体(`g_chatsrv`)と証明書の用意を持つ | `cli/`、`srv/` |
| `cli/` | `chatcfg_` | argv と環境変数を 1 つの `chatcfg` に解析する唯一の層。誤った入力では終了する | なし(SDK だけ) |
| `srv/` | `chatsrv_` | SDK への接続。`wired_moqt_hub` と `wired_srvrun_opt` を名乗る唯一の層 | すべて |
| `rtc/` | `chatrtc_` | WebRTC のブリッジ。ハブにもピアの層にも、`srv/` が渡す関数(`chatrtc_hub`、`chatrtc_media`)だけで触る | なし(SDK だけ) |
| `live/` | `chatlive_` | `send_uni2` の後ろの staging ring | なし(SDK だけ) |
| `nip05/` | `chatnip05_` | NIP-05 の HTTPS 照会。room の `ask` ポートの実装 | `room/` |
| `gate/` | `chatgate_`、`chatpend_`、`chatadmit_`、`chatauth_`、`chattap_`、`chatlobby_` | 入室と認可。SETUP 前のセッション、NIP-98、認可の 3 フック、30313 の tap、ロビー | `room/` |
| `room/` | `chatroom_` | ドメイン。ルームの表、入室の規則、席と ID、寿命、tombstone、理由と集計 | なし(SDK のバイトと span の基本型だけ) |

依存は下向きだけである。

```
main.c ─→ cli/
    └──→ srv/ ─→ gate/  ─→ room/
              ─→ nip05/ ─→ room/
              ─→ live/
              ─→ rtc/
```

`room/` が外を呼ぶ口は `chatroom_ports`(`room/chatroom.h`)だけである。

| ポート | ドメインの用途 | サーバーの実装(`srv/chatsrv_rooms.c`) |
|---|---|---|
| `close` | セッションを理由付きで閉じる | `chatsrv_rooms_close`(`wired_moqt_close` を呼ぶ) |
| `ask` | NIP-05 の照会を頼む | `chatsrv_rooms_ask`(`chatnip05_ask` を呼ぶ) |
| `event` | create / live / leave / end を知らせる | `chatsrv_rooms_event`(`moqt room:` の行を出す) |

テストは `close` と `ask` に記録用の関数を渡す。`event` は 0 なら何も知らせない。

状態を持つ文脈は 2 つである。

- `chatsrv`(`srv/chatsrv.h`): サーバーの全状態。hub、gate、NIP-05 クライアント、証明書、Object のキャッシュの領域、統計とロビーの配信状態を持つ。実体は `main.c` の `g_chatsrv` の 1 つで、コールバックの ctx になる
- `chatgate`(`gate/chatgate.h`): 先頭に `chatroom_table`(`rooms`)を埋め込み、SETUP 前のセッション、NIP-98 の replay cache、解析の scratch、`public_url`、ステップごとの検証の予算を持つ。フックの ctx は gate 全体で、`&g->rooms` ではない

SETUP 前のセッションの扱いは、`gate/chatpend.c` の表 `chatpend_rules` が kind ごとに決める。

| kind | 期限 | 期限が切れたとき |
|---|---|---|
| `CHATPEND_ROOM` | 5 秒(`CHATPEND_SETUP_MS`) | `setup-timeout` で断る。集計に入る |
| `CHATPEND_LOBBY` | 10 秒(`CHATLOBBY_MS`) | NO_ERROR で閉じる。集計に入らない |
| `CHATPEND_RAW` | 5 秒(`CHATPEND_SETUP_MS`) | `setup-timeout` で断る。集計に入る |

変更の置き場所は次のとおりである。

- 新しいフラグ: `cli/` の `chatcfg_parse` に解析を足し、`srv/` が値を適用する
- 新しい入室の規則: `room/chatroom_rules.c`。トークンのない参加の規則は `room/chatroom_guest.c`、同じ鍵の 2 つめのセッション(参加者 ID の引き継ぎ)は `room/chatroom_pair.c`、確認の間だけ席を空けておく処理は `room/chatroom_aside.c`
- 新しい hub のフック: `gate/` に実装し、`srv/chatsrv_hub.c` で登録する
- 新しい周期の処理: `srv/chatsrv_step.c`
