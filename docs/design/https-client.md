# HTTPS クライアントの詳細設計

[ドキュメント](../README.md) › [詳細設計](README.md) › HTTPS クライアント

| 項目 | 内容 |
|---|---|
| 目的 | サーバーが外部の HTTPS サーバーへ GET を 1 回送るクライアント(`wired_https_*`)の API、接続先の制限、トラストアンカーの読み込みを示す |
| 読む人 | `src/app/https/`、`src/app/dns/`、`src/app/http1/`、`src/tls/handshake/roles/tcpclient/` を変更・レビューするコントリビューター、この API を呼ぶアプリケーションを書く人 |
| 前提文書 | [詳細設計](README.md) |
| 関連文書 | [既知の制限: HTTPS クライアント](../security/limitations/https-client.md)、[証明書チェーンと X.509](../security/pki.md)、[システムコール](../syscalls.md) |

## 1. 構成

1 つのリクエストは、ホスト名の解決、TCP の接続、TLS 1.3 のハンドシェイク、HTTP/1.1 のレスポンス 1 つの受信を順に行う。接続は 1 つのリクエストだけに使い、結果をキャッシュしない。

| ドメイン | 役割 | I/O |
|---|---|---|
| `src/app/https/client/` | 公開 API とステージの進行 | TCP の送受信(`tcpc_*`) |
| `src/app/https/ssrf/` | URL と接続先アドレスの検査 | なし |
| `src/app/dns/dnsstub/`、`dnsmsg/` | UDP の stub resolver と DNS メッセージの符号化 | UDP の送受信 |
| `src/tls/handshake/roles/tcpclient/` | TCP 上の TLS 1.3 クライアント(`tlsc`) | なし(バイト列は呼び出し側が運ぶ) |
| `src/app/http1/h1/` | GET の組み立て(`h1req`)とレスポンスの解析(`h1resp`) | なし |

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> DNS_A: wired_https_get
    DNS_A --> DNS_AAAA: no address
    DNS_A --> CONNECT: first address allowed
    DNS_AAAA --> CONNECT: first address allowed
    CONNECT --> TLS: TCP connected
    TLS --> HTTP: handshake done, GET queued
    HTTP --> END: response complete
    DNS_A --> END: error
    DNS_AAAA --> END: error
    CONNECT --> END: error
    TLS --> END: error
    HTTP --> END: error
```

END に入ると、close_notify か保留中のアラートの送信を 1 回だけ試みてからソケットをすべて閉じ、TLS の状態を消去する(`https_end`)。期限切れと `wired_https_abort` は、END 以外のどのステージからも END へ進める。

## 2. API

宣言は `src/app/https/client/https.h` にあり、`wired.h` が include する。

| API | 役割 |
|---|---|
| `wired_https_load_trust(path, pem, der, store, skipped)` | PEM の CA バンドルを `castore` に読み込む(5 章) |
| `wired_dnsstub_resolvconf_first_ns(text, ns)` | resolv.conf の本文から最初の `nameserver` 行のアドレスを取り出す。ポートは 53 になる |
| `wired_https_get(r, o, url, now_ms)` | GET を始める。始められたら 1、その場で失敗したら 0 を返す |
| `wired_https_step(r, now_ms)` | 今のステージをノンブロッキングで 1 回試す |
| `wired_https_abort(r)` | 実行中のリクエストを打ち切る |

### 2.1 オプション(`wired_https_opt`)

`wired_https_get` が呼び出しの間だけ読む。`trust` と `body` の指す先は、リクエストが終わるまで呼び出し側が保つ。

| メンバー | 内容 |
|---|---|
| `trust` | トラストアンカーの `castore` |
| `ns` | 問い合わせ先のネームサーバー(`dnsstub_ns`) |
| `timeout_ms` | リクエスト全体の期限。`wired_https_get` に渡した `now_ms` に `timeout_ms` を足した時刻以降の `wired_https_step` は `WIRED_HTTPS_E_TIMEOUT` で失敗する |
| `body` | レスポンスの body を受け取るバッファー。`body.n` が body の上限になる |
| `pin_ip`、`pin_port` | エンドツーエンドの試験専用(4.3)。本番では `pin_port` を 0 にする |

### 2.2 リクエスト(`wired_https_req`)

1 つのリクエストは約 140 KiB を使う。静的な領域かスロットに置き、スタックには置かない。

| 状態 | 動作 |
|---|---|
| 0 で埋めた領域 | 何もしていないリクエスト(アイドル)として扱う。`wired_https_step` は `WIRED_HTTPS_ERR` を返し、`wired_https_abort` は何もしない。どちらも fd 0 を閉じない |
| 実行中の領域に `wired_https_get` を呼ぶ | 先に実行中のリクエストを打ち切ってから、新しいリクエストを始める |
| 実行中の領域に `wired_https_abort` を呼ぶ | TLS のハンドシェイクが完了していれば close_notify の送信を 1 回試み、ソケットを閉じて領域を消去する。以後の結果は `WIRED_HTTPS_ERR`、`err` は `WIRED_HTTPS_E_NONE` になる |
| 終わった領域に `wired_https_abort` を呼ぶ | 何も変えない |

`wired_https_get` は URL のホストとパスを `r` にコピーし、`url` へのビューを残さない。URL、パスの長さ、pin のどれかを拒んだときは I/O をせずに 0 を返す。

呼び出し側が読む結果は `status`、`err`、`body` の 3 つで、ほかのメンバーは内部用である。`body` は `opt.body` の中を指すビューである。

### 2.3 `wired_https_step` の結果

| 戻り値 | 意味 |
|---|---|
| `WIRED_HTTPS_PENDING` | 実行中 |
| `WIRED_HTTPS_DONE` | 2xx のレスポンスを受け取った。`status` と `body` が確定している |
| `WIRED_HTTPS_ERR` | 失敗した。`err` が失敗した場所を示す |

結果が `DONE` か `ERR` になった後は、何度呼んでも同じ値を返す。

`DONE` になる条件は状態コードが 200 から 299 であること(`https_status_ok`)だけである。特定の状態コードを求める呼び出し側は `status` を自分で比べる。NIP-05 の確認は 200 だけを受け付ける。

3xx は `WIRED_HTTPS_E_STATUS` で失敗し、クライアントはリダイレクトをたどらない。このときも `status` には受け取った状態コードが入る。

### 2.4 失敗の理由(`wired_https_err`)

ログのための分類で、どの値も失敗を意味する。

| 値 | 意味 |
|---|---|
| `WIRED_HTTPS_E_NONE` | エラーなし、または `wired_https_abort` による打ち切り |
| `WIRED_HTTPS_E_DNS` | アドレスがない、または名前解決の失敗 |
| `WIRED_HTTPS_E_CONNECT` | TCP の接続、送信、受信の失敗。close_notify の前に接続が切れた場合を含む |
| `WIRED_HTTPS_E_TLS` | TLS のハンドシェイクまたはレコードの失敗 |
| `WIRED_HTTPS_E_CERT` | 証明書チェーン、ホスト名、CertificateVerify の検証の失敗 |
| `WIRED_HTTPS_E_POLICY` | URL、pin、解決したアドレスのどれかを拒んだ |
| `WIRED_HTTPS_E_HTTP` | 形式の誤った、または対応していないレスポンス |
| `WIRED_HTTPS_E_TOO_LARGE` | body が `opt.body` に収まらない |
| `WIRED_HTTPS_E_TIMEOUT` | 期限を過ぎた |
| `WIRED_HTTPS_E_STATUS` | 状態コードが 2xx ではない |

`h1resp` は失敗の理由を返さない。そのため `https_http_err` は、body のバッファーがちょうど満杯のときの失敗を `WIRED_HTTPS_E_TOO_LARGE` とみなす。満杯になった最後の 1 バイトでフレーミングの誤りが起きた場合も、この値になる。

## 3. ノンブロッキングの呼び出し方

どの API もブロックしない。`wired_https_step` は 1 回の呼び出しで、今のステージの操作を 1 回だけ試す。

| ステージ | 1 回の `wired_https_step` がすること |
|---|---|
| DNS_A、DNS_AAAA | DNS の応答の受信を 1 回試す(`dnsstub_step`) |
| CONNECT | TCP の接続が済んだかを 1 回調べる(`tcpc_ready`) |
| TLS、HTTP | 送信待ちのバイト列の送信を 1 回、受信を 1 回試す(`https_st_io`) |

アプリケーションは、イベントループから `wired_https_step` を繰り返し呼ぶ。呼び出しの手順は次のとおりである。

1. 起動時に `wired_https_load_trust` で `castore` を作り、ネームサーバーを決める。
2. `wired_https_opt` を埋め、`wired_https_get` を呼ぶ。
3. イベントループの 1 周ごとに `wired_https_step` を呼ぶ。
4. 戻り値が `WIRED_HTTPS_PENDING` でなくなったら、`status`、`err`、`body` を読む。

`examples/moqt_chat` は、サーバーの `on_step` コールバック(`chatsrv_on_step`)から `chatnip05_poll` を呼び、ルームのスロットごとに 1 つの `wired_https_req` を進める(`examples/moqt_chat/server/nip05/chatnip05.c`)。`wired_https_get` が 0 を返した場合も、次の `wired_https_step` が `WIRED_HTTPS_ERR` を返すので、結果の処理は 1 か所で済む。フラグ(`--nip05-ca`、`--nip05-resolver`、`--nip05-e2e-pin`)と確認の規則は [moqt_chat のサーバーの文書の 5.4](../../examples/moqt_chat/server.md#54-nip-05-の確認) にある。

証明書チェーンと CertificateVerify の検証は、サーバーのフライトがそろった 1 回の `wired_https_step` の中で行い、複数の呼び出しに分けない。その CPU 時間は [既知の制限の 5.1](../security/limitations/https-client.md#51-ハンドシェイクの検証は-1-回の-step-の中で行う) にある。

## 4. 接続先の制限(SSRF)

URL を外部の入力から組み立てる呼び出し側が、内部のネットワークへリクエストを送らされないための検査である。検査は URL とアドレスの 2 段で行う。

### 4.1 URL の規則(`ssrf_url_ok`、`ssrf_host_ok`)

URL は `"https://" host [path]` の形だけを受け付ける。

| 部分 | 規則 |
|---|---|
| scheme | 小文字の `https://` だけ |
| host の全体 | 1 から 253 オクテット(`SSRF_HOST_MAX`)で、ラベルが 2 つ以上 |
| host のラベル | 1 から 63 オクテット。`a`-`z`、`0`-`9`、`-` だけを使い、先頭と末尾は `-` ではない |
| host の最後のラベル | 数字で始まらない。IPv4 のリテラルと `0x7f.1` のような表記はここで拒まれる |
| path | 0x21 から 0x7e のオクテットで、`#` を含まない。path がなければ `/` になる |
| path の長さ | query を含めて 512 オクテットまで(`WIRED_HTTPS_PATH_MAX`、`wired_https_get` が検査する) |

host に使える文字が上の表のものだけなので、ポート、userinfo、IP アドレスのリテラルを含む URL は拒まれる。接続先のポートは 443 に固定である。

大文字を含む host は拒むので、呼び出し側が小文字にしてから渡す。IDNA の変換はしない。国際化ドメイン名は A-label(`xn--` の形)で渡す。

### 4.2 アドレスの方針(`ssrf_addr_ok`)

| ファミリー | 方針 | 対象 |
|---|---|---|
| IPv4 | 拒否リスト | 0/8、10/8、100.64/10、127/8、169.254/16、172.16/12、192.0.0/24、192.168/16、198.18/15、224/4、240/4 |
| IPv6 | 許可リスト | 2000::/3 だけを許す。そのうち 2001::/32(Teredo)、2001:db8::/32、2002::/16(6to4)は拒む |

IPv6 は許可リストなので、IPv4 射影アドレス、NAT64、ULA、リンクローカルのアドレスはすべて拒まれる。

| 規則 | 内容 | 参照 |
|---|---|---|
| 検査する対象 | `connect` に渡す `sockaddr` そのもの。名前解決の結果を検査した後で別のアドレスに接続する経路はない | `https_allowed`、`https_connect` |
| 使うアドレス | DNS の応答の最初のアドレスだけ。それが拒まれたら `WIRED_HTTPS_E_POLICY` で失敗し、ほかのアドレスを試さない | `https_connect` |
| A と AAAA の順 | 先に A を問い合わせる。AAAA を問い合わせるのは、A の問い合わせに応答があり、使えるアドレスがなかったときだけである | `https_aaaa_next` |
| A がソケットのエラーで終わったとき | AAAA を問い合わせず、`WIRED_HTTPS_E_DNS` で失敗する | `https_dns_none` |
| A の応答が期限までに来ないとき | `wired_https_step` がステージより先に期限を確かめるので、`WIRED_HTTPS_E_TIMEOUT` で失敗する。DNS の問い合わせは再送しない | `wired_https_step` |

### 4.3 試験用の pin

`pin_port` が 0 でないとき、リクエストは 4.2 のアドレスの検査の代わりに pin の規則に従い、`pin_ip:pin_port` へ接続する。エンドツーエンドの試験で、ループバックの試験用サーバーへ向けるための例外である。

| 規則 | 内容 | 参照 |
|---|---|---|
| pin できるアドレス | IPv4 の 127/8 だけ。ほかのアドレスを指定した `wired_https_get` は `WIRED_HTTPS_E_POLICY` で失敗する | `https_pin_valid` |
| 接続する条件 | DNS が返したアドレスが IPv4 で、`pin_ip` と一致するときだけ接続する。一致しなければ `WIRED_HTTPS_E_POLICY` で失敗する | `https_pinned` |
| URL の規則 | pin を使っても 4.1 の規則は変わらない | `https_url_ok` |

## 5. CA バンドルの読み込み

`wired_https_load_trust` は PEM の CA バンドル(例: `/etc/ssl/certs/ca-certificates.crt`)を読み、ルート証明書を `castore` に入れる。戻り値は `castore` に入ったルート証明書の数である。

| 引数 | 内容 | 容量のマクロ |
|---|---|---|
| `pem` | ファイルの本文を読み込むバッファー | `WIRED_HTTPS_TRUST_PEM_MAX`(256 KiB) |
| `der` | デコードした DER を置くバッファー。`pem.n` の 3/4 以上が必要 | `WIRED_HTTPS_TRUST_DER_MAX`(192 KiB) |
| `store` | 初期化済みの `castore` | `WIRED_HTTPS_TRUST_ROOTS`(256 エントリ) |
| `skipped` | `castore` に入らなかった証明書の数を受け取る | なし |

`castore` のエントリは `der` の中を指すビューである。`der` は `castore` より長く生かす。

| 入力 | 動作 |
|---|---|
| ラベルが `CERTIFICATE` のブロック | DER にデコードし、`castore_add` に渡す |
| `castore_add` が拒んだ証明書(形式の誤り、または `castore` が満杯) | `*skipped` に数え、次のブロックへ進む |
| ほかのラベルのブロック | 無視する。`*skipped` には数えない |
| デコードできないブロック(base64 の誤り、END 行がない) | そこで読み込みを止める。それより後ろのルート証明書は読み込まない |
| 読めないファイル、`pem` より大きいファイル | 0 を返す |
| `pem.n` の 3/4 より小さい `der` | ファイルを読まずに 0 を返す |
| 受け入れたルート証明書が 1 つもない | 0 を返す |

戻り値が 0 のとき、呼び出し側は起動を失敗として扱う。デコードできないブロックより前に読み込んだルート証明書は `castore` に残るので、その場合の戻り値は 0 にならない。

PEM を読み込んだバッファーの中でデコードせず、別の `der` バッファーに書く。base64 は 4 バイトを最大 3 バイトにするので、`pem.n` の 3/4 があれば `der` はあふれない(`https_trust_sized`)。

## 6. 下の層の動作

各ドメインが受け付けないものは [既知の制限: HTTPS クライアント](../security/limitations/https-client.md) にまとめてある。ここには受け付けるものと検査の順序を書く。

### 6.1 DNS(`dnsstub`)

| 項目 | 内容 | 参照 |
|---|---|---|
| ソケット | 問い合わせごとに新しい UDP ソケットを作り、ネームサーバーへ `connect` してから送る。ほかの送信元からのデータグラムはカーネルが捨てる | `dnsstub_open` |
| TXID | 問い合わせごとに `rng_bytes` の乱数から取る | `dnsstub_start` |
| 応答の照合 | TXID か質問が問い合わせと合わないデータグラムは捨て、期限まで待ち続ける。合った最初の応答で結果が決まる | `dnsstub_reply`、`dnsmsg_for_query` |
| 結果 | アドレス(4 または 16 オクテット)、`DNSSTUB_NOADDR`(応答はあったが使えるアドレスがない)、`DNSSTUB_ERR`(期限切れ、ソケットのエラー) | `dnsstub_step` |

### 6.2 TLS(`tlsc`)

| 項目 | 内容 | 参照 |
|---|---|---|
| ClientHello | SNI は URL の host、ALPN は `http/1.1`、暗号スイートは `TLS_AES_128_GCM_SHA256`、鍵交換は x25519 | `tlsc_start`、`tls_client_hello_tcp` |
| ALPN の応答 | `http/1.1` 以外の応答は失敗にする。ALPN の応答がないサーバーは受け付ける | `tlsc_on_ee` |
| 証明書チェーン | 送られてきた証明書の列の先頭 k 枚を、長いものから順に試す。最後の証明書の発行者が `castore` にある場合だけ検証し、最初に通ったものを採る | `tlsc_chain_ok`、`tlsc_prefix_ok` |
| ホスト名 | リーフ証明書の SAN を URL の host と照合する | `tlsc_host_ok`、`x509_san_matches` |
| 有効期間の時刻 | ハンドシェイクを始めるときの `clock_ymdhms()` | `https_tls_begin` |
| CertificateVerify | ClientHello で提示した署名スキームのどれかであることを確かめてから、署名を検証する | `tlsc_flight.c` |
| CertificateRequest | EncryptedExtensions のあとに 1 つだけ受け付ける。枠が崩れていれば decode_error、certificate_request_context が空でないか、ほかのメッセージに属する既知の拡張があれば illegal_parameter、2 つ目は unexpected_message で中止する。受け付けたときは、クライアントのフライトが空の Certificate と Finished になる | `tlsc_on_cr`、`tlsc_cr_alert`、`tlsc_send_cert` |
| ハンドシェイク後 | NewSessionTicket は無視する。KeyUpdate は次の行のとおりに処理する。CertificateRequest を含むほかのメッセージは unexpected_message で中止する | `tlsc_on_nst`、`tlsc_dispatch` |
| KeyUpdate | 受信の鍵を進める。update_requested には、古い送信の鍵で封じた update_not_requested で応答してから、送信の鍵を進める。本文が 1 バイトでなければ decode_error、値が 0 でも 1 でもなければ illegal_parameter、レコードの末尾で終わっていなければ unexpected_message で中止する | `tlsc_on_ku`、`tlsc_ku_alert`、`tlsc_ku_answer` |
| close_notify | `tlsc_close` が warning の close_notify を現在の送信の鍵で封じ、送信側を閉じる。受信側は閉じず、サーバーの close_notify でストリームが終わる。受け取った close_notify には、まだ送っていなければ 1 回だけ応答する | `tlsc_close`、`tlsc_on_alert` |
| 中止のアラート | 中止の原因ごとに決めた fatal のアラートを 1 つ、`tlsc_take` が送信バッファーに書く。ServerHello を受け入れる前は平文で、そのあとは現在の送信の鍵で保護する。受け取ったアラートによる中止では書かない | `tlsc_fail`、`tlsc_alert_flush` |
| 閉じる前の送信 | `https_end` が `tlsc_close` を呼び、送信待ちのバイト列の送信を 1 回試みてからソケットを閉じる | `https_bye`、`https_flush` |

サーバーは経路に不要な証明書(余分なクロス署名、ルート証明書)を付けてよい(RFC 9846 4.5.1)。先頭 k 枚を順に試すのはそのためである。発行者が `castore` にない組は署名を検証しないので、検証の回数は増えない。

### 6.3 HTTP/1.1(`h1req`、`h1resp`)

リクエストは次の形に固定である(`h1req_build_get`)。

```http
GET <path> HTTP/1.1
Host: <host>
User-Agent: wired
Accept: application/json
Connection: close
```

`h1req_build_get` は host と path のオクテットが 0x21 から 0x7e であることをもう一度確かめる。CR、LF、SP を含む入力ではリクエストを組み立てない。

| レスポンスの形 | 動作 |
|---|---|
| 1xx | 読み飛ばし、次の状態行を待つ |
| 204、304 | body なしで完了する |
| Content-Length だけ | その長さの body を読む。複数の値があるときは、すべて同じ値でなければ失敗する |
| `Transfer-Encoding: chunked` だけ | chunked として読む |
| Content-Length と Transfer-Encoding の両方 | 失敗する(RFC 9112 6.3) |
| どちらもない | 接続が閉じるまでを body とする。TLS の close_notify で終わったときだけ完了し、TCP の FIN やリセットだけで終わったときは失敗する(RFC 9112 9.8) |

状態行は `HTTP/1.` と数字 1 つ、SP、3 桁の状態コード(100 から 599)の形を受け付ける。理由句と、その前の SP はなくてもよい。完了したレスポンスの後ろに続くバイト列は無視する。
