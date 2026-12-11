# 既知の制限: HTTPS クライアント

[ドキュメント](../../README.md) › [セキュリティ設計](../README.md) › [既知の制限](README.md) › HTTPS クライアント

| 項目 | 内容 |
|---|---|
| 目的 | 外向きの HTTPS クライアント(`wired_https_*`)と、その下の DNS、TLS、HTTP/1.1 の制限を示す |
| 読む人 | `wired_https_get` を呼ぶアプリケーションを書く人、制限を外すコントリビューター |
| 前提文書 | [既知の制限](README.md)、[HTTPS クライアントの詳細設計](../../design/https-client.md) |
| 関連文書 | [容量の上限](capacity.md)、[TLS と暗号](crypto.md) |

## 1. リクエスト

### 1.1 メソッドは GET だけで、ヘッダーは固定

影響: POST などのメソッド、リクエストの body、独自のヘッダーが必要な呼び出し側。

リクエストは GET で、ヘッダーは `Host`、`User-Agent: wired`、`Accept: application/json`、`Connection: close` の 4 つに固定である。呼び出し側がヘッダーを足す手段はない。

参照: `h1req_build_get`

### 1.2 リダイレクトをたどらない

影響: 3xx を返すホスト。

`WIRED_HTTPS_DONE` になるのは 2xx だけである。3xx は `WIRED_HTTPS_E_STATUS` で失敗する。

参照: `https_done`、`https_status_ok`

### 1.3 接続を使い回さず、結果をキャッシュしない

影響: 同じホストへ何度もリクエストを送る呼び出し側。

リクエストごとに名前解決、TCP の接続、TLS のハンドシェイクを行う。TLS のセッションは再開しない。

参照: `https_end`、`tlsc_on_nst`

### 1.4 接続先のポートは 443 だけ

影響: ほかのポートで待ち受けるホスト。

URL にポートを書けない。試験用の pin を使うときだけ、`pin_port` へ接続する。

参照: `https_port`、`ssrf_host_ok`

### 1.5 `WIRED_HTTPS_E_TOO_LARGE` は推定である

影響: ログで失敗の理由を見分ける人。

body のバッファーがちょうど満杯のときの HTTP の失敗を、この値とみなす。満杯になった最後の 1 バイトでフレーミングの誤りが起きた場合も、この値になる。

参照: `https_http_err`

## 2. DNS

### 2.1 ネームサーバーは 1 つだけ

影響: 最初のネームサーバーが応答しない環境。

`wired_dnsstub_resolvconf_first_ns` は resolv.conf の最初の `nameserver` 行だけを使い、2 行目以降を見ない。その行のアドレスが解析できなければ 0 を返す。`search` や `options` の行は読まない。

参照: `dnsstub_resolvconf_first_ns`

### 2.2 再送と TCP へのフォールバックがない

影響: データグラムを失う経路、512 オクテットを超える応答を返すネームサーバー。

問い合わせは 1 回だけ送る。応答が届かなければ、リクエストの期限で失敗する。TC ビットの立った応答は「使えるアドレスがない」として扱い、TCP で問い合わせ直さない。受信するデータグラムは `DNSMSG_UDP_MAX`(512 オクテット)までである。

参照: `dnsstub_wait`、`dnsstub_step`

### 2.3 最初のアドレスしか使わない

影響: 複数のアドレスを持つホスト。

応答の最初のアドレスへの接続が失敗しても、ほかのアドレスを試さない。A の問い合わせでアドレスが得られたときは、AAAA を問い合わせない。

参照: `https_connect`、`https_aaaa_next`

## 3. TLS

### 3.1 暗号スイートと鍵交換は 1 つずつ

影響: `TLS_AES_128_GCM_SHA256`(0x1301)か x25519 を受け付けないサーバー。

ClientHello が提示するのはこの 1 組だけである。HelloRetryRequest を受け取ると失敗する。

参照: `tlsc_on_sh`、`tls_client_hello_tcp`

### 3.2 TLS 1.2 以前のサーバーとは接続できない

影響: TLS 1.3 に対応していないホスト。

TLS 1.2 の ServerHello を受け取ると失敗する。

参照: `tlsc_sh_alert`

### 3.3 CertificateVerify の署名スキームは 4 つ

影響: ほかのスキームで署名するサーバー。

| スキーム | 値 |
|---|---|
| ecdsa_secp256r1_sha256 | 0x0403 |
| ecdsa_secp384r1_sha384 | 0x0503 |
| rsa_pss_rsae_sha256 | 0x0804 |
| ed25519 | 0x0807 |

参照: `tls_ext_sig_algs_tcp`、`tlsc_offered`

### 3.4 ハンドシェイク後のメッセージは NewSessionTicket と KeyUpdate を受け付ける

影響: クライアント証明書を必須とするサーバー、ハンドシェイクの完了後にクライアントを認証するサーバー、update_requested を送り続けるサーバー。

ハンドシェイクの完了後のメッセージの扱いは次のとおりである。

| 受け取るもの | 動作 |
|---|---|
| NewSessionTicket | 無視する |
| KeyUpdate | 受信の鍵を進める。update_requested には古い送信の鍵で封じた KeyUpdate で応答し、そのあとで送信の鍵を進める(RFC 9846 4.7.3) |
| CertificateRequest | unexpected_message で中止する(RFC 9846 4.7.2。post_handshake_auth は提示しない) |
| ほかのメッセージ | unexpected_message で中止する |

クライアントは自分からは KeyUpdate を送らない。送信側を閉じたあとと、送信の鍵の更新回数が 2^48-1 に達しているときは、update_requested に応答せず、受信の鍵だけを進める。

応答を封じられないときは internal_error で中止する。送信バッファーに空きがないときと、3.8 の上限に達しているときである。HTTPS クライアントの送信バッファー(`WIRED_HTTPS_TX_CAP`)は送信済みの分を空けないので、update_requested を送り続けるサーバーへのリクエストは失敗する。

ハンドシェイク中の CertificateRequest には空の Certificate で応え、匿名のままハンドシェイクを続ける(RFC 9846 4.5.1.2)。クライアント証明書を送る手段はないので、証明書を必須とするサーバーはハンドシェイクを中止する。

CertificateRequest の拡張は枠と型だけを確かめ、中身は読まない。signature_algorithms のない CertificateRequest も受け入れる。クライアントは証明書を送らず署名もしないので、そのリストを使わないためである。ほかのメッセージに属する既知の拡張(key_share、supported_versions、pre_shared_key など)が CertificateRequest にあると、illegal_parameter で中止する(RFC 9846 4.3)。知らない型の拡張は無視する。

受け取ったアラートの扱いは次のとおりである(RFC 9846 6.1、6.2)。

| 受け取るもの | 動作 |
|---|---|
| ハンドシェイクの完了後の close_notify | ストリームの終わりとして扱い、close_notify を 1 回だけ返す。先に送信側を閉じているとき、または送信バッファーに空きがないときは返さない |
| ハンドシェイクの完了後の保護された user_canceled | 失敗にせず、close_notify を受け取るまで読み続ける。close_notify が来なければ、リクエストの期限(`wired_https_opt.timeout_ms`)で `WIRED_HTTPS_E_TIMEOUT` になる |
| ハンドシェイク中の user_canceled | 失敗になる |
| 上のどれにも当たらないアラート | 失敗になる。クライアントはアラートを返さない |
| close_notify のあとのレコード | 無視する |

参照: `tlsc_stages`、`tlsc_alts`、`tlsc_dispatch`、`tlsc_on_ku`、`tlsc_on_cr`、`tlsc_send_cert`、`tlsc_on_alert`、`tlsc_user_canceled`、`test_tlsc_ku_table`、`test_tlsc_ku_out_full`、`test_https_ku_flood_fails`、`test_tlsc_certreq_anonymous`、`test_tlsc_certreq_post_handshake`、`test_tlsc_certreq_ext_types`、`test_tlsc_close_notify_answered`、`test_tlsc_user_canceled_table`、`test_https_user_canceled_then_timeout`、[rfc9846.md](../../features/rfc9846.md) 9846-156、160、161、165、166、168、173 から 177、180

### 3.5 証明書チェーンは 10 枚、フライトは `TLSC_MSGBUF_CAP` まで

影響: 長いチェーンや大きな証明書を送るサーバー。

サーバーのフライト(ServerHello から Finished まで)は、Finished を受け取るまで 1 つのバッファーに保つ。大きさは証明書 `TLS_CERT_CHAIN_MAX`(10)枚を 1 枚 8 KiB とし、ほかのメッセージの 4 KiB を足した値である。これを超えるフライトは失敗する。

参照: `TLSC_MSGBUF_CAP`、`tlsc_msg_next`

### 3.6 失効を確かめない

影響: 失効した証明書を拒みたい呼び出し側。

CRL と OCSP は実装していない([対象外と予定なし](scope.md))。

### 3.7 提示していない拡張はハンドシェイクの失敗になる

影響: ClientHello で提示していない拡張を返すサーバー。

ServerHello、EncryptedExtensions、Certificate のエントリが、クライアントの提示していない拡張を含むと、ハンドシェイクは失敗する(RFC 9846 4.3)。

参照: `sh_ext`、`tlsc_ee_alert`、`test_tlsc_sh_9846_checks`、`test_tlsc_ee_allowed_only`、`test_tlsc_cert_entry_ext_refused`、[rfc9846.md](../../features/rfc9846.md) 9846-146

### 3.8 1 つの鍵で封じるレコードは 2^24 個まで

影響: 1 つの接続で 2^24 個を超えるレコードを送るリクエスト。

クライアントは、1 つの書き込み鍵で封じるレコードを `TLSREC_SEAL_LIMIT`(2^24)個までにする。AES-128-GCM の上限は 2^24.5 個である(RFC 9846 5.5)。クライアントは自分から鍵を更新しないので、上限に達するとリクエストは失敗する。

参照: `tlsrec_seal`、`test_tlsrec_seal_limit`、[rfc9846.md](../../features/rfc9846.md) 9846-162

### 3.9 閉じる前のアラートは 1 回しか送信を試みない

影響: クライアントが接続を閉じた理由を、受け取ったアラートで知りたいサーバー。

クライアントは、ソケットを閉じる前に close_notify か、中止の理由を示すアラートを送る(RFC 9846 6.1、6.2)。送信はノンブロッキングで 1 回だけ試みる。ソケットがそのとき書き込めなければ、アラートは届かないまま接続が閉じる。

次の場合は、close_notify もアラートも送らない。

- ハンドシェイクが完了する前に、期限切れか `wired_https_abort` で閉じるとき
- 相手のアラートを受け取って中止するとき
- 送信バッファーにアラートを書く空きがないとき

受信済みで未読のデータを残してソケットを閉じると、Linux は FIN の代わりに RST を送る。このとき、相手がまだ読んでいないアラートは捨てられることがある。該当する経路は次のとおりである。

- 上限を超えるレスポンス
- HTTP の構文エラー
- 成功でないステータス
- サーバーのフライトの途中で起きた証明書エラー

参照: `https_end`、`https_bye`、`https_flush`、`tlsc_close`、`tlsc_alert_flush`、`test_https_abort_sends_close_notify`、`test_https_e2e_untrusted_root`、`test_tlsc_abort_alert_once`、`test_tlsc_abort_alert_no_room`、[rfc9846.md](../../features/rfc9846.md) 9846-155、167、168、178、179

## 4. HTTP/1.1 のレスポンス

### 4.1 Transfer-Encoding は `chunked` だけ

影響: `gzip, chunked` のように転送符号化を重ねるサーバー。

値が `chunked` だけのフィールド 1 つを受け付ける。ほかの符号化、2 つ目の Transfer-Encoding、HTTP/1.0 のレスポンスの Transfer-Encoding は失敗になる(RFC 9112 6.1)。

参照: `h1resp_te_bad`

### 4.2 行の折り返し(obs-fold)を拒む

影響: ヘッダーの値を次の行に折り返すサーバー。

フィールド名は token でなければならない。空白で始まる行と、コロンの前に空白がある行は失敗になる。折り返しをつなぎ直す処理はない。

参照: `h1resp_name_ok`

### 4.3 ヘッダーとチャンクの行の上限

影響: 大きなヘッダーを返すサーバー。

| 対象 | 上限 | マクロ |
|---|---|---|
| 状態行、ヘッダー、空行(先行する 1xx の分を含む)とトレーラーの合計 | 16384 オクテット | `H1RESP_HDR_MAX` |
| chunk-size の行(拡張と CRLF を含む) | 256 オクテット | `H1RESP_CHUNK_LINE_MAX` |
| body | `opt.body.n` | なし |

body が上限を超えると、途中までを返さずに失敗する。

### 4.4 close_notify のない終端は失敗

影響: body の終わりを接続の切断で示し、close_notify を送らないサーバー。

Content-Length も `chunked` もないレスポンスは、TLS の close_notify で終わったときだけ完了する(RFC 9112 9.8)。TCP の FIN やリセットで終わると `WIRED_HTTPS_E_CONNECT` になる。

参照: `h1resp_eof`、`https_pump`

## 5. CPU とメモリ

### 5.1 ハンドシェイクの検証は 1 回の step の中で行う

影響: `wired_https_step` をイベントループから呼ぶアプリケーション。

x25519、チェーンの署名の検証、CertificateVerify の検証は、サーバーのフライトを処理する 1 回の `wired_https_step` の中で行う。その間、イベントループは止まる。

サーバーのフライト全体を `tlsc_take` に 1 回で渡したときのスレッドの CPU 時間は次のとおりである。開発機 1 台で、`openssl s_server` の記録を入力にして測った。

| サーバーの証明書 | CPU 時間 |
|---|---|
| リーフ証明書の鍵が P-256 | 4.5 から 6.8 ms |
| リーフ証明書の鍵が P-384 | 14 から 16 ms |
| 余分な証明書が付いたチェーン | 8 から 12 ms |

参照: `tlsc_take`、`tlsc_on_cert`、`tlsc_on_cv`

### 5.2 1 リクエストは約 140 KiB

影響: 多くのリクエストを同時に進めるアプリケーション。

`wired_https_req` は TLS の受信用とフライト用のバッファー(`tlsc`、約 103 KiB)と、HTTP の行のバッファー(`h1resp`、約 16.4 KiB)を含む。同時に進めるリクエストの数だけ、呼び出し側が領域を用意する。

参照: `wired_https_req`、`TLSC_RX_CAP`、`TLSC_MSGBUF_CAP`

## 6. CA バンドル

### 6.1 容量を超えるバンドルは読み込めない

影響: 大きな CA バンドルを使う運用。

| 対象 | 上限 | マクロ |
|---|---|---|
| PEM のファイル | 256 KiB | `WIRED_HTTPS_TRUST_PEM_MAX` |
| デコードした DER の合計 | 192 KiB | `WIRED_HTTPS_TRUST_DER_MAX` |
| ルート証明書の数 | 256 | `WIRED_HTTPS_TRUST_ROOTS` |

バッファーと `castore` は呼び出し側が用意し、表のマクロはその大きさを決める。バッファーより大きいファイルでは `wired_https_load_trust` が 0 を返す。`castore` が満杯になった後の証明書は `*skipped` に数える。

### 6.2 デコードできないブロックの後ろは読み込まない

影響: 途中に形式の誤ったブロックがあるバンドルを使う運用。

base64 の誤りや END 行の欠けたブロックがあると、読み込みをそこで止める。それより前のルート証明書は `castore` に残り、戻り値は 0 にならない。後ろのルート証明書が発行した証明書は、検証に失敗する。

参照: `https_trust_add`
