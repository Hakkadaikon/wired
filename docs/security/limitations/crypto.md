# 既知の制限: TLS と暗号

[ドキュメント](../../README.md) › [セキュリティ設計](../README.md) › [既知の制限](README.md) › TLS と暗号

| 項目 | 内容 |
|---|---|
| 目的 | TLS 1.3、証明書、暗号プリミティブの制限を示す |
| 読む人 | `src/tls/` と `src/crypto/` を変更するコントリビューター、サーバーを本番に入れる人 |
| 前提文書 | [既知の制限](README.md) |
| 関連文書 | [BoringSSL のベクター](../boringssl-vectors.md)、[RFC 9846 の台帳](../../features/rfc9846.md) |

## 1. TLS 1.3

### 1.1 ALPN はサーバーの順で選ぶ(interop のイメージを除く)

影響: 複数のプロトコルを提示するクライアント。

サーバーは、提示されたもののうち自分が最も優先するプロトコルを選ぶ(RFC 7301 3.2)。順序は設定した raw の ID、h3、hq-interop である。interop のイメージは `--alpn-client-order`(`alpn_client_order`)を渡してクライアントの順に従う。msquic の相互運用性テストの実行がこれを期待しているためである。

参照: `sdrv_negotiate_alpn`

### 1.2 チケットと Retry トークンの鍵は、既定では 1 つのプロセスの間だけ有効

影響: 再起動をまたいだ再開とアドレス検証、および 1 つのアドレスの後ろで別々に起動したサーバーの間での再開とアドレス検証。

アプリケーションがシードを渡さない限り、どちらの鍵もサーバーの起動時に CSPRNG から取る(fork した `srvworkers` と `srvthreads` のワーカーは 1 回の取得を共有する)。そのため、再起動の前に発行したチケットや Retry トークン、独立して起動した別のサーバーが発行したものは開けない。

| 項目 | 内容 |
|---|---|
| 有効なままにする手段 | サーバーの起動前に `wired_srvboot_id.ticket_key` に同じ秘密値を設定し、`wired_srvkeys_set_token_key` に同じシードを渡す |
| シードの性質 | 長期のルートの秘密値。CSPRNG から生成した 32 バイトを秘密にしておく前提 |
| シードを変えたとき | 発行済みのチケットとトークンはすべて無効になる |
| `ticket_key` とトークンのシードに同じ値を使ったとき | 用途ラベルで導出する鍵が分かれるので、致命的ではない。別々の秘密値を使う前提 |
| シードを共有したとき | 0-RTT のリプレイの記録はプロセスごとなので、早期データはサーバーごとに 1 回リプレイできる([QUIC 5.1](quic.md#51-0-rtt-のリプレイ検出用リング)) |

参照: `srvkeys.h`

### 1.3 0-RTT のリプレイと NEW_TOKEN の追跡は、それぞれロック 1 つを共有する

影響: `srvworkers` を使う運用。

どちらの追跡も `MAP_SHARED` のマッピングで fork したワーカー間で共有し、上限のある走査を 1 つのロックで守る。ロックが取られていれば、確認するスレッドは futex で眠って解放を待つ。待つ時間には上限がある(`ZERORTT_SEEN_WAIT_MS`、1 秒)。

走査の途中でワーカーが殺される(ちょうどその瞬間の SIGKILL)と、ロックは取られたまま残る。最初にタイムアウトした確認で追跡を固まった状態として印を付け、以降の確認は待たずにすぐ断る。同じロックを待っていたほかの確認も、その印を見て待つのをやめる。そのため、再起動するまでどのワーカーでも 0-RTT(または NEW_TOKEN)を断り、クライアントは 1-RTT に戻る(または検証なしで進む)。

コストは、待っている確認ごとに最大で約 1 秒の停止 1 回である。生きているワーカーが 1 秒以上止められた場合(SIGSTOP など)や、競合が続いて 1 秒のあいだずっとほかのスレッドにロックを取られた場合も、同じく再起動するまで追跡が無効になる。どの場合も断る側に倒れるので、同じチケットを 2 回受け入れることはない。

参照: `zerortt_seen.c`(ponytail、shortcut)、`sdrv_zerortt_share`、`srvkeys_newtoken_share`

### 1.4 起動後 21 秒は、起動前のチケットで 0-RTT を使えない

影響: サーバーの起動直後に、前のサーバーインスタンスが発行したチケット(再起動をまたいで `ticket_key` を固定している場合)で早期データ付きの再開をするクライアント。

0-RTT のリプレイの記録は最初の `sdrv_init` で記録の窓を開き、`ZERORTT_SEEN_LIVE_SECS`(21 秒)の間、それより前に発行されたチケットでの早期データを断る(RFC 9846 8.2: 再起動の前に受け付けた ClientHello はどの記録にも残っていない)。そうした接続は 1-RTT に戻る。このインスタンスが発行したチケットは 0-RTT を使える。

確認は 1 秒単位なので、窓を開いたのと同じ秒に前のインスタンスが発行したチケットは、起動前のものとして認識しない。同じ秒のうちに再起動したサーバーがこれに当たる。

参照: `zerortt_seen_pre_start`(shortcut)、[rfc9846.md](../../features/rfc9846.md) 9846-122

### 1.5 暗号スイートの優先順位は AES-128-GCM、ChaCha20-Poly1305、AES-256-GCM

影響: 自分のスイートの順序にこだわるクライアント。

TLS 1.3 の AEAD スイートは 3 つともネゴシエートし、クライアントではなくサーバーの順序に従う。

`TLS_AES_256_GCM_SHA384` は、独立した相手との相互運用性テストの実行をまだ記録していない。CCM のスイートは断る。

参照: `cipher.c`、[rfc9846.md](../../features/rfc9846.md) 9846-125

### 1.6 クライアント認証を使うと再開が無効になり、チェーンの扱いが厳格になる

影響: 相互 TLS を有効にするアプリケーション(`wired_srvboot_id.client_auth`)。

- すべての接続が証明書を使う完全なハンドシェイクになる。提示された PSK と 0-RTT は無視し、セッションチケットも発行しない(RFC 9846 4.5 は、PSK のハンドシェイクで証明書による認証を認めていない)。
- クライアントのチェーンは、リーフから順に信頼ストアまで 1 つずつつながる形で送る必要がある。余分な証明書や順序の入れ替わった証明書は bad_certificate で断る(RFC 9846 4.5.1 は受け入れるべき (SHOULD) としている)。
- チェーンの失敗はすべて bad_certificate で、unknown_ca や certificate_expired にはしない。
- 失効の確認も、ハンドシェイク後の認証(RFC 9001 4.4 が禁じている)もない。CertificateRequest に `certificate_authorities` も `oid_filters` も入れない。
- 証明書を見られるのは HTTP のハンドラーだけである(`wired_http_exchange.peer_cert`、最初の回)。クライアント役は証明書を送らない。

クライアントの Certificate、CertificateVerify、Finished は、次の 2 つに収まる必要がある。

| バッファー | 大きさ |
|---|---|
| Handshake の受信バッファー(`CRECV_BUF`) | 12,288 バイト(2 KB の RSA 証明書なら約 4 枚) |
| トランスクリプト(`WIRED_SERVER_TRANSCRIPT_MAX`) | 16,384 バイトから ClientHello とサーバーの送信分を除いた残り |

それより大きいクライアントのチェーンは、CRYPTO_BUFFER_EXCEEDED(RFC 9000 7.5)か bad_certificate で接続を閉じる。

参照: `server_cauth.c`、`server_feed.c`、[rfc9846.md](../../features/rfc9846.md) 9846-072、073、079、080、086、087、090

### 1.7 TLS の抜け

影響: これらを必要とする相手。

OCSP/SCT、サーバーのチェーンを選ぶための `certificate_authorities`、FFDHE はなく、外部 PSK(「ext binder」)にも対応していない。

参照: [rfc9846.md](../../features/rfc9846.md) の対象外

### 1.8 出荷していない TLS 拡張

影響: これらの拡張を必要とするクライアント。

max_fragment_length、client_certificate_url、trusted_ca_keys、truncated_hmac、status_request は実装していない。

参照: [rfc6066.md](../../features/rfc6066.md)

### 1.9 ClientHello と Retry の作業用バッファーは MTU に合わせた大きさ

影響: メモリの使用量と、Initial パケット 2 つより大きい ClientHello。

起動段階の蓄積用バッファーは接続のスロットごとに約 4 KB(`WIRED_CONNTABLE_CAP` 個のスロット、BSS)で、Initial 2 つ分を受けられる。耐量子暗号の大きさの ClientHello も収まる。`retry_tag` の擬似パケット用の作業領域は 1521 バイトである。

参照: `wired_srvboot_acc`(ponytail)、`retry_tag.c`(ponytail)

### 1.10 NewSessionTicket は接続を受け入れた時点の鍵で封じる

影響: 鍵が替わった直後にチケットを受け取り、あとで再開するクライアント。

チケットの鍵は `KEYRING_PERIOD_SECS`(7200 秒)ごとに替わる。封じるのは今の鍵で、開けるのは今の鍵と 1 つ前の鍵である。

NewSessionTicket は発行の時点ではなく、接続を受け入れた時点の鍵で封じる。受け入れから発行までの間に鍵が替わると、そのチケットを開けられる期間は 7200 秒短くなる。開けられなかったクライアントは完全なハンドシェイクに戻る。

参照: `encode_tickets`(shortcut)、`keyring.h`

### 1.11 鍵交換のグループはクライアントの supported_groups の順で選ぶ

影響: 共通する最初のグループのキーシェアを ClientHello に入れないクライアント。

サーバーは、クライアントの supported_groups に挙がった順に、自分が扱える最初のグループを選ぶ(RFC 9846 4.3.8)。そのグループのキーシェアが ClientHello になければ HelloRetryRequest を送るので、ハンドシェイクは 1 往復増える。HelloRetryRequest のあとの ClientHello では早期データを受け入れないので、その接続は 0-RTT を使えない。

サーバーの X25519 の鍵ペアは接続ごとに新しく引く。ECDHE の共有シークレットは、ハンドシェイクを確認した時点で消す。

参照: `tls_ext_groups_pick`、`sdrv_ch_group_share`、`test_sdrv_ch_group_preference_hrr`、`test_srvrun_boot_x25519_share_fresh_per_connection`、`test_server_ecdhe_wiped_on_confirm`、[rfc9846.md](../../features/rfc9846.md) 9846-150、058、022、104

## 2. 証明書

### 2.1 証明書パスの処理

影響: これらの機能を使って証明書チェーンを検証するアプリケーション。

CN には名前制約のサブツリーを適用しない(CN は識別に使わない、RFC 9525 2)。CRL、OCSP などの失効の確認、IDN の処理、SRV-ID や URI-ID の照合はない(DNS-ID の dNSName だけ)。

証明書ポリシーの処理(RFC 9618 のグラフ)には上限がある。certificatePolicies が 9 件以上、policyMappings が 17 組以上の証明書を含むパスと、ノードが 1 つの深さで 33 個以上、valid_policy_node_set の OID が全体で 33 種類以上になるパスは、explicit_policy が 0 のときに拒否する。explicit_policy が 0 より大きいときは RFC 5280 6.1.5 のとおり受け入れる。

参照: `nameconstraints.c`(ponytail)、[rfc5280.md](../../features/rfc5280.md)、[rfc9525.md](../../features/rfc9525.md) の対象外

### 2.2 チェーンの署名アルゴリズム

影響: 古い方式の鍵や圧縮形式の鍵を含むチェーン。

古い RSA-SHA-1 で署名したチェーンは検証できない。P-521 の発行者は検証できる(ecdsa-with-SHA256/384/512)が、SPKI の点が非圧縮形式の場合だけである。圧縮形式の P-521 の鍵は拒否する。

参照: [BoringSSL のベクターの README](../../../tests/vectors/boringssl/README.md)、`ec_pubkey.c`

### 2.3 RSA の発行者の署名では、法に対するハッシュの強度を強制しない

影響: 法が 3072 ビットを超える RSA の発行者を含むチェーン。

ECDSA の発行者には曲線に見合う強度のハッシュを求める(P-384 には SHA-384 以上、P-521 には SHA-512)。RSA の発行者には、PKCS#1 v1.5 と RSASSA-PSS のどちらの署名でも、法の長さに対する条件を課さない。

許可リストのハッシュ(SHA-256 以上)は 3072 ビットまでの法に見合う強度を持つが、RSA-4096 の発行者が SHA-256 で付けた署名も検証を通る。これを拒否すると、SHA-256 で署名する RSA-4096 の CA のような一般的なルートが使えなくなるので、意図して強制していない。

参照: `verify_rsa_key`、`chv_verify_rsa`、`verify_pss_key`(`chainverify.c`)、`chv_curves`(`chainverify_ecdsa.c`)、[fips186-5.md](../../features/fips186-5.md) の F1865-038

### 2.4 識別名の比較は Unicode 3.2 の表で行い、TeletexString の 8 ビットの内容は解釈しない

影響: TeletexString か長い属性値を識別名に持つ証明書のチェーン(issuer と subject の連鎖、directoryName の名前制約)。

名前は RFC 4518 の文字列準備(変換、対応付け、NFKC の正規化、禁止文字の検査、意味のない空白の扱い)と caseIgnoreMatch で比べる。表は RFC 3454 が定める Unicode 3.2 から作る(`scripts/gen_stringprep.py`)。そのため、Unicode 3.2 より後に割り当てられた文字は未割り当ての文字として禁止され、その値を持つ名前はどれとも一致しない。

準備処理の結果で一致か不一致かを決められない値の組は、用途ごとにチェーンを拒否する側に倒す。

| 項目 | issuer と subject の連鎖、permittedSubtrees | excludedSubtrees |
|---|---|---|
| 準備処理が失敗した値(不正な UTF-8、符号単位の途中で終わる BMPString と UniversalString、U+10FFFF を超える符号単位、禁止文字、31 個以上続く結合文字、準備後に 512 コードポイントを超える値) | 一致しない(同じバイト列どうしでも) | 一致するものとして扱う |
| 解釈しない値(PrintableString、TeletexString、IA5String、VisibleString、NumericString で 0x80 以上のバイトを持つ値と、DirectoryString でない型の値。RFC 5280 7.1 のとおり完全一致で比べる) | 同じタグでバイト列が完全に一致するときだけ一致する | バイト列が違えば一致するものとして扱う |
| 複数の値を持つ RDN | 符号化された順に比べる | 集合として比べる(順序を問わない) |
| DN として解析できない名前 | 一致しない | サブツリーの内側として扱う |

TeletexString から Unicode への変換は RFC 4518 2.1 がローカルな事項としているので、ASCII の範囲の内容だけを変換する。どちらの用途でも誤りは拒否の側だけに出る。

参照: `x509_dirstring_ci_equal`、`x509_dirstring_maybe_equal`(`dirstring.c`)、`x509_sp_prepare`(`dirstring_prep.c`)、`x509_dn_equal_ci`、`x509_dn_prefix_ci`、`x509_dn_prefix_maybe`(`dirstring_atv.c`)、`x509_dn_within_base`(`nameconstraints.c`)、`x509_dn_within_excluded`(`nameconstraints_bounds.c`)、[rfc5280.md](../../features/rfc5280.md) の 5280-044(7.1)

## 3. 暗号プリミティブ

### 3.1 ハッシュと MAC の種類

影響: SHA-1 で署名した証明書チェーンだけ。TLS 1.3 のハンドシェイクは影響を受けない。

| 種類 | 出荷している | 出荷していない |
|---|---|---|
| ハッシュ | SHA-256、SHA-384、SHA-512 | SHA-1、SHA-224、SHA-512/224、SHA-512/256、MD5 |
| HMAC | SHA-256、SHA-384、SHA-512 | HMAC-SHA1、HMAC-SHA224、HMAC-MD5 |
| HKDF | TLS/QUIC のプロファイルでは SHA-256 だけ | — |

参照: [BoringSSL のベクター](../boringssl-vectors.md)、[BoringSSL のベクターの README](../../../tests/vectors/boringssl/README.md)、[fips180-4.md](../../features/fips180-4.md)、[rfc5869.md](../../features/rfc5869.md)

### 3.2 曲線は P-256、P-384、P-521 だけ

影響: ほかの曲線の証明書。

P-224、secp224k1、P-192、二進体の曲線、Koblitz 曲線はない。

| 曲線 | 用途 |
|---|---|
| P-256 | 検証と署名(決定的な RFC 6979、`ecdsa_secp256r1_sha256` だけ) |
| P-384 | 検証だけ(証明書チェーン) |
| P-521 | 検証だけ(証明書チェーン。TLS の CertificateVerify の方式ではない) |

このため BoringSSL の ECDSA のベクターのうち 91 件をスキップしている。

参照先は次のとおり。

- [BoringSSL のベクター](../boringssl-vectors.md)
- [BoringSSL のベクターの README](../../../tests/vectors/boringssl/README.md)
- [fips180-4.md](../../features/fips180-4.md)
- [rfc5869.md](../../features/rfc5869.md)
- [rfc6979.md](../../features/rfc6979.md)
- [rfc5480.md](../../features/rfc5480.md)

### 3.3 X448、Ed448、Ed25519ctx、Ed25519ph はない

影響: これらのアルゴリズムを必要とする相手。

あるのは X25519 と素の Ed25519 だけである。Ed25519 は PKCS#8/OneAsymmetricKey を解析せず(生の 32 バイトのシードを受け取る)、DER だけを受け付ける(BER は受け付けない)。

参照: [rfc7748.md](../../features/rfc7748.md)、[rfc8032.md](../../features/rfc8032.md)、[rfc8410.md](../../features/rfc8410.md)

### 3.4 AEAD は 96 ビットの nonce と 128 ビットのタグだけ

影響: QUIC と TLS 1.3 ではなし。

`GCM_NONCE` は 12 バイト、`GCM_TAG` は 16 バイトである。BoringSSL の AES-GCM のうち、nonce の長さが異なるケース(AES-128 で 5 件、AES-256 で 2 件)はスキップしている。GMAC はなく、短いタグにも対応しない。

参照: [BoringSSL のベクター](../boringssl-vectors.md)、[sp800-38d.md](../../features/sp800-38d.md)

### 3.5 AES-192 は実装していない

影響: QUIC と TLS 1.3 ではなし。

QUIC のパケット保護の鍵は AES-128-GCM と AES-256-GCM(`gcm256.h`。BoringSSL のベクターは通る)である。AES-192 も AES の復号のプリミティブもない(GCM もヘッダー保護も必要としない)。

参照: [fips197.md](../../features/fips197.md)、[BoringSSL のベクター](../boringssl-vectors.md)

### 3.6 RSA は公開指数 e = 65537 だけで、検証だけ

影響: ほかの指数の証明書と、RSA で署名するアプリケーション。

PKCS#1 v1.5 の検証は SHA-256/384/512 の DigestInfo を受け付ける。RSA-PSS の検証器は SHA-256/384/512 と、同じハッシュの MGF1 と、ハッシュ長以下のソルト長を扱う。使う側はもっと狭い。CertificateVerify は SHA-256、ソルト長 32、MGF1-SHA-256 の組み合わせ(TLS 1.3 の `rsa_pss_rsae_sha256`)だけを受け付ける。証明書の署名(RFC 4055 の id-RSASSA-PSS)はパラメーターを明示したものだけを受け付ける。ハッシュは SHA-256/384/512、MGF1 は同じハッシュ、ソルト長はハッシュ長に限り、trailerField は省略しなければならない(既定値の 1 を明示すると DER に反する)。SHA-1 の既定値のパラメーターは拒否する。発行者の鍵は rsaEncryption に限り、id-RSASSA-PSS の SPKI は拒否する。RSA の署名、暗号化、鍵生成、秘密鍵の型はなく、BoringSSL の RSA のベクターもない。

参照: `rsa_verify.h`、`pss.c`、`sigalgoid.h`、[rfc8017.md](../../features/rfc8017.md)

### 3.7 ECDSA の署名は FIPS 186-5 の決定的 ECDSA から 2 点で外れる

影響: FIPS 186-5 の検証が必要な運用。

P-256 の署名は k を RFC 6979 で導出する。これは FIPS 186-5 §6.3.2 が承認する方式である。FIPS 186-5 から外れる点は次の 2 つである。

- r または s が 0 になる k では失敗を返さず、次の候補を引く(§6.4.1 step 11。到達確率は約 2^-256)。
- s は min(s, n−s) を出力する。

SDK は FIPS 186-5 の検証に合格しているとは主張しない。

参照: `p256sign_sign`、[fips186-5.md](../../features/fips186-5.md) の F1865-027 と F1865-028

### 3.8 ECDSA/ECC の鍵生成は出荷していない

影響: 実行時に鍵を作るアプリケーション。

鍵は証明書か PEM から読み込む。DSA はない。

参照: [fips186-5.md](../../features/fips186-5.md)

### 3.9 作業領域の大きさは固定

影響: 大きな入力で AEAD のプリミティブを呼ぶ側。

ChaCha20-Poly1305 の MAC の作業領域は 3032 バイトである(MTU に合わせた大きさで、それより大きい入力には対応しない)。GCM は設計として、呼び出しのたびに展開済みの鍵を AES-NI 用に読み込み直し、H とその冪を計算し直す。

参照: `aead.c`、`gcm.c`(ponytail)

### 3.10 HKDF、素の SHA-2 のダイジェスト、RSA には BoringSSL のベクターがない

影響: なし。

固定した上流のコミットでは、これらのケースが FileTest のファイルにない。代わりに RFC と FIPS のベクターで確かめている。

参照: [BoringSSL のベクター](../boringssl-vectors.md)
