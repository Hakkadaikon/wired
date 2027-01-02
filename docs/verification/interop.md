# 相互運用性テストの結果

[ドキュメント](../README.md) › [試験と品質](README.md) › 相互運用性テストの結果

| 項目 | 内容 |
|---|---|
| 目的 | 独立したクライアント実装を相手にした wired サーバーの最新の合否と、その証拠を示す |
| 読む人 | ある機能のワイヤー互換を主張する前に確かめるコントリビューター |
| 前提文書 | [テストの範囲](coverage.md)(相互運用性テストが要る理由) |
| 関連文書 | [要件台帳](../features/README.md) |

## 1. 実行の方法

[quic-interop-runner](https://github.com/Hakkadaikon/quic-interop-runner) は、サーバーとクライアントを 1 つずつ Docker コンテナに入れ、模擬ネットワークリンクの両側に置く。
テストケース(`handshake`、`retry`、`zerortt` など)ごとにクライアントを動かし、トラフィックのキャプチャとダウンロードしたファイルを調べて合否を判定する。

MoQT は [moq-interop-runner](https://github.com/englishm/moq-interop-runner) で実行する(5 章)。

### 1.1 ランナーの結果の記号

ランナーの結果の表はセルごとに記号を 1 つと、括弧に入れたテストケースの略号を表示する。

| 記号 | 意味 |
|---|---|
| `✓` | 合格 |
| `✕` | 不合格 |
| `?` | 未対応。片方がそのテストケースを実装していないと宣言し、ランナーは判定を出していない |

| 略号 | テストケース |
|---|---|
| `(E)` | `ecn` |
| `(V2)` | `v2` |
| `(CM)` | `connectionmigration` |

`✓(E)` は `ecn` の合格で、`?(E)` は未対応である。

この文書が合格として記録するのは、セルが `✓` で、かつその実行のログディレクトリが存在するものだけである。

### 1.2 この文書の表の結果

| 結果 | 意味 |
|---|---|
| 合格 | 合格 |
| 不合格 | このスナップショットで不合格 |
| 判定なし | 実装済みだが、ピアやツールの制約、またはプロトコル以外の未達で判定できない |
| 未実証 | まだ実証していない |

## 2. スナップショット

| 項目 | 内容 |
|---|---|
| 実行 | 2026-11-17 の CI 実行 |
| wired | `ed23f1470` |
| QUIC と WebTransport | [Hakkadaikon/quic-interop-runner の実行](https://github.com/Hakkadaikon/quic-interop-runner/actions/runs/44030242030) |
| MoQT | [Hakkadaikon/moq-interop-runner の実行](https://github.com/Hakkadaikon/moq-interop-runner/actions/runs/44030247172) |

| 対象 | クライアント | 結果 |
|---|---|---|
| QUIC | 14 種 | 合格 239、不合格 22、未対応 47(テストケースのセルだけ。計測 2 つは別に数える)。mvfst はクライアントのイメージを取得できず、実行していない |
| QUIC のうち quic-go | 1 種 | 22 テストケースのうち 19 が合格。計測 2 つも合格。`ecn` と `v2` は quic-go クライアントが未対応、`connectionmigration` は不合格 |
| WebTransport | 5 種 | 合格 27、不合格 8 |
| MoQT リレー | 14 種 | WebTransport 経由で 12、raw QUIC 経由で 13 が合格 |

CI の実行のあとに入れた修正の結果は、2026-12-12 のローカルの実行のものである(2.2)。

WebTransport の webtransport-go、ngtcp2、flupke-webtransport の最新の結果は 2026-12-12、Firefox と Chrome と MoQT の WebTransport 経由の結果は 2026-12-10 のローカルの実行のものである(4 章、5.1)。QMux(TCP 上の TLS 1.3)と QMux over WebSocket の結果は、2026-12-14 から 12-15 のローカルの実行のものである(2.11)。

2026-12-12 より前にローカルの quic-interop-runner で実行したもののログは残っていない。その実行を指す `logs_` の名前は、実行時のディレクトリ名である。

### 2.1 損失と破損のテストケースの揺れ

`handshakeloss`(L1)と `handshakecorruption`(C1)は、実行ごとに不合格になるクライアントが変わる。ngtcp2 と msquic の不合格の原因は 6.1 に示す。ほかのクライアントの原因は確かめていない。3 回の CI 実行で不合格になったクライアントは次のとおりである。

| テストケース | [2026-10-27 の先の実行](https://github.com/Hakkadaikon/quic-interop-runner/actions/runs/40448020712) | [2026-10-27 の後の実行](https://github.com/Hakkadaikon/quic-interop-runner/actions/runs/40475049893) | 2026-11-17 の実行 |
|---|---|---|---|
| `handshakeloss` | ngtcp2、mvfst、quiche、picoquic、msquic、xquic、quinn | ngtcp2、mvfst、quiche、kwik、msquic、quinn | ngtcp2、quiche、picoquic、msquic、xquic |
| `handshakecorruption` | ngtcp2、mvfst、quiche、xquic、quinn | ngtcp2、mvfst、quinn、s2n-quic | ngtcp2、kwik、msquic、s2n-quic |
| `transferloss` | なし | xquic | なし |

### 2.2 CI の実行のあとにローカルで確かめたもの

2026-12-12 に、`efb1aef8b` から作ったイメージでローカルの quic-interop-runner(上流の `75fb917`)を実行した。クライアントを 1 つずつ指定して `run.py` を呼んだ。ログは `~/.cache/wired-interop/quic-interop-runner/` の下にある。

| テストケース | クライアント | CI の結果 | ローカルの結果 | ログ |
|---|---|---|---|---|
| `v2` | msquic | 不合格 | 合格。サーバーを `--prefer-v2` で起動する(表の下) | `logs_2026-12-12_l1_msquic_v2` |
| `v2` | ngtcp2 | 合格 | 合格 | `logs_2026-12-12_l1_ngtcp2_v2` |
| `v2`(HelloRetryRequest あり。クライアントに `CLIENT_PARAMS=--groups=P-384:X25519`) | ngtcp2 | なし | 合格。クライアントは v1 の ClientHello を送り、v2 の HelloRetryRequest(CRYPTO 78 バイト)を受けて 2 回目の ClientHello を送り、v2 の ServerHello を受けた | `logs_2026-12-13_l5_ngtcp2_v2_hrr` |
| `transfercorruption` | xquic | 不合格 | 合格。CUBIC に Reno と同等の成長を下限にする領域(RFC 9438 4.3)を足した | `logs_2026-12-12_xquic_loss` |
| `transferloss` | xquic | 合格 | 合格 | `logs_2026-12-12_xquic_loss` |
| `transfercorruption` | quic-go | 合格 | 合格 | `logs_2026-12-12_quicgo_corruption` |
| `zerortt` | quinn | 不合格 | 合格 | `logs_2026-12-12_quinn_zerortt` |

サーバーは既定でクライアントの Chosen Version を保つ。v2 への切り替えは、アプリケーションが `wired_srvboot_id.prefer_versions` で有効にしたときだけ行う([RFC 9368 の台帳](../features/rfc9368.md))。example の `--prefer-v2` がこれを有効にし、`interop/run_endpoint.sh` は `TESTCASE=v2` のときだけこのオプションを付ける(`1db418b03`)。

同じ実行のうち、CI の結果と比べていないものは次のとおりである。

| クライアント | テストケース | 結果 | ログ |
|---|---|---|---|
| aioquic | `handshake`、`transfer`、`http3`、`resumption`、`zerortt`、`chacha20`、`keyupdate`、`retry` | すべて合格 | `logs_2026-12-12_l1_aioquic` |
| quic-go | `handshake`、`transfer`、`http3`、`resumption`、`zerortt` | すべて合格 | `logs_2026-12-12_l1_quicgo` |
| msquic | `zerortt` | 不合格(6 章) | `logs_2026-12-12_msquic_zerortt` |

### 2.3 移行のテストケースのログ

CI の実行はログを残さない。移行の 3 テストケースは 2.2 と同じ 2026-12-12 の実行に含めた。ログは 2.2 と同じディレクトリにある。

| クライアント | `rebind-port` | `rebind-addr` | `connectionmigration` | ログ |
|---|---|---|---|---|
| ngtcp2 | 合格 | 合格 | 合格 | `logs_2026-12-12_ngtcp2_mig` |
| picoquic | 合格 | 合格 | 合格 | `logs_2026-12-12_picoquic_mig` |

ランナーが判定しない接続 ID の規則は、2026-11-30 の `ff7f26ec6` のイメージでの実行のキャプチャを、クライアントの keys.log で復号して確かめた。この実行のログは残っていない(2 章)。結果は [RFC 9000 の台帳](../features/rfc9000.md)の §5.1.2、§8.2.2、§9.3.3、§9.5 の行にある。ngtcp2 の NEW_CONNECTION_ID のバイト列は `test_srvrun_path_wire_ngtcp2_trace` に固定した。

### 2.4 TLS_AES_256_GCM_SHA384 だけを提示するクライアント

ランナーには AES-256 を強制するテストケースがない。2026-11-30 に `9f47fa68f` のイメージで、ngtcp2 クライアントに `CLIENT_PARAMS` で暗号スイートを 1 つだけ渡して実行した。ログは残っていない(2 章)。

```sh
CLIENT_PARAMS=--ciphers=TLS_AES_256_GCM_SHA384 python3 run.py -s wired -c ngtcp2 \
  -t handshake,transfer,keyupdate -l logs_2026-11-30_i320_ngtcp2_aes256
```

| クライアント | `handshake` | `transfer` | `keyupdate` | ログ |
|---|---|---|---|---|
| ngtcp2 | 合格 | 合格 | 合格 | `logs_2026-11-30_i320_ngtcp2_aes256` |

3 テストケースとも、キャプチャをクライアントの keys.log で復号すると、ClientHello の cipher_suites は 0x1302 だけで、ServerHello も 0x1302 だった。handshake のキャプチャの ClientHello、ServerHello、サーバーのフライト、クライアントの Finished は `test_srvfin_ngtcp2_aes256_trace` に固定した。結果は [RFC 9846 の台帳](../features/rfc9846.md)の 9846-125 の行にある。

### 2.5 クライアント証明書を送る ngtcp2 クライアント

ランナーにはクライアント認証のテストケースがなく、サーバーのイメージもクライアント認証を有効にできない。そこで 2026-11-30 に `c4499b45f` の SDK でハーネスのサーバー(`tasks/i322-cauth/server/`。デモの身元で、クライアント用の CA を 1 つ読む)を作り、2026-11-30 に取得した `ghcr.io/ngtcp2/ngtcp2-interop:latest` のクライアント(`wsslclient`、wolfSSL)をホストのループバックで直接動かした。イメージのダイジェストと ngtcp2 の版は記録していない。クライアントの CA とリーフ(P-256、extendedKeyUsage は clientAuth)は使い捨てで、秘密鍵はリポジトリに入れていない。キャプチャは同じイメージの tcpdump で取り、クライアントの keys.log で復号した。

| サーバーのモード | クライアント証明書 | 結果 | ログ |
|---|---|---|---|
| required | あり(`--key`/`--cert`) | 検証して 200 | `tasks/i322-cauth/runs/req_cert` |
| optional | あり | 検証して 200 | `tasks/i322-cauth/runs/opt_cert` |
| required | なし(空の Certificate) | `certificate_required`(0x174) | `tasks/i322-cauth/runs/req_none` |
| optional | なし(空の Certificate) | 未認証のまま 200 | `tasks/i322-cauth/runs/opt_none` |

4 回とも、サーバーの 1-RTT パケットに CRYPTO フレームはなく、CertificateRequest はハンドシェイクのフライトの 1 つだけだった。各接続の ClientHello、ServerHello、サーバーのフライト、クライアントの Certificate、CertificateVerify、Finished を `test_srvcauth_ngtcp2_trace` に固定した。サーバーの x25519 の一時秘密鍵も固定した。この鍵は、ハーネスが乱数を引くたびにログへ出した値から取った。テストはサーバードライバーに ClientHello とこの鍵から ServerHello を作らせ、キャプチャと同じバイト列になることを確かめる。クライアントのハンドシェイクシークレットが keys.log と一致することも確かめる。そのうえで、Certificate と CertificateVerify、Finished の順にクライアントのフライトを通す。取り直しの手順は `tasks/i322-cauth/README.md` にある。結果は [RFC 9846 の台帳](../features/rfc9846.md)の 9846-079、080、087、090 と、[RFC 9001 の台帳](../features/rfc9001.md)の 9001-014 の行にある。

### 2.6 HelloRetryRequest のあとで再開する ngtcp2 クライアント

ランナーの `resumption` では HelloRetryRequest が起きない。2026-11-30 に `c4b09a970` の SDK でハーネスのサーバー(`tasks/i319-psk/server/`)を作り、2.5 と同じ `wsslclient` をホストのループバックで動かした。

サーバーはデモの身元で、チケット鍵の種は固定値である。

1. 1 回目の接続(`--groups=X25519`)でチケットを受け取る。
2. セッションファイルにキャッシュされたグループを secp384r1 に書き換える。wolfSSL は再開のとき、このグループのキーシェアだけを送る。
3. 2 回目の接続(`--groups=P-384:X25519`)で再開する。

| 接続 | ClientHello | サーバーの応答 | ログ |
|---|---|---|---|
| 1 回目 | x25519 のキーシェア | 完全なハンドシェイクで 200 | `tasks/i319-psk/runs/hrr3` |
| 2 回目 | ClientHello1 は P-384 のキーシェアと pre_shared_key | HelloRetryRequest(x25519) | 同上 |
| 2 回目 | ClientHello2 は x25519 のキーシェアと cookie、pre_shared_key | PSK で再開(Certificate なし)して 200 | 同上 |

ハーネスの時計は実時間より 6000000000 秒進めてある。チケットの寿命は 7200 秒である。テストは `sdrv_set_ticket_now` でチケットを確かめる時刻をキャプチャの 60 秒後に固定し、チケットを寿命の中で再生する。ハーネスはチケット鍵をログに出す。

ClientHello1、HelloRetryRequest、ClientHello2 とチケット鍵を `test_sdrv_hrr_ngtcp2_psk_resumes` に固定した。cookie は乱数なので、テストはキャプチャの cookie を使う。binder の最後のバイトを反転すると decrypt_error になることを `test_sdrv_hrr_ngtcp2_bad_binder_rejected` で確かめる。

wolfSSL の psk_key_exchange_modes は psk_ke と psk_dhe_ke の両方で、サーバーは psk_dhe_ke を選んだ。psk_ke だけの ClientHello と、signature_algorithms のない再開の ClientHello は得られなかった。イメージの QUIC クライアントは wolfSSL の `wsslclient` と `wsslhqclient` だけで、どちらもこの 2 つを設定できない。

イメージの OpenSSL は 3.0.13 で、QUIC のクライアントを持たない。取り直しの手順は `tasks/i319-psk/README.md` にある。結果は [RFC 9846 の台帳](../features/rfc9846.md)の 9846-067、008、050、130 の行にある。

### 2.7 QPACK の動的テーブルを使う ngtcp2 クライアント

ランナーのテストケースは QPACK の動的テーブルへの挿入と追い出しを確かめない。2026-11-30 に `f0c59ad47` の SDK でハーネスのサーバー(`tasks/i318-qpack/server/`)を作り、2.5 と同じ `wsslclient`(QPACK は nghttp3)をホストのループバックで動かした。

サーバーはデモの身元で、`/k` に 60 バイトの content-type(末尾の文字が k ごとに違う)を付けて答える。この値は静的テーブルになく、エントリは 104 バイトなので、2016 バイトのテーブルには 19 個まで入る。クライアントは `/0 /0 /1 /1 … /23 /23` の 48 本を 1 つの接続で送る。

両者とも SETTINGS_QPACK_MAX_TABLE_CAPACITY は 0 でない。サーバーは 2016、クライアントは 4096 を送った。SETTINGS_QPACK_BLOCKED_STREAMS は、サーバーが 0、クライアントが 100 である。

| 実行 | 送り方 | サーバーのエンコーダーストリーム | クライアントのデコーダーストリーム | ログ |
|---|---|---|---|---|
| 逐次 | 1 本ずつ(サーバーの initial_max_streams_bidi を 1) | 挿入 24 個。最初の 5 個を追い出し、2 本目の `/k` は確認応答済みのエントリを参照 | Section Acknowledgment 23 個、Insert Count Increment の合計 24 | `tasks/i318-qpack/runs/c` |
| 一斉 | 48 本を同時に | 挿入 20 個。19 個でテーブルが埋まり、20 個目は 19 個すべての確認応答のあとで 1 つを追い出す。参照はしない | Section Acknowledgment 0 個、Insert Count Increment の合計 19 | `tasks/i318-qpack/runs/d` |

どちらの実行も、クライアントは H3_NO_ERROR で接続を閉じた。QPACK_DECOMPRESSION_FAILED、QPACK_ENCODER_STREAM_ERROR、QPACK_DECODER_STREAM_ERROR は、どちら側にも出なかった。クライアントのエンコーダーストリームは、容量 2016 の Set Dynamic Table Capacity と挿入 2 個だった。逐次の実行では、サーバーは最初の 2 本を除く 46 本のリクエストで、そのエントリへの参照をデコードした。

2 つの実行について、クライアントの STREAM フレームをパケットの順にサーバーの経路へ通し直すと、サーバーのエンコーダーストリームとデコーダーストリームはキャプチャと 1 バイトも違わない。このことを `test_srvrun_rfc9204_ngtcp2_serial` と `test_srvrun_rfc9204_ngtcp2_burst` に固定した。クライアントの Section Acknowledgment と Insert Count Increment もすべて受け入れる。

追い出しの前に確認応答を待つ条件を外すと、一斉の実行のエンコーダーストリームが変わってテストが落ちる。確認応答を受けていないエントリを参照させても落ちる。逐次の実行では、どちらの変更でも出力は変わらない。

キャプチャは同じイメージの tcpdump で取り、クライアントの keys.log で復号した。ループバックでは GSO のデータグラムが分割されないまま記録されるので、復号の前に `tasks/i318-qpack/gsosplit.py` で分割した。

クライアントの挿入は 2 個だけなので、サーバーのデコーダー側の追い出しは起きていない。`wsslclient` にはリクエストのヘッダーを足すオプションがない。

取り直しの手順は `tasks/i318-qpack/README.md` にある。結果は [RFC 9204 の台帳](../features/rfc9204.md)の 9204-066、067 の行にある。

### 2.8 リクエストストリームに送るクライアント

ランナーのテストケースはリクエストの body を `on_body` で受ける経路、DATA フレームに入ったカプセル、レスポンスの途中の STOP_SENDING を確かめない。2026-11-30 に `5ccc4c19c` の SDK でハーネスのサーバー(`tasks/i317-reqstream/server/`)を作り、ホストのループバックでクライアントを動かした。

サーバーはデモの身元である。`on_body` は受けた chunk をパターンと照らし、chunk ごとの長さをログに出す。GET /big は 1 MiB、GET /small は 5 バイトを返す。

| 実行 | クライアント | クライアントが送ったもの | サーバーの動作 | ログ |
|---|---|---|---|---|
| upload | 2.5 と同じ `wsslclient`(`-d`) | 2 MiB の POST(バイト i は i % 251)。body 全体が 1 個の DATA フレームで、1639 個の STREAM フレームに分かれる | `on_body` を 1640 回呼ぶ。バイト列はパターンと一致し、fin=1 は最後の 1 回だけ | `tasks/i317-reqstream/runs/upload` |
| close | webtransport-go v0.13.0 の `CloseWithError(4242, "i317 bye")` | STOP_SENDING(WT_SESSION_GONE)と、DATA フレーム 1 個に入れた WT_CLOSE_SESSION と FIN を、1 つのパケットで送る | セッションを閉じる。STOP_SENDING には同じコードの RESET_STREAM を返す | `tasks/i317-reqstream/runs/close` |
| split | quic-go v0.62.0 の http3 | Extended CONNECT のあと、WT_CLOSE_SESSION 1 個を DATA フレーム 3 個(1、8、8 バイト)に分けて送る。1 個目は型の可変長整数の途中で切れる | 3 個目の DATA フレームでセッションを閉じ、CONNECT ストリームに FIN を送る | `tasks/i317-reqstream/runs/split` |
| stop | quic-go v0.62.0 の http3 | GET /big を 4 KiB だけ読んで body を閉じる(STOP_SENDING、H3_REQUEST_CANCELLED)。これを 1 本ずつ 48 回繰り返したあと、同じ接続で GET /small を送る | 48 本すべてに同じコードの RESET_STREAM を返す。/small には 200 で答える | `tasks/i317-reqstream/runs/stop` |

4 つの実行について、クライアントの STREAM フレームと、STOP_SENDING などのストリームの制御フレームを、パケットの順にサーバーの経路へ通し直すテストを作った。ACK と接続 ID のフレームは実行ごとに違うので通さない。STREAM フレームは、こちらの `frame_put_stream` で組み直し、こちらの鍵で封をし直す。このため固定されるのはペイロードのバイト列とその順序で、ピアの STREAM フレームのヘッダーの符号化は固定されない。

| テスト | 確かめること |
|---|---|
| `test_srvrun_rfc9114_ngtcp2_upload_chunks` | `on_body` が受ける chunk の長さの並びが、ライブのサーバーのログと一致する。バイト列はパターンと一致し、fin=1 は最後だけで、ハンドラーは 1 回だけ答える |
| `test_srvrun_rfc9114_quicgo_stop_sending_frees_slot` | 48 本すべてが H3_REQUEST_CANCELLED の RESET_STREAM で終わり、リクエストとレスポンスのスロットがすべて空く(既定のプロファイルでは、48 本は WIRED_SRVLOOP_MAX_STREAMS を超える)。/small には FIN まで答える |
| `test_srvrun_rfc9297_webtransportgo_close_capsule` | 最後のパケットでセッションが閉じ、RESET_STREAM は WT_SESSION_GONE を写す。接続は閉じない。正しい WT_CLOSE_SESSION カプセルを不正として扱わないことは確かめるが、カプセルの解析は証明しない。同じパケットでカプセルより前にある STOP_SENDING だけでセッションが閉じるためである。カプセルを組み立て直せることは `test_srvrun_rfc9297_quicgo_capsule_split` で確かめる |
| `test_srvrun_rfc9297_quicgo_capsule_split` | 1 個目と 2 個目の DATA フレームのあと、カプセルは 1 バイト、9 バイトと溜まり、セッションは続く。3 個目でセッションが閉じ、サーバーは FIN を送り、RESET_STREAM は送らない |

サーバーのコードを 1 か所ずつ変えて、テストが落ちることを確かめた。

| 変更 | 落ちるテスト |
|---|---|
| `on_body` に渡す chunk を 1024 バイトで切る(バイト列は変わらない) | `test_srvrun_rfc9114_ngtcp2_upload_chunks`(chunk の長さの並びだけ) |
| STOP_SENDING に答える RESET_STREAM のコードを 0 にする | `test_srvrun_rfc9114_quicgo_stop_sending_frees_slot` |
| STOP_SENDING に答えたあとレスポンスのスロットを空けない | `test_srvrun_rfc9114_quicgo_stop_sending_frees_slot` |
| STOP_SENDING に答えたあとリクエストのスロットを空けない(`srvrun_resp_stop` の `srvrun_resp_release_stream` を消す) | `test_srvrun_rfc9114_quicgo_stop_sending_frees_slot`、`test_srvrun_rfc9114_unknown_codes_as_no_error` |
| 新しい DATA フレームの chunk が来たら、途中まで溜めたカプセルを捨てる | `test_srvrun_rfc9297_quicgo_capsule_split` |
| WT_CLOSE_SESSION の body をすべて不正として扱う | `test_srvrun_rfc9297_webtransportgo_close_capsule`、`test_srvrun_rfc9297_quicgo_capsule_split` |

クライアントの動かし方には、次の 3 つの制約がある。

- quic-go は既定で長さ 0 の接続 ID を使う。この場合 `tasks/i318-qpack/gsosplit.py` がサーバーのデータグラムを分けられないので、ハーネスのクライアントは 8 バイトの接続 ID で接続する。
- webtransport-go の `Transport.Dial` は、セッションが終わるとすぐに QUIC 接続を閉じる。このため WT_CLOSE_SESSION が送られないまま接続が終わることがあった。ハーネスは接続を自分で開き、`NewClientConn` でセッションを作る。
- split のカプセルのバイト列はハーネスが決めた。DATA フレームへの分割と符号化は quic-go が行う。ブラウザーの WebTransport クライアントからのカプセルは試していない。

取り直しの手順は `tasks/i317-reqstream/README.md` にある。結果は [RFC 9297 の台帳](../features/rfc9297.md)の 9297-024、[RFC 9114 の台帳](../features/rfc9114.md)の 9114-082、[RFC 9000 の台帳](../features/rfc9000.md)の 3.5 の行にある。

### 2.9 moqtail と動かした MoQT のハブ

moq-interop-runner には、データグラム、GOAWAY、WT_DRAIN_SESSION、PREFIX_OVERLAP、Track の切り替えのテストケースがない。2026-11-30 に moqtail `af2bc0d` の `apps/client`(draft-22、WebTransport)を、ホストのループバックでハブに対して動かした。

ハブはハーネスのサーバー(`tasks/i316-moqt/server/main.c`)である。`examples/moqt_interop` に、`examples/moqt_chat` のハブの設定(Track の切り替え、SSTS、`newest_group_only`)と、SIGTERM で GOAWAY を送る処理(Timeout 2000 ms)を足した。`examples/moqt_chat` そのものは、ルームの NIP-98 の認可が moqtail の名前空間を通さないので使えない。

| 実行 | moqtail が送ったもの | ハブの動作と moqtail の結果 | ログ |
|---|---|---|---|
| dg | パブリッシャーが OBJECT_DATAGRAM 18 個(型 0x00、0x02、0x04、Track Alias 7)。購読者は 1 秒後に SUBSCRIBE | 購読後の 14 個をバイト列のまま購読者へ中継した。購読者は 14 個を欠けと重複なしで受けた | `tasks/i316-moqt/runs/dg` |
| goaway | パブリッシャーが Group を 250 ms ごとに送る。ハブに SIGTERM | 同じミリ秒に MOQT の GOAWAY(New Session URI `moqt://127.0.0.1:14481`)、HTTP/3 の GOAWAY、WT_DRAIN_SESSION を送った。moqtail は確認応答し、コード 0 で接続を閉じ、新しい URI へ移って公開を続けた | `tasks/i316-moqt/runs/goaway` |
| timeout | goaway と同じ。パブリッシャーは GOAWAY を無視するよう改造した | GOAWAY の 3.05 秒後(Timeout 2000 ms と猶予 1000 ms の後)に、WT_CLOSE_SESSION の GOAWAY_TIMEOUT(0x10)で閉じた | `tasks/i316-moqt/runs/timeout` |
| overlap | 1 つのセッションで SUBSCRIBE_NAMESPACE を 2 つ。`i316/a` と `i316/b`、次に `i316/a` と `i316/a/x` | 前者は 2 つとも REQUEST_OK、後者の 2 つ目は REQUEST_ERROR PREFIX_OVERLAP。moqtail のリレーも同じ応答だった | `tasks/i316-moqt/runs/overlap`、`runs/overlap-moqtail` |
| soft、hard | パブリッシャー 2 つ(`hi`、`lo`)。購読者が 2 秒後に `hi` から `lo` へ SWITCH_FROM(Publish Done 付き) | `hi` は Group 4 の後に PUBLISH_DONE TRACK_ENDED(Stream Count 4)、`lo` は Group 5 から。購読者は 24 個の Object を欠けと重複なしで受けた | `tasks/i316-moqt/runs/soft`、`runs/hard` |

timeout のパブリッシャーと overlap の 2 つ目のプレフィックスは、moqtail のクライアントに環境変数で切り替える 2 か所の改造を入れた(`I316_IGNORE_GOAWAY`、`I316_OVERLAP_PREFIX`)。ワイヤーの符号化には手を入れていない。

実行ごとに、moqtail のパケットをキャプチャーの時刻の順にハブの入口へ通し直すテストを作った。srvrun が外すもの(WebTransport のストリームの合図、HTTP/3 のストリーム、データグラムの Quarter Stream ID)はキャプチャーからも外した。ハブが各セッションに送ったバイト列を、ライブのハブが moqtail に送ったものと比べる。

| テスト | 確かめること |
|---|---|
| `test_moqtrun_moqtail_datagram` | 中継した 14 個のデータグラムと、両方のセッションへの応答がキャプチャーと同じ |
| `test_moqtrun_moqtail_goaway` | 制御ストリームの GOAWAY のバイト列がキャプチャーと同じで、ハブはセッションを閉じない |
| `test_moqtrun_moqtail_goaway_timeout` | GOAWAY のバイト列と、GOAWAY_TIMEOUT による 1 回だけのクローズ |
| `test_moqtrun_moqtail_prefix_overlap` | 4 つの SUBSCRIBE_NAMESPACE への応答のバイト列 |
| `test_moqtrun_moqtail_switch` | Soft と Hard の両方で、購読者へのデータストリーム 9 本、SUBSCRIBE_OK、PUBLISH_DONE のバイト列。ハブのリセットは比べないので、Hard に固有の CANCELLED のリセットは固定していない(hard と soft の固定値は同じ) |
| `test_srvrun_drain_over_counts_time_not_ticks`、`test_srvrun_wt_close_over_deadline` | ドレインと WT_CLOSE_SESSION の後の待ちが、ポーリングの回数ではなく単調時計の期限で終わる |

次の 6 か所を 1 回の実行で同時に変えて、上のテストがすべて落ちることを確かめた。変更ごとに分けた実行はしていないので、表はその変更が当たる比較を示す。`test_srvrun_wt_close_over_deadline` はこの確認の後に足した。

| 変更 | 当たる比較 |
|---|---|
| 中継するデータグラムを 1 バイト短くする | `test_moqtrun_moqtail_datagram` のデータグラムの長さとバイト列 |
| GOAWAY の Timeout に 1 を足す | GOAWAY の Timeout のバイト `87 d0`(goaway と timeout) |
| GOAWAY の期限切れのクローズを NO_ERROR にする | `test_moqtrun_moqtail_goaway_timeout` のクローズのコード 0x10 |
| 同じセッションのプレフィックスをすべて重なりとみなす | 兄弟プレフィックスへの REQUEST_OK(誤ると `05 00 03 30 ...`) |
| 「switched」の PUBLISH_DONE を 0x3 に戻す | `0b 00 03 02 04 00`(soft と hard) |
| ドレインを 25 回のポーリングで打ち切る | `test_srvrun_drain_over_counts_time_not_ticks` の期限の手前 |

この確認で、サーバーの不具合が 2 つ分かった。

| 不具合 | 直し方 |
|---|---|
| シャットダウンのドレインが 200 ms のポーリング 25 回で終わる。ポーリングはデータグラムが届くたびに早く終わるので、送り続けるパブリッシャーがいると GOAWAY の 1.75 秒後に WT_CLOSE_SESSION(コード 0)で切った。2000 ms の GOAWAY Timeout は効かなかった | ドレインを `SRVRUN_DRAIN_MS`(5 秒)、WT_CLOSE_SESSION の後の待ちを `SRVRUN_WT_CLOSE_MS`(2 秒)の単調時計の期限で区切る |
| 切り替えの PUBLISH_DONE を 0x3 で送る。moqtail は `ba39077` で 0x3(SUBSCRIPTION_ENDED)を外し、今は TRACK_ENDED を送る。moqtail の購読者は 0x3 を INTERNAL_ERROR として読んだ | 古い購読を TRACK_ENDED で終える |

#### SSTS(2026-12-13)

SSTS を送るのは moqtail のブラウザー用ライブラリだけなので、moqtail main `3c233e4` の `libs/moqtail-ts` をヘッドレスの Chrome で動かした(WebTransport、SDK は `ec27b67ba`)。パブリッシャーは上と同じ `apps/client` 2 つ(`hi` 1000 kbps、`lo` 200 kbps)。

| moqtail が送ったもの | ハブの動作と moqtail の結果 | ログ |
|---|---|---|
| SETUP の SSTS_ALGORITHMS [0xff01, 0]。`hi`、`lo` の順に SUBSCRIBE、どちらも SWITCHING_SET_ASSIGNMENT {セット 0、アルゴリズム 0xff01、重み 1、activate 2、rank 0}。4 秒後に `hi` の REQUEST_UPDATE でセットをアルゴリズム 0 へ移す | ハブの SETUP は [0xff01, 0] を返し、2 つとも SUBSCRIBE_OK、REQUEST_UPDATE には REQUEST_OK。Group 4〜19 の 16 本はすべて `hi` に流れ、`lo` には流れなかった。ブラウザーは Object 48 個と PUBLISH_DONE 2 つ(Stream Count 16 と 0)を受けて正常に終わった | `tasks/i316-moqt/runs/ssts` |

Chrome のクライアントの Connection ID は長さ 0 で、tshark 4.2.2 はサーバーの 1-RTT を復号できない。そこでブラウザーの接続は `tasks/i316-moqt/qdec.mjs` で復号した(moqtail の CLI の接続では、tshark の結果と 62 本のストリームがバイト単位で一致した)。ブラウザーのメッセージの時刻はブラウザー自身のログから取り、キャプチャーの時計に合わせた。誤差は数 ms で、いちばん近いほかのイベントからは約 100 ms 離れている。

`test_moqtrun_moqtail_ssts` はこの実行を同じ方法で通し直し、3 つのセッションへのハブの出力をバイト単位で比べる。アルゴリズム 0 と 0xff01 はこの実行ではどちらも `hi` を選ぶのでワイヤーでは区別できない。そのため REQUEST_UPDATE の直前まで通し直した状態で、ネゴシエートしたアルゴリズムが 2 つあること、セット 0 のメンバーが 2 つあること、セットのアルゴリズムが更新の前は 0xff01、後は 0 であることも確かめる。0x09 の広告を消すとバイトの比較が落ち、アルゴリズムの切り替えを外すと状態の比較が落ちることを確かめた。通し直しでは、ライブのハブと同じく、パケットの合間にも 25 ms(`SRVRUN_PTO_MS`)ごとにハブを進める。0xff01 の段階が上がるのはこの刻みに依存するので、この定数を変えるとこの固定値は正しく落ちる。

moqtail 自身のアルゴリズムのテストケースとの突き合わせ、`lo` が選ばれる経路、0x33 による拒否は、第三者の相手ではまだ起こしていない。

moxygen は、公開されているイメージにリレーとランナー用のテストクライアントしかなく、ここで使えるクライアントがない。PREFIX_OVERLAP の読み方だけ、moxygen `69266dd` の `MoQRelay::hasOverlappingSubscription` のコードで確かめた。祖先か子孫のプレフィックスだけを重なりとする。

取り直しの手順は `tasks/i316-moqt/README.md` にある。結果は [draft-22 の台帳](../features/draft-moq-transport-22.md)の MQ22-187、MQ22-188、MQ22-192、MQ22-233、MQ22-X06〜X13 の行と、[WebTransport over HTTP/3 の台帳](../features/draft-webtrans-http3.md)の WTH3-048 の行にある。

### 2.10 moq-go と動かした moqt_chat の raw QUIC

2026-12-11 に、moq-go の `cmd/interop-client`(Go、quic-go)を、ホストのループバックで `examples/moqt_chat` のハブに対して raw QUIC で動かした。ドラフトは draft-22 だけである。クライアントは `moqt://` の URI を 1 つ受け取り、ALPN `moqt-22` で接続し、サーバーの証明書を検証する。

| 項目 | 内容 |
|---|---|
| 上流 | [floatdrop/moq-go](https://github.com/floatdrop/moq-go) の `05582430d69fc353c5199afa5f5f1c0e109272ca` |
| 上流のままのバイナリ | sha256 `81e963a5786e7b3a84dcc28f49e6361ca7736d6a6b492b9fec1db6da395236dc`。PATH のない SETUP の場合にだけ使った |
| パッチを当てたバイナリ | sha256 `9a14edf975d4ac52853394d698b2341d862650cbcdcb0a364028534c8728cd57`。上流に下の 9 つのパッチを当てたツリーの、ローカルのビルドである。同じツリーは <https://github.com/Hakkadaikon/moq-go> のブランチ `wired-moq-uri`(`325bb55de580ec402451e086cd0e873bf3bbcf8b`)にある。バイナリは公開していない |
| ハブ | `wired_server --public-url moqt://localhost:14837`。証明書は、その実行のために作った CA が署名したリーフ(SAN は `localhost` と `127.0.0.1`)。起動時に `raw QUIC authority: localhost:14837` と出力した |
| クライアント | `interop-client -r <URI> -v -tls-ca <CA> -t setup-only [-no-authority]`、上流のバイナリは `SSL_CERT_FILE=<CA> interop-client.upstream -r <URI> -v -t setup-only`。どの接続でも TLS の検証は有効である |
| シナリオ | `examples/moqt_chat/e2e/scenarios/s37-raw-quic-join.mjs`([e2e テスト 2.6](../../examples/moqt_chat/e2e.md#26-raw-quic-のクライアント)) |
| キャプチャー | クライアントが接続するポート 14837 にユーザー空間の UDP の中継を置き、すべてのデータグラムをハブへ渡しながら pcap に書いた。tshark 4.2.2 がハブの `--keylog` で復号した |

パッチは `git format-patch` のファイルで、sha256 はそのファイルのものである。

| パッチ | 件名 | sha256 |
|---|---|---|
| 0001 | fix(dial): send PATH with an empty value when the moqt URI has no path | `399601e40f604dffd212e3cde80911cea4da20afea0be06eba08c66ef45209bd` |
| 0002 | feat(interop-client): -tls-ca makes a PEM file the only trusted roots | `607db726b904e9ba25aaac2b903140ea804cdfd1b2ee20243909ac07beced94e` |
| 0003 | feat(dial): verify the server against the moqt URI, with no way to switch it off | `48b304efac4cf764992590c258667e42f75f193fb46f98379ee53df77dd9c277` |
| 0004 | fix(uri): refuse a moqt URI that has no canonical form before dialing | `c96c4853320ea2b47a4817cdcaf939f5635781a2db55edee43a653e1439021ea` |
| 0005 | test(dial): a server SETUP with AUTHORITY or PATH closes the session | `5daf0ae2ba84287479a80c75cf8fbae878f6894f5b375739d232a0e2536ec880` |
| 0006 | feat(interop-client): subscribe-one prints the first Object of a track | `4c6ff3ef54dc35e7eb5522eb6c49fcc505adf8b6d70de3574ff4c179a409255a` |
| 0007 | feat(interop-client): -no-authority leaves AUTHORITY out of the SETUP | `f082ff7b58a94d8890be7a847e4752e3e0b6d1255dfee7341c9831a01ed71f2a` |
| 0008 | test: pin transport choice, no fallback, default port and datagrams | `f5a75d8bc9774ab3be163c549dadd12cf1dea3f74474a880e0c41d76190d1240` |
| 0009 | test: cover the refusals before a dial and what subscribe-one passes over | `4fc3b834cc2f75705d129aa6cb1f24955def35584bdde54769ee65c92c951b08` |

0005、0008、0009 はテストだけを足す。0007 の `-no-authority` は試験専用で、それで取った SETUP は上流の moq-go が送るものではない。

次の 12 の場合は、どれも想定どおりに終わった。場合ごとに、クライアントの出力と、ハブの `moqt rooms` の行の数の動きが一致した。拒否では、該当する数だけが進み、ほかの数は進まなかった。

| 場合 | クライアントの結果 | ハブ |
|---|---|---|
| join(Open のルームのリンク) | 終了コード 0、`ok 1 - setup-only` | `admitted` が 1 進む。ハブの SETUP を単方向ストリームで送った |
| upper(host を `LOCALHOST` にした URI) | 終了コード 0。AUTHORITY は `LOCALHOST:14837`、SNI は `localhost` | `admitted` が 1 進む |
| subscribe-chat(ホストのチャットの Track) | 終了コード 0、598 バイトの Object を 1 つ受けた | `admitted` が 1 進む。ストリームは Subgroup のヘッダーから始まり、その後にチャットのイベントの JSON が続いた |
| subscribe-audio(ホストの音声の Track) | 終了コード 0、63 バイトの Object を 1 つ受けた | `admitted` が 1 進む。ストリームは Subgroup のヘッダーから始まった |
| no-authority(AUTHORITY のない SETUP) | 終了コード 1、`peer closed with code 0x19: invalid-authority` | `invalid-authority` が進む |
| auth-room(Login required のルーム) | 終了コード 1、`peer closed with code 0x8: invalid-path` | `invalid-path` が進む |
| unknown-room(ないルーム) | 終了コード 1、0x8 `invalid-path` | `invalid-path` が進む |
| no-path(PATH のない SETUP、上流のバイナリ) | 終了コード 1、0x8 `invalid-path` | `invalid-path` が進む |
| empty-path(空の PATH) | 終了コード 1、0x8 `invalid-path` | `invalid-path` が進む |
| other-authority(`moqt://127.0.0.1:14837`) | 終了コード 1、0x19、理由は空。SNI は送らなかった | `admitted`、`invalid-path`、`invalid-authority` のどれも進まない |
| full-room(4 人がいる Open のルーム) | 終了コード 1、0x8 `invalid-path`。SETUP は join と同じバイト列だった | `invalid-path` が進む |
| wrong-name(SAN が `other.test` だけのリーフを出す別のハブ) | `moqt://localhost` の URI では終了コード 1 で、接続できなかった。`moqt://127.0.0.1` の URI では終了コード 1、`CRYPTO_ERROR 0x12a (local): uri: no subjectAltName of the certificate matches` | `localhost` の URI では、ハブが unrecognized_name(アラート 112)でハンドシェイクを終えた。どちらの URI でも SETUP もセッションもなかった |

ClientHello の ALPN と SNI、場合ごとのクライアントの SETUP、ハブの SETUP は、復号したキャプチャーから `tests/moqgo_golden.h` に固定した。値の出どころはそのファイルの先頭のコメントにある。固定したバイト列を使うテストは [draft-jennings-moq-uri の台帳](../features/draft-jennings-moq-uri.md) の各行にある。

この実行が示していないことは次のとおりである。

- クライアントが証明書の名前の不一致で接続を拒むところを実際の接続で見たのは、IP リテラルの URI の場合だけである。DNS 名が合わない場合は、ハブが先にハンドシェイクを終えた。
- raw QUIC のメンバーへのデータグラムの Object の中継は、相手のクライアントで確かめていない。`interop-client` の `subscribe-one` は Subgroup のストリームの Object だけを読むので、この実行ではホストの音声をストリームで送らせた。
- draft-18、19、23 の raw QUIC と、形の不正な PATH と AUTHORITY は、プロセス内のテストだけで確かめている。この 3 つのドラフトを raw QUIC で moqt_chat に接続した第三者のクライアントはない。

### 2.11 QMux(TCP 上の TLS 1.3)と QMux over WebSocket

2026-12-14 から 12-15 に、ホストのループバックで確かめた。相手は 3 種で、どれも独立した実装である。固定したバイト列を使うテストは、[draft-ietf-quic-qmux の台帳](../features/draft-ietf-quic-qmux.md)、[draft-lcurley-qmux-websocket の台帳](../features/draft-lcurley-qmux-websocket.md)、[draft-nandakumar-moq-qmux-moqt の台帳](../features/draft-nandakumar-moq-qmux-moqt.md)、[RFC 6455 の台帳](../features/rfc6455.md)、[RFC 9846 の台帳](../features/rfc9846.md)の `- interop:` の行にある。

| 相手 | 経路 | 版 |
|---|---|---|
| qmux-go | TLS/TCP と WebSocket(gorilla/websocket v1.5.3) | 上流 [okdaichi/qmux-go](https://github.com/okdaichi/qmux-go)。公開していないローカルのフォークのブランチ `wired-local`(`1b81c9d`)、quic-go v0.66.0、go1.27.5 |
| moq-go の `cmd/interop-client` | TLS/TCP の QMux(ALPN `moqt-22qx`)と `wss://` | 上流 [floatdrop/moq-go](https://github.com/floatdrop/moq-go)。公開していないローカルのフォークのブランチ `wired-qmux`(`72a2519`)、MoQT draft-22 |
| ヘッドレス Chrome + @moq/qmux 0.4.0 | QMux over WebSocket(サブプロトコル `qmux-02.moqt-22`) | 再生の固定は Chrome for Testing 155.0.8059.39、e2e は Chrome 146 |

#### qmux-go の再生の固定

乱数を種で固定した qxsrv のサーバーに対して、記録用の中継を挟んで qmux-go クライアントを動かし、両方向の全バイト列を記録した。再生のテストはクライアントのバイト列を本番の経路へ通し直し、サーバーの出力が記録と 1 バイトも違わないことを確かめる。クライアントは X25519 だけを提示する。go1.27.5 の既定の ClientHello は HelloRetryRequest を引き、その cookie が乱数なので再生できない(Chrome の既定の ClientHello は下の再生で固定した)。

| 経路 | 場面 | 固定先 | ログ |
|---|---|---|---|
| TLS/TCP | ハンドシェイクと QX_TRANSPORT_PARAMETERS、ストリームのエコー、DATAGRAM、RESET_STREAM_AT、QX_PING、両方向の CONNECTION_CLOSE | `tests/qmuxgo_golden.h` と `tests/app/qxsrv_qmuxgo_test.c` の `test_qmuxgo_*` | `tasks/qmux-peer/logs_2026-12-14/` |
| WebSocket | アップグレード(101、Sec-WebSocket-Accept、サブプロトコル)、Size なしのメッセージ、WS の Ping と Close | `tests/qmuxgo_ws_golden.h` と `tests/app/qxsrv_qmuxgo_ws_test.c` の `test_qmuxgo_ws_*` | `tasks/qmux-peer/logs_ws_2026-12-14/` |

#### moq-go の interop-client と動かした MoQT over QMux

`examples/moqt_interop` のリレーに `--qmux-port`(と `--qmux-ws-path`)を足し、interop-client の 8 テストすべてを 3 つの経路で動かした。結果は 24/24 合格である。

```sh
wired_server --port 4433 --qmux-port 4433 --public-url moqt://127.0.0.1:4433 \
  --cert cert.pem --key key.pem
interop-client -tls-ca cert.pem -v -r moqt://127.0.0.1:4433 -transport qmux
```

| 経路 | 結果 | ログ |
|---|---|---|
| `-transport qmux` | 8/8 合格 | `tasks/qmux-peer/logs_2026-12-14/moqgo-relay-a.*` |
| `-transport auto -fallback-delay 250ms`(UDP は別のポートで、QUIC は届かない) | 8/8 合格。所要時間は遅延とハンドシェイクの和で、QMux 側で通った | `moqgo-relay-b.*` |
| `-r wss://127.0.0.1:4433/` | 8/8 合格 | `moqgo-relay-c.*`。表は `moqgo-summary.md` |

`examples/moqt_chat` のハブは部屋のない接続を拒む設計なので、同じクライアントはセットアップだけを確かめた。拒否の種類ごとに、クライアントの出力とハブの数の動きが一致した(`moqgo-chat-{a,b,c}.*`。raw QUIC の 2.10 と同じ形式)。SETUP と SUBSCRIBE への REQUEST_ERROR のバイト列は、種で固定したハブの再生として `tests/moqgo_qmux_golden.h` と `tests/app/qxsrv_moqgo_test.c`(`test_moqgo_qmux_setup_replay`、`test_moqgo_qmux_subscribe_replay`)に固定した。ログは `tasks/qmux-peer/logs_moqgo_2026-12-14/` にある。

#### ヘッドレス Chrome と @moq/qmux の再生の固定

Chrome の既定の ClientHello(GREASE、32 バイトの legacy_session_id、X25519MLKEM768 と x25519 の key_share)に対して、サーバーが HelloRetryRequest なしで x25519 を選び、session id を返し、ServerHello の直後にダミーの CCS を 1 つ送ることを含めて、全バイト列を `tests/moqqmux_browser_golden.h` と `tests/app/qxsrv_browser_test.c` の `test_moqqmux_browser_ws_replay` に固定した。@moq/qmux の Session は QX_TRANSPORT_PARAMETERS の交換と draft-22 の SETUP でセッションを確立した。ログは `tasks/qmux-peer/logs_browser_2026-12-14/` にある。

#### ブラウザーの e2e(moqt_chat)

`examples/moqt_chat/e2e` のシナリオを、実際のハブと Chrome 146 で 1 つずつ動かした。

```sh
bash examples/moqt_chat/e2e/run-stability.sh s38-qmux-ws-join --evidence-dir=<dir>
```

| シナリオ | 結果 | ログ |
|---|---|---|
| s38(QMux over WebSocket で参加) | 合格。WebTransport を作らずに参加し、チャットが両方向に届いた | `tasks/qmux-peer/logs_2026-12-14/e2e-s38-qmux-ws-join/` |
| s39(Auto で QUIC が届かないときのフォールバック) | 合格。WebTransport の失敗のあと QMux で接続した。Chrome の `--disable-quic` は WebTransport を止めないので、UDP の届かないポートで確かめた | `tasks/qmux-peer/logs_2026-12-14/e2e-s39-transport-fallback/` |
| s40(通話中のトランスポートの切り替え。鍵ありは座席の引き継ぎで leave なし) | 7 回の記録のうち、切り替えの瞬間の取りこぼしの修正(`fe2dcf6`)の前が 2 勝 2 敗、あとの 3 回は合格 | `tasks/qmux-peer/logs_2026-12-15/e2e-s40-run1/` から `e2e-s40-run7/` |

s40 は切り替えの瞬間の取りこぼしを見張る回帰テストとして残す。最後のレビューの修正のあとの確認の実行(8 回目と 9 回目)は行っていない。

#### まだないもの

- gap: HTTP/3 over QMux(ALPN `h3qx-02`)は、自分の実装どうしのループバックのテスト(`tests/app/h3qx_test.c`)だけで確かめている。この ALPN を実装した第二の実装がない。
- gap: WebTransport over HTTP/3 over QMux(ALPN `h3qx-02` の Extended CONNECT)は、自分の実装どうしのループバックのテスト(`tests/app/h3qx_wt_test.c`)だけで確かめている。h3qx-02 で WebTransport を話す第二の実装がない。
- QMux 上の SUBSCRIBE_OK と Object の配送は、ライブの実行(上の 24/24)でだけ確かめた。2 つの接続の時間に依存するため、バイト列は固定していない。

### 2.12 複数のパスを使う picoquic クライアント

ランナーには複数のパス(Multipath QUIC、RFC 10069)のテストケースがない。2026-12-28 に、`examples/word_list` のサーバー(コミット `f1579288e` からビルドしたもの、sha256 `4bb2c3af3c3e64cee00bc5383c58df37573932c9d2ffc4dab57570b1276abc49`)を、picoquic のイメージ(`privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce`、v1.1.54.0)から取り出した `picoquicdemo` で確かめた。

サーバーとクライアントを別々のネットワーク名前空間に置き、3 組の仮想リンク(10.0.1.0/24 から 10.0.3.0/24)でつないだ。1 リンクの片道の遅延は 10 ms、サーバーからの帯域は 10〜40 Mbps である。どの実行でも 20 MB のファイルを hq-interop で 1 つ取得した。

```sh
wired_server --port 4433 --max-paths 4 ...
picoquicdemo -M -A 10.0.2.20/<ifindex>/10.0.2.10 -a hq-interop -n localhost 10.0.1.10 4433 /f20m
```

| 実行 | 違い | picoquic のログ | STREAM が途切れた最長の時間 |
|---|---|---|---|
| 2 パスの転送 | なし | パス 0 で 10.1 MB、パス 1 で 9.9 MB | 33 ms |
| 3 パス | `-A` に 2 つのアドレス | パス 0 で 8.2 MB、パス 1 で 4.9 MB、パス 2 で 6.9 MB | 19 ms |
| 損失と鍵の更新 | パス 1 で 1% の損失、`-u 200` | パス 0 で 13.1 MB、パス 1 で 6.9 MB。鍵の更新のあとも両方のパスで読めた | 33 ms |
| パス 0 の無応答 | 1.5 秒後にパス 0 のパケットを両方向とも捨てる | パス 0 で 2.5 MB、パス 1 で 17.5 MB。放棄はしなかった | 470 ms |
| パス 0 の切断 | 1.5 秒後にクライアントのパス 0 のリンクを落とす | パス 0 で 1.6 MB、パス 1 で 18.4 MB。パス 0 を放棄した | 39 ms |
| パス 1 の切断 | 1.5 秒後にクライアントのパス 1 のリンクを落とす | パス 0 で 18.4 MB、パス 1 で 1.6 MB。パス 1 を放棄した | 373 ms |
| パス 0 の放棄 | 1.5 秒後に `picoquic_abandon_path` を呼ぶ | パス 0 で 2.9 MB、パス 1 で 17.1 MB。サーバーの PATH_ABANDON をパス 1 で受信した | 168 ms |
| 3 つめのパス ID | `--max-paths 2`。パス 1 のリンクを落とし、放棄のあとに `picoquic_probe_new_path_ex` を呼ぶ | パス 0 で 14.3 MB、パス 1 で 1.6 MB、パス 2 で 4.1 MB。3 つめのパスはパス ID 2 になった | 174 ms |
| NAT の再割り当て | 2 秒後に NAT がパス 1 の送信元ポートを変える、`-u 200` | パス 0 で 10.7 MB、パス 1 で 9.3 MB。パス ID は変わらなかった | 21 ms |
| backup の指定 | `picoquic_set_path_status` でパス 0 を 1.5 秒後に backup、その約 1.8 秒後に available にする | パス 0 で 9.1 MB、パス 1 で 10.9 MB。backup の間、パス 0 の STREAM は止まった | 152 ms |
| failover | `--path-policy 1`。1.5 秒後にパス 0 のパケットを両方向とも捨てる | パス 0 で 3.3 MB、パス 1 で 16.7 MB。PATH_STATUS_BACKUP と PATH_STATUS_AVAILABLE を受信した | 245 ms |
| 提示しないサーバー | `--max-paths` なし | パス 0 で 20.0 MB。サーバーのパラメーターに initial_max_path_id はなかった | 19 ms |
| 1 パスのサーバー | `--max-paths 1`、`-A` なし | パス 0 で 20.0 MB。サーバーのパラメーターに initial_max_path_id はなかった | 19 ms |

13 の実行すべてで、クライアントの終了コードは 0、ファイルの内容は元と一致し、どちらの側もエラーコードのある CONNECTION_CLOSE を送らなかった。パスの放棄、3 つめのパス、状態の指定は `picoquicdemo` のオプションにないので、実行中のプロセスから gdb で picoquic の公開関数を呼んだ。ログは `logs_2026-12-28_picoquic_mp` にある。

この 13 の実行のうち、パケットのキャプチャがあるのは「2 パスの転送」(`open`)だけである。ほかの 12 の実行では、サーバーが各リンクへ送ったデータグラムと、picoquic のログにあるパス ID ごとの受信とを突き合わせていない。

この突き合わせは、`f1579288e` に接続 ID の送り方とパスの引き継ぎの修正を加えたサーバー(sha256 `f364e6c8ffa2e630978e94291c1f0821b3d171f1752fe0d8a8c64102dc2943ac`)で、3 つのリンクをすべてキャプチャして行った。最後の 2 つの行は、`POST` の body を読むだけのサーバー(同じツリーに、最初のパケットに body が入るリクエストの受信の修正も加えたもの、sha256 `e915f3b8f5d77f6f62c508f907fee28c46adc8ab5facbfcc2e22399827f0c12d`)に、`picoquicdemo -a h3` で 5 MB を送った。

| 実行 | パス 0 のリンク(キャプチャ / picoquic のログ) | パス 1 のリンク(キャプチャ / picoquic のログ) |
|---|---|---|
| 2 パスの転送(`open14b`) | 10,390,761 / 10,390,761 バイト | 10,157,620 / 10,157,620 バイト |
| パス 0 の放棄(`aband14b`) | 2,959,091 / 2,959,091 バイト | 17,712,803 / 17,658,471 バイト |
| NAT の再割り当て(`nat14b`) | 11,574,600 / 11,574,600 バイト | 9,067,034 / 8,994,384 バイト |
| アップロード中のパス 0 の放棄(`up14f`) | 42,567 / 42,567 バイト | 188,565 / 188,565 バイト |
| アップロード中のパス 0 の切断(`up14g`) | 42,265 / 42,265 バイト | 214,030 / 214,030 バイト |

ログのほうが少ない 2 つの実行では、足りないのは連続した 39 個と 51 個のパケットで、パスを放棄した時点と NAT がポートを変えた時点にある。5 つの実行とも終了コードは 0、受信したファイルまたは body の大きさは元と一致し、HANDSHAKE_DONE は 1 回だけ届いた。

確かめていないこと:

- 単体テスト `test_mp_picoquic_packets` は、picoquic がパス 1 で最初に送ったパケットと、PATH_ACK、PATH_NEW_CONNECTION_ID、PATH_ABANDON を運ぶパケットの復号した中身を読み、picoquic のログの値と比べる。パケットの保護と nonce は、上の実行だけで確かめている。
- `picoquicdemo` は PATHS_BLOCKED と PATH_CIDS_BLOCKED を送らない。受信は単体テストだけで確かめている。
- `picoquicdemo` は、ハンドシェイクの確認のすぐあとに 2 つめのパスを開く。サーバーの接続 ID がそれまでに届いていないと、エラーで終了する。
- 引き継ぎのあいだ(使っていたパスが放棄され、次のパスの検証が終わっていない間)に送信を待たせる処理は、単体テストだけで確かめている。上の 2 つのアップロードでは、パス 0 を失う前にパス 1 の検証が終わっている。
- 検証の終わっていないパスだけを残してパス 0 を放棄させると(gdb で呼び出しを 2 つ続けた)、picoquic はアップロードを続けなかった。すべてのパケットが確認応答され、フロー制御の残りが 10,240 バイトある状態で送信が止まった。

### 2.13 複数のパスを使う noq クライアント

2 つめのクライアントの実装として、noq v1.7.0(コミット `192aa482b8f4cdbf39f97b757cebb6b4a787f023`)を使った。noq のライブラリを呼ぶ小さなクライアントを作り、コミット `457df2994` からビルドした `examples/word_list` のサーバーから 20 MB のファイルを hq-interop で 1 つ取得した。クライアントは、実行ごとに作った認証局でサーバーの証明書を検証する。2026-12-28(UTC)に GitHub Actions で実行した(実行番号 52341541896)。

サーバーは `--max-paths 4` で動かし、クライアントを別のネットワーク名前空間に置いて 2 組の仮想リンクでつないだ。1 リンクの片道の遅延は 10 ms、サーバーからの帯域は 20 Mbps である。サーバーが各リンクへ送った UDP のペイロードの合計は、noq がパス ID ごとに数えた受信の合計と、どの実行でも一致した。

| 実行 | 違い | パス 0(キャプチャ = noq) | パス 1(キャプチャ = noq) |
|---|---|---|---|
| 1 パスの転送 | 2 つめのパスを開かない | 20,538,374 バイト | なし |
| 2 パスの転送 | なし | 10,392,306 バイト | 10,148,866 バイト |
| 損失と鍵の更新 | パス 1 で 1% の損失。クライアントが鍵を更新する | 13,425,397 バイト | 7,115,754 バイト |
| パス 0 の放棄 | クライアントがパス 0 を閉じる | 2,676,833 バイト | 17,973,316 バイト |
| パス 0 の切断 | 1.5 秒後にクライアントのパス 0 のリンクを落とす | 2,346,990 バイト | 18,336,094 バイト |

5 つの実行とも最初の試行で終了コードは 0、ファイルの内容は元と一致した。noq が復号できなかったパケットはなく、接続は noq がエラーなしで閉じた。

鍵の更新は、noq の qlog と、noq のソースにある鍵の扱いから確かめた。noq は更新を確認応答されたあと、古い鍵を 1.61 秒の時点で捨てた。それからパス 0 で 6,928 個、パス 1 で 3,112 個のパケットを受信しており、どちらのパスでもサーバーが新しい鍵で送ったことになる。

「パス 0 の切断」では、STREAM が 3.16 秒途切れた。noq は、パス 0 を放棄するまで、パス 1 の PATH_ACK も切れたパス 0 だけで送っていた。その間、サーバーはパス 1 で PING を間隔を広げながら 4 回送り、noq がパス 0 を放棄したところで転送を再開した。

確かめていないこと:

- noq も PATHS_BLOCKED、PATH_CIDS_BLOCKED、PATH_RETIRE_CONNECTION_ID を送らなかった(5 つの実行のフレームの集計)。この 3 つの受信は単体テストだけで確かめている。
- PATH_STATUS_AVAILABLE と PATH_STATUS_BACKUP は、どちらの側も送らなかった。noq との間では確かめていない。
- パス 0 の代わりのパスを noq が新しく開く場合と、NAT の再割り当ては試していない。

### 2.14 パスの選び方の比較

複数のパスのどれでデータを送るか(`path_policy`)を、2.12 と同じ picoquic のイメージを相手に比べた。2026-12-29 に GitHub Actions で実行した(実行番号 52406108293、コミット `1b73dfd01`)。6 つのネットワーク、3 つの負荷、8 つの選び方の組み合わせを 10 回ずつ、合わせて 1,440 回動かした。1,437 回は、すべてのバイトが届いた。残りの 3 回は数えていない。どれも「切断」の 20 KB のファイル 200 個で、測ったコミットのサーバーがストリームの上限を多く知らせ、1 つか 2 つのリクエストに応答しなかった。「到着順」で 2 回、「ACK 分離」で 1 回起きたが、この処理はパスの選び方を使わない。

測ったサーバーは、大きなバッファーの行(`WIRED_SRVBIGBUF_ROWS`)を 32 にしてビルドした(既定は 2)。ライブの負荷がストリームごとに 1 行を使うためである。

サーバーの選択肢は `WIRED_PATH_POLICY_RTT`(既定)と `WIRED_PATH_POLICY_FAILOVER` の 2 つである。次の選び方は比較のためだけに作り、サーバーには入っていない。

- 到着順: 今送ると最も早く届くパスを選ぶ。速いパスが空くのを待つほうが早ければ待つ。
- 均等: 輻輳ウィンドウの使用率が最も低いパスを選ぶ。
- 二重: 既定と同じパスを選び、新しく送るものがなくなると、未確認応答のデータを別のパスでもう一度送る。
- ストリーム固定: 1 つのストリームを 1 つのパスで送り続ける。
- ACK 分離: 既定と同じパスを選び、パスの確認応答をそのパスだけで送る。

ネットワークの条件は次のとおり。

| ネットワーク | 各パスの帯域、往復の遅延、損失 | 途中の変化 |
|---|---|---|
| 同じ | 50 Mbps、20 ms を 2 つ | なし |
| 遅延の差 | 50 Mbps、20 ms と 50 Mbps、100 ms | なし |
| 帯域の差 | 50 Mbps、20 ms と 5 Mbps、20 ms | なし |
| 損失 | 50 Mbps、20 ms を 2 つ。片方で 2% の損失 | なし |
| 切断 | 50 Mbps、20 ms を 2 つ | クライアントのパス 0 のリンクを落とす |
| 無応答 | 10 Mbps を 3 つ。50 ms、60 ms、80 ms | パス 0 のパケットを両方向とも捨てる |

50 MB のファイル 1 つの完了までの時間(秒、中央値):

| ネットワーク | 1 パス | RTT(既定) | FAILOVER | 到着順 | 均等 | 二重 | ストリーム固定 | ACK 分離 |
|---|---|---|---|---|---|---|---|---|
| 同じ | 8.53 | 7.27 | 8.65 | 5.84 | 5.84 | 7.27 | 8.55 | 7.25 |
| 遅延の差 | 8.53 | 8.57 | 8.66 | 8.55 | 8.33 | 8.57 | 8.57 | 8.56 |
| 帯域の差 | 8.53 | 8.54 | 8.66 | 7.83 | 7.82 | 8.54 | 8.55 | 8.52 |
| 損失 | 8.53 | 7.72 | 8.65 | 7.77 | 8.24 | 7.73 | 8.55 | 7.70 |
| 切断 | 8.53 | 8.37 | 8.77 | 7.76 | 7.76 | 8.42 | 8.79 | 8.37 |
| 無応答 | 42.46 | 33.78 | 43.61 | 22.23 | 23.24 | 34.06 | 44.32 | 33.94 |

ライブ配信を模した負荷(33 ms ごとの Object、合わせて 2.5 Mbps)で、1 回の実行の中で最も遅れた Object の時間(ms、中央値):

| ネットワーク | 1 パス | RTT(既定) | FAILOVER | 到着順 | 均等 | 二重 | ストリーム固定 | ACK 分離 |
|---|---|---|---|---|---|---|---|---|
| 同じ | 59 | 38 | 60 | 38 | 37 | 39 | 60 | 38 |
| 遅延の差 | 60 | 57 | 60 | 57 | 61 | 57 | 60 | 61 |
| 帯域の差 | 61 | 68 | 60 | 68 | 66 | 61 | 60 | 69 |
| 損失 | 61 | 56 | 60 | 52 | 57 | 52 | 60 | 56 |
| 切断 | 61 | 174 | 289 | 170 | 172 | 39 | 269 | 160 |
| 無応答 | 187 | 391 | 699 | 573 | 579 | 101 | 668 | 392 |

20 KB のファイル 200 個の完了までの時間(ms、中央値):

| ネットワーク | 1 パス | RTT(既定) | FAILOVER | 到着順 | 均等 | 二重 | ストリーム固定 | ACK 分離 |
|---|---|---|---|---|---|---|---|---|
| 同じ | 759 | 464 | 778 | 469 | 458 | 763 | 497 | 467 |
| 遅延の差 | 760 | 799 | 797 | 796 | 800 | 879 | 777 | 774 |
| 帯域の差 | 760 | 765 | 781 | 766 | 764 | 864 | 773 | 784 |
| 損失 | 759 | 664 | 778 | 677 | 689 | 772 | 692 | 695 |
| 切断 | 759 | 841 | 1055 | 830 | 851 | 848 | 793 | 836 |
| 無応答 | 3612 | 3331 | 4449 | 3257 | 3708 | 4498 | 3309 | 4416 |

「1 パス」は、切断や無応答にならないパスを 1 つだけ使った値である。

#### 「同じ」と「無応答」の大きなファイルの差は、ほとんどが送信ログの上限から来ている

「到着順」と「均等」は、「同じ」で約 20%、「無応答」で 31〜34% 短い。測ったビルドでは、大きなレスポンスにも `WIRED_SENDSESS_LOG` の上限(1 つのストリームが確認応答を待てるパケットの数、128 個で約 170 KB)がかかる。この 2 つのネットワークの差のほとんどは、この上限から来ている。上限はすべてのパスの合計にかかり、50 Mbps、20 ms のパス 2 つを埋めるのに必要な約 250 KB より小さい。「同じ」での「均等」の速さ(毎秒 8.6 MB)に 20 ms を掛けると、この上限とほぼ同じになる。66 対 34 の比は、片方のパスがほぼ埋まり、残りがもう片方に回った量と合う。

`WIRED_SENDSESS_LOG` だけを 256 に変えてビルドし、同じ負荷をローカルで 1 回ずつ動かすと、差は「同じ」で 7%、「無応答」で 2% 以下になった(秒)。

| ネットワーク | RTT、128 | 均等、128 | 到着順、128 | RTT、256 | 均等、256 | 到着順、256 |
|---|---|---|---|---|---|---|
| 同じ | 7.28 | 5.87 | 5.87 | 4.65 | 4.34 | 4.65 |
| 遅延の差 | 8.61 | 8.19 | 8.47 | 6.67 | 6.40 | 7.00 |
| 無応答 | 34.11 | 23.68 | 22.46 | 21.66 | 21.35 | 21.31 |

#### 判断

既定は `WIRED_PATH_POLICY_RTT` のままとし、選択肢は増やさない。

- 「到着順」と「均等」は、ライブの負荷の「無応答」で最も遅れた Object が既定より約 1.5 倍遅い。「同じ」と「無応答」の大きなファイルの差は、上限を広げると既定でもほとんど得られる(2.15)。
- 「二重」は、「切断」と「無応答」のライブの負荷で最も遅れた Object を約 4 分の 1 にする。代わりに、ライブの負荷とほぼ同じ量(約 6 MB。「切断」では 0.57 MB)をもう一度送り、「同じ」での 20 KB のファイル 200 個は 1.6 倍の時間がかかる。使い道はパスの切り替わりで遅れてはならないライブ配信に限られる。
- 「ストリーム固定」は 1 つのファイルで 2 つのパスを使えない。「ACK 分離」は既定と差がない。
- `WIRED_PATH_POLICY_FAILOVER` は、2 つめのパスを予備にする場合の選択肢として残す。「損失」、「遅延の差」、「帯域の差」のライブの負荷では p99 が既定より短く、パスを失うと既定より長く止まる。「同じ」の 20 KB のファイル 200 個は、2 つめのパスを使わないので既定の 1.7 倍の時間がかかる。

確かめていないこと:

- 上限を 256 にした値は 1 回ずつのローカルの実行である。512 にした値(2.15)は、既定の選び方だけで測った。
- クライアントは picoquic だけである。どのパスも、ほかの通信と帯域を分け合っていない。

### 2.15 大きなレスポンスの送信ログの比較

大きなバッファーの行を使うレスポンスが確認応答を待てるパケットの数(`WIRED_SENDSESS_WIDE`)を、128 個と 512 個で比べた。クライアントは 2.14 と同じ picoquic のイメージである。2026-12-29 に GitHub Actions で、組み合わせごとに 10 回ずつ実行した(実行番号 52436461160)。すべての実行で、すべてのバイトが届いた。

測ったサーバーは、2.14 と同じく大きなバッファーの行を 32 にしてビルドした。送信済みパケットの記録に入りきらないパケットのためにもプローブタイマーを設定する修正(RFC 9002 §6.2.1)は、まだ入っていなかった。

20 MB のファイル 1 つの完了までの時間と、33 ms ごとのライブの Object(2.14 と同じ 2.5 Mbps)を同じファイルと並べて送ったときの Object の遅延である(損失なし、中央値)。

| ネットワーク | ファイル、128(秒) | ファイル、512(秒) | Object の p95、128(ms) | Object の p95、512(ms) |
|---|---|---|---|---|
| 50 Mbps、20 ms | 3.46 | 3.48 | 21 | 37 |
| 50 Mbps、100 ms | 12.75 | 4.68 | 54 | 65 |
| 50 Mbps、200 ms | 24.44 | 8.39 | 115 | 117 |
| 200 Mbps、20 ms | 2.62 | 1.80 | 12 | 12 |
| 200 Mbps、100 ms | 12.72 | 4.29 | 53 | 52 |
| 200 Mbps、200 ms | 24.41 | 8.07 | 115 | 113 |
| 50 Mbps、20 ms を 2 つ | 2.94 | 1.82 | 21 | 32 |
| 50 Mbps、20 ms と 50 Mbps、100 ms | 3.49 | 2.49 | 22 | 37 |

- 128 個で回線が埋まる 50 Mbps、20 ms では、ファイルは速くならない。
- 損失のないネットワークでは、ファイルと並べない Object と、20 KB のファイル 200 個は、ほとんど変わらない。
- 1% の損失を加えると、実行ごとのばらつきが大きく、はっきりした差はない。
- ファイルと並べた Object は、ファイルが 50 Mbps の回線を埋めるネットワークで遅れる。50 Mbps、20 ms では、最も遅れた Object も 37 ms から 53 ms になる。

512 個を既定とする。Object の遅れのほうが重い用途では、`-DWIRED_SENDSESS_WIDE=128` でビルドすると 128 個に戻る。

行を 2 MiB に、ログを 1,536 個に広げる案は採らない。この案だけは、ペーシングで一度に送れる量も 2 ms 分に増やして測った。20 MB のファイルは 50 Mbps、200 ms で 4.77 秒、200 Mbps、100 ms で 1.99 秒まで縮む。代わりに、ファイルと並べた Object の p95 が 50 Mbps、100 ms で 180 ms、50 Mbps、200 ms で 229 ms、遅延の違う 2 つのパスで 126 ms になる。

### 2.16 ペーシングのバーストの比較

ペーシング(RFC 9002 §7.7)で一度に送る量と補充の細かさを、2.14 と同じ picoquic のイメージを相手に比べた。2026-12-29 に GitHub Actions で実行した(実行番号 52462384972、コミット `d624165b3`)。1,752 回のすべてで、すべてのバイトが届いた。測ったサーバーは大きなバッファーの行を 32 にしてビルドした。

- 1 ms: 一度に 10 パケットまで送り、1 ms ごとに補充する。レートの上限は 96 Mbps になる。
- 2 ms 分: 一度に送る量を、ペーシングレートの 2 ms 分まで増やす(200 Mbps で 52 パケット)。
- 100 µs: 一度に送る量は 10 パケットのまま、マイクロ秒で補充し、ペーシングで送信を止めている間は 100 µs ごとに起きる。

パスは 1 つで、ボトルネックのキューはパケット 16、32、64、256 個、損失は加えていない。20 MB のファイル 1 つの完了までの時間と、キューであふれたパケットの数である(中央値、10 回)。

| ネットワーク、キュー | 1 ms(ミリ秒) | 2 ms 分(ミリ秒) | 100 µs(ミリ秒) | あふれた数、1 ms | あふれた数、2 ms 分 | あふれた数、100 µs |
|---|---|---|---|---|---|---|
| 200 Mbps、5 ms、16 個 | 1,680 | 3,077 | 1,028 | 8 | 180 | 104 |
| 200 Mbps、5 ms、32 個 | 1,681 | 919 | 908 | 0 | 134 | 131 |
| 200 Mbps、5 ms、64 個 | 1,680 | 869 | 865 | 0 | 212 | 232 |
| 200 Mbps、5 ms、256 個 | 1,682 | 868 | 869 | 0 | 110 | 92 |
| 200 Mbps、20 ms、16 個 | 1,812 | 3,514 | 1,341 | 6 | 84 | 149 |
| 200 Mbps、20 ms、32 個 | 1,809 | 2,033 | 1,277 | 0 | 170 | 158 |
| 200 Mbps、20 ms、64 個 | 1,813 | 1,355 | 1,218 | 0 | 126 | 93 |
| 200 Mbps、20 ms、256 個 | 1,812 | 995 | 994 | 0 | 0 | 0 |
| 500 Mbps、5 ms、16 個 | 1,651 | 3,098 | 549 | 1 | 176 | 123 |
| 500 Mbps、5 ms、32 個 | 1,652 | 1,392 | 486 | 0 | 272 | 153 |
| 500 Mbps、5 ms、64 個 | 1,654 | 517 | 414 | 0 | 260 | 166 |
| 500 Mbps、5 ms、256 個(4 回) | 1,647 | 368 | 364 | 0 | 4 | 0 |
| 500 Mbps、20 ms、16 個 | 1,826 | 3,440 | 898 | 0 | 54 | 14 |
| 500 Mbps、20 ms、32 個 | 1,830 | 1,759 | 911 | 0 | 76 | 13 |
| 500 Mbps、20 ms、64 個 | 1,830 | 1,072 | 873 | 0 | 26 | 0 |
| 500 Mbps、20 ms、256 個(2 回) | 1,819 | 879 | 870 | 0 | 0 | 0 |

500 Mbps でキューが 256 個のネットワークは、実行の前にキューの長さを確かめる検査が厳しすぎて多くのジョブが止まり、回数が少ない。500 Mbps、20 ms では、回線ではなく 640 KiB のバッファーが速さを決める(約 262 Mbps)。

「2 ms 分」は採らない。短いキューでは、まとめて送ったパケットがあふれ、「1 ms」の約 2 倍の時間がかかる。「100 µs」は、16 のネットワークのすべてでファイルが 26% から 78% 速い。代わりに次の点が悪くなる。

- キューが 16 個の 4 つのネットワークのうち 3 つで、20 KB のファイル 200 個が遅くなる。200 Mbps、5 ms で 611 ms が 822 ms に、500 Mbps、5 ms で 553 ms が 655 ms に、500 Mbps、20 ms で 1,444 ms が 1,502 ms になる。200 Mbps、20 ms では 2,418 ms が 2,248 ms に縮む。キューが 32 個の 200 Mbps、20 ms でも 504 ms が 530 ms になる。どれも実行ごとの範囲は重なる。
- 200 Mbps、5 ms、キュー 256 個では、ファイルと並べたライブの Object の p95 が 1.5 ms から 8.2 ms になる。ファイルが回線を埋め、そのキューで待つためである。
- 短いキューであふれるパケットが増える。
- サーバーの CPU 時間が、ファイル 1 つあたり平均 86 ms から 108 ms(+26%)に、ファイルと並べたライブで 170 ms から 198 ms に増える。

サーバーは「100 µs」を、起きる時刻を計算する形で使う。次のパケットを送れる時刻まで眠り、その時刻を、ペーシングレートに応じて 1 ms から 125 µs の刻みにそろえる([I/O ドライバー](../architecture/io-drivers.md) 3.1)。

この形を、同じ 16 のネットワークで「1 ms」と比べた。2026-12-29 に GitHub Actions で 10 回ずつ実行した(実行番号 52494981940)。1,300 回のすべてで、すべてのバイトが届いた。20 MB のファイル 1 つの完了までの時間と、あふれたパケットの数である(中央値)。

| ネットワーク、キュー | 1 ms(ミリ秒) | サーバーの形(ミリ秒) | あふれた数、1 ms | あふれた数、サーバーの形 |
|---|---|---|---|---|
| 200 Mbps、5 ms、16 個 | 1,685 | 1,088 | 11 | 97 |
| 200 Mbps、5 ms、32 個 | 1,681 | 909 | 0 | 128 |
| 200 Mbps、5 ms、64 個 | 1,683 | 869 | 0 | 254 |
| 200 Mbps、5 ms、256 個 | 1,678 | 870 | 0 | 93 |
| 200 Mbps、20 ms、16 個 | 1,813 | 1,424 | 6 | 144 |
| 200 Mbps、20 ms、32 個 | 1,808 | 1,284 | 0 | 122 |
| 200 Mbps、20 ms、64 個 | 1,805 | 1,236 | 0 | 68 |
| 200 Mbps、20 ms、256 個 | 1,814 | 995 | 0 | 0 |
| 500 Mbps、5 ms、16 個 | 1,656 | 584 | 2 | 126 |
| 500 Mbps、5 ms、32 個 | 1,653 | 490 | 0 | 186 |
| 500 Mbps、5 ms、64 個 | 1,656 | 440 | 0 | 153 |
| 500 Mbps、5 ms、256 個 | 1,653 | 364 | 0 | 0 |
| 500 Mbps、20 ms、16 個 | 1,816 | 902 | 3 | 25 |
| 500 Mbps、20 ms、32 個 | 1,814 | 890 | 0 | 16 |
| 500 Mbps、20 ms、64 個 | 1,816 | 901 | 0 | 21 |
| 500 Mbps、20 ms、256 個 | 1,813 | 871 | 0 | 0 |

ファイルは、16 のネットワークのすべてで 21% から 78% 速い。代わりに次の点が悪くなる。

- サーバーの CPU 時間は、ファイル 1 つあたり平均 94 ms から 117 ms(+24%)に、ファイルと並べたライブで 183 ms から 211 ms に増える。ライブだけでは変わらない(74 ms と 75 ms)。
- 20 KB のファイル 200 個は、RTT 5 ms、キュー 16 個の 2 つのネットワークで遅くなる。200 Mbps で 674 ms が 753 ms に、500 Mbps で 533 ms が 720 ms になる。実行ごとの範囲は重なる。ほかの 14 のネットワークでは 1% から 27% 速い。
- 200 Mbps、5 ms、キュー 256 個では、ファイルと並べたライブの Object の p95 が、試作と同じく 1 ms から 8 ms になる。
- 100 Mbps、20 ms、キュー 64 個では速くならず、あふれるパケットだけが 0 個から約 270 個に増えた(ローカル、3 回)。

何も送らない接続 63 本と並べて 20 MB のファイルを 1 つ送ると(500 Mbps、5 ms、キュー 256 個)、1,689 ms が 484 ms に、CPU 時間は 407 ms から 324 ms になる。

この結果は、サーバーが接続ごとの送信の表を毎周読むビルドのものである。空と分かっている表を読まないビルド([毎周の走査](../performance/tuning/idle-scans.md) 4 章)を、同じネットワークでそのビルドと比べると、ファイルは、接続 63 本と並べて 969 ms が 371 ms に(CPU 時間は 840 ms から 224 ms)、16 本と並べて 430 ms が 365 ms に(264 ms から 169 ms)なる(ローカル、3 回の中央値)。並べた接続は hq-interop で、HTTP/3 のストリームを持たない。1 つ前の段落の値とは計測したマシンが違うので、2 つの段落の値は比べられない。何も並べないとき(どちらも 365 ms)と、何も送らない WebTransport のセッションを 1 つずつ開いた接続 20 本と並べたとき(375 ms と 374 ms)は変わらない。

低いレートの負荷での、サーバーの CPU 時間と眠りから起きた回数は次のとおりである(ローカル、10 秒間を 1 回)。

| 負荷 | CPU 時間、1 ms(ミリ秒/秒) | CPU 時間、サーバーの形(ミリ秒/秒) | 起きた回数、1 ms(毎秒) | 起きた回数、サーバーの形(毎秒) |
|---|---|---|---|---|
| 何も送らない接続 40 本 | 0 | 0 | 0 | 0 |
| 約 470 kbps の接続 40 本(quic-go、合計 20 Mbps、50 ms) | 142 | 142 | 930 | 987 |

## 3. QUIC のテストケース(サーバー: wired、クライアント: quic-go)

ほかのクライアントで結果が違う場合は備考に書く。

| テストケース | 結果 | 備考 |
|---|---|---|
| `handshake` | 合格 | 接続の確立 |
| `transfer` | 合格 | ストリーム上のファイルダウンロード |
| `http3` | 合格 | 並列の HTTP/3 GET(3 ストリーム、500 KB の body) |
| `longrtt` | 合格 | 高遅延のリンク |
| `chacha20` | 合格 | TLS_CHACHA20_POLY1305_SHA256 のエンドツーエンドのネゴシエーション。そのスイートでの転送途中の Key Update を含む |
| `keyupdate` | 合格 | RFC 9001 §6 の鍵更新、両方向 |
| `transferloss` | 合格 | パケット損失のもとでのファイル転送 |
| `transfercorruption` | 合格 | パケット破損のもとでのファイル転送。xquic は CI の実行で不合格、ローカルの再実行で合格(2.2) |
| `amplificationlimit` | 合格 | 証明書 9 枚で大きくしたサーバーフライトに、RFC 9000 §8.1 の増幅攻撃対策の上限を適用する。これを実行するクライアント 13 種すべてで合格(2026-11-17) |
| `goodput`(計測) | 合格 | ランナーの模擬 10 Mbps リンクで 10 MB、9417±13 kbps(2026-11-17)。これを実行するクライアント 13 種で 8917〜9448 kbps |
| `blackhole` | 合格 | 2 秒間の模擬リンク断のあと再開する |
| `multiplexing` | 合格 | 1 つの接続で多数のストリームを並行して転送する。xquic では不合格(6 章) |
| `handshakeloss` | 合格 | 30% のバースト損失のもとで 50 回のハンドシェイクがすべて完了 |
| `handshakecorruption` | 合格 | 同じシナリオを破損のもとで実行 |
| `retry` | 合格 | `--force-retry` による RFC 9000 §8.1.2 の強制アドレス検証 |
| `resumption` | 合格 | 実際の 2 回目のハンドシェイクでの PSK によるセッション再開 |
| `zerortt` | 合格 | 0-RTT データを受け取って処理する。quinn は CI の実行で不合格、ローカルの再実行で合格(2.2)。msquic はローカルの実行で不合格(6 章)。mvfst は実行していない |
| `ecn` | 判定なし | quic-go クライアントが `unsupported test case: ecn` を宣言。ngtcp2、picoquic、neqo、lsquic、quinn、s2n-quic では合格(2026-11-17) |
| `ipv6` | 合格 | ネイティブ IPv6 での転送 |
| `v2` | 判定なし | サーバーは `--prefer-v2` で起動したときだけ v2 へ切り替え、ランナーのイメージは `TESTCASE=v2` のときだけこのオプションを付ける(2.2)。quic-go クライアントが `unsupported test case: v2` を宣言。ngtcp2、kwik、picoquic、aioquic、neqo、lsquic では合格(2026-11-17)。msquic はローカルの再実行で合格(2.2)。quinn では不合格(6 章) |
| `rebind-port` / `rebind-addr` | 合格 | これらを実行するクライアント 13 種すべてで合格(2026-11-17)。ngtcp2 と picoquic のログは 2.3 |
| `connectionmigration` | 不合格 | quic-go とほか 7 種のクライアントで不合格(6 章)。ngtcp2、picoquic、aioquic、neqo、lsquic では合格(2026-11-17)。ngtcp2 と picoquic のログは 2.3 |
| `crosstraffic`(計測) | 合格 | 競合する TCP cubic フローと並べて 25 MB。quic-go に対して、CI の実行で 1633(± 108)kbps、輻輳制御と送信の修正(`ae2474b47`、`e83e35035`、`52f772d7e`)のあとのローカルの実行で 4870(± 373)kbps、ACK の同乗の修正(`4a0d5542c`)も入れた最終の状態で 4370〜4676 kbps(4 回)。go-x-net に対しては修正後に 3661(± 41)kbps で合格。msquic と xquic では不合格(6 章) |

## 4. WebTransport のテストケース(サーバー: wired、クライアント: webtransport-go)

セッションは Extended CONNECT リクエストで始まる(guide の [WebTransport のセッション](https://hakkadaikon.github.io/wired/guide/ja/wt/session/))。

| テストケース | 結果 | 備考 |
|---|---|---|
| `handshake` | 合格 | Extended CONNECT によるセッション確立 |
| `transfer-unidirectional-receive` | 合格 | サーバーが単方向ストリームでファイルを送る |
| `transfer-bidirectional-receive` | 合格 | サーバーが双方向ストリームで応答する |
| `transfer-datagram-receive` | 合格 | サーバーが DATAGRAM で送る |
| `transfer-unidirectional-send` | 合格 | ngtcp2 と webtransport-go で合格 |
| `transfer-bidirectional-send` | 合格 | 受信したバイトをビットマップで記録する |
| `transfer-datagram-send` | 合格 | `transfer-unidirectional-send` と同じ修正。2026-08-23 のローカルでの逐次再実行で webtransport-go に合格 |

### 4.1 クライアント 5 種の結果

2026-12-10 に、`0927b2dda` から作ったイメージでローカルの quic-interop-runner を実行した。テストケースごとに `run.py` を 1 回ずつ呼んだ。ログは残っていない(2 章)。

| クライアント | 合格 | 不合格 | ログ |
|---|---|---|---|
| webtransport-go | 7 | 0 | `logs_2026-12-10T03:50:30` から `03:52:00` までの 7 個 |
| ngtcp2 | 7 | 0 | `logs_2026-12-10T03:52:10` から `03:54:06` までの 7 個 |
| flupke-webtransport | 7(うち 2 つは再実行で合格。4.2) | 0 | `logs_2026-12-10T03:54:21` から `03:59:20` までの 13 個 |
| Firefox | 6 | 1(`handshake`) | `logs_2026-12-10T03:59:44` から `04:02:52` までの 7 個 |
| Chrome | 0 | 7 | `logs_2026-12-10T04:11:39` から `04:12:32` までの 7 個 |

2026-12-12 に、`334ba14e8` から作ったイメージで webtransport-go、ngtcp2、flupke-webtransport を実行し直した。3 つとも 7 個のテストケースすべてに合格した。ログは `~/.cache/wired-interop/quic-interop-runner/` の `logs_2026-12-12_wt3_webtransport-go`、`logs_2026-12-12_wt3_ngtcp2`、`logs_2026-12-12_wt3_flupke-webtransport` にある。

2026-12-13 に、`cc320d681` から作ったイメージで 5 種すべてを実行し直した。webtransport-go、ngtcp2、flupke-webtransport は 7 個すべて合格した。Firefox は `handshake` だけが不合格で、理由は同じく `negotiated protocol` が空であること。Chrome は 7 個すべて不合格で、クライアントの netlog(`chrome.json`)には QUIC のセッションが 1 つもない。ログは `logs_2026-12-13_wt4_<クライアント>` にある。

Chrome と Firefox の不合格で観測したことは次のとおりである。

| クライアント | 観測したこと | ログ |
|---|---|---|
| Chrome | クライアントのイメージの中で ChromeDriver(Chrome 146 向け)と Chrome(151)の版が合わず、ブラウザーが起動しない | `logs_2026-12-10T04:11:39` |
| Firefox | クライアントは選ばれたプロトコルを返さない(`negotiated protocol: None`)。サーバーが `WT-Available-Protocols` を受け取ったかは確かめていない | `logs_2026-12-10T03:59:44` |

### 4.2 flupke-webtransport の単方向ストリームの揺れ

flupke-webtransport は、最初の実行で 2 つのテストケースが不合格になった。同じイメージで続けて 3 回ずつ再実行し、すべて合格した。不合格の原因は確かめていない。

| テストケース | 最初の実行 | 再実行 |
|---|---|---|
| `transfer-unidirectional-receive` | 不合格。5 個のファイルのうち 2 個が届かず、クライアントがアイドルタイムアウトで終わった(`logs_2026-12-10T03:55:08`) | 3 回とも合格(`logs_2026-12-10T03:57:50`、`03:58:28`、`03:59:03`) |
| `transfer-unidirectional-send` | 不合格。ファイル `envious-huge-queen` が届かなかった(`logs_2026-12-10T03:55:57`) | 3 回とも合格(`logs_2026-12-10T03:58:07`、`03:58:46`、`03:59:20`) |

flupke-webtransport のイメージは 2026-11-28 のもので、2026-11-17 の CI 実行のものより新しい。CI 実行では 7 つとも 1 回で合格した。

### 4.3 draft-16 と draft-17 の SETTINGS_WT_ENABLED

サーバーは SETTINGS に、draft-16 のコードポイント `0x2c7cf000` と draft-17 のコードポイント `0x20b8933b` を両方載せる。クライアントのイメージを調べると、draft-17 のコードポイントを持つのは ngtcp2 だけである。webtransport-go、Chrome、flupke-webtransport は draft-16 だけを持ち、Firefox はどちらも持たない。

| クライアント | 観測したこと | 証拠 |
|---|---|---|
| ngtcp2 | 制御ストリームの SETTINGS に両方のコードポイントを載せる。このバイト列を受けた wired は draft-17 を選ぶ | キャプチャ `logs_2026-12-10T03:52:10/wired_ngtcp2/handshake/sim/trace_node_left.pcap` をクライアントの keys.log で復号した。バイト列は `tests/app/wt17_peer_golden.h` に固定した。テストは `test_srvrun_wth3_peer_settings_select_d17` |
| webtransport-go | クライアントの qlog では、wired の SETTINGS に `0x20b8933b` と `0x2c7cf000` がどちらも値 1 で載っている。`handshake` は合格する | `logs_2026-12-10T03:50:30/wired_webtransport-go/handshake/client/qlog/31e71858e240c13bd365.sqlog` |

## 5. MoQT リレー(サーバー: wired、クライアント 14 種)

moq-interop-runner は、各クライアントのテストスイートを、リレーとして動かした `examples/moqt_interop` に対して WebTransport 経由と raw QUIC 経由で 1 回ずつ実行する。

下の表は [2026-11-17 の実行](https://github.com/Hakkadaikon/moq-interop-runner/actions/runs/44030247172) の結果である。

| トランスポート | 合格 | 不合格のクライアント |
|---|---|---|
| WebTransport | 14 中 12 | xquic-draft-18、moqtopus |
| raw QUIC | 14 中 13 | moq-dev-js |

| クライアント | トランスポート | 不合格の理由 |
|---|---|---|
| moq-dev-js | raw QUIC | `setup-only` を含むすべてのテストで不合格。このクライアントは raw QUIC のトランスポートを持たず、URL スキームにかかわらず WebTransport のセッションを開く |
| xquic-draft-18、moqtopus | WebTransport | raw QUIC のリレー URL にだけ対応する(それぞれのログに記載)。raw QUIC 経由では合格 |

合格したクライアントのうち、moq-dev-rs と stitcher-moq はそれぞれ 2 テストをスキップする(`ok # SKIP`)。

### 5.1 WebTransport 経由のローカルの実行

2026-12-10 に、ローカルの moq-interop-runner で WebTransport 経由だけを実行した。リレーのコミットを 2 つ用意し、同じクライアントのイメージで比べた。結果は moq-interop-runner の `results/` の下にある。

| リレーのコミット | 合格 | 不合格のクライアント | 結果 |
|---|---|---|---|
| `0927b2dda`(draft-17 のコードポイントを広告する) | 14 中 7 | moq-rs-draft-18、moqx、moxygen、xquic-draft-18、moqtopus、moq-playa、quic-zig | `results/2026-12-10_131339` |
| `ed23f1470`(2026-11-17 の CI 実行と同じ) | 14 中 8 | moqx、moxygen、xquic-draft-18、moqtopus、moq-playa、quic-zig | `results/2026-12-10_131733` |

`ed23f1470` の合格は 8 で、2026-11-17 の CI 実行の 12 より少ない。moqx、moxygen、moq-playa、quic-zig は、同じクライアントのイメージで `ed23f1470` でも不合格になる。draft-17 のコードポイントの広告は、この 4 種の不合格の原因ではない。

CI 実行が 12 で合格した理由は分かっていない。CI 実行のクライアントのイメージのダイジェストは記録していない。

この 4 種と moq-rs-draft-18 が不合格になった実行では、リレーのログに wired 自身の `conn refused: table full`(`srvrun_ghost.c`)が出る。下の表はその回数で、`grep -c 'conn refused: table full' results/<実行>/<クライアント>_to_wired_docker.log` で数える。

| クライアント | `0927b2dda`(`results/2026-12-10_131339`) | `ed23f1470`(`results/2026-12-10_131733`) | クライアントの側の記録 |
|---|---|---|---|
| moqx | 2 | 2 | `Server busy` |
| moxygen | 2 | 2 | `Server busy` |
| moq-playa | 4 | 4 | |
| quic-zig | 1 | 1 | `connection closed before SETUP: transport error 0x2` |
| moq-rs-draft-18 | 14 | 0(合格) | `the server refused to accept a new connection` |

合格したクライアントのログでは、どちらの実行でも 0 回である。接続のテーブルが埋まる原因は wired の側で調べる項目で、まだ調べていない(6 章)。

2 つのコミットで結果が違うのは moq-rs-draft-18 だけである。`0927b2dda` で 2 回再実行した。

| クライアント | 最初の実行 | 再実行 |
|---|---|---|
| moq-rs-draft-18 | 不合格。テスト 5 から先で `server refused to accept a new connection` になった。リレーは 14 回接続を断った | 2 回とも合格。リレーが接続を断った記録はない(`results/2026-12-10_132018`、`results/2026-12-10_132039`) |
| quic-zig | 不合格。テスト 9 と、テスト 13(`data-two-subgroups-eog`)の `could not open a data stream: StreamLimitError` | 2 回とも不合格。不合格はテスト 9 だけで、`ed23f1470` と同じ。リレーは各回 1 回接続を断った(`results/2026-12-10_132115`、`results/2026-12-10_132132`) |

quic-zig のテスト 13 の不合格は、原因を確かめていない。

### 5.2 接続テーブルを 64 にした実行

2026-12-13 に、`2bafde258` のリレーを `CONNTABLE_CAP=64` でビルドし、ローカルの moq-interop-runner で両方のトランスポートを実行した。どちらの実行でも、リレーのログに `conn refused: table full` と `FLOW_CONTROL_ERROR` は出ない。

| トランスポート | 合格 | 不合格のクライアントと理由 | 結果 |
|---|---|---|---|
| WebTransport | 14 中 11 | xquic-draft-18 と moqtopus(raw QUIC 専用のクライアント)、quic-zig(テスト 13 の `StreamLimitError`) | `results/2026-12-13_011422` |
| raw QUIC | 14 中 11 | moq-dev-js(raw QUIC のトランスポートを持たない)、xquic-draft-18(QUIC DATAGRAM を交渉しない。draft-18 3.1 の MUST)、quic-zig(テスト 12 で Object (0, 2) が届かない) | `results/2026-12-13_012947` |

quic-zig を raw QUIC で 3 回再実行すると、3 回ともすべて合格した(`results/2026-12-13_013259`、`013309`、`013319`)。

## 6. 未解決の失敗

2026-11-17 の実行で残った不合格と、ローカルの再実行で分かった原因である。WebTransport と MoQT の行は 2026-12-10 のローカルの実行、msquic の `zerortt` の行は 2026-12-12 のローカルの実行(2.2)による。

| 不合格 | クライアント | 原因 | 追跡 |
|---|---|---|---|
| `zerortt` | msquic | 2026-12-11 の調査では、サーバーは 0-RTT を受けて応答を返している。msquic は 0-RTT に一部のリクエストだけを載せ、残りを 1-RTT で送る。ランナーがファイルを見つけられない理由は特定していない | なし |
| `connectionmigration` | quic-go、go-x-net、kwik、msquic、quiche、quinn、s2n-quic、xquic | クライアントが、サーバーの知らせた推奨アドレスへ移行しない。転送は元のパスだけで完了し、ランナーは `Server saw only a single path in use` と記録する | なし(クライアントの動作) |
| `multiplexing` | xquic | クライアントが、サーバーの知らせた上限(`initial_max_streams_bidi` 40)を超えて 128 本のストリームを開く。サーバーは STREAM_LIMIT_ERROR で接続を閉じる | なし(クライアントの動作) |
| `v2` | quinn | クライアントが version_information を送らないので、サーバーは版を切り替えられない(RFC 9368 §2.3) | なし(クライアントの動作) |
| `crosstraffic`(計測) | msquic | クライアントが 50 秒で打ち切る。25 MB を送り終えるには 4.2 Mbps が要り、TCP 1 本と分け合う公平な取り分(約 5 Mbps)の 84% に当たる。修正後のサーバーは 4.0〜4.3 Mbps で、反復ごとに完了と打ち切りが分かれる(完了は 48.9 秒、打ち切りは 95〜98%) | なし |
| `crosstraffic`(計測) | xquic | クライアントが接続を 30 秒で閉じる(受信は 13.6 MB)。25 MB を送り終えるには 7 Mbps が要り、公平な取り分を超える | なし(クライアントの制限時間) |
| WebTransport の全 7 ケース | Chrome | クライアントのイメージでブラウザーが起動しない(4 章) | なし(クライアントのイメージ) |
| WebTransport の `handshake` | Firefox | クライアントが、選ばれたプロトコルを返さない(4 章) | なし |
| WebTransport の `transfer-unidirectional-receive` と `transfer-unidirectional-send` | flupke-webtransport | 4 回のうち最初の 1 回だけ不合格。原因は確かめていない(4.2) | なし |
| MoQT の WebTransport 経由 | moqx、moxygen、moq-playa、quic-zig | リレーが `conn refused: table full` で接続を断る。`ed23f1470` のリレーでも同じである。2026-11-17 の CI 実行では合格した。接続のテーブルが埋まる原因は調べていない(5.1) | wired の側の調査項目(5.1) |
| MoQT の WebTransport 経由 | moq-rs-draft-18 | 3 回のうち最初の 1 回だけ不合格。その回はリレーが 14 回接続を断った。再実行の 2 回は合格した(5.1) | wired の側の調査項目(5.1) |
| MoQT の WebTransport 経由のテスト 13 | quic-zig | 3 回のうち最初の 1 回だけ `StreamLimitError` で不合格。原因は確かめていない(5.1) | なし |

`connectionmigration`、`multiplexing`、`v2` の原因は、ローカルの再実行のログとキャプチャで確かめた。下の表のうち、残っているログは msquic の `zerortt` のものだけである(2 章)。

| テストケース | クライアント | ログ |
|---|---|---|
| `zerortt` | msquic | `logs_2026-12-12_msquic_zerortt` |
| `connectionmigration` | quiche、msquic、xquic、quinn、go-x-net、s2n-quic、kwik | `logs_2026-11-17T07:19:54`、`07:20:17`、`07:21:22`、`07:23:03`、`07:24:07`、`07:24:34`、`07:25:12` |
| `multiplexing` | xquic | `logs_2026-11-17T07:22:08` |
| `v2` | quinn | `logs_2026-11-17T07:23:39` |
| `crosstraffic` | msquic | `logs_2026-11-17T18:15:58`、`18:32:14`、`19:16:30` |
| `crosstraffic` | go-x-net(合格) | `logs_2026-11-17T18:58:10` |
| `crosstraffic` | xquic | `logs_2026-11-17T18:47:50` |

### 6.1 `handshakeloss` と `handshakecorruption`

ngtcp2 と msquic のクライアントで、ローカルのランナーを使って確かめた。サーバー側の原因は次の 2 つである。

| 原因 | 修正 | 回帰テスト |
|---|---|---|
| QUIC Bit が 0 の Handshake パケット(RFC 9287 3)を Handshake として扱わず、HANDSHAKE_DONE を再送しない | `f5783cad7` | `test_srvrun_serve_slot_reconfirms_on_greased_probe` |
| 受信を待った後も待つ前の時刻を使い、新しい接続をハンドシェイクの期限切れとして回収する | `6e48429c1` | `test_srvrun_step_clock_after_idle_recv` |

1 つ目の原因の証拠は次のとおりである。

- ngtcp2 は QUIC Bit を 0 にして Handshake パケットを送る。
- HANDSHAKE_DONE を載せたデータグラムが失われると、Finished の再送が続く。
- その再送 15 個にサーバーは何も返さなかった。
- ngtcp2 は 180 秒の期限まで待ち、実行が時間切れになった。

2 つ目の原因の証拠は次のとおりである。

- サーバーは 16.7 秒の待ちの後の Initial に応答した。
- その直後に、サーバーは接続を回収した。
- qlog の時刻は、この応答だけキャプチャより 16.7 秒早い。
- クライアントの Handshake の PING 7 個に、サーバーは応答しなかった。

どちらも `logs_b7_ngtcp2_L1_1` で確かめた。

次の表は、50 回のハンドシェイクを終えた実行の数である。修正前は b50b59ce0 で、修正後はこれに 2 つの修正を加えた版である。`740985586` と `fcba6b2c0` の列は 2026-11-22 の実行である。

| テストケース | クライアント | 修正前 | 修正後 | `740985586` | `fcba6b2c0` |
|---|---|---|---|---|---|
| `handshakeloss` | ngtcp2 | 1/4 | 4/5 | 4/5 | 5/5 |
| `handshakecorruption` | ngtcp2 | 0/3 | 4/5 | 5/5 | 5/5 |
| `handshakeloss` | msquic | 2/3 | 3/5 | 2/3 | 3/3 |
| `handshakecorruption` | msquic | 3/3 | 4/5 | 2/3 | 3/3 |

この表から結論を出せるのは ngtcp2 だけである。msquic は試行が少ない。また QUIC Bit を 0 にしないので、1 つ目の原因の影響を受けない。ngtcp2 の各実行で、HANDSHAKE_DONE の届かない接続を数えた。修正前は 4〜12 個、修正後は 3 個だった。`740985586` では 10 回で 1 個だった。

ログは残っていない(2 章)。実行時の名前は `logs_b7_ngtcp2_L1_1`、`logs_b7_{before,after}_<クライアント>_<テストケース>_<回>`、`logs_b9_<クライアント>_<テストケース>_<回>`、`logs_b10_<クライアント>_<テストケース>_<回>` である。

`fcba6b2c0` で残る不合格の原因は次のとおりである。

| 原因 | ログ |
|---|---|
| なし。16 回の実行はすべて合格した | `logs_b10_ngtcp2_*`、`logs_b10_msquic_*` |

クライアントが 1-RTT に進んでも、その Handshake パケットを開けるまで、サーバーは PTO で Handshake の PING を送る。証拠は次のとおりである。

- 16 回の実行で、48 の接続がこの PING を受けた。
- 48 の接続とも、クライアントは Handshake パケットで応答した。
- 応答は PING の 0.01〜1.26 秒後に届いた。
- Finished が最も遅く届いた接続は 9.75 秒後だった。
- 10 秒の期限の後に Finished が届いた接続はない。
- `740985586` の実行では、この PING を送った接続はない。

10 秒の期限は、Handshake パケットを開けていない接続にだけ掛かる。開けた後はアイドルタイムアウトで回収する(RFC 9000 10.1)。保持の上限は[既知の制限: QUIC 3.4](../security/limitations/quic.md#34-ハンドシェイク中の接続がスロットを持つ時間)にある。

mvfst は、クライアントのイメージを取得できず、2026-11-17 の実行に含まれていない。

## 7. ランナーの外で実際のピアに対して確かめたもの

2026-11-18 から 11-19 に確かめた。AF_XDP の行は CI で毎回実行している。ランナーのテストケースにない機能で、相手はほかの実装である。

| 機能 | 相手 | 結果 | 証拠 |
|---|---|---|---|
| クライアント証明書(RSA、ECDSA P-256、Ed25519) | quic-go v0.62.0(Go の crypto/tls) | 3 種とも検証して 200。信頼しない CA の Ed25519 は `bad_certificate`、証明書なしは `certificate_required` | ハーネスと出力は `tasks/f06-peer-checks/`(`client-final.log`)。ngtcp2 クライアントでの確認は 2.5 |
| QUIC ビットのグリース([RFC 9287](../features/rfc9287.md)) | quinn(grease_quic_bit を広告する) | `handshake`、`transfer` とも ✓。`transfer` で wired が送ったショートヘッダー 7,657 個のうち 3,828 個が QUIC ビット 0 | `logs_2026-11-18T13:31:03`(pcap の先頭バイトを数えた) |
| リクエストの優先度([RFC 9218](../features/rfc9218.md)) | quic-go v0.62.0。`priority: u=7` の GET 3 本のあと、300 ms 遅れて `u=0` の GET 1 本。20 Mbps のユーザー空間の中継を挟む | u=0 は u=7 の 1 本を追い越す。全部 u=3 の対照では最後に終わる | `tasks/f06-peer-checks/prio/prio-shaped-after.log` |
| MoQT の Track 切り替え(SWITCH_FROM の Hard) | moqtail `7412a2f` の `apps/client`(WebTransport、draft-22) | 切り替えのあとも新しい Track の Object を欠けずに受け取った。Soft も含めた固定は 2.9、SSTS は動かしていない([MoQT の Track 切り替えの既知の制限](../security/limitations/moqt-switching.md) 2.1) | `tasks/f07-moqtail/` |
| AF_XDP の経路(wired が IP/UDP ヘッダーを自分で組み立てるカーネルバイパスの経路) | quic-go(ランナーのイメージ)。サーバーは `SERVER_PARAMS=af_xdp` で eth0 の AF_XDP(汎用モード)に切り替え、クライアントのパケットは模擬ネットワークを通る | `handshake`、`transfer`、`http3` とも ✓。CI の `AF_XDP` ワークフローの `interop` ジョブで毎回実行する | 実行 44375728547 のアーティファクト `interop-af-xdp` |

- Ed25519 で署名した証明書のチェーンは、この確認で検証できないと分かり、`f26e88fc2` で直した。
- この確認で、優先度の欠落が 2 つ分かった。ヘッダーの値がスケジューラーに届いていなかった(`ebd6191be`)。送信の周回が urgency にかかわらず全スロットに 1 スライスずつ配っていた(`e0e8b3153`)。
- AF_XDP の経路は、この確認で接続のおよそ 4 つに 1 つが成り立たないと分かり、`c3f2b2622` で直した。1 つの AF_XDP ソケットで動くサーバーが接続 ID にルーティングバイトを埋めず、BPF フィルターがその接続のパケットを空の XSKMAP スロットからカーネルへ渡していた。
- u=0 が u=7 の全部を追い越さないのは、大きいレスポンス用のバッファーが先着 2 本に割り当たるためである([HTTP/3 の既知の制限](../security/limitations/http3.md) 2.15)。

### 7.1 WebRTC

2027-01-02 に、`examples/webrtc_interop`(受けた音声、映像、メッセージをそのまま返す `wired_rtc_*` のサーバー)とブラウザーの間で確かめた。実行ごとの数は [webrtc-runs/](webrtc-runs/README.md) にあり、`examples/moqt_chat/e2e/run-rtc-peer.mjs` で作り直せる。`idle` と `reoffer-add` は、音声と映像のないオファーで始める。

| 場面(記録の名前) | Chrome 159.0.8154.112 | Firefox 152.0.4 |
|---|---|---|
| 接続を開く(`plain`) | 0.1 秒 | 0.2 秒 |
| 両方向に 5% の損失(`loss`) | 音声、映像、メッセージが続く | 同じ |
| 経路を断つ。同意の期限(`consent`) | 30.0 秒でピアが終わり、その後は何も送らない | 29.9 秒、同じ |
| 接続中にブラウザーのポートを 2 回変える(`move`) | 1.1 秒と 2.3 秒で追従 | 4.3 秒と 5.8 秒で追従 |
| ハンドシェイク中にポートを変える(`move-in-handshake`) | 0.1 秒で開く | 5.0 秒で開く。次の接続性チェックが 5 秒後のため |
| `restartIce()`(`restart`) | 前の経路を断ち、新しい経路で音声、映像、メッセージが続く | 同じ |
| データチャネルだけの接続に、マイクとカメラを足す(`reoffer-add`) | 足した音声と映像が両方向に届く | 同じ |
| 映像のセクションを止め、戻し、終え、新しいカメラを足す(`reoffer-change`) | 止めた間と終えたあとの映像は 0 フレーム。新しいカメラは届く | 同じ |
| サーバーへの候補ペアが 3 つ(うち 1 つは遅い)(`three-pairs`) | 0.2 秒で開く | 7.2 秒で開く([既知の制限 1.3](../security/limitations/webrtc.md#13-サーバーのアドレスは-ipv4-と-ipv6-で-1-つずつ)) |
| サーバーがピアを閉じる(`server-close`) | データチャネルが閉じる。`connectionState` は `connected` のまま | 同じ |
| データチャネルだけで 20 秒間何もしない(`idle`) | サーバーが送るのは接続性チェックへの応答だけ | 同じ |
| 続けて、ブラウザーからサーバーへの向きだけを 21 秒断つ(`idle`) | サーバーが送るのは DTLS の 58 バイトのデータグラム 1 個だけ。Chrome は接続を `failed` にした | 同じ 1 個だけ。接続は `disconnected` |
| 1232 バイトより長いデータグラムを落とす経路(`small-path`) | 音声と映像は 1184 バイトまでで、すべて届く | 同じ(789 バイトまで) |
| UDP で 1300 バイトまでの経路(`path-1300`) | データチャネルが 1234 バイトのデータグラムを使う | 同じ |
| UDP で 1472 バイトまでの経路(`path-1500`) | データチャネルが 1434 バイトのデータグラムを使う | 同じ |

経路と版を変えた実行は次のとおりである。

| 条件 | 結果 |
|---|---|
| IPv6(ULA) | 上の場面がすべて、両方のブラウザーで通る。手元のカーネルに IPv6 がないので、gVisor のネットワークスタックの上で動かした |
| AF_XDP(veth の対、SKB モード) | 両方のブラウザーで `plain`、`move`、`restart` が通る(IPv4)。受信のリングでの取りこぼしは 0。IPv6 は CI の `xdp.yml` が動かす |
| 途中のリンクの MTU が 1280、`--no-df` | 両方のブラウザーで `plain` が通る。ルーターでの IP の分割は 0 回 |
| DTLS 1.2 だけの Chrome 146.0.7680.153 | DTLS 1.2 でつながり、`plain` が通る。Chrome 159 には 1.2 に制限する手段がない |
| DTLS を 1.2 までに制限した Firefox | `plain` が通る |
| 公開サーバーと同じ設定(`WIRED_WEBRTC_STUN=1`、`--webrtc` なし)の moqt_chat(e2e の `s47-stun-nat`、Chrome 146) | 別々の NAT の内側の 2 人が、サーバーの STUN で外側のアドレスを知り、直接つながる。STUN を切ると直接はつながらない |
| moqt_chat の橋渡し(e2e の `s45-rtc-only`、Chrome 146) | 参加、ICE の再起動、セクションの追加と停止が通る。IPv6 は、製品のページの 1 人と `POST /rtc` の 1 人だけの部屋で、音声が毎秒 50 パケット届くことを gVisor の上で確かめた |

それ以外の Chrome の実行は DTLS 1.3 と SRTP_AEAD_AES_128_GCM である。Firefox の `getStats()` は版を示さないので、版は記録した DTLS のフライトで確かめた。どの実行も 60,000 バイトのメッセージの往復を含む。

各ブラウザーが送った DTLS のフライトは `tests/tls/dtls_captures.h` に固定し、`test_dtls_capture_completes` が CI で再生する。DTLS 1.2 は、OpenSSL 3.0.13 の `s_client`、1.2 に制限した Firefox、1.2 だけの Chrome 146、1.3 を外したサーバーにつないだ Chrome 159 の 4 つがある。

- SSRC の衝突、メンバーの期限、FIR の番号の扱いは、ブラウザーでは起こしていない。単体テストだけで確かめている。
- Safari は動かしていない。

## 8. 未達の点

- QUIC の 22 テストケースのうち 3 つは、quic-go に対する合格がない。`ecn` と `v2` は quic-go クライアントが拒否し、どちらも ngtcp2 などほかのクライアントでは合格する。`connectionmigration` はほかのクライアント 5 種で合格する。計測のテストケースは 2 つとも合格している。
- RSA-PSS と ECDSA P-384/P-521 の証明書は、実際のピアに対して試していない。PRIORITY_UPDATE フレームは、送るクライアントが手元になく、単体テストだけである。
- psk_ke だけを挙げる ClientHello と、signature_algorithms のない再開の ClientHello は、送るクライアントが手元になく、単体テストだけである(2.6)。
- サードパーティのクライアントから受けたカプセルは WT_CLOSE_SESSION だけである。ブラウザーの WebTransport クライアントからのカプセルは試していない(2.8)。
- MoQT の SSTS は、SSTS を送るクライアントが moqtail のブラウザーのプレイヤーしかなく、第三者の相手と動かしていない。ピアからの WT_DRAIN_SESSION と、moxygen のクライアントとの実行もない(2.9)。
- moqt_chat の raw QUIC を第三者のクライアントと動かしたのは draft-22 だけである。raw QUIC のメンバーへのデータグラムの中継と、DNS 名の合わない証明書をクライアントが拒むところも、実際の接続では確かめていない(2.10)。
- HTTP/3 over QMux(ALPN `h3qx-02`)には第二の実装がなく、自分の実装どうしのループバックのテストだけである。WebTransport over HTTP/3 over QMux も同じで、ループバックのテストだけである(2.11)。
- QMux 上の MoQT の SUBSCRIBE_OK と Object の配送のバイト列は固定していない。確かめたのはライブの実行(24/24)だけである。e2e の s40 は、最後の修正(`fe2dcf6`)のあとの確認の実行(8 回目と 9 回目)を行っていない(2.11)。
- WebRTC は Safari と動かしていない。IPv6 は gVisor のネットワークスタックの上だけで、Linux のカーネルでは CI に任せている(7.1)。
