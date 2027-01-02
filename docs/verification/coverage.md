# テストの範囲

[ドキュメント](../README.md) › [試験と品質](README.md) › テストの範囲

| 項目 | 内容 |
|---|---|
| 目的 | 要件ごとの証拠の種類と、その集計を示す |
| 読む人 | 機能の裏づけを確かめる、またはテストを足すコントリビューター |
| 前提文書 | [テスト](../standards/testing.md) |
| 関連文書 | [要件台帳](../features/README.md)、[相互運用性テストの結果](interop.md) |

## 1. 要件台帳の集計

要件の総数と、直接テスト、間接テスト、未テストの件数は [要件台帳](../features/README.md) の 5 章にある。`just features-check` が、その件数と各台帳のチェックボックスの一致を検査する。

要件台帳は仕様の "shall" 1 つにつき 1 文を EARS 形式で書いたチェックリストである。各行はそれを確かめるテスト(ファイルと関数。grep で検査する)を挙げるか、穴として残す。チェックもテストへの参照もない行が、テストの要る要件の一覧になる。

| 種類 | 意味 |
|---|---|
| 直接テスト | 1 つのテストがその要件だけを確かめる |
| 間接テスト | テストがその要件を、より大きな経路の一部として通る。経路は台帳の `- evidence:` 行に書く |

## 2. 証拠の 4 つの段階

コードを書いた本人のテストは、その人の仕様の読み違いを共有することがある。各段階はそれより前の段階で埋まらない穴をふさぐ。

段階は別々の種類の証拠で、すべての要件が通る関門ではない。台帳の各行はその行を裏づける段階を `- test:` 行と `- evidence:` 行で挙げる。たとえばファジングの対象は 2.3 の表にあるものだけである。

```mermaid
flowchart TD
    R["A requirement in a ledger"]
    T1["Tier 1: unit tests<br/>Does our code agree with itself?"]
    T2["Tier 2: independent vectors<br/>Does it match bytes we did not write?"]
    T3["Tier 3: fuzzing<br/>Does the parser survive hostile input?"]
    T4["Tier 4: interop<br/>Does a different implementation agree?"]
    W["Wire format: compliance shown"]
    R --> T1
    R --> T2
    R --> T3
    R --> T4
    T2 -->|"either one"| W
    T4 -->|"either one"| W
```

ワイヤー上を流れるものの準拠は、段階 2 か段階 4 のどちらかで示す。

### 2.1 単体テスト

`tests/` をアサーション有効の 1 つのプログラムとしてビルドする(`just test`)。コミットごとと CI で実行する。確かめるのは、エンコードとデコードの往復、ステートマシン、境界値、不正な入力の拒否である。

### 2.2 独立したベクターと既知解テスト

この段階に数えるのは、このプロジェクトが書いていないバイト列だけである。既知解テスト(KAT)は、標準が公開する入力と出力の組を使う。

| 出どころ | 例・置き場所 |
|---|---|
| RFC の付録のベクター | 各ドメインのテスト |
| NIST の KAT | FIPS 197 Appendix C.1(AES の鍵、平文、暗号文) |
| Wycheproof のテストスイート | `tests/vectors/`、[Wycheproof のベクター](../security/wycheproof-vectors.md) |
| BoringSSL のテストスイート | `tests/vectors/`、[BoringSSL のベクター](../security/boringssl-vectors.md) |
| 証明書チェーン | OpenSSL で生成したもの |
| WebRTC のベクター | STUN は RFC 5769、HMAC-SHA1 は RFC 2202、SRTP は RFC 3711 と RFC 7714 の付録と pion/srtp の出力 |
| WebRTC の相手の記録 | `tests/tls/dtls_captures.h`(Chrome、Firefox、OpenSSL の DTLS のフライト)、`tests/app/` のブラウザーのオファー |

エンコーダーとデコーダーが同じ誤ったバイト順を共有すると、往復テストは通り、出力は公開されたベクターと一致しない。この段階はその誤りを検出する。

ゴールデンベクターは、期待するバイト列をプロジェクト自身が書いたテストベクターである。バイト配置を固定してリグレッションを防ぐが、書いた人の読み違いを含みうるので、この段階に数えない。

#### 2.2.1 MoQT のベクター

| 項目 | 内容 |
|---|---|
| 対応する版 | draft-ietf-moq-transport-18、-19、-22、-23。セッションごとに 1 つを選ぶ。台帳は版ごとに 1 つ |
| コード | `src/app/moqt/` の 14 のモジュール |
| テスト | `tests/app/moq*_test.c` の 1110 個のテスト関数 |
| ドラフトが公開するベクター | 可変長整数の例の表(Section 1.4.1)の 1 組だけ。`tests/app/moqvi_test.c` で確かめる |
| ゴールデンベクター | `tests/app/moqt_golden.h` のほかのベクターはすべてプロジェクトが書いたもの。`examples/moqt_chat/testvectors/moqt_golden.json` から生成する |

MoQT のゴールデンベクターはリグレッションを防ぐ証拠で、準拠の独立した証明ではない。

### 2.3 ファジング

libFuzzer(clang に組み込まれたファザー)と ASan で、パーサーにランダムな入力と変異させた入力を与え、クラッシュを探す。ASan は範囲外の読み書きが最初に起きた時点でプログラムを止める。ハーネスは信頼できない入力を扱うパーサーや検査ごとに 1 つずつある。MoQT のハブの実行ループと WebRTC のピアには、操作の列を与えるハーネスがある。一覧は `ls fuzz/*.c` と次の表にある。

| ハーネス | 解析する対象 |
|---|---|
| `fuzz_header` | QUIC パケットのヘッダー。1 つの UDP データグラムに複数のパケットを結合した場合を含む |
| `fuzz_frames` | QUIC のフレームと、ハンドシェイクで送るトランスポートパラメーター |
| `fuzz_onertt` | サーバーが開く保護された QUIC パケット(`wired_srvloop_recv`)と、複数のパスを使う接続が受信する 1-RTT のフレーム(`srvloop_gather_mp` など) |
| `fuzz_tlsmsg` | TLS 1.3 のハンドシェイクメッセージ |
| `fuzz_x509` | X.509 証明書 |
| `fuzz_qpack` | QPACK で圧縮したヘッダーリスト |
| `fuzz_capsule` | HTTP/3 のフレームとカプセル(RFC 9297。WebTransport が使う) |
| `fuzz_moqt` | MoQT のメッセージ。対応する 4 つのドラフトすべて |
| `fuzz_moqtrun` | MoQT のハブの実行ループ(`moqtrun`)。スタブのトランスポートの上で、セッション、ストリーム、データグラム、時刻の操作列を与える |
| `fuzz_mp4frag` | 断片化した MP4 動画のセグメントの中のボックス |
| `fuzz_nostrev` | NIP-01 の Nostr イベントの JSON。解析できたものは直列化と id、BIP-340 の署名の検証まで進む |
| `fuzz_nip98` | NIP-98 のトークン(生の JSON と `Nostr <base64>`)の検査と、入力をまたいで保つリプレイキャッシュ |
| `fuzz_dnsmsg` | DNS の応答メッセージ(RFC 1035)。固定の問い合わせと照合して、A/AAAA の回答を取り出す。同じ入力をホスト名として問い合わせの組み立てにも通す |
| `fuzz_tlsc` | TCP 上の TLS 1.3 クライアント(`tlsc`)が受け取るサーバーのバイト列。レコード層、ハンドシェイクメッセージの組み立てと順序の検査を通り、OpenSSL の種では証明書チェーンと CertificateVerify の検証まで進む |
| `fuzz_h1resp` | HTTP/1.1 の応答(RFC 9112)。状態行、ヘッダー、1xx、Content-Length と chunked の本文を解析する。同じ入力を一度に与えた結果と、1〜7 バイトずつに分けて与えた結果が一致することも確かめる |
| `fuzz_nip05json` | NIP-05 の `/.well-known/nostr.json` の本文。`names` から名前を引き、見つかった値が復号用のバッファーの中にあることを確かめる |
| `fuzz_qxrec` | QMux のレコードとフレーム種別 |
| `fuzz_sfield` | 構造化フィールドのリスト(`WT-Available-Protocols`) |
| `fuzz_wshead` | WebSocket の開始のリクエスト(RFC 6455) |
| `fuzz_wsframe` | WebSocket のフレームとメッセージの組み立て |
| `fuzz_h1post` | HTTP/1.1 の POST の先頭の行とヘッダー。全体と 1 バイトずつの結果が一致することも確かめる |
| `fuzz_pxyhdr` | PROXY protocol のヘッダー(バージョン 1 と 2)と、送信元のアドレスの一覧。どこで切れても、上限を超えて読まないことも確かめる |
| `fuzz_stun` | STUN のメッセージと ICE の lite エージェント。正しい MAC のない入力が状態を変えないことも確かめる |
| `fuzz_dtls` | DTLS サーバーが認証の前に受け取るデータグラム。データを渡さないことと、送信が受信の 3 倍までであることも確かめる |
| `fuzz_rtp` | RTP、RTCP、VP8 と Opus のペイロード、SRTP と SRTCP の解除 |
| `fuzz_rtcpcc` | 送信レートを決める RTCP(transport-cc、REMB、CCFB、レポートブロック)と、その後ろのレートの計算。レートが範囲を出ないことも確かめる |
| `fuzz_sctp` | SCTP のパケットとデータチャネル。確立したアソシエーションにも与える |
| `fuzz_rtcsdp` | SDP のオファー。アンサーの形も確かめる |
| `fuzz_rtcpeer` | オファーを受けた後の WebRTC のピアに届くデータグラムと時刻の操作列 |

| 実行の時期 | 内容 |
|---|---|
| push とプルリクエストのたび | 各ハーネスをビルドして 1 回ずつ実行する(`just fuzz-smoke`) |
| 毎晩(Fuzz ワークフロー) | 各ハーネスを 120 秒ずつ実行する(`just fuzz-ci`) |

### 2.4 相互運用性

ループバックのテスト(wired のクライアントと wired のサーバー)では、両端で同じコードが動く。両端が仕様を同じように読み違えると誤りが打ち消し合い、テストは通る。次のような誤りはループバックでは見つからない。

- 暗号鍵の計算への入力の誤り
- ワイヤー上の短縮形からのパケット番号の復元の誤り
- 両端での接続 ID の食い違い

独立した実装を相手にした結果は [相互運用性テストの結果](interop.md) にある。
