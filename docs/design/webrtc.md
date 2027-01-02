# WebRTC の詳細設計

[ドキュメント](../README.md) › [詳細設計](README.md) › WebRTC

| 項目 | 内容 |
|---|---|
| 目的 | ブラウザーの WebRTC を受けるスタック(`wired_rtc_*`)の構成、UDP ポートの共有、プロトコルごとの設計、メモリを示す |
| 読む人 | `src/app/webrtc/` と `src/tls/dtls/` を変更・レビューするコントリビューター、この API を呼ぶアプリケーションを書く人 |
| 前提文書 | [詳細設計](README.md)、[用語](../ubiquitous/webrtc.md) |
| 関連文書 | [既知の制限: WebRTC](../security/limitations/webrtc.md)、[プロトコルごとの防御](../security/protocols.md#5-webrtc)、[実装している仕様](specs.md#11-webrtc)、ガイドの [WebRTC サーバー](https://hakkadaikon.github.io/wired/guide/ja/webrtc/server/) |

このスタックはサーバー側のピアである。ブラウザーが送る Opus、VP8、データチャネルのメッセージを受け、同じ種類のものを送る。QUIC と 1 つの UDP ポートを共有する。

## 1. 構成

```mermaid
flowchart BT
    udp["UDP port (shared with QUIC)"] --> demux["rtcdemux<br/>first byte"]
    demux --> ice["STUN + ICE-lite"]
    demux --> dtls["DTLS 1.3 / 1.2"]
    demux --> srtp["SRTP / SRTCP"]
    dtls -.->|exported keys| srtp
    dtls --> sctp["SCTP"]
    sctp --> dcep["DCEP + data channels"]
    srtp --> rtp["RTP / RTCP<br/>Opus, VP8"]
    ice --> peer["peer table<br/>wired_rtc_*"]
    dcep --> peer
    rtp --> peer
    sdp["SDP offer / answer"] --> peer
```

| ディレクトリ | 接頭辞 | 担当 |
|---|---|---|
| `src/app/webrtc/demux/` | `rtcdemux_` | 先頭バイトによるデータグラムの分類 |
| `src/app/webrtc/stun/` | `stun_`、`stun_srv_` | STUN メッセージの読み書き、アドレスを答えるだけの STUN サーバー |
| `src/app/webrtc/ice/` | `icelite_` | ICE の lite エージェント、選択ペア、同意 |
| `src/tls/dtls/` | `dtls_`、`dtlsrec_`、`dtlsmsg_`、`dtlsfl_`、`dtlsack_`、`dtlskdf_` | DTLS サーバー。`src/app/` を include しない |
| `src/app/webrtc/srtp/` | `srtp_` | SRTP と SRTCP の保護と解除 |
| `src/app/webrtc/rtp/` | `rtp_`、`rtcp_`、`rtpjb_`、`rtpnack_`、`vp8pl_`、`opuspl_` | RTP と RTCP、ジッターバッファー、ペイロード形式 |
| `src/app/webrtc/sctp/` | `sctp_` | DTLS の上の SCTP アソシエーション |
| `src/app/webrtc/dcep/` | `rtcdc_` | データチャネルの開閉とメッセージ |
| `src/app/webrtc/sdp/` | `rtcsdp_` | オファーの解析とアンサーの組み立て |
| `src/app/webrtc/peer/` | `wired_rtc_`(公開)、`rtcpeer_` | ピアの表。上のすべてを 1 つのピアにまとめる |

どの部品もソケット、スレッド、時計を持たない。データグラムと時刻は呼び出し側が渡し、出すデータグラムは `wired_rtc_cfg.send` で呼び出し側に返す。

## 2. UDP ポートの共有

RFC 9443 3 と RFC 7983 7 のとおり、データグラムの先頭バイトで行き先を決める。QUIC のパケットは QUIC Bit(0x40)が立っているので、0x40 の下りたデータグラムだけが QUIC 以外のものになる。

| 先頭バイト | 行き先 |
|---|---|
| 0〜3 | STUN。20 バイト以上で magic cookie が合うものだけ |
| 20〜63 | DTLS |
| 64〜127、192〜255 | QUIC |
| 128〜191 | RTP。2 バイト目が 192〜223 なら RTCP |
| 4〜19 | 捨てる |

```mermaid
flowchart LR
    sock["UDP socket"] --> bit{"QUIC Bit 0x40 set?"}
    bit -- yes --> quic["srvrun: QUIC"]
    bit -- no --> hook["wired_srvrun_opt.on_udp"]
    hook --> rtc["wired_rtc_on_udp"]
    rtc --> class{"rtcdemux class"}
    rtc --> send["cfg.send"]
    send --> out["wired_server_udp_send"]
    out --> sock
```

サーバーのループは `on_udp` が設定されているときだけ、QUIC の処理の前に `on_udp` へ渡す。設定していなければ、受け取ったすべてのバイトを QUIC が処理する。

| 項目 | 内容 |
|---|---|
| grease_quic_bit | `on_udp` を設定すると、トランスポートパラメーター grease_quic_bit(RFC 9287)を広告しない。広告するとクライアントが QUIC Bit を下ろし、そのパケットが `on_udp` に届くからである |
| 送信 | `wired_server_udp_send` は同じポートから送る。ECN の印を付けず、キュー、ペーシング、再送をしない |
| 対象のポート | `port` だけ。`aux_port` と preferred address のソケットは対象外 |
| ワーカー | 1 つのワーカーの実行に限る。複数のワーカーでは、1 つのピアを同じワーカーに届ける仕組みがない |

## 3. ICE-lite

`icelite_` は lite エージェントで、常に controlled の役割である。候補を集めず、接続性チェックを自分から始めない。短期資格情報(ufrag 48 ビット、pwd 144 ビット)はピアごとに乱数で作る。

### 3.1 選択ペアの変更

最初の指名は、そのままブラウザーのアドレスを選ぶ。後からアドレスが変わったときは、新しいアドレスとの往復を確かめてから切り替える。lite エージェントの仕様より多い処理で、送信元を偽った指名がメディアを第三者へ向けることを防ぐ。

```mermaid
sequenceDiagram
    participant B as Browser (new address)
    participant W as wired
    participant A as Browser (selected address)
    W->>A: media
    B->>W: Binding request, USE-CANDIDATE
    W->>B: success response
    Note over W: new address is pending
    W->>B: Binding request with a random transaction ID
    W->>A: media still goes here
    B->>W: success response (ID, source, MESSAGE-INTEGRITY match)
    W->>B: media
```

| 規則 | 内容 |
|---|---|
| 確認の回数 | 応答がなければ間隔を倍にして送り直し、5 回で止める。提案は 3 秒で消える |
| 確認の量 | 新しいアドレスから受け取ったバイト数の 3 倍まで |
| 指名のない変更 | 選択中のアドレスが 2 秒黙っているときだけ、USE-CANDIDATE のない接続性チェックも提案として扱う。Firefox は 1 度しか指名しないためである |
| 複数の指名 | 選択ペアが動いている間は、PRIORITY の低い指名に移らない |
| 同意 | 選択中のアドレスからの認証済みのチェックが 30 秒ないと、ピアを終える(RFC 7675)。終えるときは何も送らない |
| キープアライブ | 選択中のアドレスへ 15 秒の間何も送っていなければ、Binding indication を送る(RFC 8445 11)。接続性チェックへの応答も送信に数えるので、ブラウザーのチェックが届いている間は送らない |
| 使えないアドレス | `wired_rtc_init` は、候補に使えないアドレスを断る(RFC 8445 5.1.1.1)。未指定、IPv6 のリンクローカルとサイトローカル、IPv4 を埋め込んだ IPv6 が該当する。ループバックは `wired_rtc_cfg.loopback` が 1 のときだけ受ける |
| ICE の再起動 | 資格情報だけを作り直す。DTLS、SRTP の鍵、選択中のアドレスは続く |

### 3.2 STUN サーバー

`stun_srv_reply` は、ICE と関係のない Binding request に送信元のアドレスを答える。ブラウザーどうしの接続で、外から見えるアドレスを調べる用途である。呼び出し側は `tokbucket` で 1 秒あたりの応答の数を `STUN_SRV_PER_S` までに抑える。

## 4. DTLS

ブラウザーが DTLS クライアント、このスタックが DTLS サーバーになる。クライアントが 1.3 を提示すれば 1.3(RFC 9147)を選び、提示しなければ 1.2(RFC 6347)を選ぶ。

| 項目 | 1.3 | 1.2 |
|---|---|---|
| 暗号スイート | TLS_AES_128_GCM_SHA256 | ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 |
| 鍵共有 | X25519 | X25519 |
| そのほかの条件 | HelloRetryRequest を送らない | extended_master_secret を必須にする |

| 項目 | 両方の版に共通 |
|---|---|
| 証明書 | P-256。クライアント証明書を必ず求め、オファーの SHA-256 フィンガープリントと比べる。CA による検証はしない |
| 送信元の確認 | cookie を使わない。ICE が選んだアドレスからのデータグラムだけを処理し、アドレスを確かめるまでの送信を、受け取ったバイト数の 3 倍に抑える |
| 再送 | フライトを 400 ms から倍の間隔で送り直す。回数に上限がある |
| 組み立て | フラグメントは固定長の領域で組み立てる。領域に入らないメッセージは拒否する |
| リプレイ | 64 レコードのスライディングウィンドウ |
| 実装しないもの | セッションの再開、PSK、再ネゴシエーション |

失敗したハンドシェイクはピアを終わらせない。ピアはセットアップの期限(`WIRED_RTC_SETUP_MS`)まで、次の ClientHello を待つ。

## 5. SRTP

DTLS のエクスポーターから、向きごとに 1 組の鍵を作る(RFC 5764)。

| 項目 | 内容 |
|---|---|
| プロファイル | SRTP_AEAD_AES_128_GCM(0x0007)を優先し、なければ SRTP_AES128_CM_HMAC_SHA1_80(0x0001) |
| 状態 | 向きごとに 32 個までの SSRC。SSRC ごとに ROC と 1024 パケットのリプレイの検査 |
| 再送 | 保護したパケットを保存し、同じバイト列を送る。同じ番号を別の内容で暗号化しない |
| 実装しないもの | MKI、鍵の更新、ヘッダー拡張の暗号化 |

## 6. RTP と RTCP

1 つのピアは、音声の m= セクション 2 つと映像の m= セクション 2 つまでを受信する。

| 項目 | 音声(Opus) | 映像(VP8) |
|---|---|---|
| アプリケーションへの渡し方 | `on_rtp`: 番号順のパケット | `on_frame`: 完成したフレーム |
| 損失 | 20 ms 待ち、届かなければ次へ進む | NACK で再送を求める。400 ms で諦め、PLI でキーフレームを求める |
| 送信側の損失 | 何もしない | 履歴から再送する。履歴は全セクションで 1024 パケット |
| キーフレームの要求 | — | ブラウザーからの PLI と FIR を、500 ms に 1 回までの `on_keyreq` にまとめる |

| RTCP の規則 | 内容 |
|---|---|
| 送る条件 | オファーに音声か映像の m= セクションがあるときだけ送る |
| FIR の番号 | 同じ番号の FIR は同じ要求として扱う。最後のキーフレームか `on_keyreq` から往復時間の 2 倍(往復時間が分からない間は 500 ms)を過ぎていれば、新しい要求として扱う(RFC 5104 3.5.1.1) |
| メンバーの期限 | 報告間隔の 5 倍(25 秒以上)の間、何も届かない受信元を報告から外す。2 倍の間 RTP を送っていないストリームを送信者として数えない(RFC 3550 6.3.5)。ブラウザー全体を 1 つのメンバーとして数える |
| SSRC の衝突 | ブラウザーがスタックの SSRC を使い始めたら、古い SSRC の BYE を送り、新しい SSRC を乱数で選ぶ。MID をもう一度付け、映像ではキーフレームを求める(RFC 3550 8.2) |

パケットのセクションは、MID のヘッダー拡張、オファーの SSRC、ペイロードタイプの順に決める(RFC 9143)。送信側と受信側の帯域を測る仕組みはない([既知の制限](../security/limitations/webrtc.md#2-帯域と輻輳))。

## 7. SCTP とデータチャネル

SCTP(RFC 9260)は DTLS のアプリケーションデータとして運ぶ(RFC 8261)。アドレスは 1 つで、アソシエーションはピアごとに 1 つである。

| 項目 | 内容 |
|---|---|
| メッセージ | 65536 バイトまで。断片は受信側の固定長の領域で組み立てる |
| 拡張 | 部分的な信頼性(RFC 3758、7496)、ストリームの再設定(RFC 6525)、ゼロチェックサム(RFC 9653) |
| チャネル | ブラウザーが DCEP(RFC 8832)で開く。32 個まで |
| 送信 | `wired_rtc_send_msg` は、ブラウザーが最初に開いたチャネルで送る。送信用の領域が満杯なら 0 を返す |
| 終了 | アソシエーションが終わると、ピアも終わる |

## 8. SDP

`rtcsdp_` はブラウザーのオファー(RFC 9429)を読み、アンサーを作る。サーバーからオファーを出す機能はない。

| オファーの内容 | 扱い |
|---|---|
| Opus、VP8、データチャネル 1 つ | 受ける |
| ほかのコーデックと m= セクション | アンサーでポート 0 にして断る |
| BUNDLE、rtcp-mux、SHA-256 のフィンガープリントのどれかがない | オファー全体を断る |
| lite エージェントからのオファー | オファー全体を断る |
| ペイロードタイプ 64〜95 | その形式を飛ばし、m= セクションのほかの形式から選ぶ。RTCP と区別できないためである(RFC 5761 4) |
| `a=rtcp-mux-only` | アンサーの、トランスポートの属性を持つ m= セクションで繰り返す(RFC 9143 9.3.1.2) |
| 候補とアドレス | 使わない。lite エージェントは相手の候補を使わない。`a=rtcp` と `a=remote-candidates` は構文だけを調べる |

`wired_rtc_reoffer` は、同じ接続の ICE の再起動と、同じ内容のオファーだけを受ける。証明書、tls-id、m= セクション、向き、SCTP のポートが変わったオファーは 0 を返すので、呼び出し側がピアを閉じて新しいオファーとして受ける。

## 9. ピアの表とメモリ

```mermaid
stateDiagram-v2
    [*] --> Free
    Free --> ICE: wired_rtc_accept
    ICE --> DTLS: first nomination
    DTLS --> DTLS: failed handshake, wait for a new hello
    DTLS --> Up: handshake done / on_up
    ICE --> Free: setup time over / on_gone
    DTLS --> Free: setup time over / on_gone
    Up --> Free: close, consent lapsed / on_gone
```

スロットは、シグナリングで受けたオファーだけが使う。データグラムがスロットを作ることはないので、送信元アドレスごとの状態はない。

| 項目 | 内容 |
|---|---|
| スロット | `wired_rtc_slot` の配列を呼び出し側が渡す。1 つ約 3.5 MB で、大部分は損失を待つメディアの領域である。`WIRED_RTC_PEERS_MAX` 個まで |
| ピアの番号 | `wired_rtc_accept` の戻り値。世代を含むので、終わったピアの番号で呼んでもほかのピアに作用しない |
| 終了 | 鍵と状態を消してからスロットを空ける。受けたオファーごとに `on_gone` を 1 回だけ呼ぶ |
| コールバックの中の呼び出し | `wired_rtc_on_udp` と `wired_rtc_tick` 以外は呼べる。自分のピアを閉じると、外側の呼び出しが戻るときに終わる |
| 計数 | ピアに結び付かない出来事は `wired_rtc.counts` に数える。スタックはログを書かない |

アドレスの同じ 2 つのピア(NAT の内側の 2 人など)は、どちらのものか先頭バイトだけでは決まらない。DTLS と SRTP は、まず接続済みのピアに順に渡し、認証できたピアで止める。どれでもなければ、ハンドシェイク中のピアすべてに渡す。

## 10. アプリケーションからの使い方

1. 乱数で P-256 の秘密鍵を作り、`p256cert_build` で証明書を作る。証明書はフィンガープリントで照合するので、CA の署名は要らない。
2. スロットの配列とコールバックを用意し、コールバックをすべて設定して、`wired_rtc_init` を呼ぶ。`addr` には、ブラウザーから届く UDP のアドレスを IPv4 と IPv6 で 1 つずつまで入れる。同じホストで試すときにループバックのアドレスを入れるなら、`loopback` を 1 にする。
3. オファーを受け取り、`wired_rtc_accept` のアンサーを返す。`wired_srvrun_opt.qmux_post_path` と `on_post` を使うと、TCP 側の HTTPS の POST で受け取れる。
4. `on_udp` から `wired_rtc_on_udp` を呼ぶ。`cfg.send` の中では `wired_server_udp_send` を呼ぶ。
5. `on_step` から `wired_rtc_tick` を呼ぶ。10〜20 ms ごとの呼び出しを前提にしている。データグラムが届かない間の `on_step` の間隔は最大 `SRVRUN_PTO_MS`(25 ms)で、映像の再送の要求はその分だけ遅れる。

コードの例は [ガイド](https://hakkadaikon.github.io/wired/guide/ja/webrtc/server/) にある。`examples/moqt_chat/server/rtc/` は、WebRTC のピアを MoQT のルームの参加者として扱うブリッジである([サーバー](../../examples/moqt_chat/server.md))。

## 11. 検証

| 方法 | 対象 | 場所 |
|---|---|---|
| TLA+ | ピアの状態、アドレスの変更、同意、スロットの再利用 | 性質ごとのテストは `tests/app/webrtc/rtcpeer_test.c` と `rtcpeer_path_test.c` |
| 独立したベクター | STUN、HMAC-SHA1、SRTP、DTLS の記録 | [テストの範囲 2.2](../verification/coverage.md#22-独立したベクターと既知解テスト) |
| ファジング | 認証の前に届く入力と、認証の後の SCTP、RTP | [テストの範囲 2.3](../verification/coverage.md#23-ファジング) |
| 実際の相手 | Chrome、Firefox、OpenSSL | [相互運用性の検証結果 7.1](../verification/interop.md#71-webrtc) |
