# 要件台帳

[ドキュメント](../README.md) › 要件台帳


| 項目 | 内容 |
|---|---|
| 目的 | 仕様ごとの要件台帳の一覧と、各台帳のテストの件数を示す |
| 読む人 | wired のプロトコル対応を確かめる人、テストが必要な所を探すコントリビューター |
| 前提文書 | [台帳の書式](FORMAT.md) |
| 関連文書 | [相互運用性の検証結果](../verification/interop.md)、[既知の制限](../security/limitations/README.md) |


## 1. 要件台帳

各台帳は 1 つの仕様の要件台帳である。サーバーに当てはまる規範的な要件(仕様の MUST、SHOULD などの文)1 つにつき 1 項目を立て、それを確かめるテストに結び付ける。要件は EARS 形式(「T とき、サーバーは X しなければならない」などの決まった文型)で書き直し、各要件を単独で確かめられる形にする。

サーバーの役目ではない要件(クライアントだけの動作、運用者向けの指針)は、理由を添えて台帳の「対象外」の節に入れ、数えない。

| 規則 | 内容 |
|---|---|
| 書式 | すべての台帳が [台帳の書式](FORMAT.md) に従う |
| 項目 | ID、仕様の節、印を 1 つずつ持つ |
| ID | ほかのページや issue が引用するので変えない。消した項目の番号は欠番のまま残し、新しい項目は仕様の順序と合わなくても次の空き番号を使う。RFC 9000 の台帳は仮の ID `9000-XXX` を使う |
| `test:` 行 | `tests/` の下のテストファイルと、その中のテスト関数を挙げる |
| 検査 | `scripts/check_features.py`(`just features-check`。CI で実行)が、挙げたファイルと関数の存在、ID の重複のなさ、各カバレッジ行と下の表がチェックボックスと一致することを確かめる |


## 2. 印の意味

| 印 | 意味 | 示し方 |
|---|---|---|
| `[x]` テスト済み | 名前を挙げたテスト関数がこの要件を確かめる | `test:` 行 |
| `[~]` 間接 | その要件だけを狙ったテストはないが、ほかのテストがそれを動かす | evidence 行か、要件の一部を確かめるテストの `test:` 行 |
| `[ ]` 未テスト | どのテストでも確かめていない。この一覧が未解決のギャップの一覧である | なし |

`[x]` のテストは、出荷するサーバーが実行するコード、つまり `examples/` からサーバーループを通って届くコードを動かすものに限る。本番の経路から呼ばれないヘルパーのテストは、そのヘルパーが動くことしか示さないので、数えても間接どまりである。

この到達性の規則は、「実装は〜しなければならない」と書くライブラリやコーデックの項目を含め、すべての項目に当てはまる。テスト、ファズハーネス、出荷していないクライアントからしか呼ばれないプリミティブは `[~]` で、サーバーの経路でまったく動かないなら `[ ]` である。

次の図は 1 つの要件に付く印の判定である。どの要件もちょうど 1 つの箱に行き着く。

```mermaid
flowchart TD
    R["One normative requirement<br/>(MUST / SHOULD in the spec)"] --> S{"Server-side<br/>concern?"}
    S -- no --> O["Out of scope section<br/>(no box, not counted)"]
    S -- yes --> T{"A named test function<br/>proves it?"}
    T -- yes --> X["[x] tested<br/>with a test: line"]
    T -- no --> I{"Exercised indirectly<br/>by other tests?"}
    I -- yes --> W["[~] indirect<br/>with evidence or<br/>partial test lines"]
    I -- no --> U["[ ] untested<br/>an open gap"]
```


## 3. 表の読み方

| 列 | 意味 |
|---|---|
| 確認済み | `[x]` と `[~]` の合計を「件数/総数」で示す。総数はその台帳の対象範囲の要件の数(テスト済み + 間接 + 未テスト) |
| テスト済み | `[x]` の数 |
| 間接 | `[~]` の数(確認済みとテスト済みの差) |
| 未テスト | `[ ]` の数 |


## 4. 相互運用性を別に追う理由

台帳が示すのは、wired のテストが解釈した仕様のとおりに wired のコードが動くことである。wired が自分自身と通信するテスト(ループバックテスト)では両端が同じコードなので、共通の誤りは打ち消し合い、テストは通る。

ワイヤー上の互換性は独立した実装(第三者の QUIC クライアント)を相手に動かしたときだけ示せるので、その結果は [相互運用性の検証結果](../verification/interop.md) にまとめている。


## 5. 仕様ごとのカバレッジ

**合計: 3136/4633 件の要件を確認済み(67.7%)。内訳は直接テスト 2666 件、
間接 470 件、未テスト 1497 件。**


### 5.1 QUIC のコア

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 9000: QUIC トランスポート](rfc9000.md) | 274/274 | 263 | 11 | 0 |
| [RFC 9001: TLS を使った QUIC の保護](rfc9001.md) | 78/78 | 77 | 1 | 0 |
| [RFC 9002: 損失検出と輻輳制御](rfc9002.md) | 75/75 | 72 | 3 | 0 |
| [RFC 8999: バージョンに依存しない性質](rfc8999.md) | 16/16 | 14 | 2 | 0 |


### 5.2 QUIC の拡張

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 9221: 信頼性のないデータグラム拡張](rfc9221.md) | 26/26 | 26 | 0 | 0 |
| [RFC 9287: QUIC ビットのグリース](rfc9287.md) | 8/8 | 8 | 0 | 0 |
| [RFC 9368: 互換バージョンネゴシエーション](rfc9368.md) | 25/25 | 24 | 1 | 0 |
| [RFC 9369: QUIC バージョン 2](rfc9369.md) | 29/29 | 28 | 1 | 0 |
| [RFC 10069: 複数パスの管理](rfc10069.md) | 139/141 | 41 | 98 | 2 |
| [RFC 9308: 適用性(Informational)](rfc9308.md) | 10/10 | 10 | 0 | 0 |
| [RFC 9312: 管理性(Informational)](rfc9312.md) | 5/5 | 4 | 1 | 0 |
| [RFC 8899: DPLPMTUD](rfc8899.md) | 34/34 | 30 | 4 | 0 |
| [draft-ietf-ccwg-bbr-07: BBR 輻輳制御(BBRv3)](draft-ietf-ccwg-bbr.md) | 0/222 | 0 | 0 | 222 |


### 5.3 TLS と PKI

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 9846: TLS 1.3](rfc9846.md) | 191/191 | 162 | 29 | 0 |
| [RFC 5280: X.509 / PKI](rfc5280.md) | 57/57 | 57 | 0 | 0 |
| [RFC 5480: 証明書の楕円曲線公開鍵](rfc5480.md) | 22/22 | 22 | 0 | 0 |
| [RFC 5758: ECDSA / SHA-2 の署名 OID](rfc5758.md) | 9/9 | 9 | 0 | 0 |
| [RFC 8410: Ed25519/X25519 のアルゴリズム識別子](rfc8410.md) | 16/16 | 16 | 0 | 0 |
| [RFC 6066: TLS 拡張(SNI)](rfc6066.md) | 14/14 | 13 | 1 | 0 |
| [RFC 9525: サービスアイデンティティの検証](rfc9525.md) | 11/11 | 11 | 0 | 0 |
| [RFC 7301: ALPN](rfc7301.md) | 15/15 | 15 | 0 | 0 |
| [RFC 8017: PKCS #1(RSA)](rfc8017.md) | 23/23 | 22 | 1 | 0 |

閉じた台帳: [RFC 8446](rfc8446.md)(後継は RFC 9846)。

### 5.4 暗号プリミティブ

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 8439: ChaCha20-Poly1305](rfc8439.md) | 34/34 | 31 | 3 | 0 |
| [RFC 7748: X25519](rfc7748.md) | 16/16 | 15 | 1 | 0 |
| [RFC 8032: Ed25519](rfc8032.md) | 20/20 | 18 | 2 | 0 |
| [RFC 6979: 決定論的 ECDSA](rfc6979.md) | 21/21 | 19 | 2 | 0 |
| [RFC 5869: HKDF](rfc5869.md) | 9/9 | 9 | 0 | 0 |
| [RFC 6090: 楕円曲線の演算](rfc6090.md) | 28/28 | 28 | 0 | 0 |
| [FIPS 197: AES](fips197.md) | 15/15 | 14 | 1 | 0 |
| [SP 800-38D: GCM](sp800-38d.md) | 23/23 | 16 | 7 | 0 |
| [FIPS 186-5: ECDSA / EdDSA / DSS](fips186-5.md) | 47/47 | 39 | 8 | 0 |
| [FIPS 180-4: SHA-1 / SHA-2](fips180-4.md) | 31/31 | 24 | 7 | 0 |
| [FIPS 198-1: HMAC](fips198-1.md) | 10/10 | 9 | 1 | 0 |
| [BIP-340: secp256k1 上の Schnorr 署名](bip340.md) | 12/12 | 0 | 12 | 0 |


### 5.5 HTTP/3 と QPACK

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 9114: HTTP/3](rfc9114.md) | 97/97 | 94 | 3 | 0 |
| [RFC 9110: HTTP のセマンティクス](rfc9110.md) | 43/43 | 43 | 0 | 0 |
| [RFC 9204: QPACK](rfc9204.md) | 67/67 | 66 | 1 | 0 |
| [RFC 7541: HPACK(QPACK が再利用)](rfc7541.md) | 18/18 | 18 | 0 | 0 |
| [RFC 9218: 拡張可能な優先度](rfc9218.md) | 22/22 | 21 | 1 | 0 |


### 5.6 WebTransport

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [draft-ietf-webtrans-http3-16](draft-webtrans-http3.md) | 81/81 | 76 | 5 | 0 |
| [draft-ietf-webtrans-http3-17](draft-webtrans-http3-17.md) | 85/85 | 75 | 10 | 0 |
| [RFC 9220: Extended CONNECT](rfc9220.md) | 10/10 | 9 | 1 | 0 |
| [RFC 9297: HTTP データグラムとカプセル](rfc9297.md) | 27/27 | 25 | 2 | 0 |


### 5.7 MOQT

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [draft-ietf-moq-transport-18](draft-moq-transport-18.md) | 248/248 | 233 | 15 | 0 |
| [draft-ietf-moq-transport-19](draft-moq-transport.md) | 249/249 | 233 | 16 | 0 |
| [draft-ietf-moq-transport-22](draft-moq-transport-22.md) | 260/260 | 247 | 13 | 0 |
| [draft-ietf-moq-transport-23](draft-moq-transport-23.md) | 300/300 | 284 | 16 | 0 |
| [draft-jennings-moq-uri-01: MOQT URI と発見](draft-jennings-moq-uri.md) | 58/58 | 41 | 17 | 0 |

上の表は実験的な機能を数えない。[MoQT の Track 切り替え](moqt-track-switching.md) は moqtail 互換のオプトインの拡張(SWITCH_FROM 0x24、SWITCHING_SET_ASSIGNMENT 0x41、SSTS_ALGORITHMS 0x09)で、draft-22 のセッションで使える。draft-23 のセッションでは SSTS_ALGORITHMS を 0x3F01 に移す。

テストはプロセス内だけで、第三者との相互運用性テストはしていない。項目は draft-22 の台帳の [実験的な拡張](draft-moq-transport-22.md#実験的な拡張moqtail-互換の-track-切り替え) の節にある。


### 5.8 IP/UDP の基盤

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 768: UDP](rfc768.md) | 10/10 | 7 | 3 | 0 |
| [RFC 791: IPv4](rfc791.md) | 16/16 | 14 | 2 | 0 |
| [RFC 1071: インターネットチェックサム](rfc1071.md) | 5/5 | 5 | 0 | 0 |


### 5.9 Nostr

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [NIP-01: イベントと署名](nip01.md) | 16/16 | 0 | 16 | 0 |
| [NIP-98: HTTP Auth](nip98.md) | 10/10 | 0 | 10 | 0 |

### 5.10 QMux

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [draft-ietf-quic-qmux-02: QMux](draft-ietf-quic-qmux.md) | 84/124 | 13 | 71 | 40 |
| [draft-nandakumar-moq-qmux-moqt-00: QMux 上の MoQT](draft-nandakumar-moq-qmux-moqt.md) | 13/20 | 4 | 9 | 7 |
| [draft-lcurley-qmux-websocket-01: QMux over WebSocket](draft-lcurley-qmux-websocket.md) | 13/17 | 5 | 8 | 4 |
| [draft-kazuho-httpbis-http3-over-qmux-00: HTTP/3 over QMux](draft-kazuho-httpbis-http3-over-qmux.md) | 10/10 | 0 | 10 | 0 |
| [RFC 6455: WebSocket プロトコル](rfc6455.md) | 51/54 | 7 | 44 | 3 |




### 5.11 WebRTC

| 仕様 | 確認済み | テスト済み | 間接 | 未テスト |
|---|---|---|---|---|
| [RFC 8489: STUN](rfc8489.md) | 0/49 | 0 | 0 | 49 |
| [RFC 8445: ICE](rfc8445.md) | 0/43 | 0 | 0 | 43 |
| [RFC 7675: 同意の確認](rfc7675.md) | 0/12 | 0 | 0 | 12 |
| [RFC 8838: Trickle ICE](rfc8838.md) | 0/12 | 0 | 0 | 12 |
| [RFC 8839: ICE の SDP](rfc8839.md) | 0/37 | 0 | 0 | 37 |
| [RFC 9147: DTLS 1.3](rfc9147.md) | 0/128 | 0 | 0 | 128 |
| [RFC 6347: DTLS 1.2](rfc6347.md) | 0/62 | 0 | 0 | 62 |
| [RFC 5246: TLS 1.2(DTLS 1.2 が使う部分)](rfc5246.md) | 0/76 | 0 | 0 | 76 |
| [RFC 7627: extended_master_secret](rfc7627.md) | 0/6 | 0 | 0 | 6 |
| [RFC 5705: 鍵素材のエクスポーター](rfc5705.md) | 0/7 | 0 | 0 | 7 |
| [RFC 5764: DTLS-SRTP](rfc5764.md) | 0/28 | 0 | 0 | 28 |
| [RFC 8122: 証明書のフィンガープリント](rfc8122.md) | 0/13 | 0 | 0 | 13 |
| [RFC 8842: DTLS の SDP](rfc8842.md) | 0/20 | 0 | 0 | 20 |
| [RFC 3711: SRTP](rfc3711.md) | 0/63 | 0 | 0 | 63 |
| [RFC 7714: SRTP の AES-GCM](rfc7714.md) | 0/24 | 0 | 0 | 24 |
| [RFC 7983: 1 ポートでの多重化](rfc7983.md) | 0/4 | 0 | 0 | 4 |
| [RFC 9443: QUIC との多重化](rfc9443.md) | 0/7 | 0 | 0 | 7 |
| [RFC 5761: RTP と RTCP の多重化](rfc5761.md) | 0/8 | 0 | 0 | 8 |
| [RFC 8827: WebRTC のセキュリティアーキテクチャ](rfc8827.md) | 0/21 | 0 | 0 | 21 |
| [RFC 8826: WebRTC のセキュリティの考慮事項](rfc8826.md) | 0/7 | 0 | 0 | 7 |
| [RFC 8835: WebRTC のトランスポート](rfc8835.md) | 0/12 | 0 | 0 | 12 |
| [RFC 9143: BUNDLE](rfc9143.md) | 0/62 | 0 | 0 | 62 |
| [RFC 8285: RTP ヘッダー拡張](rfc8285.md) | 0/37 | 0 | 0 | 37 |
| [RFC 3550: RTP / RTCP](rfc3550.md) | 0/96 | 0 | 0 | 96 |
| [RFC 8834: WebRTC での RTP](rfc8834.md) | 0/51 | 0 | 0 | 51 |
| [RFC 4585: RTCP フィードバック(AVPF)](rfc4585.md) | 0/46 | 0 | 0 | 46 |
| [RFC 5104: Full Intra Request](rfc5104.md) | 0/25 | 0 | 0 | 25 |
| [RFC 8888: RTCP の輻輳制御フィードバック](rfc8888.md) | 0/30 | 0 | 0 | 30 |
| [RFC 7587: Opus のペイロード](rfc7587.md) | 0/26 | 0 | 0 | 26 |
| [RFC 7741: VP8 のペイロード](rfc7741.md) | 0/35 | 0 | 0 | 35 |
| [RFC 8866: SDP](rfc8866.md) | 0/43 | 0 | 0 | 43 |
| [RFC 3264: オファー/アンサー](rfc3264.md) | 0/41 | 0 | 0 | 41 |
| [RFC 9429: JSEP](rfc9429.md) | 0/88 | 0 | 0 | 88 |

意図的な制限、仕様からの逸脱、容量の制限は [既知の制限](../security/limitations/README.md) にまとめている。
