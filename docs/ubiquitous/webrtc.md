# ユビキタス言語: WebRTC

[ドキュメント](../README.md) › [ユビキタス言語](README.md) › WebRTC

| 項目 | 内容 |
|---|---|
| 目的 | WebRTC(ICE、DTLS、SRTP、RTP、SCTP、SDP)の用語の表記を定める |
| 読む人 | ドキュメントを書く・直すすべての人 |
| 前提文書 | [ユビキタス言語](README.md)(表記の決め方) |
| 関連文書 | [要件台帳](../features/README.md)、[TLS と暗号](tls-crypto.md) |

「規則・備考」列の番号は [表記の決め方](README.md#1-表記の決め方) のもの。

## 1. ICE と STUN

| 英語 | 表記 | 規則・備考 |
|---|---|---|
| ICE candidate | 候補 | 3 |
| candidate pair | 候補ペア | 3 |
| nomination | 指名 | 3 |
| selected pair | 選択ペア | 3 |
| connectivity check | 接続性チェック | 3 |
| keepalive | キープアライブ | 3 |
| consent | 同意 | 3。送信を続けてよいという相手の確認 |
| short-term credential | 短期資格情報 | 3 |
| lite agent | lite エージェント | 1。仕様の役割名 |
| STUN message / attribute | STUN メッセージ / 属性 | 属性名(MESSAGE-INTEGRITY、USE-CANDIDATE)は英語のまま |
| probe (of a new address) | 確認のプローブ | 3。選択ペアを変える前に新しいアドレスへ送る Binding request |
| demultiplexing | 振り分け | 2。1 つのポートに届いたデータグラムの行き先を決めること |

## 2. DTLS と SRTP

| 英語 | 表記 | 規則・備考 |
|---|---|---|
| flight | フライト | 3。まとめて送り、まとめて再送するメッセージの組 |
| fragment | フラグメント | 3 |
| epoch | エポック | 3 |
| cookie | cookie | 1。State Cookie も英語のまま |
| sliding window | スライディングウィンドウ | 3。リプレイの検査に使う |
| master secret | マスターシークレット | 3 |
| fingerprint | フィンガープリント | 3 |
| cryptographic context | 暗号コンテキスト | 3 |
| SSRC、CSRC、ROC、MKI | SSRC、CSRC、ROC、MKI | 1 |

## 3. RTP と SDP

| 英語 | 表記 | 規則・備考 |
|---|---|---|
| payload type | ペイロードタイプ | 3 |
| key frame | キーフレーム | 3 |
| feedback message | フィードバックメッセージ | 3。NACK、PLI、FIR は英語のまま |
| offer / answer | オファー / アンサー | 3 |
| re-offer | 再オファー | 3。接続中のピアの 2 回目以降のオファー |
| jitter buffer | ジッターバッファー | 3 |
| circuit breaker | サーキットブレーカー | 3。損失が続くときに送信を止める仕組み(RFC 8083) |
| m= section | m= セクション | 1 |

## 4. SCTP とデータチャネル

| 英語 | 表記 | 規則・備考 |
|---|---|---|
| association | アソシエーション | 3 |
| chunk | チャンク | 3。チャンク名(DATA、SACK、INIT)は英語のまま |
| data channel | データチャネル | 3 |
| fast retransmit | 高速再送 | 3 |
| interleaving | インターリーブ | 3。大きいメッセージの断片の間にほかのメッセージを送ること |
| peer slot | ピアのスロット | 3。1 つのピアの状態を置く固定長の領域 |
| delayed acknowledgment | 遅延確認応答 | 3 |
