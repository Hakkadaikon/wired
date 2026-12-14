# moqt_interop

[wired](../../README.md) › moqt_interop

| 項目 | 内容 |
|---|---|
| 目的 | moq-interop-runner のテストが接続するリレーの端点 |
| 読む人 | 相互接続の検証を動かす開発者 |
| 前提文書 | [docs/verification/interop.md](../../docs/verification/interop.md) |
| 関連文書 | [examples/moqt_chat/server.md](../moqt_chat/server.md) |

## 1. 概要

すべての名前空間を受ける `wired_moqt_` のハブである。1 つの UDP ポートで
WebTransport(ALPN `h3`)と raw QUIC(ALPN `moqt-NN`)を受け、
draft-ietf-moq-transport-18/19/22 を提示する。runner からの動かし方は
[docs/verification/interop.md](../../docs/verification/interop.md) にある。
単一プロセスでだけ動く(ハブのピア表をこのプロセスが持つ)。

## 2. ビルドと起動

```sh
just ninja examples/moqt_interop/wired_server
./examples/moqt_interop/wired_server
```

## 3. フラグ

| フラグ | 既定値 | 意味 |
|---|---|---|
| `--cert PATH` / `--key PATH` | メモリの自己署名の証明書 | 送る証明書チェーンの PEM と P-256 の秘密鍵の PEM |
| `--qlog PATH` / `--keylog PATH` | なし | qlog と NSS の鍵ログの出力先 |
| `--no-raw` | なし | WebTransport だけを受ける(デバッグ用) |
| `--authority moqt://host[:port]` | すべて受ける | 正規形の host:port が違う raw QUIC の AUTHORITY を INVALID_AUTHORITY で断る |
| `--qmux-port N` | 0(TCP を開かない) | QMux(draft-ietf-quic-qmux-02、ALPN `moqt-NNqx`)と QMux over WebSocket(draft-lcurley-qmux-websocket-01)を待ち受ける TCP のポート。UDP と別のプロトコルなので UDP と同じ値でもよい |
| `--qmux-ws-path P` | `/` | WebSocket の Upgrade を受けるパス。`--qmux-port` なしで渡すとエラーで終了する。`/` で始まり、`?`、`#`、空白を含まない |

QMux の TLS/TCP のセッションは raw QUIC と同じく `raw_on_session` に、
QMux over WebSocket のセッションは GET の request-target を持って
`wt_on_session` に届き、どちらも同じハブの callback に入る。
