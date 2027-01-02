# webrtc_interop

[wired](../../README.md) › webrtc_interop

| 項目 | 内容 |
|---|---|
| 目的 | ブラウザーの WebRTC が接続する、受けたものを返すだけの端点 |
| 読む人 | 相互接続の検証を動かす開発者 |
| 前提文書 | [docs/verification/interop.md](../../docs/verification/interop.md) 7.1 |
| 関連文書 | [docs/design/webrtc.md](../../docs/design/webrtc.md)、[docs/verification/webrtc-runs/](../../docs/verification/webrtc-runs/README.md) |

## 1. 概要

`wired_rtc_*` のピアを 2 つまで持ち、音声、映像、データチャネルのメッセージをそのまま送り返す。UDP は 1 つのポートを QUIC と分け合う。試験専用であり、ポートに届く相手なら誰でも接続できる。

## 2. ビルドと起動

```sh
just ninja examples/webrtc_interop/wired_server
./examples/webrtc_interop/wired_server --webrtc-ip 192.0.2.1
```

ブラウザーを動かして判定まで行うのは `examples/moqt_chat/e2e/run-rtc-peer.mjs` である。場面の一覧は `--list` で出る。

## 3. フラグ

| フラグ | 既定値 | 意味 |
|---|---|---|
| `--port N` | 4433 | UDP のポート。同じ番号の TCP で HTTPS を受ける |
| `--webrtc-ip A` / `--webrtc-ip6 A` | なし | アンサーに書くアドレス。どちらかが必要 |
| `--webrtc-loopback` | なし | ループバックのアドレスも許す |
| `--ifindex N` / `--skb-mode` | なし | AF_XDP で動かす(SDK のフラグ)。TCP は開かず、命令は HTTP/3 で受ける |

## 4. 命令

どれも `POST /rtc` である。

| クエリー | body | 答え |
|---|---|---|
| なし | オファーの SDP | 1 行目がピアの番号、2 行目からアンサーの SDP |
| `?reoffer=N` | オファーの SDP | ピア N に対する 2 回目以降のアンサー。形は同じ |
| `?close=N` | 空 | ピア N を閉じる |
| `?stats` | 空 | `名前=値` を空白で区切ったカウンター |
