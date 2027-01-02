# WebRTC のブラウザーの実行の記録

[ドキュメント](../../README.md) › [試験と品質](../README.md) › WebRTC のブラウザーの実行の記録

| 項目 | 内容 |
|---|---|
| 目的 | ブラウザーと `wired_rtc_*` の実行の結果を、数値を確かめられる形で残す |
| 読む人 | [相互運用性テストの結果](../interop.md) 7.1 の数値を確かめる、または実行し直すコントリビューター |
| 前提文書 | [相互運用性テストの結果](../interop.md) |
| 関連文書 | [webrtc_interop](../../../examples/webrtc_interop/README.md)、[ハブの負荷](../../performance/webrtc-bridge.md) |

## 1. 記録の形

1 つの実行が 1 つの JSON で、名前は `<ブラウザー>-<場面>[-dtls12][-<経路>].json` である。中身は判定と数だけで、SDP、鍵、パケット、アドレスは入れない。

| キー | 中身 |
|---|---|
| `scene`、`date`、`browser`、`path` | 場面、UTC の日付、ブラウザーの版、経路(なければ UDP ソケットの IPv4) |
| `verdict`、`failures` | 判定と、満たさなかった条件 |
| `facts` | 場面が測った値。時間はミリ秒 |
| `page` | ブラウザーの `getStats()` の要約。DTLS の版、SRTP のプロファイル、受けた数と失った数 |
| `endpoint` | サーバーのカウンター。その実行の間に増えた分 |
| `relay` | 間に置いた中継が運んだ数。中継のない場面にはない |

場面は次のとおりである。どれも 60,000 バイトのメッセージの往復を含む。`idle` のほかは音声と映像も含む。

| 場面 | 確かめること |
|---|---|
| `plain` | 接続、往復、切断 |
| `loss` | 両方向に 5% の損失 |
| `consent` | 経路が切れ、戻らない。両方が接続を終える |
| `move`、`move-in-handshake` | ブラウザーのポートが変わる。接続のあとと、DTLS のハンドシェイクの途中 |
| `restart` | ICE の再起動。前の経路を断ち、新しい経路だけで続ける |
| `reoffer-add` | データチャネルだけの接続に、あとからマイクとカメラを足す |
| `reoffer-change` | 映像のセクションを止め、戻し、終え、新しいカメラを足す |
| `three-pairs` | 候補の組が 3 つあり、遅延が違う |
| `server-close` | サーバーから切る |
| `idle` | 何も送らない間も接続が続き、経路が切れるとサーバーが終える |
| `small-path` | 1232 バイトより長いデータグラムを落とす経路(IPv6 の最小の MTU)で、音声と映像がすべて収まる |
| `path-1300`、`path-1500` | 経路が運ぶ大きさ(UDP で 1300 と 1472 バイト)を見つけて、データチャネルがそれを使う。優先度の違う 2 つのチャネルも試す |

経路の名前は次のとおりである。

| 経路 | 内容 |
|---|---|
| `ipv6` | ULA の IPv6。カーネルに IPv6 のない環境だったので、gVisor のネットワークスタックの上で、ブラウザーとサーバーの両方を動かした |
| `xdp-ipv4`、`xdp-ipv6` | veth の対とサーバー側の AF_XDP(`scripts/xdp_webrtc.sh`) |
| `mtu1280` | 途中のリンクの MTU が 1280 の IPv4 |

## 2. 作り直し方

```sh
just ninja examples/webrtc_interop/wired_server
cd examples/moqt_chat/e2e && npm ci
OUT=../../../docs/verification/webrtc-runs
CHROME_PATH=/usr/bin/google-chrome node run-rtc-peer.mjs --browser=chrome --scene=all --out=$OUT
FIREFOX_PATH=/usr/bin/firefox node run-rtc-peer.mjs --browser=firefox --scene=all --out=$OUT
```

- どれか 1 つの条件でも満たさないと、終了ステータスは 1 になる。
- `--address` に IPv6 のアドレスを渡すと IPv6 で、`--dtls12` を付けると DTLS 1.2 だけで動かす。`--dtls12` は Chrome 146 では効き、159 では効かない(DTLS 1.3 でつながる)。
- AF_XDP は root で `scripts/xdp_webrtc.sh` を使う。CI の `xdp.yml` は push のたびに Chrome と Firefox の両方を IPv4 と IPv6 で動かし、記録を成果物に残す。
