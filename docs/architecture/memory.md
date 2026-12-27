# メモリ配置とサイズ

[ドキュメント](../README.md) › [基本設計](README.md) › メモリ配置とサイズ

| 項目 | 内容 |
|---|---|
| 目的 | サーバーのメモリの配置と、容量の定数を変えたときのメモリ量を示す |
| 読む人 | バッファーのサイズやスロット数を変える、またはマシンのサイズを決めるコントリビューター |
| 前提文書 | [基本設計](README.md) |
| 関連文書 | [README 2.2](../../README.md#22-メモリ管理)(ヒープを使わない理由)、[実装の比較](../performance/comparison.md) |

ヒープがないので、容量はすべて固定のテーブルである。予約するメモリは接続ごとに `slots × slot size`(スロット数 × スロットのサイズ)を合計し、`WIRED_CONNTABLE_CAP` を掛けた値になる。定数を 1 つ変えると、メモリはその比率で変わる。

## 1. バイトの置き場所

テーブルはすべて静的な配列で、サイズはビルド時に決まる。テーブルは実行ファイルの `bss` セクションに置く。カーネルがページを RAM に載せるのは、サーバーがそのページに初めて書き込んだときである。この文書の数値は予約サイズ(負荷が最大のサーバーが到達しうる上限)で、アイドルや負荷の軽いサーバーの使用量ではない。

`bss` のほぼすべては `g_srvrun_env`(`wired_srvrun_env`、`src/app/http3/server/srvrun/srvrun_impl_srvrun.h`)である。threads ドライバーではワーカーごとに 1 つある。その大部分は接続テーブルである。

```mermaid
flowchart LR
  env["g_srvrun_env<br/>(one per worker)"]
  conns["conns[WIRED_CONNTABLE_CAP]<br/>one srvrun_conn per connection"]
  l["l: wired_srvloop"]
  wtsend["wtsend[SRVRUN_WT_SEND_SLOTS]"]
  resp["resp[] / respstore[]"]
  streams["streams[WIRED_SRVLOOP_MAX_STREAMS]"]
  wts["wt_streams[WIRED_SRVLOOP_MAX_WT_STREAMS]"]
  dg["rx_datagrams[WIRED_SRVLOOP_MAX_RX_DATAGRAMS]"]
  rb["roundbuf[SRVRUN_WTSEND_BUF]"]
  ss["sendsess log[WIRED_SENDSESS_LOG]"]
  rq["req_scratch[WIRED_H3_MAX_FIELD_SECTION]<br/>req_buf[BODYWIN_CAP]"]
  env --> conns
  conns --> l
  conns --> wtsend
  conns --> resp
  l --> streams
  l --> wts
  l --> dg
  wtsend --> rb
  wtsend --> ss
  streams --> rq
```

## 2. デフォルト設定での 1 接続

1 つの接続のスロット(`sizeof(srvrun_conn)`)は、デフォルトで **10,302,176 バイト(9.82 MiB)** である。このうち 45,576 バイトは、ストリームの先頭を追い越した断片の領域(`l.strays`、[HTTP/3 の制限](../security/limitations/http3.md) 1.8)である。7,296 バイトは、受信を数えるストリームのエントリごとの穴の記録(`srvloop_rxgap`、RFC 9000 21.9)である。

マルチパス(RFC 10069)のパスごとの状態は、1 パスあたり 14,992 バイトで、デフォルトの 4 パス(`WIRED_PATH_SLOTS`)で 59,968 バイトである。内訳は、パケット番号と ACK の状態(`l.path[]`、`srvloop_path`)が 13,368 バイト、輻輳制御、RTT、ペーシング、パスの MTU、アドレスの状態(`pth[]`、`srvrun_pth`)が 1,560 バイト、鍵の更新の判定に使うパケット番号(`s.ku_cur_lo`、`s.ku_cur_hi`、`s.ku_send_lo_pn`)が 24 バイト、接続 ID の発行とリタイアの状態(`l.ids[]`、`srvloop_ids`)が 40 バイトである。13,368 バイトのうち 12,336 バイトは送信済みパケットの記録(`sentmeta`)である。どのパス ID がどのスロットを使うかの表(`mp`)は 192 バイトである。

| 部分 | 接続あたりのサイズ | 割合 |
|---|---|---|
| WT 送信のステージング、`wtsend[41]` | 5,810,192 B | 56.4% |
| WT 双方向ストリーム、`l.wt_streams[24]` | 1,330,368 B | 12.9% |
| リクエストストリーム、`l.streams[40]` | 1,013,440 B | 9.8% |
| レスポンス、`resp[40]` | 972,480 B | 9.4% |
| WT 単方向ストリーム、`l.wt_uni_streams[9]` | 498,888 B | 4.8% |
| 受信した DATAGRAM、`l.rx_datagrams[256]` | 309,248 B | 3.0% |
| その他(先頭を追い越した断片、TLS の状態、起動時のフライト、鍵、パスごとの状態、カウンター) | 367,560 B | 3.6% |
| 合計 | 10,302,176 B | 100% |

```mermaid
pie showData
    title "One connection slot at the defaults (KiB)"
    "WT send staging" : 5674
    "WT bidi streams" : 1299
    "Request streams" : 990
    "Responses" : 950
    "WT uni streams" : 487
    "Received DATAGRAMs" : 302
    "Everything else" : 359
```

moqt_chat のプロファイル(`-DWIRED_PROFILE_MOQT_ROOM`、`src/common/profile/moqt_room.h`)では、1 接続は 15,396,624 バイト(14.68 MiB)である。WT 双方向 47、送信スロット 64、リクエストストリーム 49、WT 単方向 12、パス 1 で、既定より 5,094,448 バイト(4.86 MiB)大きい。

WT 双方向ストリームのスロット(`wired_srvloop_wt_stream_slot`、55,432 B)は、48 KiB の受信ウィンドウ(`WIRED_SRVLOOP_WT_BUF_CAP`)、そのウィンドウの 6 KiB の受信済みバイトのビットマップ、管理情報からなる。

HTTP/3 のリクエスト用バッファー(`req_scratch`、`req_buf`)はリクエストストリームのスロットだけが持つ。リクエストは `req_buf` の上でその場でデコードし、ウィンドウを連続した領域に並べ直したコピーは持たない。

## 3. 定数ごとのコスト

各行は定数をいくつかの値に設定し、ほかの定数をデフォルトのまま `sizeof(srvrun_conn)` を測った結果である。どの場合も関係は線形で、コストの列は許される範囲のどの値にも当てはまる。

| 定数 | デフォルト | 接続あたりのコスト | 許される範囲 |
|---|---|---|---|
| `SRVRUN_WTSEND_BUF`(スロットごとの WT 送信のステージング) | 131,072 B | 1 バイトあたり +41 B(送信スロットごとに 1 回) | `ceil(SRVRUN_WTSEND_BUF / 1100) ≤ WIRED_SENDSESS_LOG`。MoQT のハブを使うなら ≥ 65,552(中継 1 回分) |
| `WIRED_SENDSESS_LOG`(送信セッションごとの送信中のスライス) | 128 | 1 エントリあたり +6,480 B | 上の下限以上 |
| `SRVRUN_WT_SEND_SLOTS`(同時に使える WT 送信スロット) | 41(17 + `WIRED_SRVLOOP_MAX_WT_STREAMS`) | 1 スロットあたり +141,800 B | ≤ 64(送信パスのマスクが 64 ビットのため) |
| `WIRED_SRVLOOP_MAX_STREAMS`(リクエストストリーム) | 40 | 1 ストリームあたり +50,100 B(受信のスロット 25,336 B とレスポンスのスロット 24,312 B を含む) | ≤ 64(`wt_held_mask` が 64 ビットのマスク 1 つのため) |
| `BODYWIN_CAP`(リクエストの body のウィンドウ) | 10,240 B | 1 バイトあたり +45 B | — |
| `WIRED_H3_MAX_FIELD_SECTION`(リクエストのフィールドセクション) | 10,240 B | 1 バイトあたり約 +102 B | RFC 9110 §4.1 のリクエストターゲットのため ≥ 8000 |
| `WIRED_SRVLOOP_MAX_WT_STREAMS`(WT 双方向ストリーム) | 24 | 1 ストリームあたり +197,368 B(受信の側 55,568 B と送信スロット 1 つ) | ≤ 47(`SRVRUN_WT_SEND_SLOTS` ≤ 64 のため) |
| `WIRED_SRVLOOP_MAX_RX_DATAGRAMS`(キューに入る受信 DATAGRAM) | 256 | 1 スロットあたり +1,208 B | — |
| `WIRED_SRVLOOP_STRAY_MAX`(先頭を追い越した断片) | 32 | 1 個あたり +1,424 B | ≤ 255(使用数が 8 ビットのため) |

`SRVRUN_WTSEND_BUF` と `WIRED_SENDSESS_LOG` は連動する。ステージングした WT 送信の 1 ラウンドは 1,100 バイトのスライスに切り分け、スライスごとに送信ログのエントリを 1 つ使う。

`SRVRUN_WTSEND_BUF` を 262,144 にすると、`WIRED_SENDSESS_LOG` も 239 以上に上げないとビルドが通らない(`srvrun_impl_srvrun.h` の静的アサーション)。どちらも `-D` で変えられる。

`SRVRUN_WTSEND_BUF` は WebTransport のストリーム 1 本の送信ウィンドウでもある。1 往復で送れるのはこの大きさまでなので、速度の上限は「この値 ÷ RTT」になる。次の表は、損失のない経路で 5 MiB を 1 本のストリームに流した実測(後半の速度、Mbit/s)と、1 接続のスロットの大きさである。

| `SRVRUN_WTSEND_BUF` / `WIRED_SENDSESS_LOG` | RTT 20 ms | RTT 100 ms | RTT 200 ms | デフォルト | moqt_chat のプロファイル |
|---|---|---|---|---|---|
| 65,536 / 128 | 23.1 | 5.1 | 2.5 | 7.6 MB | 11.2 MB |
| 131,072 / 128(デフォルト) | 45.6 | 10.2 | 5.1 | 10.3 MB | 15.4 MB |
| 262,144 / 256 | 86.3 | 20.2 | 10.3 | 16.5 MB | 24.9 MB |

HTTP のレスポンスは `SRVRUN_WTSEND_BUF` を使わない。1 本の上限は `WIRED_SENDSESS_LOG` × スライスの大きさ(最大 1,411 B)÷ RTT である。

### 3.1 定数ごとの 1 接続の増え方

各グラフは 1 つの定数を動かしたときの 1 接続のスロットのサイズ(MiB)である。ほかの定数はデフォルトのままで、デフォルトの点はどのグラフも 9.82 MiB である。

```mermaid
xychart-beta
    title "SRVRUN_WTSEND_BUF (KiB) vs. one connection (MiB)"
    x-axis ["16", "32", "64", "128 (default)"]
    y-axis "MiB" 0 --> 12
    line [5.34, 5.98, 7.26, 9.82]
```

```mermaid
xychart-beta
    title "SRVRUN_WT_SEND_SLOTS vs. one connection (MiB)"
    x-axis ["17", "33", "41 (default)", "48"]
    y-axis "MiB" 0 --> 12
    line [6.58, 8.74, 9.82, 10.77]
```

```mermaid
xychart-beta
    title "WIRED_SRVLOOP_MAX_STREAMS vs. one connection (MiB)"
    x-axis ["10", "20", "40 (default)"]
    y-axis "MiB" 0 --> 12
    line [8.39, 8.87, 9.82]
```

```mermaid
xychart-beta
    title "BODYWIN_CAP (KiB) vs. one connection (MiB)"
    x-axis ["2", "4", "10 (default)", "16"]
    y-axis "MiB" 0 --> 12
    line [9.47, 9.56, 9.82, 10.09]
```

```mermaid
xychart-beta
    title "WIRED_SRVLOOP_MAX_WT_STREAMS vs. one connection (MiB)"
    x-axis ["6", "12", "24 (default)", "36"]
    y-axis "MiB" 0 --> 14
    line [6.44, 7.57, 9.82, 12.08]
```

```mermaid
xychart-beta
    title "WIRED_SRVLOOP_MAX_RX_DATAGRAMS vs. one connection (MiB)"
    x-axis ["16", "64", "256 (default)", "1024"]
    y-axis "MiB" 0 --> 12
    line [9.55, 9.60, 9.82, 10.71]
```

グラフのない 2 つの定数の値は次のとおりである。

| 定数 | 値 | 1 接続 |
|---|---|---|
| `WIRED_H3_MAX_FIELD_SECTION` | 2 KiB / 10 KiB(デフォルト)/ 16 KiB | 9.03 / 9.82 / 10.42 MiB |
| `WIRED_SENDSESS_LOG` | 256 | 10.62 MiB |

## 4. サーバー全体

ここまでの値に接続数(`WIRED_CONNTABLE_CAP`)が掛かる。接続 1 つあたり **10,957,760 B(10.45 MiB)** で、9.82 MiB の接続のスロットに、レスポンスの保存領域とテーブルのエントリを加えた値である。ワーカーごとの固定分は 1,741,888 B(1.66 MiB)である。

```text
bss per worker ≈ 1.66 MiB + WIRED_CONNTABLE_CAP × 10.45 MiB
```

| `WIRED_CONNTABLE_CAP` | ワーカーあたりの予約サイズ |
|---|---|
| 4 | 43.5 MiB |
| 16 | 168.9 MiB |
| 64(ライブラリのデフォルト) | 670.5 MiB |
| 128 | 1,339.3 MiB |

```mermaid
xychart-beta
    title "WIRED_CONNTABLE_CAP vs. reserved memory per worker (MiB)"
    x-axis ["4", "16", "64 (default)", "128"]
    y-axis "MiB" 0 --> 1400
    line [43.5, 168.9, 670.5, 1339.3]
```

threads ドライバーでは、これにワーカー数が掛かる。デフォルトの ninja ビルドは `-DWIRED_CONNTABLE_CAP=4` を設定し、moqt_chat のサーバー(ルームのプロファイル)は 20(参加者 16 とロビー 4。BSS は約 421 MiB で、うち 2 MiB は Object のキャッシュのアリーナ)、interop イメージは 64 でビルドする。

固定分には、起動時に渡された ID 情報とパスを実行側が持つコピー(`srvrun_own`、約 34 KiB)が入る。中身は 16 KiB の証明書チェーン、4 KiB のパス 4 つ、512 バイトの ID リスト 2 つ、鍵である。実行中に読むもので呼び出し側のメモリに置くものはない。

例外はクライアント認証のトラストストア(`client_ca`)で、ストア、ルートの配列、CA の DER は呼び出し側に残り、実行が終わるまで生きていなければならない。

## 5. 予約サイズと常駐サイズ

ページは初めて書き込まれたときに割り当てるので、常駐メモリは接続が触れた分だけ増える。大きな WebTransport のラウンドを送る接続は 128 KiB のステージングバッファーを埋め、長いターゲットを持つリクエストは 10 KiB のリクエストウィンドウを埋める。

| 計測(2026-11-02、`efd61452e`) | サイズ |
|---|---|
| 予約 | 27.7 MiB |
| 常駐、アイドル時 | 512 KiB |
| 常駐、ピーク時 | 1,932 KiB |
| 常駐、負荷のラウンドのあと | 1,412 KiB |

計測は [実装の比較](../performance/comparison.md) のループバックのレーンである(4 接続のビルド、1 つの接続上で 20 ストリームを同時に流す)。

接続が閉じると、サーバーはそのスロットの大きなテーブル(リクエストと WT のストリームスロット、受信した DATAGRAM、WT 送信のステージング、その `respstore` の行)を `madvise(MADV_DONTNEED)` でカーネルに返す。返すのはクローズごとに 1 回で、常駐メモリは負荷が去ると下がる。

返したページは 0 として読め、これは新しいスロットの初期値と同じである。次にスロットを確保するときは書き直しを省き、新しい接続が使うページだけに触れる。これでピークが下がる。

## 6. 定数の選び方

1. 要件からサイズを決め、理由を定数の横に書く。例は RFC の最低値(8000 オクテットのリクエストターゲット、RFC 9110 §4.1)、相互運用性テストで見たピアの挙動、帯域幅遅延積である。
2. マージする前に、3 章のコストに `WIRED_CONNTABLE_CAP` とワーカー数を掛け、対象マシンのアドレス空間と RAM と比べる。
3. 連動する上限を守る。`SRVRUN_WTSEND_BUF` を上げるときは `WIRED_SENDSESS_LOG` も上げ、`WIRED_SRVLOOP_MAX_STREAMS` は 64 以下に保つ。
4. 定数をテストと共有する。本番のバッファーより大きいテストのバッファーはオーバーフローを隠す。両側で同じ `#define` を使う([テスト](../standards/testing.md))。
