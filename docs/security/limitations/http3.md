# 既知の制限: HTTP/3 と WebTransport

[ドキュメント](../../README.md) › [セキュリティ設計](../README.md) › [既知の制限](README.md) › HTTP/3 と WebTransport

| 項目 | 内容 |
|---|---|
| 目的 | WebTransport、HTTP/3、QPACK の制限を示す |
| 読む人 | `src/app/` を変更するコントリビューター、サーバーを本番に入れる人 |
| 前提文書 | [既知の制限](README.md) |
| 関連文書 | [容量の上限](capacity.md)、[RFC 9114 の台帳](../../features/rfc9114.md)、[RFC 9204 の台帳](../../features/rfc9204.md) |

## 1. WebTransport

### 1.1 制御ストリームの滞留に上限がある

影響: 大きな制御フレームを送る相手。

相手の制御ストリームのうち未解析の分は、`WIRED_SRVLOOP_CTRL_BUF_CAP`(512 バイト)に収まる必要がある。それより大きいフレームや欠落があると、H3_EXCESSIVE_LOAD で接続を閉じる。

参照: `priority_ctrl.c`

### 1.2 接続ごとの未送信のブロードキャストデータグラム

影響: データグラムをまとめてブロードキャストするアプリケーション。

接続は 1200 バイトまでのデータグラムを `SRVRUN_DG_PENDING_Q`(4)個までキューに入れる。キューが埋まっていると、いちばん新しいものを断る。

参照: `SRVRUN_DG_PENDING_Q`

### 1.3 セッション確立前のデータグラムのバッファリングには限りがある

影響: セッションの確立前にデータグラムを送るクライアント。

`WIRED_WT_BUFFERED_DATAGRAM_CAP`(256)バイトまでのデータグラムを `WIRED_WT_MAX_BUFFERED_DATAGRAMS`(4)個保持する。それより長いものは切り詰めずに丸ごと捨てる。

参照: `WIRED_WT_BUFFERED_DATAGRAM_CAP`(ponytail)

### 1.4 データグラムのリングのスロットとブロードキャストの緊急度

影響: 緊急度の混ざった HTTP Datagram を送るアプリケーション。

- 別のワーカースレッドへ複製したブロードキャストは緊急度を失い、既定値(3)でキューに入る。
- リングは接続ごとの輻輳ウィンドウとペーシングレートに合わせて送り出す。接続が止められている項目は待ち、その間にほかの接続の項目が先に出る。
- `datagram_first` がない場合、ストリームがペーシングのトークンを使い切り続けている接続は、リングのデータグラムを最大 max(2 x 平滑化 RTT, 25 ミリ秒) 保留し、そのあとはデータグラムをストリームより先に送る。

参照: `srvrun_dgring_send_best`、`srvrun_dgring_overdue`、`srvrun_broadcast_registered`(shortcut)

### 1.5 MAX_DATA は制御ストリームのバイトを数えない

影響: 通常の大きさではなし。

MAX_DATA は接続全体のフロー制御の上限である。この上限で数えるのは、WT のストリーム、ストリーミングで受けるリクエストの body、CONNECT ストリームのカプセル、相手の QPACK エンコーダーストリームである。制御ストリームとバッファーに入れたリクエストのバイトは、最初の 10 MB(`STP_DEFAULT_MAX_DATA`)の範囲で扱う。

参照: `srvrun_grant_conn_credit`(ponytail)

### 1.6 同時 WT セッション数

影響: 1 つの接続で多くのセッションを開くクライアント。

| 上限 | 値 |
|---|---|
| 接続あたり | `WIRED_SRVRUN_MAX_WT_SESSIONS`(2。`-D` で変えられるビルド時の設定で、最小 2) |
| 全接続 | `WIRED_CONNTABLE_CAP`(既定は 4、interop のイメージでは 64。aux リスナーがあれば両リスナーで分け合う) |
| 新しいセッション | 接続ごとに 1 秒あたり `SRVRUN_MAX_WT_SESSIONS_PER_WINDOW`(10) |

参照: これらのマクロ

### 1.7 サーバーから開くストリームが止められたら、呼び出し側が再試行する

影響: サーバー側からストリームを開くアプリケーション。

相手のストリームの上限に達すると、開く関数(`wired_server_wt_open_uni` とその仲間)は -1 を返す。WT_STREAMS_BLOCKED を送るのは、原因がストリーム数のときだけである。再試行は呼び出し側が行い、同じ開き方が成功するようになると `wired_srvrun_opt.wt_on_stream_credit` で通知する。

参照: `srvrun_wt_streams_blocked_owed`、`srvrun_credit.c`

### 1.8 WT のストリームの先頭を追い越した断片は 32 個まで保持する

影響: ストリームの先頭のパケットが失われ、後続が大量に先に届くクライアント。

クライアントのストリームが WebTransport かどうかは、オフセット 0 からの数バイト(双方向は 0x41 の合図、単方向は種類の 0x54)で判定する。それより先に届いた断片は、接続ごとの固定の領域に写しておき、先頭が届いた時点で WT のストリームへ戻す。

先頭の数バイトは、どこで切れて届いてもよい(RFC 9000 2.2)。種類とセッション ID がそろうまで、ストリームごとに `WIRED_SRVLOOP_HEAD_CAP`(16)バイトまで別に保持し、そろった時点で判定する。この領域は、同時に開けるストリームの数だけある。下の表の断片の領域に空きがなくても、先頭のバイトは受け取る。

| 項目 | 値 |
|---|---|
| 保持する断片 | 接続あたり `WIRED_SRVLOOP_STRAY_MAX`(32)個 |
| 断片 1 個の大きさ | `WIRED_SRVLOOP_STRAY_CAP`(1,400)バイトまで |
| 入りきらないとき | その断片を運んだパケットに ACK を返さない |

保持した断片は上書きしない。空きがない断片と 1,400 バイトを超える断片は受け取らず、そのパケットを ACK の対象から外す。相手はそのパケットを損失と判定して STREAM フレームを再送するので、データは失われない。相手の輻輳制御は、その分を損失として数える。

領域が埋まっている間、相手の輻輳ウィンドウは ACK のないパケットで埋まり、ほかのストリームと DATAGRAM の送信も止まることがある。止まった送信は、相手のプローブが先頭のバイトを運んだ時点で再開する。

同じ位置から始まる、より長い断片が届いたときは、長いほうに置き換える。

制御ストリームと QPACK デコーダーストリームの断片は、種類が分かった時点でオフセットの順に読む。それ以外の WebTransport ではないストリームの断片と、先頭が届く前に終わったストリームの断片は、その時点で領域から外す。

QPACK デコーダーストリームの種類が分かった後は、抜けの後ろのフレームを保持しない。抜けより後ろの命令は読まない(`qpackenc_decrx_feed`)。

参照: `srvloop_stray_keep_uni`、`srvloop_stray_keep_bidi`、`srvloop_stray_adopt_uni`、`srvloop_stray_adopt_bidi`、`srvloop_stray_ackable`、`srvloop_stray_reset`、`srvloop_head_join`、`wt_drop_overtaken`

### 1.9 HTTP/2 上の WebTransport と、カプセルだけの WebTransport はない

影響: HTTP/3 を使えないクライアント。

HTTP/2 上の WebTransport と、HTTP/1.x や HTTP/2 上の HTTP Datagram は実装していない。レート制限のヘッダーも、仲介者によるフロー制御の表し直しもない。

参照: [draft-webtrans-http3.md](../../features/draft-webtrans-http3.md)、[rfc9297.md](../../features/rfc9297.md) の対象外

### 1.10 CONNECT トンネルのバイトの中継はアプリケーションが行う

影響: CONNECT のトンネルを使うアプリケーション。

SDK は CONNECT のリクエストを `h3_connect_req_ok` で検査するだけで、トンネルの状態を持たない。トンネルの生のバイトの中継(h3 の DATA フレームの上で行う)は、アプリケーションが行う。

参照: `src/app/http3/core/h3/connect.c`

### 1.11 カプセルだけで送る HTTP Datagram への代替はない

影響: QUIC DATAGRAM に対応していない経路。

QUIC DATAGRAM があることを前提にしている。

参照: [rfc9297.md](../../features/rfc9297.md)

### 1.12 RESET_STREAM_AT は届いた時点でリセットとして扱う

影響: アプリケーションのデータを含む範囲を Reliable Size に指定してリセットする相手。

受信した RESET_STREAM_AT は、同じストリーム ID、エラーコード、最終サイズの RESET_STREAM として、届いた時点で処理する。Reliable Size より手前でまだ届いていないバイトは受け取らない。

参照: `srvloop_reset_at_frame`(shortcut)、`srvloop_wt_reset_frame`

### 1.13 WT_CLOSE_SESSION のあとの CONNECT ストリームの監視は接続あたり 1 つ

影響: 1 つの接続で 2 つのセッションを続けて閉じるクライアント。

WT_CLOSE_SESSION のあとに CONNECT ストリームへデータが届くと、そのストリームを H3_MESSAGE_ERROR でリセットする(draft-ietf-webtrans-http3-16 6)。FIN がまだ届いていないストリームは、セッションを解放したあとも監視する。

監視できるストリームは接続あたり 1 本である。監視中に 2 つ目のセッションが閉じると、監視の対象は 2 つ目の CONNECT ストリームに替わる。1 つ目のストリームにあとから届いたデータではリセットしない。

参照: `srvrun_wt_watch_arm`(shortcut)、`srvrun_wt_watch_drain`

### 1.14 セッションのフロー制御の上限は受信の表の大きさで決まる

影響: 1 つのセッションで同時に多くのストリームを開いたままにするクライアント(MoQT の通話)と、サーバーから双方向ストリームを開くアプリケーション。

draft-ietf-webtrans-http3-16 5.5 の初期値は、受信の表が保持できる量に合わせる。上限はストリームが終わるたびと、データを受け取るたびに WT_MAX_STREAMS と WT_MAX_DATA で上げる。

| SETTINGS | 値 | moqt_chat のプロファイル | 根拠 |
|---|---|---|---|
| WT_INITIAL_MAX_STREAMS_BIDI | 24 | 47 | WT の双方向の表(`WIRED_SRVLOOP_MAX_WT_STREAMS`)全体 |
| WT_INITIAL_MAX_STREAMS_UNI | 6 | 9 | WT の単方向の表(9、プロファイルでは 12)から HTTP/3 の制御と QPACK の 3 本を引いた数 |
| WT_INITIAL_MAX_DATA | 1474560 | 2752512 | 双方向と単方向の本数分の受信の窓(49152) |

- 同時に開いたままにできるクライアントの双方向ストリームは 24 本である。
- moqt_chat のプロファイル(`-DWIRED_PROFILE_MOQT_ROOM`、`src/common/profile/moqt_room.h`)では 47 本である。4 人のルームで 1 つのセッションが開いたままにする 46 本(12 PUBLISH + 4 名前空間 + 3 人 × 10 SUBSCRIBE)に 1 本の余裕がある。双方向のスロットごとに送信スロットを 1 つ使い(`SRVRUN_WT_SEND_SLOTS` = 17 + 47 = 64)、送信のパスのマスクが 64 ビットなので、47 本より大きくできない。
- プロファイルではリクエストのスロット(`WIRED_SRVLOOP_MAX_STREAMS`)も 49 にする。QUIC の双方向ストリームの上限はこの数を広告し、WT の双方向ストリームもこの数に入る。49 は CONNECT の 1 本、WT の 47 本、WT の上限を超える 1 本の合計で、超える 1 本は接続を閉じる STREAM_LIMIT_ERROR ではなく WT_FLOW_CONTROL_ERROR でセッションを閉じる。
- プロファイルの接続のスロットは 15353120 バイトで、既定の 10201680 バイトより 5151440 バイト大きい(双方向のスロット 55432 バイトと送信スロット 141528 バイトが 23 本分、単方向 3 本、リクエストのスロット 9 本)。
- サーバーが開く双方向ストリームと 2 つ目のセッションも同じ表を使う。表が満杯のときに届いたクライアントのストリームは H3_REQUEST_REJECTED で断り、その合図が示すセッションの上限の数に入れたうえで WT_MAX_STREAMS で返す。クライアントが上限を超えていれば、セッションを WT_FLOW_CONTROL_ERROR で閉じる。
- 最初の STREAM フレームが合図の途中で終わったストリームを断ったときは、どのセッションの数にも入れない。そのセッションのクライアントは、双方向の枠を 1 本失う。
- 断ったストリームのバイト数は、クライアントの FIN か RESET_STREAM で最終サイズが分かった時点でデータ量に入れる。最終サイズを待てるのは接続あたり `SRVRUN_WTFC_PEND`(40)本で、それを超えた分と最終サイズが届かない分は数えない。クライアントのデータ量の枠は、その分だけ減る。
- SETTINGS_WT_INITIAL_MAX_DATA だけを送る相手(proxygen)は、ストリーム数の上限を超えても閉じない。WT_MAX_STREAMS は送る。
- 0-RTT を受け入れるかの判定は、チケットに SETTINGS を記録せず、実行中のバイナリの値と比べる。アプリケーションが渡した `ticket_key` を引き継いで上限の値が違うバイナリに入れ替えると、古い値(以前の 2^60 本)を覚えたクライアントの 0-RTT を受け入れ、そのクライアントは H3_SETTINGS_ERROR で接続を閉じる。チケットに SETTINGS の版を 1 バイト記録すれば防げる。

参照: `srvrun_wtfc_refused`(shortcut)、`srvrun_wtfc_pend_add`(shortcut)、`H3SETTINGS_WT_INIT_DATA_VALUE`

### 1.15 SETTINGS より先に届いた位置違反の 0x41 は H3_FRAME_UNEXPECTED で閉じる

影響: SETTINGS より先に、許されない位置で 0x41 の合図を送る -16 と draft-07 のクライアント。

0x41 の合図が許されない位置に届いたときのエラーコードは、接続が選んだ版で決まる。クライアントの SETTINGS が届く前は版が決まっていないので、draft-ietf-webtrans-http3-17 4.3 の H3_FRAME_UNEXPECTED で接続を閉じる。

-16 か draft-07 を選んだ接続では、同じ違反を H3_FRAME_ERROR で閉じる。SETTINGS の前では、これらのクライアントにも H3_FRAME_UNEXPECTED が届く。

参照: `wtver_signal_error`、`test_srvrun_wth3_signal_before_settings_unexpected`

### 1.16 WT のストリームのリセットに Reliable Size のオフセットを渡せない

影響: 送ったデータの一部を届けたうえでストリームをリセットしたいアプリケーション。

`wired_server_wt_stream_reset` が受け取るのはエラーコードだけである。draft-ietf-webtrans-http3-17 4.4 の Reliable Size に足すアプリケーションのオフセットは、常に 0 になる。

| ストリーム | 送るフレーム |
|---|---|
| サーバーが開いたストリームで、相手が reset_stream_at を広告している | Reliable Size が WebTransport のヘッダーの大きさの RESET_STREAM_AT |
| それ以外 | RESET_STREAM |

参照: `srvrun_wt_reset_hdr`、`srvrun_wt_reset_at_ok`

### 1.17 draft-17 の 0-RTT の緩和は使わない

影響: SETTINGS_WT_INITIAL_* の値を下げたバイナリに入れ替える運用者。

draft-ietf-webtrans-http3-17 3.2 は、サーバーが以前に送った値と比べずに 0-RTT を受け入れることを認めている(MAY)。サーバーはこれを使わず、どの版のクライアントにも、フロー制御の初期値を下げていないことを確かめる -16 の規則を当てる。0-RTT を受け入れる時点ではクライアントの SETTINGS が届いておらず、版が分からないためである。

判定が比べる値は 1.14 にある。

参照: `wt_flow_limits_compatible`、[draft-17 の台帳](../../features/draft-webtrans-http3-17.md) の対象外

## 2. HTTP/3 と QPACK

QPACK は HTTP/3 のヘッダー圧縮である。最近送ったヘッダーの動的テーブルを持てて、そのテーブルは専用のエンコーダーストリームとデコーダーストリームで更新する。

### 2.1 オリジンサーバーとしてだけ動く

影響: プロキシやプッシュが必要なアプリケーション。

TCP への CONNECT のプロキシ(RFC 9220 の Extended CONNECT だけはある)も、サーバープッシュ(PUSH_PROMISE、push ID の優先度)もない。クライアント役は [対象外と予定なし](scope.md) にある。

参照: [rfc9114.md](../../features/rfc9114.md)、[rfc9218.md](../../features/rfc9218.md)、[rfc9220.md](../../features/rfc9220.md)

### 2.2 QPACK の動的テーブル: リクエストはすべて使い、レスポンスは `:status` と content-type に使う

影響: レスポンスヘッダーの帯域と、エンコーダーストリームが早い段階で失われた相手。

| 方向 | 動的テーブルの使い方 |
|---|---|
| リクエスト | クライアントの動的テーブルを 2016 バイトまで使える。テーブルの更新を待つ必要のあるリクエストは、待たずに失敗する |
| レスポンス | 静的テーブルに項目のない `:status` と content-type に使う。クライアントがそれを確認応答してから使う |

デコーダー側の動作は次のとおりである。

- 容量 2016(`QPACK_DYN_MAX_CAPACITY`)と `SETTINGS_QPACK_BLOCKED_STREAMS 0` を広告する。
- 相手のエンコーダーストリームを適用し、ID 11 で開いたデコーダーストリームで Section Acknowledgment、Stream Cancellation、Insert Count Increment を送る。そのため、アプリケーションの最初の単方向ストリームは 15 になる。
- ストリームを止めない。未受信の挿入を必要とするセクションは `QPACK_DECOMPRESSION_FAILED` になる。
- エンコーダーストリームはそのストリームのクレジットと同じ 48 KB の窓で組み立て直し、消費した分だけクレジットを与え直す。
- ストリームの種類を示すバイトより先に届いたバイトは、種類の分からない単方向ストリームが 1 本だけの間は保持する(種類が分かっているストリームは保持しない)。2 本が同時に失われると、2 本目の先に届いたバイトは捨てる。それがエンコーダーストリームなら以後の挿入は適用されず、相手のエンコーダーは静的テーブルと、それまでに確認応答した項目だけで動く。
- body をアプリケーションへストリーミングするリクエスト(`on_body`)のトレーラーセクションは、確認応答せずに読み飛ばす。そこからの参照は接続が続く間固定されたままになる。
- 確認応答のキューは 1 ステップ分を保持し、項目を捨てるのは相手がデコーダーストリームにクレジットを与えないときだけである。
- 欠落の先に届いた(順序が入れ替わって届いた)デコーダー命令は捨て、そのストリームの読み取りはエラーを出さずに欠落の所で止まる(`qpackenc_decrx_feed`、shortcut)。

エンコーダー側の動作は次のとおりである。

- サーバー自身のエンコーダーテーブルは min(相手の容量, 2016) を使う(`QPACKENC_LOCAL_CAP`。`-DQPACKENC_LOCAL_CAP=0` でビルドすると無効)。
- アプリケーションが付けるフィールドは挿入せず、リテラルで送る。秘密やリクエストを映した値が、サーバーの選んだ値と同じ圧縮の文脈に入らないようにするためである(RFC 9114 10.6)。content-type はアプリケーションが静的な文字列で渡すと API で決めているので、挿入する。
- リテラルの名前と値は、短くなるときにハフマン符号化する。
- 1 つのフィールドセクションで挿入するのは 1 項目までである。挿入するのは、そのセクションができあがり、命令がエンコーダーストリームの送信リングに収まるときだけで、そうでなければそのフィールドはリテラルで送る。
- 追い出すのは、すべての挿入が確認応答され、保留中のセクションがないときだけである。取り消されたストリームのセクションは保留のまま残るので、一度取り消しがあるとテーブルは追い出しをしなくなる(`decrx_cancel`、shortcut)。

参照: [rfc9204.md](../../features/rfc9204.md)、[rfc7541.md](../../features/rfc7541.md)

### 2.3 HTTP の意味論はアプリケーションが扱う

影響: すべての HTTP アプリケーション。

SDK はトレーラー、`Date`、条件付きリクエストと範囲リクエスト、コンテンツネゴシエーション、TRACE を扱わない。フィールドの値はそのままアプリケーションへ渡す。

参照: [rfc9110.md](../../features/rfc9110.md) の対象外

### 2.4 レスポンスの body の上限

影響: 大きなレスポンスを返すハンドラー。

固定のレスポンスの行は `WIRED_SRVRUN_RESP_MAX`(16384 バイト)から 640 バイトのヘッダー領域(`SRVRUN_RESP_HDR_ROOM`)を引いた分を保持するので、1 回あたりの body は 15744 バイトである。

それより大きい body は `srvbigbuf` の行(大きなレスポンス用のバッファープール)かストリーミングを使う([大きな body のストリーミング](https://hakkadaikon.github.io/wired/guide/ja/h3/streaming/))。

この配列全体は `WIRED_CONNTABLE_CAP` 接続 x 40 レスポンススロット(`SRVRUN_RESP_SLOTS`)x 16 KiB の BSS である。

| 構成 | 大きさ |
|---|---|
| 既定の 4 接続 | 約 2.5 MiB |
| interop のイメージの 64 接続 | 40 MiB |
| `--cores N` | 上の値 x ワーカーの数 |

低レベルのハンドラーの body の上限は `WIRED_SRVLOOP_BODY_MAX`(1024)である。

参照: `WIRED_SRVRUN_RESP_MAX`、`WIRED_SRVLOOP_BODY_MAX`(ponytail)

### 2.5 リクエストのバッファーは `BODYWIN_CAP`(10240)まで

影響: `on_body` のないハンドラーへリクエストの body を送るクライアント。

バッファーに入れるリクエストが FIN のないまま窓を埋めると、413 か 431 で応答する。FIN があとの空のフレームで来る場合(「window stuck」)も同じである。

窓を超えたバイトはストリームのクレジットも超えているので、FLOW_CONTROL_ERROR で接続を閉じる。大きな body には `on_body` を使う([POST の body のストリーミング](https://hakkadaikon.github.io/wired/guide/ja/h3/post-body/))。

参照: `route_window_stuck`(ponytail)

### 2.6 リクエストのスロットは 8000 オクテットのリクエストターゲットに合わせた大きさ

影響: メモリの予算。

RFC 9110 4.1 は少なくとも 8000 オクテットの URI を受け付けることを推奨している。そのため、次の 3 つはそれぞれ 10240 バイトである。

- フィールドセクションの上限(`WIRED_H3_MAX_FIELD_SECTION`)
- リクエストの窓(`BODYWIN_CAP`)
- リクエストストリームのクレジット(`STP_DEFAULT_STREAM_DATA_REMOTE`)

リクエストのスロットは復号用の作業領域、窓、その折り返し用のバッファー、窓の受信ビットマップを持つ。接続あたり 40 個のリクエストスロット(`WIRED_SRVLOOP_MAX_STREAMS`)がある。

| 構成 | サーバー環境(1 つのサーバーループの静的メモリ)ごとの増分 |
|---|---|
| 既定の 4 接続 | 約 4 MB |
| interop のイメージの 64 接続 | 65 MB |
| `srvthreads` | ワーカーごとに環境を 1 つ割り当てるので、上の値 x ワーカーの数 |

広告したフィールドセクションに収まるリクエストを欠けなく渡すため、次の 3 つも上限に合わせている。合わせて接続あたり約 0.6 MB(64 接続で約 38 MB)増える。

- リクエストごとのヘッダーの表(`WIRED_H3REQDRIVE_MAX_HDRS`、310 行、1 行 8 バイト)。リクエストのスロット、`l.req`、レスポンスのスロットがそれぞれ 1 つ持つ
- ストリーミングのレスポンスが持つリクエストのコピー(`SRVRUN_STREAM_REQ_CAP`、10256 バイト)。レスポンスのスロットごとに 1 つ
- WebTransport のセッションが保持する `:path`(`SRVRUN_WT_PATH_CAP`、10240 バイト)。セッションのスロットごとに 1 つ

参照: `body_window.h`、`control_settings.h`

### 2.7 中断の再送テーブルは固定長

影響: なし。

ストリームの中断は RESET_STREAM か STOP_SENDING のフレームである。`SRVRUN_RST_RETX` は、接続が追跡できるストリームごとに中断を 1 つ保持する(104)。1 RTT の間にそれより多くの中断が確認応答されないままになると、超えた分は 1 回だけ送り、再送しない(RFC 9000 13.3)。

参照: `srvrun_rst_keep`(ponytail)

### 2.8 不正なリクエストには応答せず中断する

影響: 不正な HEADERS を送るクライアント。

| 状況 | 動作 |
|---|---|
| HEADERS フレーム全体からリクエストを組み立てられない | FIN を待たずに H3_MESSAGE_ERROR と STOP_SENDING でリセット。その前に 400 は送らない(RFC 9114 4.1.2 の MAY)。適合性の検査ツールが期待するリセットになる |
| HEADERS フレームが揃う前に終わった | H3_REQUEST_INCOMPLETE |
| 復号した行が復号用の作業領域からあふれる、または保持するヘッダーの表(`WIRED_H3REQDRIVE_MAX_HDRS`、310 行)からあふれる(どちらも広告した SETTINGS_MAX_FIELD_SECTION_SIZE を超える) | 431 で応答(RFC 9114 4.2.2)。一部のフィールドを落としたリクエストはハンドラーに渡さない |
| 連結した cookie が 512 バイトを、", " で連結した wt-available-protocols が 256 バイトを超える | 431 で応答(RFC 9114 4.2.2) |
| origin のフィールド行が 2 つある | H3_MESSAGE_ERROR でリセット(RFC 9114 4.1.2)。origin は 1 つの値しか持たない |
| トレーラーセクションの行が、先頭のセクションの残した作業領域に収まらない(どちらのセクションも単独では上限内) | 431 で応答(RFC 9114 4.2.2)。作業領域は 2 つのセクションで共有する |
| 1 行のフィールドが復号用の作業領域全体より大きい、またはデコーダーが解釈できない | QPACK_DECOMPRESSION_FAILED でリセット(RFC 9204 7.4)。フィールド名の長さだけでは断らない |

どの場合もスロットと双方向ストリームのクレジットは返す。受信の途中で相手がリセットしたリクエストストリームや、データがまだスロットを取る前にリセットされたリクエストストリームも同じ扱いである。

参照: `connect_headers_complete`、`route_note_incomplete_append`、`h3reqdrive_line_fail`、`reset_request_stream`、`srvrun_abort_incomplete_reqs`、`srvrun_free_reset_reqs`

### 2.9 グレースフルシャットダウンは 5 秒で区切る

影響: SIGTERM でサーバーを止める運用者。

サーバーは GOAWAY を送り、閉じる前に最大 `SRVRUN_DRAIN_MS`(5 秒、単調時計)待つ。ハンドラーを設定する前に届いた SIGTERM は既定の動作になる(GOAWAY は送らない)。

ドレインの間、アプリケーションの tick はデータグラムが届いたときにしか回らない。何も送らないセッションには MOQT の GOAWAY_TIMEOUT が届かず、5 秒後に `srvrun_close_drained` が閉じる。

運用の手順は guide の「[SIGTERM によるグレースフルストップ](https://hakkadaikon.github.io/wired/guide/ja/ops/shutdown/)」にある。

参照: `srvrun_drain_tick`、`srvrun_drain_over`

### 2.10 スピンの待ち時間は回数で決める

影響: 何もしていないビジーポーリングのループ(眠らずにソケットをポーリングするループ)の CPU 使用量。

時間に基づく待ち時間の延長はない。使える時計がミリ秒の粒度しかないためである。

参照: `srvpoll_backoff_pause_n`(ponytail)

### 2.11 受信のまとめ数

影響: 多くの相手から受けるときのスループット。

サーバーは `recvmmsg` の 1 回の呼び出しで最大 `SRVRUN_RX_BATCH`(16)個のデータグラムを読み、環境ごとに 32 KB の領域を使う。

参照: `SRVRUN_RX_BATCH`(ponytail)

### 2.12 アイドルタイムアウトと追い出しの猶予は固定

影響: 長くアイドルなクライアント。

`WIRED_SRVRUN_IDLE_MS` は 30000、`WIRED_SRVRUN_EVICT_GRACE_MS` は 1000 である。

参照: これらのマクロ

### 2.13 SDK が作るレスポンスの大きさの検査は SDK 自身の行を数えない

影響: 小さい SETTINGS_MAX_FIELD_SECTION_SIZE を広告する相手。

SDK が自分で作るレスポンス(WebTransport のセッションへの 2xx と 403、405、413、431、501)は、フィールドセクションが相手の SETTINGS_MAX_FIELD_SECTION_SIZE を超えると作らない(RFC 9114 4.2.2)。この比較で数えるのは `:status` と追加の 1 行だけである。

SDK 自身が付ける行は数えない。content-type と、capsule-protocol、Allow、Content-Length、Date のうち最大 3 つで、合わせて約 150 バイトである。

参照: `srvrun_wt_status_build`(shortcut)

### 2.14 Structured Fields の Byte Sequence は復号しない

影響: なし。SDK が読むメンバーに Byte Sequence はない。

Dictionary の中の Byte Sequence(RFC 8941 4.2.7)は、文字が base64 のアルファベットに入るかだけを調べる。復号しないので、パディングと長さの誤りは検出しない。

参照: `sfd_b64`(shortcut)

### 2.15 大きいレスポンスのバッファーは先着順で、優先度を見ない

影響: 1 つの接続で大きいレスポンスを同時に返し、優先度を付けるクライアント。

ストリーミングのレスポンスは、空いていれば `srvbigbuf` の行(`WIRED_SRVBIGBUF_ROWS` 2 行、各 640 KiB)を送信のリングに使う。割り当ては先に始まったレスポンスからの先着順で、urgency を見ない。行のないレスポンスは小さいリングで送るので、確認応答を待つ間は送れない。そのため、遅れて始まった urgency の高いレスポンスは、行を持つ urgency の低いレスポンスより遅く終わることがある。

| 条件(quic-go、20 Mbps、1.5 MB の GET 4 本) | u=0 の 1 本が終わった時刻 |
|---|---|
| u=7 の 3 本のあと 300 ms で u=0 | 約 5.3 秒(u=7 の 2 本が先に終わる) |
| 全部 u=3 | 約 5.7 秒(最後) |

参照: `wired_srvbigbuf_claim`、`srvrun_resp_refill`、[相互運用性テストの結果](../../verification/interop.md) 7 章
