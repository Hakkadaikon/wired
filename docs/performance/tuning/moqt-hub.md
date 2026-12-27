# サーバーの高速化: MoQT ハブの中継

[ドキュメント](../../README.md) › [試験と品質](../../verification/README.md) › [サーバーの高速化](README.md) › MoQT ハブの中継

| 項目 | 内容 |
|---|---|
| 目的 | ストリームで届いた Object(映像、画面共有、チャット)をハブが購読者へ中継する経路について、命令数を減らした 3 か所の今の動作と変更の前後の値を示す |
| 読む人 | `src/app/moqt/cache/` と `src/app/moqt/run/` の中継の経路を変更するコントリビューター |
| 前提文書 | [サーバーの高速化: 全体像](README.md)(計測の条件と指標) |
| 関連文書 | [毎周の走査](idle-scans.md)、[受信パケットの処理](receive.md)、[パケットの保護](crypto.md)、[送信とシステムコール](send.md)、[moqt_chat のリソース監視](../monitoring.md)、[examples/moqt_chat/README.md](../../../examples/moqt_chat/README.md) |

## 1. 結果

画面共有 4 人の値である。計測の条件は[全体像](README.md)の 2.1 に書く。

| 指標 | 前 | 後 |
|---|---|---|
| `moqcache_append_exp` の命令数 | 1,000 万(6.8%) | 200 万(1.7%) |
| `moqtrun_rx_route` の表引き(中継した Object 1 個あたり) | 12.6k 命令 | 5.7k 命令(−55%) |
| `moqtrun_pubdone_sweep` | プロファイルの一覧に出る | 一覧に出ない |

- 割合はその計測の命令数の合計に占める値である。
- 表引きの値は `moqtrun_rx_route` の命令数から中継の本体(`moqtrun_relay_continue`)を除いたものである。
- 音声はデータグラムで届くので、音声の計測ではどの値も変わらない。

変更は次の 3 か所にある。

| 箇所 | ファイル | 今の動作 | 章 |
|---|---|---|---|
| FETCH 用のキャッシュ | `src/app/moqt/cache/` | 同じ Group への続きの追記では全レコードをたどらない | 3 |
| ストリームの振り分け | `src/app/moqt/run/moqtrun_rx.c` | 中継の表を先に引く | 4 |
| PUBLISH_DONE の走査 | `src/app/moqt/run/moqtrun_malformed.c` | 対象でない Track を飛ばす | 5 |

データグラムで届く Object は、キャッシュにも中継の表にも入らない。ハブの毎周の tick は[毎周の走査](idle-scans.md)が扱う。

## 2. 中継の経路

```mermaid
flowchart TD
    A["wired_moqt_on_stream_data"] --> B{"control stream?<br/>moqtrun_rx_on_ctl"}
    B -- yes --> C["moqtrun_ctl_rx"]
    B -- no --> D{"relay table hit?<br/>moqtrun_peer_relay_by_stream"}
    D -- yes --> E["moqtrun_relay_continue"]
    D -- no --> F["moqtrun_dispatch_other<br/>request table,<br/>upstream SUBSCRIBE / FETCH tables"]
    E --> G["moqtrun_relay_normalize<br/>decode whole Objects"]
    G --> K["moqtrun_cache_obj<br/>moqcache_append_exp per Object"]
    K --> H["moqtrun_relay_forward<br/>to every subscriber"]
    C --> S["moqtrun_pubdone_sweep"]
    F --> S
    H --> S
```

- 中継の表は、ピアの各 Track が持つ `relays[]` である。Track 5 個に 4 件ずつで、1 ピアあたり最大 20 件になる。
- データのストリームの最初の配送は `moqtrun_dispatch_other` を通る。その先の `moqtrun_dispatch_pub_stream` から中継の表に登録される。
- 2 回目からの配送は表に当たり、`moqtrun_relay_continue` へ直行する。

## 3. FETCH 用のキャッシュ

FETCH 用のキャッシュ(`moqcache`)は、ストリームで届いた Object を 1 つのアリーナに到着順のレコードとして並べる。`moqt_chat` のサーバーではアリーナは 2 MiB である。

検索は、レコードのオフセットを Track、Group、Object の順に並べた索引(`idx`)を使う。索引は追加と削除のたびに順序を保って更新する。最初の検索は 2 分探索、続く検索は隣の要素を見るだけである。

### 3.1 追記 1 回の処理

| 場面 | 前 | 後 |
|---|---|---|
| 空きがある | `moqcache_group_bytes` が全レコードをたどり、Group を丸ごと持てるかを判定する | 判定のためのレコードをたどらない。空きがあれば Group は丸ごと収まる |
| 空きがない | 全レコードをたどる判定のあと、足りるまで古い Group を 1 つずつ追い出す | その Group のレコードをたどって判定し(`moqcache_whole_fits`)、古い Group をまとめて追い出す(3.2) |
| 挿入 1 回あたりにたどるレコード | 平均 1,742(40 秒の実行、挿入 6,516 回) | 未計測 |

### 3.2 追い出しと詰め直し

アリーナの詰め直し(`moqcache_squeeze`)は全レコードを 1 回たどる。この 1 回を多くの追記で分け合うために、次のようにする。

| 場面 | 動作 |
|---|---|
| 空きがない追記 | 入れるレコードの分に加えて、アリーナとレコード数の 1/16(`MOQCACHE_SPARE`)が空くまで古い Group に印を付け、最後に 1 回だけ詰め直す |
| Group の破棄、Track の解放 | 索引から外すだけで詰め直さない。残ったバイトは `waste` に数え、次の詰め直しで回収する |
| 期限切れ | 時刻が進むごとに多くても 1 回、期限の切れた Group をまとめて外して詰め直す |
| 届いた時点で期限が切れている Object | 格納せず、Group を Unknown にする |

1 回の追い出しで空くのは、1/16 と、最後に消した Group の残りである。Group は丸ごと消すので、最後の Group が大きいと 1/16 を大きく超える。1 MiB のアリーナで、40 バイトのレコード 1 つのために 520,360 バイトが空いた例がある。

### 3.3 Track ごとに残す分

追い出しは、次の順に進む。1 番目で足りれば、2 番目へは進まない。どちらの段階でも、最初の Object が届いた時刻の古い Group から消す。数えるのは最初の Object の時刻だけで、まだ Object が届いている Group でも同じである。

1. 完結した Group のうち、残す分(下の表、`moqcache_keep`)に入らないもの
2. 残す分に入る Group と、ほかの Track の最新の Group(まだ Object が届く可能性がある)

チャットの文のように小さくまれな Group は、映像の最新の Group がすべて収まる限り残る。Object が届かなくなった最新の Group は、あとから届いた文より先に消える。

| 範囲 | 残す量 | 2 MiB のアリーナ |
|---|---|---|
| 1 つの Track | アリーナとレコード数の 1/64(`MOQCACHE_KEEP_ONE`) | 32 KiB、または 128 レコード |
| 全 Track の合計 | 1/4(`MOQCACHE_KEEP_ALL`)。新しい Track から割り当てる | 512 KiB |

- 残りの枠に入らない大きい Group は、1 番目の段階で消す。枠の計算は、その前の Group へ続ける。
- 印を付けるために、追い出し 1 回につき索引をもう 1 回たどる。メモリーは増えない。
- 映像の最新の Group の合計がアリーナに収まらないと、残す分も消える。

2 MiB のアリーナに 1 Mbit/s のカメラと 2.5 Mbit/s の画面共有(どちらも 1 Group が 2 秒)を流す模擬で、送ったチャットの文と、1 秒後に次の文が続く添付ファイルが残る時間は、次のとおりである。

- 文: 映像を 20 秒流したあと、4 人が 100 バイトの文を 16 個ずつ一度に送る。そのあとは、添付ファイルに続く 1 つのほかに文を送らない。
- 映像: 毎秒 10 フレーム。1 Group は 20 フレームで、先頭のキーフレームはほかのフレームの 4 倍の大きさである。1 Object は 480 バイトまでとする。
- 画面共有: 0.35 Mbit/s の低画質の Track を 1 本ずつ加える。

| 流す映像 | チャットの文 | 200 kB の画像 | 1 MB の添付ファイル |
|---|---|---|---|
| カメラ 4 | 600 秒以上 | 4.1 秒 | 2.6 秒 |
| カメラ 4、画面共有 1 | 600 秒以上 | 3.0 秒 | 1.1 秒 |
| カメラ 4、画面共有 2 | 3.1 秒 | 1.1 秒 | 1.2 秒 |
| カメラ 8(2 ルーム) | 600 秒以上 | 2.4 秒 | 1.1 秒 |
| カメラ 12、画面共有 3(3 ルーム) | 1.4 秒 | 1.1 秒 | 1.0 秒 |

### 3.4 変えていない規則

Group は丸ごと残るか、丸ごと消えるかのどちらかである。1 つの段階の中では、最も古い Group から追い出す。

## 4. ストリームの振り分け

`moqtrun_rx_route` は届いたストリームのデータを、処理する関数へ振り分ける。中継中のデータのストリームの続きが届いたときの表引きの順は、次のとおりである。

| 順 | 前 | 後 |
|---|---|---|
| 1 | 制御ストリームかを判定する | 制御ストリームかを判定する |
| 2 | ハブが開いた PUBLISH のリクエストの表を引く(外れる) | 中継の表を引く(当たる)。`moqtrun_relay_continue` へ進む |
| 3 | 上流の SUBSCRIBE の表を引く(外れる) | |
| 4 | 上流の FETCH の表を引く(外れる) | |
| 5 | 終わった上流の SUBSCRIBE と FETCH を引く(外れる) | |
| 6 | 上流の FETCH のデータのストリームかを調べる(外れる) | |
| 7 | 中継の表を引く(当たる)。`moqtrun_relay_continue` へ進む | |

- リクエストの表は 128 スロットである(`WIRED_MOQTRUN_MAX_REQS`。moqt_chat のプロファイル では 192)。
- 中継の表に入るのは、`moqtrun_dispatch_pub_stream` がデータのストリームとして扱ったものだけである。リクエストの表や上流の表とは重ならないので、先に引いても振り分け先は変わらない。
- 中継の表に外れたストリームは `moqtrun_dispatch_other` へ進み、「前」の 2 から 7 と同じ順で表を引く。

## 5. PUBLISH_DONE の走査

`moqtrun_pubdone_sweep` は送れるようになった PUBLISH_DONE を送る。呼ばれるのは次の 3 か所である。

- ストリームのデータの配送のたび(`wired_moqt_on_stream_data` の最後)
- 毎周(`wired_moqt_tick`)
- データグラムが Track を不正(`malformed`)にしたとき

| 項目 | 前 | 後 |
|---|---|---|
| 見る Track | 使用中のピア(最大 32)× Track 5 の全部 | 同じ |
| Track ごとの処理 | 全部に `moqtrun_pubdone_try` を呼ぶ | `moqtrun_pubdone_track` が `pubdone_pending` と `malformed` を見て、どちらも 0 なら飛ばす |
| 送る PUBLISH_DONE | | 同じ |

送る PUBLISH_DONE が変わらないのは、`moqtrun_pubdone_ready` が真になる条件が次の 2 つだけだからである。どちらのフラグも 0 の Track では真にならない。

- 使用中の Track で `malformed` が立っている。
- 使用中の Track で `pubdone_pending` が立っていて、中継が追いついたか期限が過ぎた。

## 6. 計測して手を入れなかったもの

| 候補 | 計測値 | 入れなかった理由 | 見直す条件 |
|---|---|---|---|
| 持ち越しがないとき、届いたデータを作業用バッファーへ写さずに読む | 写すのは 1 回の配送につき 1 パケット分。`moqtrun_relay_normalize` 全体でも画面共有の 2% 弱 | `moqtrun_gone_round` が作業用バッファーの中で Object を詰め直すので、写さない経路を別に持つ必要がある | 1 回の配送が数十 KB になる用途で、プロファイルにコピーが出たとき |
| 購読者のループを使用中のビットだけ回す | `moqtrun_relay_append_all` と `moqtrun_cut_settle` は画面共有で合計 0.2% 未満。音声では一覧に出ない | `active` を書く箇所が 7 か所あり、ビットマスクとずれる危険に見合わない | 購読者の上限(31)を増やしたとき |

## 7. テスト

| 対象 | テスト | 確かめること |
|---|---|---|
| Group を丸ごと持つ規則 | `tests/app/moqcache_test.c` の `test_moqcache_groups_stay_whole` | 乱数の追記の後、Group は入れた Object をすべて持つか、1 つも持たない |
| まとめた追い出し | 同じファイルの `test_moqcache_max_recs_evicts_oldest`、`test_moqcache_bytes_evict_in_batches`、`test_moqcache_evicts_last_group_whole` | 1 回の追い出しでレコードまたはバイトの 1/16 と、最後の Group の残りが空く |
| 詰め直しの回数 | 同じファイルの `test_moqcache_burst_squeezes`、`test_moqcache_refill_squeezes` | 続けて届く Object に対する詰め直しの回数に上限がある |
| キャッシュの索引 | 同じファイルの `test_moqcache_index_matches_scan` | 索引による検索の結果が、アリーナを先頭からたどる検索と一致する。Group の順は昇順、降順、順不同で、レコード数の上限に達した状態を含む |
| 振り分け、PUBLISH_DONE の走査 | 既存の moqtrun のテスト | 変更なしで通る。照合のテストは足していない |
