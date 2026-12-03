# ユビキタス言語: MoQT

[ドキュメント](../README.md) › [ユビキタス言語](README.md) › MoQT

| 項目 | 内容 |
|---|---|
| 目的 | MoQT の用語の表記を定める |
| 読む人 | ドキュメントを書く・直すすべての人 |
| 前提文書 | [ユビキタス言語](README.md)(表記の決め方) |
| 関連文書 | [ドキュメント規約](../standards/documentation.md) |

MoQT のドラフトには既存の日本語訳がない。表記は guide の日本語ページ(`guide/src/content/docs/ja/moqt/`、`ja/concepts/`)と [draft-18/19/22/23 の台帳](../features/README.md) に合わせる。規則の番号は [表記の決め方](README.md#1-表記の決め方) のもの。

| 英語 | 表記 | 規則・備考 |
|---|---|---|
| Object / Group / Subgroup / Track | 英語のまま | 1。データモデルの名前 |
| Track Alias / Track Namespace / Track Properties | 英語のまま | 1 |
| SUBSCRIBE / PUBLISH / FETCH / GOAWAY など | 英語のまま | 1。メッセージ名 |
| publisher | パブリッシャー | guide |
| subscriber | 購読者 | guide |
| subscription | 購読 | guide |
| publish(動詞) | 配信する | 台帳。メッセージを指すときは PUBLISH |
| announcer | 告知元 | 台帳 |
| relay | リレー | guide |
| hub | ハブ | guide。wired のリレーの実装名 |
| lobby | ロビー | moqt_chat。ルームの外のページがハブの使用状況を読む受け口 |
| namespace | 名前空間 | guide |
| delivery timeout | 配送のタイムアウト | guide |
| track switching | Track 切り替え | 台帳 |
