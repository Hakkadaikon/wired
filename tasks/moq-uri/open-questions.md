# J-1 / J-2 の確認質問(2026-12-11)

裁定済み(2026-12-11、`.superpowers/sdd/moq-uri-rawquic-plan/progress.md`): Q1(open の部屋だけ。auth、PATH 無し、未知の部屋、モードを読めない部屋は INVALID_PATH。判定は許可リスト)、Q2(発見は情報提供の行。クライアントは A/AAAA だけ)、Q9(ワイルドカード拒否)、Q10(私設 CA の旗)。Q14 はユーザーの了承待ち。残りの Q3..Q8、Q11..Q13 は未裁定。

コーディネーターだけが決められる点。S-ID は `tasks/loopeng/MoqUriRawQuic-delta.extract.md`、候補の比較は `tasks/moq-uri/client-candidates.md`。上から、決まらないと計画が書けない順。

## Q1 chat の raw QUIC で、入室判定に何を使うか(S-033、S-035)

WebTransport の chat は、NIP-98 の署名対象 "u" を `--public-url` + CONNECT の :path で作る(`examples/moqt_chat/server/gate/chatadmit.c:38-48`)。raw QUIC には CONNECT が無い。旧台帳は、これを理由に chat で raw を開かないと決めていた(旧 Q9)。J-1 はそれを覆すので、代わりの入力を決める必要がある。

- 案 A: 部屋の path は PATH オプション、トークンは SETUP の AUTHORIZATION TOKEN(ハブは既に `hub->admit` へ SETUP のトークンを渡している = `src/app/moqt/run/moqtrun_hooks.c:84`)。"u" は `--public-url` を moqt の正規形にしたもの + PATH、method は固定の文字列を新しく決める。
- 案 B: raw では open の部屋だけ入れ、auth の部屋は INVALID_PATH で断る。
- 案 C: chat は raw を受けるが部屋に入れず、SETUP の往復までで閉じる(接続の確認用)。

推奨: 案 B で始める。テスト用クライアントは NIP-98 の署名を持たないので、案 A はクライアント側の追加が大きく、J-2 の「最低限」を超える。案 B なら、伝送路を変えても判定が緩まないことをテストで固定でき、案 A は必要になったときに足せる。PATH が無い、または部屋の path でない raw セッションは INVALID_PATH。

## Q2 発見(SVCB / SRV / mDNS、ECH)を J-1 の範囲に入れるか(S-049..S-063)

J-1 は「raw QUIC 経路を全部実装する」と書く。本 draft の半分は発見の規定で、対象はほぼクライアント。サーバー側の要件は、mDNS でのアナウンス(S-063)と、運用者向けの推奨だけ。

- テスト用クライアントに SVCB / SRV / mDNS を全部足すと、Go 標準に無い SVCB の照会と mDNS で依存が増え、検証には DNS サーバーを立てる必要がある。
- SVCB を使うこと自体は MAY(§3.2 L261)。SRV と mDNS への落ち方は規範語なしの記述(L263-265)。

推奨: クライアントは A/AAAA への直接解決だけにして、S-050..S-062 は Scope=out に変える。再開条件は「SVCB か SRV を出す相手との相互運用が要るとき」。S-063(SDK の mDNS アナウンス)と ECH(S-049)も out。「全部」を文字どおりに取るなら、SRV(S-057..S-059)だけは Go 標準の `LookupSRV` で足せるので、次に小さい区切りになる。

## Q3 空の path のとき、PATH オプションを送るか省くか(S-015)

mt22 §9.1.2 は「MUST set the PATH option to the path-abempty portion」と書き、path-abempty が空の場合を分けていない。xquic は長さ 0 の値で送り、moq-go は省く。wired のサーバーはどちらも受ける。

推奨: 空の値で送る(MUST の文面どおり)。fork で moq-go を 1 か所直す。サーバーの受け方は変えない。

## Q4 AUTHORITY は書かれたまま送るか、正規化して送るか(S-021)

mt22 §9.1.1 は「the authority portion of the URI」で、正規化を求めない。本 draft §4 の正規化は証明書との比較のための手順。

推奨: 書かれたまま送る。ポートを補わず、大文字小文字も変えない。比較の前に両側を正規化するのはサーバーの仕事(S-028)で、既にそう作ってある。userinfo 付きの URI はクライアントが接続前に拒否する(S-020)。

## Q5 authority を設定したサーバーが、AUTHORITY を送らない raw クライアントを受けるか(S-029)

旧 Q6 は「受理」と決めた。理由は、送らない他実装を切らないこと。J-2 のクライアントは必ず送る。

推奨: SDK の既定は受理のまま。chat は Q1 の案 B で PATH を必須にするので、AUTHORITY 無しで判定を抜ける道は PATH の判定で塞がる。SDK に「AUTHORITY 必須」の旗を足すのは、要る場面が出てからにする。

## Q6 AUTHORITY / PATH の重複を受けたとき(S-031)

**決定 (2026-12-11, `40ff9d6df`):** PATH / AUTHORITY の重複は PROTOCOL_VIOLATION で切断する。下の「後勝ち」の推奨は取り下げ(1 個目が未検査で通るため)。記録: `.superpowers/sdd/moq-uri-rawquic-plan/progress.md`。

mt22 §9.1 L3912 は送信側に重複を禁じるだけで、受信側の扱いを書いていない。今は後勝ちで、検出しない。

推奨: 今のまま(後勝ち)。判定は最後の値に対して必ず走るので、重複で判定を抜けることは無い。その性質をテスト 1 本で固定する。

## Q7 サーバーで SNI と AUTHORITY を突き合わせるか(S-037)

本 draft §5.1 はクライアントに「SNI は URI のホスト」を求める。サーバーが両者の一致を確かめる規定は無い。

推奨: 突き合わせない。IP リテラルの URI では SNI が出ないなど、正しいクライアントを落とす場合がある。

## Q8 IDN の変換(S-041)

§4 L311-312 は IDNA への変換を MUST とする。SDK は非 ASCII のホストを変換せず拒否する(旧 Q15 の決定)。

推奨: クライアントも同じにして、非 ASCII のホストは接続前に拒否する。A ラベルで書いた URI は通る。Go なら `golang.org/x/net/idna` で変換できるが、サーバー側の正規形と食い違う入力を増やすだけになる。逸脱として台帳に残す。

## Q9 ワイルドカード証明書(S-046)

-00 は「wildcard matching MUST NOT be supported」。-01 はこの文を消し、Open Issue にした。Go 標準の検証はワイルドカードを受ける。

推奨: 拒否する(-00 の規則を保つ)。未決の間は閉じる側に倒す。次の版で許可に決まったら外す。テスト用の証明書はワイルドカードを使わない。

## Q10 自己署名のテスト環境で、検証をどう通すか(S-048)

moq-interop-runner の慣習は `TLS_DISABLE_VERIFY=1`。これを使うと §5 の照合(S-039..S-046)が全部動かず、今回の主題を検証できない。本 draft は自己署名を範囲外とする(§10 L600-601)。

推奨: クライアントに私設 CA を渡す旗を足し、URI のホスト名を SAN に持つ証明書をテスト用に発行する。`TLS_DISABLE_VERIFY` は runner との互換のために残すが、J-1 の受け入れテストでは使わない。runner の証明書生成(`generate-certs.sh`)が出す SAN は未確認。

## Q11 表に無い moqt-N の ALPN が draft-19 に落ちる既定

`raw_alpns` に表外の id(例 `moqt-20`)を設定すると、ハブは draft-19 として動く(`src/app/moqt/run/moqtrun.h:746-747`)。本 draft §6.2 は moqt-N を「draft 版 N」と定める。

推奨: 今回は触らない。`moqt_interop` と chat はハブの表から `raw_alpns` を作るので、表外の id は設定されない。SDK の API としては罠なので、別件として台帳に 1 行残す。

## Q12 設定した authority のポートと待ち受けポートの食い違い(S-010)

既定の待ち受けは 4433、URI の既定は 443。`--authority moqt://host` と書くと、4433 へつなぐ正しいクライアントが全部 INVALID_AUTHORITY になる。

推奨: 仕様どおり閉じたままにして、起動時にログへ正規形の authority を 1 行出す(chat の `--public-url` は既に出している = `examples/moqt_chat/server/cli/chatcfg.c:97-98`)。ポートの食い違いを起動時エラーにはしない。前段にポート変換がある配置を止めてしまうため。

## Q13 対象の draft 版

本 draft が引くのは moq-transport-22。chat の既定は draft-23。推奨クライアント(moq-go)は 22 だけを話す。

推奨: J-1 の受け入れは `moqt-22` で行う。-23 の §6.2.2 / §9.1.1-2 が -22 と同文かを計画の前に diff で確かめ、同文なら SDK 側の単体テストを 23 にも流す。18 / 19 の raw は既存のテストと runner の結果に任せる。

## Q14 fork の置き場所と、追加の追跡

J-1 は「fork したクライアントへの追加も、この台帳とテストで追跡する」と書く。

推奨: GitHub の Hakkadaikon 配下に fork を作り、`draft-22` から作業ブランチを切る。追加は S-015、S-019(未確認なら)、S-039..S-048 に限る。上流へ出せる変更(空の PATH、URI の正規化)は PR にする。fork の作成と push は外部への書き込みなので、着手の前にユーザーの了承を取る。

## -00 と -01 の食い違いのまとめ

接続の手順に関わる食い違いは 2 つだけ。ワイルドカード(Q9)と SRVName 照合の削除(S-047。-01 に従い実装しない)。ほかは節番号のずれと説明の追加で、判断は要らない。差分の全体は台帳の設計メモ 1。
