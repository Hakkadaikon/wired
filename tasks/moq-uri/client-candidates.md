# J-2 テスト用クライアントの候補(2026-12-11)

fix-plan J-2 の選定記録。moq-interop-runner に登録された Go 実装を、moqt:// の raw QUIC 接続にどれだけ追加が要るかで比べる。要件の番号は `tasks/loopeng/MoqUriRawQuic-delta.extract.md` の S-ID。

## 調べたもの

- 登録簿: `~/repos/hakkadaikon/moq-interop-runner/implementations.json`(HEAD 4660a2d6、2026-10-05)。27 件のうち、Go 実装と書かれているのは moq-go、moqlivemock、moqtransport の 3 件。
- ソース: 各プロジェクトの公式リポジトリを 2026-12-11 に shallow clone した(`/tmp/claude-1001/s/118340208094/scratchpad/src/` 配下。作業用で、再起動で消える)。
  - https://github.com/floatdrop/moq-go 既定ブランチ `draft-22`、05582430d69fc353c5199afa5f5f1c0e109272ca(2026-12-10)
  - https://github.com/Eyevinn/moqlivemock `main`、55bafceb53bd8bf61a4ac4884f584276531b2d17(2026-12-01)
  - https://github.com/mengelbart/moqtransport `main`、9e436a96933be1fd6741f5a96d7400463c1c6515(2026-12-10)
  - 下の表の file:line はこのコミットでの行。根拠にした行の抜粋は末尾の「引用した行」。
- 手元のイメージ: `ghcr.io/eyevinn/mlmtest:latest`(2026-12-01 作成)、`ghcr.io/englishm/moq-interop-runner-moq-go-client:latest`(2026-12-04 作成)。
- どれもビルドと実行はしていない。下の表はソースを読んだ結果で、wired との接続は未確認。

## 比較

| | moq-go(floatdrop) | moqlivemock / mlmtest(Eyevinn) | moqtransport(mengelbart) |
|---|---|---|---|
| 登録簿の記載 | draft-20、relay と client | draft-18、relay と client と publisher | draft-13、relay のみ(docker も remote も空) |
| 上流の現状 | draft-22 のみ。ALPN は `moqt-22`(`cmd/interop-client/dial.go:22`)。登録簿と `builds/moq-go/config.json` の `default_ref` は draft-20 のままで古い | draft-18 と draft-22。`-draft` / `DRAFT` で選び、指定なしは両方を出す(`cmd/mlmtest/main.go:40-41`、`internal/dial.go:88-98`) | draft-23 のライブラリ(`quic/connection.go:52`)。interop 用クライアントは無く、`examples/date` だけ |
| wired が話す版(23/22/19/18)との重なり | 22 | 18 と 22 | 23 |
| raw QUIC | あり。`moqt://` で raw QUIC、`https://` で WebTransport(`cmd/interop-client/dial.go:55-68`) | あり。同じ切り替え(`internal/dial.go:118-125`) | ライブラリはあり。クライアントの入口が無い |
| 中継先の受け取り方 | `RELAY_URL` か `-r`(`cmd/interop-client/main.go:62-70`)。URL 1本 | `RELAY_URL` か `-r`(`cmd/mlmtest/main.go:36-46`)。URL 1本 | 例のコードに直書き |
| URI の解析 | 専用パッケージ `pkg/moqt/uri`。空ホストの拒否、既定ポート 443(`uri.go:28-30`)、フラグメント型の検査、`HostPort()`、`PathAndQuery()`、`HTTPSURL()`、AUTHORITY/PATH の構文検査(`syntax.go:18`、`:46`) | `net/url` をそのまま使う(`internal/dial.go:28-40`)。空ホストだけ拒否 | 無し |
| AUTHORITY(S-013) | 送る。URI に書かれたままの authority(`internal/dial/dial.go:45-50`) | 送る。`u.Host`(`internal/dial.go:48-53`、`cmd/mlmtest/main.go:147`) | 送らない。Setup Option の定義だけある(`internal/wire/setup_options.go:14`) |
| PATH(S-014、S-015) | 送る。path + `?query`。空なら省く(`internal/dial/dial.go:51-53`)。S-015 を「空の値で送る」と決めるなら 1 か所直す | 送る。`EscapedPath()` + `?query`(`internal/dial.go:59-68`)。空のときの扱いは依存ライブラリ側で、未確認 | 送る(`session.go:290`) |
| 既定ポート 443(S-008) | あり(`uri.go:28-30`) | あり(`internal/dial.go:115-117`) | 無し |
| SNI(S-038) | URI のホストを `ServerName` に入れる(`pkg/moqt/session/quicconn/dial.go:49-55`)。名前を全アドレスへ解決して順に試す | quic-go の `DialAddr` 任せ(ホスト名がそのまま SNI になる) | 呼び出し側任せ |
| 証明書(S-039..S-046) | Go 標準の検証。`-tls-disable-verify` で切れる(`cmd/interop-client/dial.go:85`)。URI-SAN の照合、§4 の正規化、ワイルドカードの拒否は無い | 同じ(`internal/dial.go:108`) | 例は検証を切っている(`examples/date/main.go:171`) |
| 発見(S-050..S-062) | 無し(SVCB、SRV、mDNS とも grep で 0 件) | 無し | 無し |
| SETUP の層の場所 | 同じリポジトリ(`pkg/moqt/session`、`pkg/moqt/message`) | 別リポジトリの fork `github.com/Eyevinn/moqtransport v0.15.2`(`go.mod`)。SETUP の組み立てを変えるなら fork が 2 つ要る | 自身 |
| 規模(テスト以外の .go) | 約 39,800 行 | 約 12,200 行 + 依存ライブラリ | 約 8,800 行 |
| ライセンス | MIT / Apache-2.0 | MIT | MIT(LICENSE を目視) |
| wired との実績 | 記録なし(未接続) | 2026-10-05 時点で raw QUIC 全 6 件 FAIL(TLS handshake_failure、`tasks/loopeng/moqt/interop/baseline-2026-10-05.md:46`)。その後も FAIL 側に並ぶ(`tasks/moqt-multidraft-ledger.md:382`)。当時は draft-18 のみの版 | 記録なし |

## 追加が要る量の見積り

J-2 の「最低限」を「URI 1本から接続先、SNI、ALPN、AUTHORITY、PATH を作って raw QUIC でつなぐ」(S-065)と読むなら、moq-go と mlmtest は追加なしで満たす見込み。差が出るのは、本 draft に固有の部分をどこまで足すか。

| 追加する範囲 | moq-go | mlmtest | moqtransport |
|---|---|---|---|
| S-001..S-021(接続と SETUP) | ほぼ 0。S-015 の決定次第で `internal/dial/dial.go:51` の 1 か所。S-019(サーバーからの AUTHORITY/PATH で閉じる)は未確認 | ほぼ 0。S-019 と空 PATH は依存ライブラリを読んで確認が要る | interop クライアントを新規に書く。AUTHORITY の送信も足す。数百行 |
| S-039..S-047(§4 の正規化と §5 の照合) | `pkg/moqt/uri` に正規化を足し、`tls.Config.VerifyConnection` で SAN を照合する。置き場所が既にある。100〜200 行とテスト | 正規化の置き場所から作る。同程度の行数だが新しいパッケージになる | 同左 + 上の新規分 |
| S-048(検証を切らずに私設 CA を信頼) | `RootCAs` を渡す旗を 1 つ足す | 同じ | 同じ |
| S-050..S-062(発見) | 全部新規。SVCB は Go 標準に無く、DNS ライブラリの追加が要る | 同じ | 同じ |
| ビルド | Go 1.27 と toolchain go1.27.5(`go.mod`)。Dockerfile あり | Go 1.26。Dockerfile あり | Go 1.25。Dockerfile 無し |

## 推奨: moq-go(floatdrop/moq-go、`draft-22` ブランチ)

理由:

1. 接続に要る MUST(S-001..S-018、S-038)を今のコードが既に満たしていて、fork 直後に wired へつないで S-064 の「第三者クライアントでの固定」を始められる。
2. 本 draft に固有の追加(正規化、SAN の照合、フラグメント)を入れる場所が 1 つのリポジトリにそろっている。`pkg/moqt/uri` は moqt URI 専用で、フラグメント型の検査と https への写像を既に持つ。mlmtest は SETUP の層が別の fork にあり、SETUP に手を入れると fork が 2 つになる。
3. draft-22 は wired が raw QUIC で受ける版(`moqt-22`)。

弱い点と、先に確かめること:

- 話す版が 22 だけ。chat の既定は draft-23 なので、chat を raw で試すときは `moqt-22` で受けることになる。18/19/23 の raw を同じクライアントで見たいなら mlmtest(18 と 22)を併用する。
- wired との接続実績が無い。fork の前に、手元で `draft-22` をビルドして `wired-quic`(moqt://relay:4443)へ setup-only を 1 回流す。ここで TLS か QUIC の層で落ちるなら、選定をやり直すより先に wired 側の不具合として扱う(mlmtest の handshake_failure と同じ原因かもしれない)。
- 手元のイメージ `moq-go-client:latest` が draft-20 と draft-22 のどちらで作られたかは未確認。登録簿の `default_ref` は draft-20 なので、fork したら runner 側の登録も直す。
- 行数は 3 つの中で最大。触るのは `cmd/interop-client`、`internal/dial`、`pkg/moqt/uri`、`pkg/moqt/session/quicconn` に限る。

次点は mlmtest。追加なしで 18 と 22 を話せるので、版をまたぐ確認には向く。正規化と照合を足す段では、置き場所を新しく作る分と依存 fork の分だけ moq-go より手間が多い。moqtransport はクライアントが無く、対象外。

## 裁定(2026-12-11)を受けた追加の見積り

- 発見(S-049..S-063)は情報提供の行になったので、fork に足さない。上の表の「発見」の行は見積りから外れる。
- 私設 CA の旗(S-048、裁定 Q10)と、ワイルドカードの拒否(S-046、裁定 Q9)は足す。
- chat は PATH 無しの raw クライアントを INVALID_PATH で閉じる(S-066)。moq-go は空の path を省くので、`moqt://host:port` だけの URI では chat に入れない。部屋を指す URI は query を持つので PATH は必ず出る。S-015(空の値で送る)を採るかは open-questions Q3 のまま。

## 引用した行

moq-go 05582430d69fc353c5199afa5f5f1c0e109272ca。

`internal/dial/dial.go:41-54`(URI から AUTHORITY と PATH を作る。空の PATH は省く):

```go
func QUIC(ctx context.Context, addr string, o Options) (*session.Session, error) {
	hostPort := addr
	opts := []session.Option{session.WithImplementation(o.Implementation)}
	if strings.Contains(addr, "://") {
		u, err := uri.Parse(addr)
		if err != nil {
			return nil, err
		}
		hostPort = u.HostPort()
		opts = append(opts, session.WithAuthority(u.Authority))
		if pq := u.PathAndQuery(); pq != "" {
			opts = append(opts, session.WithPath(pq))
		}
	}
```

`cmd/interop-client/dial.go:22`(ALPN):

```go
var moqtProtocols = []string{"moqt-22"}
```

`cmd/interop-client/dial.go:83-87`(raw QUIC の入口。URL をそのまま渡す):

```go
	return dialpkg.QUIC(ctx, u.String(), dialpkg.Options{
		Implementation:     "moq-interop-client/0.1",
		InsecureSkipVerify: h.insecure, // CLI flag for self-signed interop relays
		ALPN:               moqtProtocols,
	})
```

`pkg/moqt/uri/uri.go:28-30`(既定ポート):

```go
// DefaultPort is used when the authority omits an explicit port (§6.1.2:
// "If the port is omitted in the URI, a default port of 443 is used").
const DefaultPort = "443"
```

`pkg/moqt/session/quicconn/dial.go:49-55`(SNI):

```go
	if tlsCfg != nil && tlsCfg.ServerName == "" {
		// resolveDialCandidates has already split addr.
		if host, _, err := net.SplitHostPort(addr); err == nil {
			tlsCfg = tlsCfg.Clone()
			tlsCfg.ServerName = host
		}
	}
```

moqlivemock 55bafceb53bd8bf61a4ac4884f584276531b2d17。

`internal/dial.go:48-53`、`:59-68`(AUTHORITY と PATH の値):

```go
func (r RelayURL) Authority() string {
	if r.u.Scheme != "moqt" {
		return ""
	}
	return r.u.Host
}
```

```go
func (r RelayURL) Path() string {
	if r.u.Scheme != "moqt" {
		return ""
	}
	path := r.u.EscapedPath()
	if r.u.RawQuery != "" || r.u.ForceQuery {
		path += "?" + r.u.RawQuery
	}
	return path
}
```

`cmd/mlmtest/main.go:147-148`:

```go
	s.Authority = target.Authority()
	s.Path = target.Path()
```

読んでいないもの: moq-go の `session.WithAuthority` / `WithPath` がワイヤ上でどう並ぶか(`pkg/moqt/message/setup.go`)、サーバーからの AUTHORITY/PATH を受けたときの扱い(S-019)、mlmtest の依存 `Eyevinn/moqtransport v0.15.2` の SETUP の組み立て。fork の前に確かめる。
