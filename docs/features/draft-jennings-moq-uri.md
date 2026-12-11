[ドキュメント](../README.md) › [機能](README.md) › draft-jennings-moq-uri-01

# draft-jennings-moq-uri-01: MOQT URI と発見

仕様の本文(`tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt`。git には含まない)から抽出した EARS 形式の要件台帳です。
各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。
対象範囲は 3 つです。SDK が持つ moqt URI の正規形と https への写像、raw QUIC のサーバーによる AUTHORITY と PATH の判定、`examples/moqt_chat` のサーバーによる raw QUIC セッションの受け入れです。AUTHORITY と PATH の規則は draft-ietf-moq-transport-22 が定めるので、その節も括弧に書いています。Setup Option のワイヤー形式そのものは [draft-22 の台帳](draft-moq-transport-22.md) にあります。

相手のバイト列をサーバーがどう判定するかを述べる項目は、第三者のクライアントが実際に送ったバイト列で動かすテストがあるときだけ `[x]` にしています。そのバイト列があるのは draft-22 だけで、moq-go のクライアントから取った `tests/moqgo_golden.h` です。draft-18、-19、-23 の raw QUIC と、moq-go が送らなかった形の入力は `[~]` です。

凡例:

- `[x]`: 挙げたテストで確認済み
- `[~]`: 間接的に確認(専用のテストはなく、evidence 行で確かめ方を説明)
- `[ ]`: まだどのテストでも確認していない

**カバレッジ: テスト済み 41/58、間接 17、未テスト 0。**

## §3 MOQT URI スキーム

- [x] MQURI-001 (§3) 実装は、スキームが `moqt`(大文字と小文字を区別しない)で、`://`、authority、path-abempty、省略できる `?` と query が続く文字列だけを moqt URI として受け入れなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_host_len`
- [x] MQURI-002 (§3) authority の host が空である場合、実装はその URI を拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
- [x] MQURI-003 (§3, RFC 8615 §3) 実装は、`/.well-known/` で始まるパスを、ほかのパスと同じ規則で受け入れなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
- [x] MQURI-004 (§3, RFC 3986 §2.1, §3.2〜§3.4) authority、path-abempty、query のどれかが、RFC 3986 の文字種に入らないバイトか、16 進 2 桁が続かない `%` を含む場合、実装はその URI を拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_host_len`
- [x] MQURI-005 (§3, RFC 3986 §3.2.1) moqt URI または authority が userinfo を含む場合、実装は正規形を作らずに拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority_accepts`
  - note: 仕様は userinfo を禁じていません。この SDK の判断です。RFC 3986 §3.2.1 は、資格情報を入れた userinfo を非推奨としています。
- [x] MQURI-006 (§3, draft-ietf-moq-transport-22 §6.2.1) moqt URI を https の URI に写すとき、実装はスキームを `https` に置き換えなければならない(この SDK は正規形から作り、ポート 443 を省く)。
  - test: `tests/app/moquri_test.c` — `test_moquri_https`
  - test: `tests/app/moquri_test.c` — `test_moquri_fit`
  - test: `tests/app/moquri_test.c` — `test_moquri_cap`
- [x] MQURI-007 (§3) 入力が moqt URI として有効でない場合、実装は https の URI を出力してはならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`

## §3.1 フラグメント識別子

- [x] MQURI-008 (§3.1) 実装は、フラグメントとその `#` を、正規形にも https への写像にも含めてはならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`

## §3.2 MOQT URI の参照解決 / §6.2 ALPN 識別子

- [x] MQURI-009 (§3.2, §6.2, draft-ietf-moq-transport-22 §6.2) クライアントが ALPN で `moqt-22` を提示したとき、サーバーはそれを選び、その接続を HTTP/3 を介さない draft-22 の MOQT セッションとして動かさなければならない。
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_setup`
  - test: `tests/moqgo_golden.h` — `moqgo_alpn`
  - test: `tests/app/moqtrun_raw_test.c` — `test_moqtrun_raw_ver_from_alpn`
- [~] MQURI-010 (§3.2, §6.2) クライアントが ALPN で `moqt-18`、`moqt-19`、`moqt-23` のどれかを提示したとき、サーバーはそれを選び、その接続をそのドラフトの MOQT セッションとして動かさなければならない。
  - evidence: `moqt-18` は xquic のクライアントの ALPN と SETUP のバイト列で、SDK のハブまで確かめています(`test_moqtrun_rawpeer_alpn`、`test_moqtrun_rawpeer_setup`)。`moqt-19` と `moqt-23` はプロセス内のテストだけです(`test_moqtrun_raw_ver_from_alpn`、`test_moqtrun_raw_d23_same_verdicts`)。
  - gap: `moqt-19` と `moqt-23` を raw QUIC で話す第三者のクライアントのバイト列に固定したテストはありません。
- [~] MQURI-011 (§6.2, RFC 7301 §3.2) ClientHello が、サーバーの扱う ALPN 識別子を 1 つも提示しない場合、サーバーは no_application_protocol(120)アラートでハンドシェイクを失敗させなければならない。
  - evidence: `test_salpn_raw_srvboot`(`tests/tls/salpn_raw_test.c`)が、raw QUIC の識別子を設定していないサーバーで 0x178 になることを確かめます。プロセス内のテストだけです。
- [~] MQURI-012 (§3.2, draft-ietf-moq-transport-22 §6.2) raw QUIC のクライアントが QUIC DATAGRAM 拡張をネゴシエートしなかった場合、サーバーは接続を閉じなければならない。
  - evidence: `test_srvrun_raw_peer_without_datagram_closed`(`tests/app/srvrun_raw_test.c`)。[draft-22 の台帳](draft-moq-transport-22.md) の MQ22-247 と同じ規則です。moq-go は拡張をネゴシエートするので、閉じる側はプロセス内でしか確かめていません。
- [x] MQURI-013 (§3.2) クライアントが ALPN で `moqt-22` を提示したとき、moqt_chat のサーバーは、WebTransport と同じ UDP ポートで raw QUIC の MOQT セッションとして受け入れなければならない。
  - test: `tests/app/chatsrv_test.c` — `test_chatsrv_raw_wiring`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_join`
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_setup`
  - evidence: 2026-12-11 に、moq-go のクライアントを `moqt://` の URI 1 つで moqt_chat に接続した実行の SETUP を固定しています。
- [~] MQURI-014 (§3.2) クライアントが ALPN で `moqt-18`、`moqt-19`、`moqt-23` のどれかを提示したとき、moqt_chat のサーバーは raw QUIC の MOQT セッションとして受け入れなければならない。
  - evidence: moqt_chat が raw QUIC で提示する ALPN の一覧は、ハブのプロトコルの一覧そのものです(`test_chatsrv_raw_wiring`)。この 3 つのドラフトで moqt_chat に接続した第三者のクライアントはありません。

## §4 URI の正規化

- [x] MQURI-015 (§4) サーバーは、2 つの authority を、それぞれの正規形のバイト列が一致するかどうかだけで比べなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
  - test: `tests/app/moquri_test.c` — `test_moquri_verdict`
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_upper_authority`
- [x] MQURI-016 (§4, RFC 3986 §6.2.2.1) 実装は、スキームと host を小文字にし、path と query の大文字と小文字を変えてはならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_upper_authority`
- [x] MQURI-017 (§4, RFC 3986 §2.1, §2.2, §6.2.2.2) 実装は、非予約文字を表す `%XX` をその文字に戻し、残した `%XX` の 16 進を大文字で書き、予約文字を表す `%XX` を符号化したまま残さなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_host_pct`
- [x] MQURI-018 (§4) 実装は、パスの `.` と `..` のセグメントを変えてはならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
- [x] MQURI-019 (§3.2, §4) ポートがないか空であるとき、実装は正規形のポートを 443 にしなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority`
- [x] MQURI-020 (§4, RFC 3986 §3.2.3) 実装は、正規形のポートを、先頭の 0 を除いた 10 進で書かなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - note: 仕様にも RFC 3986 にも、先頭の 0 を除く規則はありません。`:0443` と `:443` を同じサーバーとして扱うための、この SDK の判断です。
- [x] MQURI-021 (§4, RFC 3986 §3.2.3) ポートが 65535 を超える場合、実装は正規形を作らずに拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
- [x] MQURI-022 (§4) host が `.` で終わる reg-name であるとき、実装は末尾の `.` を 1 つだけ取り除かなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_host_len`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority`
- [x] MQURI-023 (§3, §4) 末尾の `.` を 1 つ取り除いた reg-name が空であるか、まだ `.` で終わる場合、実装は正規形を作らずに拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
- [x] MQURI-024 (§4, RFC 3986 §3.2.2) `%XX` を戻した reg-name が 0x80 以上のバイトを含む場合、実装は正規形を作らずに拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
  - note: 仕様は、国際化ドメイン名を IDNA の形式へ変換することを求めています(MUST)。この SDK は変換を実装していないので、拒否します(下の「未実装」を参照)。A ラベル(`xn--` で始まる名前)は ASCII なので通ります。
- [x] MQURI-025 (§4, RFC 3986 §3.2.2) `%XX` を戻した host が 255 バイトを超える場合、実装は正規形を作らずに拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_host_len`
  - test: `tests/app/moquri_test.c` — `test_moquri_host_pct`
- [x] MQURI-026 (§4, RFC 3986 §3.2.2) host が IP リテラルであるとき、実装は IPv6 アドレスの英字を小文字にし、IPvFuture の形とゾーン識別子を含むものを拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
  - test: `tests/app/moquri_test.c` — `test_moquri_authority`
  - note: RFC 5952 の省略形への変換はしません。`[::1]` と `[0::1]` は一致しません。
- [x] MQURI-027 (§4, RFC 3986 §3.2.2) host の `%XX` が制御文字か空白を表す場合、実装は正規形を作らずに拒否しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
- [x] MQURI-028 (§4) 実装は、正規形をもう一度正規化しても同じバイト列を出力しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_vecs`
- [x] MQURI-029 (§4) 正規形または https への写像が、呼び出し側のバッファーか `WIRED_MOQURI_CAP` に収まらない場合、実装は失敗を返し、途中までの出力を成功として返してはならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_fit`
  - test: `tests/app/moquri_test.c` — `test_moquri_cap`
- [x] MQURI-030 (§4) 運用者が設定した authority から正規形を作れない場合、サーバーは起動に失敗しなければならない。
  - test: `tests/app/moquri_test.c` — `test_moquri_authority_flag`
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_public_url_moqt`
  - note: `test_moquri_authority_flag` は `examples/moqt_interop` の `--authority` が終了コード 1 で終わることを確かめます。moqt_chat は、`--public-url` の検査(`chatcfg_public_url_norm`)が値を拒否します。

## §4 raw QUIC の AUTHORITY と PATH の判定(draft-ietf-moq-transport-22 §9.1、§9.1.1、§9.1.2、§9.2)

- [x] MQURI-031 (§4, draft-ietf-moq-transport-22 §9.1.1) `moqt-22` の raw QUIC セッションで、クライアントの AUTHORITY の正規形が、サーバーに設定した authority の正規形と一致しない場合、サーバーは INVALID_AUTHORITY (0x19) でセッションを閉じなければならない。
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_other_authority`
  - test: `tests/app/moquri_test.c` — `test_moquri_verdict`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority_accepts`
- [x] MQURI-032 (§4, draft-ietf-moq-transport-22 §9.1.1) `moqt-22` の raw QUIC セッションで、クライアントの AUTHORITY の正規形が、サーバーに設定した authority の正規形と一致するとき、サーバーは表記の違いを理由にセッションを閉じてはならない。
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_upper_authority`
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_setup`
  - test: `tests/app/moquri_test.c` — `test_moquri_accept`
- [~] MQURI-033 (§4, draft-ietf-moq-transport-22 §9.1.1) 構文は正しいが正規形を作れない AUTHORITY(userinfo を含むもの、非 ASCII の host など)を受信した場合、サーバーは INVALID_AUTHORITY (0x19) でセッションを閉じなければならない。
  - evidence: 比較のフックは、正規形を作れない値を不一致として返します(`test_moquri_accept`、`test_chatcfg_raw_authority_accepts`)。不一致が 0x19 になることは MQURI-031 で確かめています。この形の AUTHORITY を送る第三者のクライアントはありません。
- [~] MQURI-034 (§3, draft-ietf-moq-transport-22 §9.1.1, §9.1.2) raw QUIC のクライアントの AUTHORITY が host の空でない RFC 3986 の authority でない場合は MALFORMED_AUTHORITY (0x1A) で、PATH が path-abempty と省略できる query の形でない場合は MALFORMED_PATH (0x9) で、サーバーはセッションを閉じなければならない。
  - evidence: `test_moqraw_authority`、`test_moqraw_path`(`tests/app/moqraw_test.c`)、`test_moqtrun_raw_malformed_closes`(`tests/app/moqtrun_raw_test.c`)。[draft-22 の台帳](draft-moq-transport-22.md) の MQ22-077 と同じ規則です。moq-go は不正な形の値を送らないので、プロセス内でしか確かめていません。
- [~] MQURI-035 (draft-ietf-moq-transport-22 §9.1.1) raw QUIC のクライアントの SETUP が AUTHORITY を含まないとき、SDK は設定した authority との比較をせず、受け入れるかどうかをアプリケーションの受け入れフックに渡さなければならない。
  - evidence: `test_moqraw_no_authority_accepted`(`tests/app/moqraw_test.c`)、`test_moqtrun_raw_admit_no_authority`(`tests/app/moqtrun_raw_test.c`)。プロセス内のテストだけです。moqt_chat はこの SETUP を拒否します(MQURI-045)。
- [~] MQURI-036 (draft-ietf-moq-transport-22 §9.1) クライアントの SETUP が PATH または AUTHORITY を繰り返している場合、サーバーは PROTOCOL_VIOLATION でセッションを閉じなければならない。
  - evidence: `test_moqraw_repeat_refused`(`tests/app/moqraw_test.c`。4 つのドラフトすべて)、`test_moqtrun_raw_repeat_path_closes`(`tests/app/moqtrun_raw_test.c`)。moq-go の SETUP は各オプションを 1 回ずつ運ぶので(`test_moqtrun_rawpeer_moqgo_setup`)、繰り返しを送る第三者のバイト列はありません。
- [~] MQURI-037 (draft-ietf-moq-transport-22 §9.1.1, §9.1.2) PATH と AUTHORITY の両方が受け入れられない場合、サーバーは PATH のエラーコードでセッションを閉じなければならない。
  - evidence: `test_moqraw_path_code_first`(`tests/app/moqraw_test.c`)。仕様は 2 つのオプションの順序を定めていません。この SDK の判定の順序です。
- [~] MQURI-038 (draft-ietf-moq-transport-22 §9.1.1, §9.1.2) WebTransport のセッションでクライアントの SETUP が AUTHORITY または PATH を含む場合、サーバーは設定した authority との比較をせずに、INVALID_AUTHORITY または INVALID_PATH でセッションを閉じなければならない。
  - evidence: `test_moqraw_wt`(`tests/app/moqraw_test.c`)、`test_moqtrun_raw_same_setup_on_wt_closes`(`tests/app/moqtrun_raw_test.c`)、`test_moquri_verdict`(`tests/app/moquri_test.c`)。[draft-22 の台帳](draft-moq-transport-22.md) の MQ22-077 と同じ規則で、プロセス内のテストだけです。
- [x] MQURI-039 (draft-ietf-moq-transport-22 §9.1.1, §9.1.2) サーバーは、自身の SETUP に AUTHORITY も PATH も入れてはならない。
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_setup`
  - test: `tests/moqgo_golden.h` — `moqgo_want_setup`
  - test: `tests/app/moqtrun_raw_test.c` — `test_moqtrun_raw_hub_setup_has_no_uri_options`
- [~] MQURI-040 (draft-ietf-moq-transport-22 §9.2) raw QUIC のセッションに GOAWAY を送るとき、サーバーは New Session URI を空にするべきである。
  - evidence: `test_moqtrun_raw_goaway_uri_empty`、`test_moqtrun_raw_goaway_session_uri_empty`(`tests/app/moqtrun_raw_test.c`)。アプリケーションが https の URI を渡しても空にします。raw QUIC のセッションで GOAWAY を受け取った第三者のクライアントはありません。
- [~] MQURI-041 (§4, draft-ietf-moq-transport-22 §9.1.1, §9.1.2) `moqt-18`、`moqt-19`、`moqt-23` の raw QUIC セッションでも、サーバーは AUTHORITY と PATH を `moqt-22` と同じ規則で判定しなければならない。
  - evidence: `moqt-23` は `test_moqtrun_raw_d23_same_verdicts` が、受け入れと 4 つのエラーコードを確かめます。`moqt-19` は `test_moqtrun_raw_malformed_closes` が不正な形の 2 つを確かめます。`moqt-18` は xquic のクライアントの SETUP(空の PATH と AUTHORITY)を受け入れることだけを確かめています(`test_moqtrun_rawpeer_setup`)。
  - gap: この 3 つのドラフトで、拒否される AUTHORITY や PATH を送った第三者のクライアントのバイト列はありません。

## §5.1 TLS の SNI

- [~] MQURI-042 (§5.1) サーバーは、TLS の SNI を AUTHORITY と比べてはならない。
  - evidence: `src/app/moqt/` には SNI を読むコードがありません(`grep -rni 'sni\|server_name' src/app/moqt/` が空)。moq-go の実行では、SNI が `localhost` のまま AUTHORITY が `LOCALHOST:<port>` の SETUP を受け入れ、AUTHORITY が `127.0.0.1:<port>` の SETUP を 0x19 で閉じました(`test_moqtrun_rawpeer_moqgo_upper_authority`、`test_moqtrun_rawpeer_moqgo_other_authority`、`test_moqtrun_rawpeer_moqgo_sni`)。比べないことを直接確かめるテストはありません。

## §3.2 moqt_chat の raw QUIC セッションの受け入れ

- [x] MQURI-043 (§4, draft-ietf-moq-transport-22 §9.1.1) moqt_chat のサーバーは、`--public-url` が https の URI でも moqt の URI でも、その authority の正規形を raw QUIC の AUTHORITY の比較に使わなければならない。
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority_accepts`
  - test: `tests/app/chatsrv_test.c` — `test_chatsrv_raw_wiring`
- [x] MQURI-044 (§4) moqt_chat のサーバーは、raw QUIC で応じる authority の正規形を起動時にログへ出さなければならない。
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_raw_authority_log`
  - note: `--public-url` のポートがクライアントの接続するポートと違うと、raw QUIC のクライアントはすべて INVALID_AUTHORITY で閉じられます。このログの行でそれが分かります。
- [x] MQURI-045 (draft-ietf-moq-transport-22 §9.1.1) raw QUIC のクライアントの SETUP が AUTHORITY を含まない場合、moqt_chat のサーバーは INVALID_AUTHORITY (0x19) でセッションを閉じなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_no_authority`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_no_authority`
  - note: `moqgo_setup_no_authority` は、moq-go に足したテスト用のオプションで AUTHORITY を外した SETUP です。上流の moq-go は AUTHORITY を必ず送ります。
- [x] MQURI-046 (§3.2, draft-ietf-moq-transport-22 §9.1.2) raw QUIC のクライアントの PATH が、公開中で、ログインを求めず、空席のある部屋を指すとき、moqt_chat のサーバーは自身の SETUP を送る前に受け入れを決め、そのセッションを部屋に入れなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_join`
  - test: `tests/app/moqtrun_rawpeer_test.c` — `test_moqtrun_rawpeer_moqgo_setup`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_open_room_admits`
  - test: `tests/app/chatroom_test.c` — `test_chatroom_guest_table`
  - test: `tests/app/moqtrun_raw_test.c` — `test_moqtrun_raw_admit_sees_path`
- [x] MQURI-047 (draft-ietf-moq-transport-22 §9.1.2) raw QUIC のクライアントの SETUP が PATH を含まないか、PATH が空である場合、moqt_chat のサーバーは INVALID_PATH (0x8) でセッションを閉じなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_no_path`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_empty_path`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_no_path`
  - test: `tests/app/moqtrun_raw_test.c` — `test_moqtrun_raw_admit_no_path`
- [x] MQURI-048 (draft-ietf-moq-transport-22 §9.1.2) PATH の指す部屋が、存在しない、公開中でない、ログインを求める、満席のいずれかである場合、moqt_chat のサーバーは、どの理由でも同じ INVALID_PATH (0x8) と同じ理由の文字列でセッションを閉じなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_auth_room`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_unknown_room`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_moqgo_full_room`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_one_answer`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_auth_room_invalid_path`
  - test: `tests/app/chatgate_test.c` — `test_chatraw_unknown_room`
  - test: `tests/app/chatroom_test.c` — `test_chatroom_guest_table`
  - test: `tests/app/chatroom_test.c` — `test_chatroom_guest_never_creates`
  - test: `tests/app/chatroom_test.c` — `test_chatroom_guest_ended_is_invalid_path`
  - test: `tests/app/chatroom_test.c` — `test_chatroom_reason_raw_codes`
- [~] MQURI-049 (draft-ietf-moq-transport-22 §9.1.2) moqt_chat のサーバーは、raw QUIC の PATH のクエリーを、WebTransport の CONNECT の `:path` と同じ読み方(キーの順序は問わない、余分なキーは無視する、`%XX` は戻さない)で読まなければならない。
  - evidence: `test_chatraw_query_shapes`(`tests/app/chatgate_test.c`)。moq-go が送った PATH は `/?room=…&host=…` の 1 つの形だけなので、ほかの形はプロセス内でしか確かめていません。
- [~] MQURI-050 (§3.2) moqt_chat のサーバーは、raw QUIC のクライアントの SETUP が運ぶトークンを読んでも検証してもならない。
  - evidence: `test_chatraw_open_room_token_unread`、`test_chatraw_auth_room_invalid_path`(`tests/app/chatgate_test.c`)。raw QUIC の SETUP にトークンを入れた第三者のクライアントはありません。
- [x] MQURI-051 (§3.2) raw QUIC のクライアントがハンドシェイクのあと SETUP を送らないまま制限時間が過ぎた場合、moqt_chat のサーバーはセッションを閉じ、保留中の記録を解放しなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_setup_timeout`
- [x] MQURI-052 (§3.2) raw QUIC の接続が `--lobby-port` に届いた場合、moqt_chat のサーバーは保留中の記録を作らずに INVALID_PATH (0x8) で閉じなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_lobby_port_refused`
  - test: `tests/app/chatsrv_test.c` — `test_chatsrv_raw_lobby_port_refused`
- [x] MQURI-053 (§3.2) 保留中の記録に空きがない場合、moqt_chat のサーバーは新しい raw QUIC のセッションを `server-busy` の理由で閉じなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatraw_pending_full_busy`
- [x] MQURI-054 (§3.2) raw QUIC のセッションが SETUP の前に閉じたとき、moqt_chat のサーバーはその保留中の記録を捨てなければならない。
  - test: `tests/app/chatsrv_test.c` — `test_chatsrv_raw_close_drops_pending`
- [~] MQURI-055 (§3.2, draft-ietf-moq-transport-22 §6.3) raw QUIC のセッションの単方向ストリームを送るとき、moqt_chat のサーバーは WebTransport のストリームのシグナルを前置してはならない。
  - evidence: `test_chatlive_prefix`、`test_chatlive_stage_raw_has_no_signal`、`test_chatlive_stage_wt_has_signal`(`tests/app/chatsrv_test.c`)。2026-12-11 の実行では、moq-go のクライアントが raw QUIC でチャットの Track と音声の Track を購読し、どちらのストリームもハブの Subgroup ヘッダーから始まりました(`tests/moqgo_golden.h` の冒頭のコメントに記録)。そのストリームのバイト列を入力にするテストはありません。
- [~] MQURI-056 (§3.2, draft-ietf-moq-transport-22 §6.2) raw QUIC のセッションへ Object Datagram を送るとき、サーバーは WebTransport の Quarter Stream ID を前置してはならない。
  - evidence: `test_srvrun_raw_datagram_tx_unprefixed`(`tests/app/srvrun_raw_test.c`)。2026-12-11 の実行で確かめたのはストリームの経路だけです。相手のクライアントはデータグラムを読まなかったので、raw QUIC のメンバーへのデータグラムの中継は、第三者のクライアントでは確かめていません。
- [x] MQURI-057 (§3, §4) `--public-url` が moqt の URI である構成では、moqt_chat のサーバーはその正規形を起動時にログへ出し、path、query、フラグメント、userinfo のどれかを含む値を拒否しなければならない。
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_public_url_moqt`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_public_url_moqt_log`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_public_url_flag`
- [x] MQURI-058 (§3, draft-ietf-moq-transport-22 §6.2.1) `--public-url` が moqt の URI である構成では、moqt_chat のサーバーは、NIP-98 の `u` と比べる URL を、その URI の https への写像から作らなければならない。
  - test: `tests/app/chatgate_test.c` — `test_chatroom_moqt_public_url_admits`
  - test: `tests/app/chatsrv_test.c` — `test_chatcfg_public_url_moqt`

## 未実装

- (§4) 国際化ドメイン名の IDNA の形式への変換: 実装していません。非 ASCII の host は、生のバイトでも `%XX` でも拒否します(MQURI-024)。そのため、U ラベルの authority を送るクライアントは INVALID_AUTHORITY で閉じられます。

## 対象外

このサーバー SDK が実装しない、クライアント専用または運用者向けの要件です。カバレッジの分母から除いています。「テスト用のクライアント」は、moq-go に `moqt://` の接続に要る変更を足したものです。結果は [相互運用性の検証結果](../verification/interop.md) にまとめています。

- (§3.2, draft-ietf-moq-transport-22 §6.1.2) moqt URI の authority へ QUIC で接続し、`moqt-N` の ALPN を提示すること、失敗したときに別のホストや WebTransport へ切り替えないこと: クライアントの動作です。テスト用のクライアントで確かめています。
- (§3.2) ポートを省いた URI で UDP のポート 443 へ接続すること: クライアントの動作です。テスト用のクライアントで確かめています。
- (§3.1, draft-ietf-moq-transport-22 §6.2.2, §9.1, §9.1.1, §9.1.2) URI から AUTHORITY と PATH の Setup Option を作ること(空のパス、フラグメントを入れないこと、各オプションを 1 回だけ送ること、サーバーの SETUP にどちらかがあれば閉じること): クライアントの動作です。テスト用のクライアントで確かめています。
- (§3) moqt URI でない入力を、接続する前に拒否すること: クライアントの動作です。テスト用のクライアントで確かめています。
- (§4) 証明書と比べる前の URI の正規化のうち、国際化ドメイン名の変換: クライアントの動作です。テスト用のクライアントは IDNA への変換を実装せず、非 ASCII の host を接続する前に拒否します(SDK と同じ扱い)。
- (§3.2, §5, §5.1) TLS の SNI に URI の host を入れること、サーバーの証明書を URI の authority と照合すること(CN-ID を使わない、dNSName、iPAddress、uniformResourceIdentifier の照合): クライアントの動作です。照合の規則は、テスト用のクライアント自身の単体テストで確かめています。実際の接続でクライアントが証明書を拒否したのは、IP リテラルの URI に対して、証明書がその iPAddress を持たない場合だけです。DNS 名が合わない場合は、サーバーが unrecognized_name でハンドシェイクを先に終えたので、クライアントの拒否は実際の接続では確かめていません。
- (§3.1) フラグメントの型の構文と解釈: クライアントの動作です。テスト用のクライアントは、上流のフラグメントの文法のままです。SDK はフラグメントを切り離すだけで、解釈しません(MQURI-008)。
- (§3.2, §5.1) WebTransport で接続するときの https の URI の処理、Web PKI による証明書の検証、SNI: ブラウザーと moqt_chat のフロントエンドの動作です。
- (§3.2, §5.2, §6, §6.1, §6.3〜§6.5, §7, §7.1〜§7.3, §8, §8.2, §8.3) SVCB、SRV、mDNS と DNS-SD による発見、ECH の利用、アドレスのヒント: 発見をするクライアントの動作です。この SDK は名前解決をせず、DNS レコードも発行しません。テスト用のクライアントは A と AAAA だけで host を解決します。
- (§6.2, §6.4.1, §7.3, §8.1, §8.2, §9) SVCB、SRV、DNS-SD のレコードの発行と、その内容(alpn の必須、no-default-alpn の禁止)、SVCB を勧める運用上の指針: 運用者とレコードの発行者の関心事です。この SDK は名前解決をせず、DNS レコードも発行しません。
- (§10) ローカルネットワークで見つけたリレーを信頼する条件と、SNI や path が経路上に見えることの注意: 発見をするクライアントとアプリケーションの関心事です。この SDK は名前解決をせず、DNS レコードも発行しません。
- (§3.1) メディアタイプ `application/moqt`: この SDK は moqt URI の資源を Content-Type 付きで配りません。
- (§4, §6.4.2, §6.2, §10, §11.3) 仕様が未決または未記述としている点(ワイルドカード証明書の扱い、既定のポート 443 の再検討、qmux の ALPN、セキュリティの考慮事項の追記、ALPN の登録): 仕様が決まっていません。
- (§11.1, §11.2) IANA への登録の依頼: 登録表の管理で、実装の振る舞いではありません。
