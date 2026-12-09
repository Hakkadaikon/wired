# 抽出台帳: Sf9651 (RFC 8941 → RFC 9651 の差分のうち、Date と Display String、WT-Available-Protocols / WT-Protocol に効く部分)

元仕様: RFC 9651 "Structured Field Values for HTTP" / `tasks/specs/rfc9651.txt`(行番号はこのファイル)。差分: `tasks/specs/rfc8941.8941-9651.diff`。旧: `tasks/specs/rfc8941.txt`。適用先のフィールド定義: draft-ietf-webtrans-http3-17 §3.3 `tasks/specs/draft-ietf-webtrans-http3-17.txt` L590-597(-15/-16 も [FIELDS] = RFC 9651)。fix-plan I-9。
走査アンカー: 付録 D の変更一覧(Date §3.3.7、Display String §3.3.8、解析失敗の扱い §4.2、§2 の新型の使い方)を起点に、対応する §4.1.10/4.1.11/4.2.3.1/4.2.9/4.2.10 の手順を 1 ステップずつ。ABNF の付録移動・IANA の列追加・用語の参照先変更は要件でないので採らない。Priority(RFC 9218)は RFC 8941 のまま(fix-plan I-9、9651 §2.4)。

## 台帳

- [x] S-001 §4.2.3.1 L1369-1370, §3.3.7 L679-691 「If the first character of input_string is "@", return the result of running Parsing a Date」
      → WHEN a WT-Available-Protocols list member is a Date, the system SHALL ignore the whole field (the only valid member type is String, webtrans-http3-17 L592-595). (event)
      現状: 満たす(その要素が選択より前にあれば)。`src/app/http3/core/sfield/sfield.c:83` sfield_open が `"` 以外で -1。選択より後にある場合は S-003。
- [x] S-002 §4.2.3.1 L1372-1374, §3.3.8 L697-724 「If the first character of input_string is "%", return the result of running Parsing a Display String」
      → WHEN a WT-Available-Protocols list member is a Display String, the system SHALL ignore the whole field. (event)
      現状: 満たす(S-001 と同じ条件付き)。
- [x] S-003 webtrans-http3-17 L592-595 「the only valid value type is a String. Any value type other than String MUST be treated as an error that causes the entire field to be ignored」(9651 で新しい型が増えたことで経路が増える)
      → IF any member of WT-Available-Protocols is not a String, THEN the system SHALL ignore the entire field even when an earlier member already matched. (unwanted)
      現状: 満たさない。`src/app/http3/server/srvrun/srvrun_tok.c` srvrun_wt_select が最初に一致した要素で止まり、残りの要素を検査しない。
- [x] S-004 §4.2.9 L1626-1640 Parsing a Date(「@」の後に Integer、Decimal なら失敗)/ §2.4 L357-366 解析できるようになった値は無視される位置にあっても受理され得る
      → WHEN a WT-Available-Protocols member carries a parameter whose value is a well-formed Date, the system SHALL parse the field and ignore the parameter. (event)
      現状: 満たす(結果のみ)。`sfield.c:96` sfield_skip_to_comma がパラメータを解析せず次の `,` まで読み飛ばす。
- [x] S-005 §4.2.9 L1636-1638 「Let output_date be the result of running Parsing an Integer or Decimal ... If output_date is a Decimal, fail parsing.」/ §4.2 L1190-1192
      → IF a parameter value starting with "@" is not followed by a valid Integer (a Decimal, no digit, more than 15 digits), THEN the system SHALL ignore the entire WT-Available-Protocols field. (unwanted)
      現状: 満たさない。`sfield.c:96` sfield_skip_to_comma がパラメータの中身を検査しない(RFC 8941 のパラメータ検査の欠落と同じ根、設計メモ 1)。
- [x] S-006 §3.3.7 L693-695 「Parsers MUST support Dates whose values include all days in years 1 to 9999 (i.e., -62,135,596,800 to 253,402,214,400 delta seconds」
      → The system SHALL accept Dates from -62135596800 to 253402214400 wherever it parses a Date. (ubiquitous)
      現状: 満たす(結果のみ。Date を解析しないので値域で落ちることも無い)。S-005 を実装するときは負号と 12 桁を通すこと(sf-integer の 15 桁以内)。
- [x] S-007 §4.2.10 L1642-1693 Parsing a Display String(`%"` で始まり、`%` の後は小文字 16 進 2 桁、閉じる DQUOTE まで。中に `,` や `;` を含み得る。DQUOTE そのものは %22 で表す)
      → WHEN a parameter value is a well-formed Display String with no "," or ";" inside, the system SHALL keep the member and ignore the parameter. (event)
      → WHEN a parameter value is a well-formed Display String that contains "," or ";", the system SHALL keep the member and continue with the next member after the closing DQUOTE. (event)
      現状: 1 行目(区切り文字なし)は満たす(結果のみ。sfield_skip_to_comma が次の `,` まで読み飛ばす)。2 行目は満たさない。`sfield.c:96` sfield_skip_to_comma は Display String の中の `,` で区切ってしまい、残りを次の要素として読んで -1 になり、正しいフィールド全体を捨てる(同じ欠陥は String のパラメータ値にもある、設計メモ 1)。
- [x] S-008 §4.2.10 L1659-1692 「If char is in the range %x00-1f or %x7f-ff ... fail parsing」「not in 0-9 or lowercase a-f ... fail parsing」「Fail parsing if decoding fails」「Reached the end ... fail parsing」
      → IF a Display String parameter value has a control or non-ASCII byte, an uppercase or non-hex percent escape, invalid UTF-8, or no closing DQUOTE, THEN the system SHALL ignore the entire WT-Available-Protocols field. (unwanted)
      現状: 満たさない(S-005 と同じ根)。
- [x] S-009 §4.2 L1190-1195 「If parsing fails, either the entire field value MUST be ignored ... or alternatively the complete HTTP message MUST be treated as malformed.」(旧: ignore のみ)
      → IF WT-Available-Protocols fails to parse, THEN the system SHALL treat the field as absent (no WT-Protocol in the response). (unwanted)
      現状: 満たす。`srvrun_tok.c` srvrun_wt_select が 0 を返し、srvrun_wt_negotiate は選択なしになる。9651 で増えた「メッセージ全体を不正とする」選択肢は採らない(webtrans-http3-17 L593-595 が ignore を指定)。
- [x] S-010 §4.2 L1157-1161 「parsers MUST combine all field lines ... into one comma-separated field-value」(参照先が RFC 9110 5.2 に変わっただけ)
      → WHEN WT-Available-Protocols appears on several field lines, the system SHALL join them with ", " before parsing. (event)
      現状: 満たす。`src/app/http3/request/h3reqdrive/request_drive_take.c` take_wt_avail(field_join)。
- [x] S-011 §4.1.10 L1074-1085, §4.1.11 L1086-1112 Serializing a Date / a Display String
      → The system SHALL serialize WT-Protocol only as a String (never a Date or a Display String). (ubiquitous)
      現状: 満たす。`srvrun_tok.c` が sfield_string_encode で String だけを出す。WT-Protocol の解析はクライアントの役目で、src/ にクライアント役が無いので対象外。
- [x] S-012 §6 L1752-1757 「applications consuming Display Strings need to consider strategies such as filtering or escaping untrusted content before displaying it」/ §2 L228-230
      → The system SHALL NOT pass a Display String value from WT-Available-Protocols to the application. (ubiquitous)
      現状: 満たす(パラメータは無視、Display String の要素はフィールドごと無視)。
- [x] S-013 §2.4 L333-345 RFC 8941 を参照するフィールドは新しい型を使えない(Priority は RFC 9218 が 8941 を参照)
      → IF a Priority field (RFC 9218) contains a Date or a Display String, THEN the system SHALL fail parsing as RFC 8941 does. (unwanted)
      現状: 満たす。`src/app/http3/core/sfield/sfield_dict_bare.c` sfd_bare → sfd_token が `@` と `%` を先頭文字として受けない。
- [x] S-014 §3.3.8 L715-721 Display String の表現(`%` と DQUOTE、非 ASCII はパーセント符号化)と WT の型制約の組み合わせ
      → IF a WT-Available-Protocols member is `%"..."`, THEN the system SHALL NOT decode it as a String (the leading "%" makes it a different type). (unwanted)
      現状: 満たす(sfield_open は先頭の `%` を `"` と見なさない)。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | S-001 の EARS | 該当なし: TDD 経路 | |
| S-002 | S-002 の EARS | 該当なし: TDD 経路 | |
| S-003 | S-003 の EARS | 該当なし: TDD 経路 | |
| S-004 | S-004 の EARS | 該当なし: TDD 経路 | |
| S-005 | S-005 の EARS | 該当なし: TDD 経路 | |
| S-006 | S-006 の EARS | 該当なし: TDD 経路 | |
| S-007 | S-007 の EARS 2 行 | 該当なし: TDD 経路 | |
| S-008 | S-008 の EARS | 該当なし: TDD 経路 | |
| S-009 | S-009 の EARS | 該当なし: TDD 経路 | |
| S-010 | S-010 の EARS | 該当なし: TDD 経路 | |
| S-011 | S-011 の EARS | 該当なし: TDD 経路 | |
| S-012 | S-012 の EARS | 該当なし: TDD 経路 | |
| S-013 | S-013 の EARS | 該当なし: TDD 経路 | |
| S-014 | S-014 の EARS | 該当なし: TDD 経路 | |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001〜S-014)
- [x] ゲートの機械確認(下の「ゲートの機械確認」に実行したコマンドと出力)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: 付録 D の 6 項目を対応づけた。Date(§3.3.7 → S-001, S-004〜S-006)、Display String(§3.3.8 → S-002, S-007, S-008, S-012, S-014)、解析失敗(§4.2 → S-009)、§2 の新型の使い方(§2.4 → S-013)、ABNF の付録移動と IANA の列は要件でない。§4.1.10/4.1.11 の直列化は S-011。§4.2 の行の結合は参照先の変更のみ(S-010)。
- [x] 信頼境界: クライアントが送る HTTP/3 リクエストのヘッダ(WT-Available-Protocols、Priority)
- [x] STRIDE を信頼境界ごとに当てた(境界: クライアントのリクエストヘッダ)
      - S なりすまし: 該当なし: ヘッダの送り手の認証は差分外
      - T 改ざん: S-003, S-005, S-008(壊れた値や型の違う値でネゴシエーションの結果を変えない)
      - R 否認: 該当なし
      - I 情報漏洩: S-012(Display String をアプリへ渡さない)
      - D サービス拒否: S-007(正しい値を誤って捨てると WT-Protocol が付かず、プロトコル必須のクライアントは WT_ALPN_ERROR で閉じる)。走査は 1 回の線形
      - E 権限昇格: 該当なし: 選べるのはサーバ設定に含まれるプロトコルだけ(srvrun_wt_server_has)
- [x] CWE: 文字列のパースあり
      - CWE-20 入力検証不備: S-003, S-005, S-008
      - CWE-125 境界外読み取り: S-008(`%` の後に 2 文字無い入力。実装時に it->off + 2 ≤ it->n を確かめる)
      - CWE-190 整数オーバーフロー: S-005, S-006(Date の 15 桁上限、負の値)
      - CWE-838/116 出力の符号化不備: S-012(Display String を表示に使わない)
- [x] 境界と失敗時の意味論(判定: 「WT-Available-Protocols を採るか」S-003, S-005, S-008, S-009)
      - 空・未設定: ヘッダなし・空 → ネゴシエーションなし(srvrun_wt_negotiate の wt_avail_len 判定)。空リストも同じ
      - 取得失敗・エラー(fail-open / fail-close): 解析失敗はフィールドなし扱い(S-009)。サーバはプロトコル必須なら拒否してよい(webtrans-http3-17 L599-601、差分外)
      - エラーを真偽値に畳んで否定していないか: srvrun_wt_try_next は「終端」と「構文エラー」を同じ -1 に畳む。どちらも「選択なし」に倒れるので、一致後に後続の構文エラーを見ない現状(S-003)以外では問題ない
      - 境界の向き: Date の値域は両端を含む(S-006)。Integer は 15 桁まで
      - 値を決めるのは誰か: クライアント。最終的に選ぶのはサーバ設定との共通部分
      - 境界をまたぐ表現の約束: 複数行の結合は ", "(S-010)。Display String は小文字の 16 進のみ(S-008)
      - 死んだ設定・効いていない設定: 該当なし
- [x] 境界と失敗時の意味論(判定: 「Priority の解析」S-013)
      - 空・未設定: 既定の優先度(差分外)
      - 取得失敗・エラー(fail-open / fail-close): 解析失敗はフィールドなし扱い(既存)
      - エラーを真偽値に畳んで否定していないか: 該当なし
      - 境界の向き: 該当なし
      - 値を決めるのは誰か: クライアント
      - 境界をまたぐ表現の約束: 8941 のまま。9651 の型は不正(S-013)
      - 死んだ設定・効いていない設定: 該当なし
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - WT-Available-Protocols: 解析失敗も型違いもフィールドを無視(選択なし)
      - Priority: 解析失敗でフィールドを無視
      - 揃っている。ただし現状は WT-Available-Protocols の後続要素とパラメータを検査しないので、捨てるべきフィールドを採る方向(開く)にずれる(S-003, S-005, S-008)

### ゲートの機械確認

2026-12-09 に tasks/loopeng/ で実行(ids はスクラッチの一時ファイル)。

```text
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Sf9651-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | sort -u | wc -l
14
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Sf9651-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | grep -oE '[0-9]{3}' > ids; seq -f '%03g' 1 $(wc -l < ids) | diff - ids && echo 'seq: no gaps'
seq: no gaps
$ grep -c '\[ \]' Sf9651-delta.extract.md
0
$ grep -cE '^\| S-[0-9]{3} \| S-[0-9]{3} の EARS.*\| 該当なし: TDD 経路 \|' Sf9651-delta.extract.md
14
```

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. S-005/S-007/S-008: 根は `sfield.c` sfield_skip_to_comma がパラメータを解析しないこと。RFC 8941 の時点でもパラメータのキーと値の検査、String 値の中の `,` の扱いは欠けていた。9651 の Date と Display String はその穴に新しい入力の形を足す。パラメータを sf-parameters(§4.2.3.2)として正しく読み、値は bare item として解析し、結果は捨てる形で一度に直せる。`sfield_dict_bare.c` の sfd_bare を共用し、9651 の型を許すかを呼び出し側で選べるようにすると S-013 と両立する。
2. S-003: 一致した時点で止める現在の形は効率のためと思われる。全要素を読み切ってから選ぶ形に変える。
3. src/ のコメントは `sfield.h` と `srvrun_tok.c` で RFC 8941 を引いている。WT のフィールドについては RFC 9651 に引用を直す(計画の段階で)。
