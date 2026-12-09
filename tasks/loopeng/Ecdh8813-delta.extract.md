# 抽出台帳: Ecdh8813 (RFC 5480 §3 を更新した RFC 8813 §3)

元仕様: RFC 8813 "Clarifications for Elliptic Curve Cryptography Subject Public Key Information" / `tasks/specs/rfc8813.txt`(行番号はこのファイル)。取得元 https://www.rfc-editor.org/rfc/rfc8813.txt、2026-12-09 取得(UA wired-spec-freshness、TLS 検証あり)。旧: `tasks/specs/rfc5480.txt` §3、features 台帳 `docs/features/rfc5480.md`(5480-020、範囲外の注記 L106)。fix-plan I-8。
走査アンカー: 規範語 grep(全件。§3 の MUST NOT 2 文)+ §1 の更新宣言。

keyUsage のビット位置(RFC 5280 4.2.1.3): keyEncipherment 2、dataEncipherment 3。`src/crypto/pki/encoding/x509/keyusage.c:10-15` は 3 を定義していない。

## 台帳

- [x] S-001 §3 L84-88 「If the keyUsage extension is present in a certificate that indicates id-ecPublicKey in SubjectPublicKeyInfo, then the following values MUST NOT be present: keyEncipherment; and dataEncipherment.」
      → IF a certificate with an id-ecPublicKey SPKI has a keyUsage that sets keyEncipherment or dataEncipherment, THEN the system SHALL reject it. (unwanted)
      現状: 満たさない。id-ecPublicKey の keyUsage はビット集合を見ていない(`src/crypto/pki/trust/castore/pathvalidate.c:192` ecdh_family_ok は id-ecDH/id-ecMQV だけ)。features 台帳は 5480 §3 の id-ecPublicKey を「発行者向けの指針」として範囲外にしている(`docs/features/rfc5480.md:106`)。決定(2026-12-09 改訂): 検証側では拒否しない意図した逸脱。features 台帳 5480-022 に記録(設計メモ 1)。
- [x] S-002 §3 L90-95 「If the keyUsage extension is present in a certificate that indicates id-ecDH or id-ecMQV in SubjectPublicKeyInfo, then the following values also MUST NOT be present: keyEncipherment; and dataEncipherment.」
      → IF an id-ecDH/id-ecMQV certificate's keyUsage sets keyEncipherment or dataEncipherment, THEN the system SHALL reject it. (unwanted)
      現状: keyEncipherment は満たす、dataEncipherment は満たさない。`src/crypto/pki/encoding/x509/keyusage.c:135` x509_ecdh_keyusage_ok の禁止集合(ku_bit_set_5)に dataEncipherment(bit 3)が無い。禁止集合を説明するコメント `keyusage.c:124-134`(ku_bit_set_5 と x509_ecdh_keyusage_ok の前)と `keyusage.h:37` も、dataEncipherment と RFC 8813 §3 を足して直す。
- [x] S-003 §1 L62-72 「This document corrects this omission by updating Section 3 of [RFC5480] ... The additions are to be made to the end of Section 3」
      → The features ledger SHALL list dataEncipherment in 5480-020's forbidden set and SHALL carry the id-ecPublicKey rule of S-001 as an in-scope requirement. (ubiquitous)
      現状: 満たさない(docs)。`docs/features/rfc5480.md:90` 5480-020 は dataEncipherment を挙げず、代わりに RFC 5280 に無い名前「keyTransport」を挙げている(設計メモ 2)。
- [x] S-004 (失敗時の意味論から立てた行。原文: keyusage.c:47-50 の宣言)
      → IF the keyUsage extension of an id-ecDH/id-ecMQV (or, per S-001, id-ecPublicKey) certificate does not decode, THEN the system SHALL reject the certificate. (unwanted)
      現状: id-ecDH/id-ecMQV は満たす(`keyusage.c:141` の keyAgreement 必須判定が空ビット列で落ちる)。id-ecPublicKey は S-001 を足すとき必須ビットが無い(5480 §3 は id-ecPublicKey に必須ビットを決めていない)ので、禁止ビット判定だけでは空ビット列で通過する。デコード失敗を別に落とす必要がある(設計メモ 3)。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | S-001 の EARS | 該当なし: TDD 経路 | |
| S-002 | S-002 の EARS | 該当なし: TDD 経路 | |
| S-003 | S-003 の EARS | 該当なし: TDD 経路 | |
| S-004 | S-004 の EARS | 該当なし: TDD 経路 | |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001〜S-004)
- [x] ゲートの機械確認(下の「ゲートの機械確認」に実行したコマンドと出力)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: §1(更新宣言 → S-003)、§2(用語)、§3(S-001, S-002)、§4(新しいセキュリティ上の考慮なし)、§5(IANA なし)。
- [x] 信頼境界: 相手が送る証明書チェーン
- [x] STRIDE を信頼境界ごとに当てた(境界: 相手の証明書チェーン)
      - S なりすまし: 該当なし: 署名検証と名前照合は差分外
      - T 改ざん: 該当なし: 署名済み内容の解釈だけ
      - R 否認: 該当なし
      - I 情報漏洩: 該当なし: 公開情報のみ
      - D サービス拒否: 該当なし: ビット判定のみ
      - E 権限昇格: S-001, S-002(EC 鍵を暗号化用途で受けない)
- [x] CWE: DER のパースあり
      - CWE-125 境界外読み取り: 該当なし: ku_bit_set が範囲外を 0 とする(bit 3 は 1 オクテット目)
      - CWE-20 入力検証不備: S-001, S-002, S-004
      - CWE-295 証明書検証の不備: S-001, S-002
- [x] 境界と失敗時の意味論(判定: 「禁止ビット keyEncipherment/dataEncipherment」S-001, S-002)
      - 空・未設定: keyUsage なしは制約なし(RFC 5280 既定)
      - 取得失敗・エラー(fail-open / fail-close): デコード失敗は閉じる(S-004)
      - エラーを真偽値に畳んで否定していないか: 該当する。id-ecPublicKey には必須ビットが無いので、`!禁止ビット` を単独で返すとデコード失敗(空ビット列)で通過する(S-004)
      - 境界の向き: 該当なし
      - 値を決めるのは誰か: 証明書の発行者
      - 境界をまたぐ表現の約束: BIT STRING の MSB 先頭の番号付け(dataEncipherment = bit 3 = 1 オクテット目の 0x10)
      - 死んだ設定・効いていない設定: 5480-020 の「keyTransport」は RFC 5280 の KeyUsage に無い名前で、どのビットにも対応しない(設計メモ 2)
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - id-ecDH/id-ecMQV: keyAgreement 必須があるのでデコード失敗は閉じる
      - id-ecPublicKey(S-001 を入れる場合): 必須ビットが無いので、デコード失敗を明示的に閉じないと開く。S-004 で揃える

### ゲートの機械確認

2026-12-09 に tasks/loopeng/ で実行(ids はスクラッチの一時ファイル)。

```text
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Ecdh8813-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | sort -u | wc -l
4
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Ecdh8813-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | grep -oE '[0-9]{3}' > ids; seq -f '%03g' 1 $(wc -l < ids) | diff - ids && echo 'seq: no gaps'
seq: no gaps
$ grep -c '\[ \]' Ecdh8813-delta.extract.md
0
$ grep -cE '^\| S-[0-9]{3} \| S-[0-9]{3} の EARS.*\| 該当なし: TDD 経路 \|' Ecdh8813-delta.extract.md
4
```

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. S-001(決定を改訂、2026-12-09 コーディネータ、計画レビュー後): 検証側では拒否しない。§3 の MUST NOT は証明書の発行者を縛る規則で、Go/BoringSSL は受理し、cert-manager の既定の EC 証明書は digitalSignature と keyEncipherment を立てる。拒否すると実在のチェーンが壊れるので、`docs/features/rfc5480.md` 5480-022 に逸脱として記録した。以下は改訂前の決定: 仕様の MUST NOT なので、id-ecPublicKey の証明書(葉、中間 CA)で keyEncipherment/dataEncipherment が立っていれば拒否する。相互運用の注記: id-ecPublicKey は ECDSA の葉と CA の一般的な形で、RSA 用のテンプレートを流用して keyEncipherment を立てた EC 証明書が私設 PKI などに実在し得る。そうしたチェーンは拒否されるようになるので、features 台帳と変更の説明にその旨を書く。トラストアンカーには当てない(Ed9295 の決定と同じく、RFC 5280 6.1 でアンカーは入力)。
2. S-003: 5480-020 の「keyTransport」は RFC 5480 §3 の原文に無い語で、keyEncipherment の言い換えのつもりと思われる。dataEncipherment を足すとき一緒に直す。
3. S-004: id-ecPublicKey の判定は足さなかったので、id-ecPublicKey 側のデコード失敗の扱いは変わらない(必須ビットのある判定、例: 葉の digitalSignature 必須で閉じる)。足すなら、ku_locate の「拡張はあるがデコードできない」を区別して落とす形にする。
