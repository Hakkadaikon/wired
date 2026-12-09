# 抽出台帳: Ed9295 (RFC 8410 §5 を置き換えた RFC 9295 §3 の keyUsage 規則)

元仕様: RFC 9295 "Clarifications for Ed25519, Ed448, X25519, and X448 Algorithm Identifiers" / `tasks/specs/rfc9295.txt`(行番号はこのファイル)。取得元 https://www.rfc-editor.org/rfc/rfc9295.txt、2026-12-09 取得(UA wired-spec-freshness、TLS 検証あり)。旧: `tasks/specs/rfc8410.txt` §5、features 台帳 `docs/features/rfc8410.md`(8410-008〜010)。fix-plan I-7。
走査アンカー: 規範語 grep(全件。§3 の 4 段落 × MUST / MAY / MUST NOT)+ §1 の置き換え宣言。

keyUsage のビット位置(RFC 5280 4.2.1.3): digitalSignature 0、nonRepudiation 1、keyEncipherment 2、dataEncipherment 3、keyAgreement 4、keyCertSign 5、cRLSign 6、encipherOnly 7、decipherOnly 8。`src/crypto/pki/encoding/x509/keyusage.c:10-15` は 3, 7, 8 を定義していない。

## 台帳

- [x] S-001 §3 L94-99 「If the keyUsage extension is present in a certificate that indicates id-X25519 or id-X448 ... the following MUST be present: keyAgreement」
      → IF a certificate with an id-X25519/id-X448 SPKI has a keyUsage without keyAgreement, THEN the system SHALL reject it. (unwanted)
      現状: 満たす。`keyusage.c:91` x509_keyagreement_ok、`src/crypto/pki/trust/castore/pathvalidate.c:177` x25519_family_ok(8410-008)。
- [x] S-002 §3 L100-103 「One of the following MAY also be present: encipherOnly, decipherOnly」
      → WHEN such a keyUsage also sets exactly one of encipherOnly or decipherOnly, the system SHALL accept it. (event)
      現状: 満たす(2 つのビットを見ていない)。「One of」を「どちらか 1 つまで」と読む決定は S-012 と設計メモ 5。
- [x] S-003 §3 L105-112 「any of the following MUST NOT be present: digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment, keyCertSign, cRLSign」(X25519/X448)
      → IF an id-X25519/id-X448 certificate's keyUsage sets digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment, keyCertSign or cRLSign, THEN the system SHALL reject it. (unwanted)
      現状: 満たさない。`keyusage.c:91` x509_keyagreement_ok は keyAgreement の有無しか見ない。
- [x] S-004 §3 L114-120 「end-entity certificate that indicates id-Ed25519 or id-Ed448 ... MUST contain at least one of the following: nonRepudiation, digitalSignature, cRLSign」
      → IF an id-Ed25519/id-Ed448 end-entity certificate's keyUsage sets none of nonRepudiation, digitalSignature, cRLSign, THEN the system SHALL reject it. (unwanted)
      現状: 結果は満たす。`keyusage.c:102` x509_ed_leaf_sig_ok は cRLSign を数えず 9295 より狭いが、TLS の葉は `pathvalidate.c:239` castore_leaf_ku_signs で digitalSignature を必須にするので、受理する集合は変わらない(設計メモ 1)。
- [x] S-005 §3 L122-128 「any of the following MUST NOT be present: keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, encipherOnly, decipherOnly」(Ed EE)
      → IF an id-Ed25519/id-Ed448 end-entity certificate's keyUsage sets keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, encipherOnly or decipherOnly, THEN the system SHALL reject it. (unwanted)
      現状: 満たさない。`keyusage.c:102` x509_ed_leaf_sig_ok。
- [x] S-006 §3 L131-153 CRL 発行者証明書(Ed): cRLSign 必須、nonRepudiation/digitalSignature は任意、keyEncipherment/dataEncipherment/keyAgreement/encipherOnly/decipherOnly 禁止、CA を兼ねるなら keyCertSign 必須
      → WHERE the system validates CRL issuer certificates, it SHALL apply the Ed CRL-issuer keyUsage set. (optional)
      現状: 対象外。src/ に CRL の処理が無い(grep -ril crl src/ の該当は keyusage.c の cRLSign ビットのみ)。CRL を扱うときに立て直す(設計メモ 2)。
- [x] S-007 §3 L155-158 「certification authority certificate that indicates id-Ed25519 or id-Ed448 ... MUST contain: keyCertSign」
      → IF an id-Ed25519/id-Ed448 CA certificate's keyUsage lacks keyCertSign, THEN the system SHALL reject it as an issuer. (unwanted)
      現状: 結果は満たす。`pathvalidate.c:140` cert_can_issue が中間 CA とトラストアンカーの両方で keyCertSign を要求する(RFC 5280 6.1.4)。`keyusage.c:114` x509_ed_ca_ok 自体は 4 ビットのどれか 1 つで通す古い 8410 §5 の述語(設計メモ 1)。
- [x] S-008 §3 L159-165 「and zero or more of the following: nonRepudiation, digitalSignature, cRLSign」(Ed CA)
      → WHEN an Ed CA keyUsage also sets nonRepudiation, digitalSignature or cRLSign, the system SHALL accept it. (event)
      現状: 満たす。
- [x] S-009 §3 L167-173 「any of the following MUST NOT be present: keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly」(Ed CA)
      → IF an id-Ed25519/id-Ed448 CA certificate's keyUsage sets keyEncipherment, dataEncipherment, keyAgreement, encipherOnly or decipherOnly, THEN the system SHALL reject it as an issuer. (unwanted)
      現状: 満たさない。`keyusage.c:114` x509_ed_ca_ok。対象は中間 CA だけで、トラストアンカーには当てない(決定、設計メモ 3)。`pathvalidate.c:274` castore_anchor_signs が castore_cert_spki_ku_ok を呼ばない今の形のままにする。
- [x] S-010 §1 L70-79 「this document replaces Section 5 of [RFC8410] with Section 3」
      → The features ledger and every source comment that cites RFC 8410 §5 for these keyUsage rules SHALL cite RFC 9295 §3 instead. (ubiquitous)
      現状: 満たさない。features 台帳 `docs/features/rfc8410.md:33,40,48`(8410-008〜010)が旧 §5 の文面。src のコメント `src/crypto/pki/encoding/x509/keyusage.c:88,99,111`、`src/crypto/pki/encoding/x509/keyusage.h:19,25,31`、`src/crypto/pki/trust/castore/pathvalidate.c:175,199,205,219,250` が「RFC 8410 5」を引く(行番号は 2026-12-09 に grep で確かめた値)。
- [x] S-011 (失敗時の意味論から立てた行。原文: RFC 5280 4.2 の critical 拡張の扱いと keyusage.c:47-50 の宣言)
      → IF a keyUsage extension is present but does not decode as a BIT STRING, THEN every check in S-001 to S-009 SHALL reject the certificate. (unwanted)
      現状: 満たす(`keyusage.c:51` ku_locate は空のビット列を返し、各関数は何かのビットを要求するので落ちる)。ただし S-003/S-005/S-009 の禁止ビット判定は空のビット列で「禁止ビットなし = 通過」になる。必須ビットの判定と AND で組むこと(設計メモ 4)。
- [x] S-012 §3 L100-103 「One of the following MAY also be present: encipherOnly, decipherOnly」(決定: 2 つ同時は許さない)
      → IF an id-X25519/id-X448 certificate's keyUsage sets both encipherOnly and decipherOnly, THEN the system SHALL reject it. (unwanted)
      現状: 満たさない。`keyusage.c:91` x509_keyagreement_ok は 2 つのビットを見ない(設計メモ 5)。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | S-001 の EARS | 該当なし: TDD 経路 | |
| S-002 | S-002 の EARS | 該当なし: TDD 経路 | |
| S-003 | S-003 の EARS | 該当なし: TDD 経路 | |
| S-004 | S-004 の EARS | 該当なし: TDD 経路 | |
| S-005 | S-005 の EARS | 該当なし: TDD 経路 | |
| S-006 | S-006 の EARS | 該当なし: TDD 経路 | |
| S-007 | S-007 の EARS | 該当なし: TDD 経路 | |
| S-008 | S-008 の EARS | 該当なし: TDD 経路 | |
| S-009 | S-009 の EARS | 該当なし: TDD 経路 | |
| S-010 | S-010 の EARS | 該当なし: TDD 経路 | |
| S-011 | S-011 の EARS | 該当なし: TDD 経路 | |
| S-012 | S-012 の EARS | 該当なし: TDD 経路 | |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001〜S-012)
- [x] ゲートの機械確認(下の「ゲートの機械確認」に実行したコマンドと出力)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: §1(置き換え宣言 → S-010)、§2(用語)、§3(X25519 S-001〜003 と S-012、Ed EE S-004〜005、CRL 発行者 S-006、Ed CA S-007〜009)、§4(新しいセキュリティ上の考慮なし)、§5(IANA なし)。
- [x] 信頼境界: 相手が送る証明書チェーン(TLS の Certificate メッセージ)と、設定で読み込むトラストアンカー
- [x] STRIDE を信頼境界ごとに当てた(境界: 相手の証明書チェーン)
      - S なりすまし: S-007, S-009(鍵合意や暗号化用の Ed 鍵を CA として受けない)
      - T 改ざん: 該当なし: 署名検証は差分外。差分は署名済みの内容の解釈だけ
      - R 否認: 該当なし: 差分は証跡を扱わない
      - I 情報漏洩: 該当なし: 公開情報のみ
      - D サービス拒否: 該当なし: ビット判定は定数時間で、新たな資源消費は無い
      - E 権限昇格: S-003, S-005(用途外のビットを持つ鍵を、その用途で受けない)
- [x] STRIDE(境界: 設定で読み込むトラストアンカー)
      - S なりすまし: 該当なし: アンカーは検証の入力で証明書として検査しない(決定、設計メモ 3)。S-009 は中間 CA だけに当てる
      - T 改ざん: 該当なし: アンカーは運用者が置く
      - R 否認: 該当なし
      - I 情報漏洩: 該当なし
      - D サービス拒否: 該当なし
      - E 権限昇格: S-007(keyCertSign の無いアンカーは発行者にならない、cert_can_issue)
- [x] CWE: DER のパースあり
      - CWE-125 境界外読み取り: 該当なし: ku_bit_set が byte_off ≥ v.n を 0 として扱う(bit 8 は 2 オクテット目、短い BIT STRING でも範囲外を読まない)
      - CWE-20 入力検証不備: S-003, S-005, S-009, S-011, S-012
      - CWE-295 証明書検証の不備: S-003, S-005, S-007, S-009
- [x] 境界と失敗時の意味論(判定: 「禁止ビット」S-003, S-005, S-009)
      - 空・未設定: keyUsage が無ければ制約なし(RFC 5280 既定、ku_locate が 0)。ビット列が空なら必須ビットで落ちる(S-011)
      - 取得失敗・エラー(fail-open / fail-close): 拡張のデコード失敗は fail-close(S-011)
      - エラーを真偽値に畳んで否定していないか: 該当する。ku_locate はデコード失敗を空ビット列に畳み、禁止ビット判定は「どれかが立っている」の否定なので、単独では失敗時に通過する。必須ビットの判定との AND を要件にした(S-011)
      - 境界の向き: 該当なし: ビットの有無
      - 値を決めるのは誰か: 証明書の発行者(相手が選んだチェーン)
      - 境界をまたぐ表現の約束: BIT STRING の MSB 先頭の番号付けと末尾ゼロ省略(keyusage.c ku_bit_set)。bit 7/8 は 1 オクテット目の最下位と 2 オクテット目の最上位
      - 死んだ設定・効いていない設定: x509_ed_ca_ok の「4 ビットのどれか」は cert_can_issue の keyCertSign 必須に包含されて効いていない(S-007、設計メモ 1)
- [x] 境界と失敗時の意味論(判定: 「必須ビット」S-001, S-004, S-007)
      - 空・未設定: keyUsage なしは通す、空ビット列は落とす
      - 取得失敗・エラー(fail-open / fail-close): fail-close
      - エラーを真偽値に畳んで否定していないか: 否定なし
      - 境界の向き: 該当なし
      - 値を決めるのは誰か: 発行者
      - 境界をまたぐ表現の約束: 同上
      - 死んだ設定・効いていない設定: Ed EE の cRLSign 単独は TLS の葉では castore_leaf_ku_signs が先に落とす(S-004)
- [x] 境界と失敗時の意味論(判定: 「encipherOnly と decipherOnly は 1 つまで」S-002, S-012)
      - 空・未設定: 2 つとも無いのは許す(MAY なので任意)
      - 取得失敗・エラー(fail-open / fail-close): デコード失敗は keyAgreement の必須判定で閉じる(S-001, S-011)
      - エラーを真偽値に畳んで否定していないか: 「両方が立っている」の否定で通す形になるので、空ビット列では通過する。keyAgreement の必須判定と AND で組む(S-011)
      - 境界の向き: 0 個と 1 個は受理、2 個は拒否(「One of」を「高々 1 つ」と読む決定、設計メモ 5)
      - 値を決めるのは誰か: 発行者
      - 境界をまたぐ表現の約束: encipherOnly は bit 7(1 オクテット目の 0x01)、decipherOnly は bit 8(2 オクテット目の 0x80)。2 オクテット目が省かれていれば decipherOnly は 0
      - 死んだ設定・効いていない設定: 該当なし
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - keyUsage 不在: 開く(RFC 5280 既定。全機構で同じ)
      - keyUsage のデコード失敗: 閉じる(必須ビット判定)。禁止ビット判定は単独だと開くので、必須ビットと AND で組む(S-011)
      - 中間 CA とアンカー: 中間は SPKI 別の判定まで、アンカーは CA であることと keyCertSign まで。揃っていないのは意図した形(決定、設計メモ 3)

### ゲートの機械確認

2026-12-09 に tasks/loopeng/ で実行(ids はスクラッチの一時ファイル)。

```text
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Ed9295-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | sort -u | wc -l
12
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Ed9295-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | grep -oE '[0-9]{3}' > ids; seq -f '%03g' 1 $(wc -l < ids) | diff - ids && echo 'seq: no gaps'
seq: no gaps
$ grep -c '\[ \]' Ed9295-delta.extract.md
0
$ grep -cE '^\| S-[0-9]{3} \| S-[0-9]{3} の EARS.*\| 該当なし: TDD 経路 \|' Ed9295-delta.extract.md
12
```

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. S-004/S-007: 関数の述語(x509_ed_leaf_sig_ok、x509_ed_ca_ok)は旧 8410 §5 の文面どおりで、経路全体の結果は 9295 と同じ。関数を 9295 の集合に揃えると単体テスト(`tests/crypto/keyusage_test.c`)の期待値が変わる。
2. S-006: CRL 発行者の規則は、src/ に CRL の取得・検証が無いので対象外。CRL 対応を始めるときに再抽出する。
3. S-009(決定、2026-12-09 コーディネータ): トラストアンカーには SPKI 別の keyUsage 判定を当てない。RFC 5280 6.1 ではアンカーは検証アルゴリズムへの入力で、検証される証明書ではないため。アンカーは今どおり cert_can_issue(CA であることと keyCertSign)だけを見る。
4. S-011: 禁止ビット判定を足すときは `!ku_bit_set_N(...)` を単独で返さず、必須ビットの判定(S-001、S-007、S-004)と AND で組む。ku_locate がデコード失敗を空ビット列にするため。
5. S-002/S-012(決定、2026-12-09 コーディネータ): 原文の「One of the following MAY also be present」を「encipherOnly と decipherOnly のどちらか 1 つまで」と読む。両方立っていれば拒否する。RFC 5280 4.2.1.3 では、2 つはそれぞれ鍵合意を「暗号化だけ」「復号だけ」に限るビットで、同時に立てたときの意味は定められていない。
