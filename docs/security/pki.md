# 証明書チェーンと X.509

[ドキュメント](../README.md) › [セキュリティ設計](README.md) › 証明書チェーンと X.509

| 項目 | 内容 |
|---|---|
| 目的 | 証明書チェーンの検証の順序、X.509・DER のパースの検査、サーバーが提示する証明書の条件を示す |
| 読む人 | PKI のコードを変更する人、証明書の検証をレビューする人、サーバーの証明書を用意する運用者 |
| 前提文書 | [脅威モデル](threat-model.md) |
| 関連文書 | [暗号](crypto.md)、[機能がないために該当しない脆弱性](feature-gaps.md) |

## 1. チェーンの検証の順序

ピアはリーフ証明書と、それに署名した中間 CA の証明書を送る。検証器は各証明書を発行者につなぎ、トラストアンカーで終わることを確かめる。証明書の読み込み方はガイドの [証明書の読み込み](https://hakkadaikon.github.io/wired/guide/ja/tls/certificates/) にある。

`castore_validate_chain` の検査の順序は次のとおりである。リンクごとの検査はリーフから末尾まで隣り合う組ごとに繰り返す。

```mermaid
flowchart TD
  A["Peer's chain: leaf, intermediates, tail"] --> L{"1 to 10 certificates?<br/>(CASTORE_PATH_MAX_CERTS)"}
  L -->|no| X["Reject"]
  L -->|yes| P{"Leaf allows serverAuth,<br/>and its keyUsage allows signing?<br/>(Ed/X25519-family keys:<br/>RFC 8410 bits too)"}
  P -->|no| X
  P -->|yes| H{"Every certificate: no unknown<br/>critical or duplicate extension,<br/>no critical one with fields left<br/>unprocessed, none repeated?"}
  H -->|no| X
  H -->|"yes, 2+ certificates"| N{"Next link: child's issuer<br/>equals parent's subject?"}
  H -->|"yes, leaf only"| NC
  N -->|no| X
  N -->|yes| C{"Parent is a CA (x509_is_ca)<br/>and may sign certificates?"}
  C -->|no| X
  C -->|yes| S{"Parent's key verifies the child's<br/>signature? (inner and outer<br/>algorithm equal, allowed hash,<br/>matching key type)"}
  S -->|no| X
  S -->|yes| PL{"Parent's pathLenConstraint<br/>allows the intermediates below?"}
  PL -->|no| X
  PL -->|"yes, more links"| N
  PL -->|"yes, last link"| NC{"Every issuer's name constraints<br/>admit every certificate below it?"}
  NC -->|no| X
  NC -->|yes| T{"A trust anchor whose subject is<br/>the tail's issuer, is a CA,<br/>and signs the tail?"}
  T -->|no| X
  T -->|yes| V{"Clock set: every certificate<br/>and the anchor inside<br/>its validity period?"}
  V -->|no| X
  V -->|yes| PO{"Certificate policy checks pass<br/>for every certificate below<br/>the anchor?"}
  PO -->|no| X
  PO -->|yes| OK["Chain accepted"]
```

## 2. 検査の一覧

| 検査 | 内容 | テスト |
|---|---|---|
| リンク | 子の issuer が親の subject と等しいこと(RFC 4518 の caseIgnoreMatch で比べる。アンカーの検索も同じ)、親の鍵が子に署名していること、末尾が信頼のルートにつながっていることを確かめる(`castore_validate_chain`、`castore_verify_signed_by`) | — |
| CA | すべての発行者は `basicConstraints cA = TRUE` を持つ(RFC 5280 6.1.4)。`x509_is_ca` が検査する。リーフは CA でなくてよい | — |
| 署名アルゴリズム | 内側の `tbsCertificate.signatureAlgorithm` と外側の署名アルゴリズムの OID が等しくなければ拒否する(RFC 5280 4.1.1.2) | — |
| 名前制約 | RFC 5280 4.2.1.10。チェーン全体で積み重なる。対象は dNSName、iPAddress(アドレス/マスク。アドレスファミリーの不一致と長さが不正なサブツリーはどちらも拒否する(fail closed))、DirectoryName(大文字小文字を区別しない前方一致) | `test_ncsan_excluded_dns_wildcard_rejects`、`test_ncsan_permitted_ip4_outside_rejects`、`test_nc_excluded_dn_case_mismatch_rejects`、`test_ncx_excluded_in_a_survives_permitted_in_b`、`test_ncx_permitted_in_b_after_excluded_only_a_rejects` |
| subject の CN | サービスの識別に使わない(RFC 9525 2)。SAN のない証明書はどのホスト名にも一致しない | `test_san_cn_only_rejected`、`test_san_cn_never_matches`、`test_ncsan_cn_not_constrained_not_identity` |
| ホスト名の照合 | dNSName と iPAddress の SAN エントリだけと照らす(RFC 9525 6.3、6.4)。ワイルドカードは左端のラベル全体の `*` だけで、1 つのラベルにだけ一致する。`f*o`、`*foo`、`foo*` と、`xn--` の A ラベルの中の `*` はワイルドカードとして扱わない | `test_san_wildcard_rfc9525`、`test_san_partial_wildcard_rejected`、`test_san_alabel_wildcard_no_match` |
| 上限 | チェーンの長さと名前制約のサブツリーの数に上限がある。悪意のあるチェーンで CPU を使い果たせない(CVE-2018-16875 / CVE-2024-34702 のクラス) | `test_chain_over_cap_rejects`、`test_ncsan_subtree_count_over_cap_rejects` |
| 拡張の重複 | 拒否する(RFC 5280 4.2) | `test_x509_duplicate_extension_rejected` |
| PEM の base64 | 秘密のバイトで引くテーブルではなく、分岐のないバイト分類器でデコードする | `test_pem_every_byte_classified` |
| DER の長さ | すべての長さを境界で検査する。長形式は `0x81` / `0x82` だけを受け付け、最小でない長形式の長さは X.690 10.1 に従って拒否する | `test_sig_decode_rejects_nonminimal_length` |
| ファジング | `fuzz/fuzz_x509.c` が証明書と DER のデコードを push ごとと夜間に対象にする | — |

## 3. 有効期間とホスト名の検査

有効期間の検査(`x509_validity_ok`)とホスト名/SAN の照合(`x509_san_matches`)には、アプリケーションの時計と、接続しようとしたホスト名が要る。`x509_validity_ok` はリーフに対して行い、`castore_validate_chain` の中ではすべての証明書とアンカーに対して行う。

| 役割 | 誰が実行するか |
|---|---|
| サーバー | SDK はどちらの検査も行わない。呼び出し側が用意する |

## 4. サーバーが提示する証明書

### 4.1 既定の自己署名証明書

チェーンを渡さない構成(`wired_server_init_in.chain_count` が 0)では、サーバーは `cert_seed` から P-256 の自己署名証明書を作って提示する。この証明書はサーバーをどの身元にも結び付けない(RFC 9846 F.9)。本番では、CA が発行したチェーンを読み込む。

### 4.2 読み込むチェーンの条件

運用者のチェーンは、読み込むときに `chainpol_ok` と `chainpol_key_ok` で次の条件を確かめる(RFC 9846 4.5.1.2、4.4.3)。

| 対象 | 条件 |
|---|---|
| リーフの keyUsage | あれば digitalSignature を含む |
| リーフの鍵 | P-256 の鍵である。サーバーは CertificateVerify を ecdsa_secp256r1_sha256 だけで署名するため、RSA、P-384、P-521、Ed25519、X25519、X448 の鍵は拒否する |
| リーフの公開鍵 | `cert_seed`(読み込んだ秘密鍵)の公開鍵と一致する |
| 各証明書の署名 | SHA-256、SHA-384、SHA-512 を使う署名(ECDSA、RSA PKCS#1、RSASSA-PSS)か Ed25519 |
| 末尾の自己発行の証明書(トラストアンカー) | 署名のアルゴリズムを問わない。SHA-1 の署名を受け付けるのはこの証明書だけである |

拒否したときの動作は、読み込む経路で異なる。

| 経路 | 拒否したときの動作 |
|---|---|
| `wired_server_run` の起動(`srvrun_own_config`) | `certificate chain refused: ` に下の理由を続けた行をログに出し、設定を受け付けない。ビルドの種類によらず出す |
| SIGHUP による再読み込み(`wired_certreload_load`) | 0 を返し、読み込み済みのチェーンと鍵を使い続ける。`cert reload failed (bad file, or the chain was refused: ...), keeping previous identity` をログに出す |
| サンプルの起動(`wired_certreload_load_or_selfsigned`) | `certreload: bad cert/key file, or the chain is refused: ` に下の理由を続けて終了する |

ログに出す理由は `CHAINPOL_REFUSAL`(`chainpol.h`)の次の文である。

```text
the leaf key is not the P-256 key of the private key, its keyUsage lacks digitalSignature, or a signature other than SHA-256/384/512 or Ed25519
```

テスト: `test_chainpol_refuses_leaf_ku`、`test_chainpol_refuses_agreement_leaf`、`test_chainpol_refuses_x448_leaf`、`test_chainpol_refuses_non_p256_leaf`、`test_chainpol_key_matches_seed`、`test_srvrun_own_config_refuses_foreign_seed`、`test_certreload_mismatched_key_fails`、`test_chainpol_refuses_sha1`、`test_chainpol_anchor_exception`、`test_srvrun_own_config_refuses_sha1_chain`、`test_certreload_sha1_chain_keeps_store`。台帳は [rfc9846.md](../features/rfc9846.md) の 9846-153 である。

### 4.3 `wired_server_init` に渡すチェーン

`wired_server_init` はチェーンを検査しない。`wired_server_init_in.chain` を直接渡す呼び出し側は、4.2 の条件を満たすチェーンを渡す。`wired_server_run` と `wired_certreload_load` を通したチェーンは、4.2 の検査を受ける。

## 5. 既知の制限

- 失効確認は実装していない([脅威モデル](threat-model.md) の 3.1)。
- URI SAN の名前制約は URI のパターン照合をせず、一律に拒否する(fail closed)。テスト: `test_ncsan_uri_excluded_with_uri_san_rejects`。

層ごとの既知の制限は [既知の制限](limitations/README.md) にある。
