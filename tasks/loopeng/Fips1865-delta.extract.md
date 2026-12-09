# 抽出台帳: Fips1865-delta (FIPS 186-4 → FIPS 186-5 の差分)

元仕様: NIST FIPS 186-5 Digital Signature Standard (2023-02-03) `tasks/specs/fips186-5.txt`
(pdftotext -layout)。比較元 NIST FIPS 186-4 `tasks/specs/fips186-4.txt`。
依存仕様: NIST SP 800-186 (2023-02) `tasks/specs/sp800-186.txt`(曲線 §3.2・公開鍵検証 App. D.1・点圧縮 D.2・変換 F.1)、
NIST SP 800-131A Rev. 2 `tasks/specs/sp800-131Ar2.txt`(署名の鍵長 Table 2・§3、ハッシュ §9)。
現行台帳 `docs/features/fips186-4.md`(F186-001..029)。行番号は特記なければ fips186-5.txt の行。
走査アンカー: 186-5 の目次(§1-§7, App. A-E)全節 × 規範語(shall / should / may)。
差分の起点は 186-5 App. E「Revisions」(L3551-3575)。各節を 186-4 の対応節と突き合わせた。
範囲: SDK が実装する(または依存として実装すべき)ものに限る。ECDSA P-256 署名と P-256/P-384/P-521 検証
(`src/crypto/asymmetric/ecc/p256sign`, `p256`, `p384`, `p521`)、RSA PKCS#1 v1.5 / PSS 検証
(`src/crypto/asymmetric/rsa/`)、Ed25519(`src/crypto/asymmetric/ecc/ed25519/`、本番は検証のみ)、
証明書側の鍵・署名アルゴリズム判定(`src/crypto/pki/`)、署名鍵の読み込み(`src/crypto/pki/encoding/eckey/`)。

未取得: NIST SP 800-89(§3.1/§3.3 の保証の方法)。保証は 186-4 台帳と同じく対象外(F186-021/022)なので、
どの S-ID の判断もこれに依存しない。

各 ID は元仕様の最小単位1つ。EARS へ変換し終えたら `[x]`。EARS には R 番号を振り、マトリクスから引く。
S-029 はレビュー指摘で追加した(番号は末尾に足し、既存 ID は振り直さない)。

## 変更なし・持ち越し(S-ID を立てない)

§6.1.1 曲線より弱いハッシュは shall not(186-4 §6.1.1 と同文。F186-028 は ECDSA 側を chainverify_ecdsa.c:68-81 の
min_hash 表と :107 の `hash.n >= cv->min_hash` が強制し、test_chainverify_hash_strength(chainverify_test.c:99)が固定 → 新台帳へは [x] で写す。
RSA 側の should は持ち越しの未解決のまま) /
§6.4 同強度推奨・弱ハッシュ ordinarily should not / §5.1 RSA の弱ハッシュ should(186-4 §5.1 と同旨) /
§6.4.2 step 1 r,s∈[1,n-1](F186-016/017) / step 3 ハッシュ左端 len(n) ビット(F186-013) /
step 6 R1=無限遠で reject・step 9 r≡x(R1) mod n(F186-019) / §6.2・§6 ECDSA 鍵の他用途禁止(F186-006) / §5.1 RSA 鍵の他用途禁止 /
§5.4(c) PKCS1-v1.5 は承認ハッシュのみ(186-4 §5.5(b), F186-025) / §5.4(d) 2 素数 / §6.3 k^-1 計算(付録 C.1→B.1 に改番のみ, F186-009) /
§3.1・§3.3・§6.5 保証(SP 800-89 参照、対象外のまま, F186-021/022) / §6.1.2・§6.2.2 鍵とドメインパラメーターの結び付け /
App. B.2 ビット列・整数変換 / §5.2 鍵管理(運用者側) /
§6.4.1 step 7・§6.4.2 step 8 の座標→整数変換(SP 800-186 F.1 L2539-2550: 奇素数体では x = a そのまま。186-4 も同じ。
SDK は p256_fp_reduce_n(sign.c:19)等で x mod n を取る) /
SP 800-186 D.2.1 点圧縮(L2346-): 186-4 では X9.62 側。SDK は SPKI の圧縮形を復元(ec_pubkey.c:103-108 で x < p を検査、
ec_pubkey_p384.c:86-100 で x < p と曲線上を検査)。復元した点は y を計算で得るので座標範囲内・曲線上が構成上成立。
削除(SDK 非実装のため要件なし): ANS X9.31 RSA 署名(App. E L3558)、RSA/DSA の 186-4 付録 B.3 の 1024 ビット系表、
186-4 §5.5(e) の nlen=1024・hLen=64 の sLen ≤ hLen-2 特例。

## 台帳

### 全体・文書

- [x] S-001 §1 L340-342, 告示 12 L151-157, App. E 「This standard supersedes FIPS 186-4 ... FIPS 186-4 will be withdrawn」(1 年後 = 2024-02 に廃止)
      → R-001 The SDK documentation and code comments SHALL cite FIPS 186-5 (not the withdrawn FIPS 186-4) for every requirement that 186-5 carries. (ubiquitous)
      現状(2026-12-09 計数、コマンドは機械検査節):
      src: "FIPS 186-4" 41 行 / 30 ファイル。tests: "FIPS 186-4" 29 行 / 20 ファイル("186-4" で数えると 36 行 / 22 ファイル)。
      docs: 15 行 / 6 ファイル(features/README.md、features/fips186-4.md、features/rfc5758.md:30,55、features/FORMAT.md、
      design/specs.md:136、security/limitations/crypto.md:248-252)。
      決定: 設計メモ D-S001。

### ECDSA 署名(P-256, p256sign)

- [x] S-002 §1(2) L331-332, §6.3 L1260, §6.3.2 L1277-1286, §6.4 item 5 L1296 「deterministic ECDSA is also approved ... (not needed for deterministic ECDSA)」
      → R-002 The P-256 signer SHALL derive k by the deterministic ECDSA method of 186-5 §6.3.2 / App. A.3.3, without an approved RBG. (ubiquitous)
      現状: 承認された方式を、記録した逸脱 2 件(D-S005 再抽選、D-S006 low-S)付きで使う。`p256sign_sign` は RFC 6979 で k を導出
      (sign.c:67-78, rfc6979.c:102-115)。186-4 では未承認で既知の逸脱 F186-029 と limitations/crypto.md §3.7 に記録していた。
      low-S の固定は p256sign_test.c:14-15(A.2.5 の s を n - s_rfc に置き換えた期待値)。

- [x] S-003 App. A.3.3 L2412-2413 「HMAC_DRBG shall be used with the same hash function as the one used to process the message M」
      → R-003 The deterministic k generator SHALL instantiate HMAC_DRBG with the same hash that produced the signed digest. (ubiquitous)
      → R-004 Every caller of p256sign_sign SHALL hash the signed content with SHA-256, the hash fixed in the HMAC_DRBG. (ubiquitous)
      現状: HMAC-SHA256 固定(rfc6979.c:44-45, 65-66, 87)。呼び出し元は 2 箇所で、どちらも SHA-256 で digest を作る:
      cvecdsa.c:18-19(wired_sha256 → p256sign_sign)、p256cert.c:19。適合(新しい呼び出し元を足すときは同じ監査が要る)。

- [x] S-004 App. A.3.3 steps 1.1-1.9, 4 L2434-2465 「seed_material = d || H(octets, B.2.4 with modulus n) ... While (k = 0) OR (k ≥ n)」
      → R-005 WHEN generating a deterministic k the signer SHALL seed HMAC_DRBG with int2octets(d) || bits2octets(H) and SHALL redraw while k ∉ [1, n-1]. (event)
      現状: ps_hash_mod_n(rfc6979.c:21-26)+ ps_mix ×2(rfc6979.c:40-46, 108-114)、ps_k_in_range で範囲外を棄却(rfc6979.c:51-58)。
      RFC 6979 A.2.5 ベクター一致(rfc6979_test.c test_rfc6979_sample_k, test_rfc6979_k_in_range_boundaries)。
      int2octets(d) は d < n を前提とする(step 1.1)→ S-029。

- [x] S-005 §6.4.1 step 11 L1349-1350, L1363-1366, 脚注 16 L2480-2483 「If r = 0 or if s = 0, and k was generated deterministically ... then output failure」
      → R-006 IF a deterministically generated k yields r = 0 or s = 0, THEN the signer SHALL draw the next RFC 6979 §3.4 candidate (recorded deviation from 186-5 step 11). (unwanted)
      現状: ps_k_suitable が r≠0 かつ s≠0 を判定し(sign.c:53-65)、不適なら rfc6979.c:84-94 のループが次の k を引く。
      `p256sign_sign` は常に 1(sign.c:77)。決定: 設計メモ D-S005(逸脱として記録し維持)。

- [x] S-006 §6.4.1 steps 8-9, 12 L1346-1351 「Compute s = k^-1 ⋅ (e + r ⋅ d) mod n ... Output (r, s)」
      → R-007 The signer SHALL output (r, min(s, n-s)) where s = k^-1 (e + r d) mod n (recorded deviation: low-S). (ubiquitous)
      現状: ps_low_s が s を min(s, n-s) に置換(sign.c:31-37, 71)。テスト p256sign_test.c:27-29(n/2)と test_p256sign_low_s(:94)。
      決定: 設計メモ D-S006(逸脱として記録し維持)。

- [x] S-007 §6.4.1 step 10 L1348, L1352-1356 「Securely destroy k and k^-1 ... k and k^-1 shall be protected from unauthorized disclosure and modification」
      → R-008 WHEN a function that holds k, k^-1, a value derived from k or d, the HMAC_DRBG Key/V, or a copy of d in a local returns, that function SHALL wipe those locals with bytes_wipe before returning. (event)
      現状: 未実装。呼び出し側は呼び出し先のスタックフレームに触れないので、所有する関数ごとに消す必要がある。秘密を持つローカル:
      - p256sign_sign: kb[32](sign.c:68)、ctx(rv・sv は公開値になるので対象外、hash・priv はポインター)
      - ps_k_suitable: e, eh, d, rd, sum(sign.c:55。d は秘密鍵のコピー、rd・sum は d 由来)
      - ps_compute_r: x, y(sign.c:16。y は k·G の y 座標)
      - ps_compute_s: k, kinv(sign.c:25)
      - mont_inv: e, acc, tbl[16](p256_field_fp.c:39。tbl は k^i の窓表、:24-30 の mont_inv_table が埋める)
      - p256fixed_mul_g: acc(p256fixed.c:119。k·G の途中結果)
      - p256fixed_step: nxt, tp(p256fixed.c:95。k·G の途中点)
      - p256fixed_madd: z1z1, u2, s2, h, rr, hh, v, t(p256fixed.c:65。途中点の座標から作る一時値)
      - p256fixed_select: m(p256fixed.c:52。k の 4 ビット桁から作るマスク。出力 x, y は呼び出し側 p256fixed_step のバッファー)
      - p256fixed_to_affine: zi, zi2(p256fixed.c:109)
      - p256sign_k_retry: k[32], v[32], hred[32](rfc6979.c:108。K・V は DRBG 状態)
      - ps_mix: msg[97](rfc6979.c:42。V || sep || d || H を保持)
      - ps_advance: msg[33](rfc6979.c:62。V を保持)
      - ps_gen_candidate: 出力 out への v のコピー(rfc6979.c:93。out は kb で p256sign_sign が消す)
      - hmac_sha256: kb[64], inner[32](hmac.c:48-49。kb は鍵 K、inner は K 由来)、feed_pad の b[64](:30。K ^ pad)
      消さないもの: 体演算の末端ヘルパー(mont_mul、mont_sqr4、p256_fp_mul_n 等)のローカルと、SHA-256 の W[] と連鎖状態
      (hmac.c:40, 50 の sha256_ctx を含む)。決定 D-S007 の範囲。
      `bytes_wipe`(common/bytes/util/bytes.h:128、volatile 書き込みで消去が最適化で消えない)は既にある。
      186-4 §6.3 は「保護」のみで破棄手順が無かった → 新規 SHALL。決定: 設計メモ D-S007(実装する)。

- [x] S-008 §6.3 L1264-1266, §6.4.1 L1354-1356 「k and k^-1 may be pre-computed if k is randomly generated」
      → R-009 The deterministic signer SHALL NOT pre-compute k or k^-1 independently of the message. (ubiquitous)
      現状: 事前計算なし(k はメッセージ毎に p256sign_k_retry 内で導出、sign.c:70)。適合。

- [x] S-009 §6 L1148-1156, §7.1 L1422-1428, §3.2 L852-856 「Care must be taken to protect implementations against ... side-channel attacks or fault attacks」/ 署名者は任意で自己検証 may
      → R-010 The signer SHALL keep secret-dependent arithmetic constant-time. (ubiquitous)
      現状: P-256 署名は定数時間(sign.c:13-14, 31-32, 49-52 の注記)。署名後の自己検証は実装していない。
      決定: 設計メモ D-S009。

- [x] S-029 §6.4.1 input 2 L1328 「Private key d in the interval [1, n−1]」、App. A.3.3 step 1.1 L2435-2436(int2octets は d < n を前提)
      → R-036 Before the signer first uses d, from any entry point, the system SHALL reject d = 0 or d ≥ n. (ubiquitous)
      → R-037 IF d = 0 or d ≥ n, THEN no signature SHALL be produced under that d, and a certificate reload carrying it SHALL fail and leave the previous key in use (fail closed). (unwanted)
      d の入口(すべて 32 バイトの生値。範囲を検査するものは無い):
      - 公開 API wired_srvboot_id.cert_seed(srvboot.h:32)。アプリが直接埋める。srvrun_own.c:60 がその値をコピーして保持
      - 公開 API wired_server_init_in.cert_seed(server.h:187)。wired_server_init(server.c:78-84)が sdrv_init_in.sign_priv へ渡す
      - デモ鍵 srvdemo.c:31(srvdemo が導出した seed)
      - PEM の再読み込み certreload.c:80 → wired_eckey_p256_priv(eckey.c:68)→ eckey_scalar(eckey.c:19-28、長さ 32 だけを見る)→ certreload.c:123
      d が署名に初めて使われる経路(sink):
      - sdrv_init(sdrv.c:178-193)が d を s->p256_priv に写し(:181)、自己署名なら sdrv_build_cert → p256cert_build(sdrv.c:47)で署名、
        以後ハンドシェイクごとに emit_certverify → cvecdsa_build(sdrv_flight_emit.c:120)で署名
      - certcache_build(certcache.c:28-38)は sdrv_init を通らず id->cert_seed で直接 p256cert_build(:38)を呼ぶ
      - 署名器への入口は p256cert.c:19(pc_sigval)と cvecdsa.c:19(cvec_sign)の 2 箇所で、どちらも p256sign_sign(sign.c:67)を呼ぶ
      全経路が d を署名に使う前に必ず通る単一の場所は p256sign_sign(sign.c:67、p256sign_k_retry を呼ぶ :70 の前)だけ。
      sdrv_init も srvboot_init も certcache_build を覆わない。
      現状: 未実装。署名時は ps_k_suitable が d を黙って mod n する(sign.c:59-60)一方、ps_build_seed は還元前の d を
      HMAC の seed に入れる(rfc6979.c:33)ので、d ≥ n のとき A.3.3 と異なる k になる。d = 0 なら公開鍵は無限遠点になる(sdrv.c:39, certcache.c:31)。
      p256sign_sign は常に 1(sign.c:77)、pc_sigval は void(p256cert.c:14)、cvec_sign の結果は cvecdsa_build が見ない(cvecdsa.c:43)。
      決定: 設計メモ D-S029。

### ECDSA 検証・曲線

- [x] S-010 §6.4.2 前文 L1375-1377 「The validity of the public key Q should also be checked (see Appendix D.1 of SP 800-186)」
      SP 800-186 App. D.1.1.1 (sp800-186.txt L2193-2206) 「If Q is the point at infinity, output REJECT ... Verify that x and y are integers in the interval [0, p−1] ... on Wa,b」
      → R-011 WHEN a public key Q is loaded for ECDSA verification the verifier SHALL apply SP 800-186 D.1.1.1 partial validation: Q not the identity, x and y in [0, p-1], Q on the curve. (event)
      → R-012 IF a coordinate of Q is ≥ p, THEN the verifier SHALL reject Q. (unwanted)
      現状: P-256 は ec_in_field(x,y < p)込みの ec_on_curve(p256_point.c:36-47, ecdsa_verify.c:10-15)。P-521 は fp521_lt + on_curve
      (p521/ecdsa_verify.c:21)。P-384 は p384_point_on_curve(p384_point.c:34-41)が曲線方程式だけを確かめ、SP 800-186 D.1.1.1 step 2 の
      範囲検査を持たない(SPKI 非圧縮経路 ec_pubkey_p384.c:102-107 は座標をそのまま渡す。圧縮経路は :91 で x < p を検査)。
      D.1.1.2 の全検証(nQ = ∅)は h = 1 の P 曲線では on-curve から従うので追加不要。
      決定: 設計メモ D-S010(P-384 に範囲検査を追加し、テストで固定)。

- [x] S-011 §6.1.1 Table 1 L1172-1192, App. A.3.1 step 1 L2359 「Check that N ≥ 224」/ SP 800-131Ar2 Table 2 (sp800-131Ar2.txt L696-727)
      → R-013 The ECDSA implementation SHALL support only curves with len(n) ≥ 224. (ubiquitous)
      → R-014 IF a certificate names an ECDSA curve other than P-256, P-384 or P-521, THEN the verifier SHALL reject it. (unwanted)
      現状: 186-4 は 160 ビット帯を含む 5 範囲。SDK は P-256/P-384/P-521 のみ(F186-001)。namedCurve の判定は spki.c:17-22 の OID 表と
      x509_is_p256/p384/p521(spki.c:62-72)。chainverify は chv_curve_find(chainverify_ecdsa.c:84-92)で表にない曲線を拒否、
      certverify は certverify.c:61, 69 で P-256/P-384 だけを通す。テスト: test_chainverify_unknown_curve(chainverify_test.c:196)。
      SP 800-131Ar2 は検証で ECDSA len(n) ≥ 224 を Acceptable、160..223 を legacy use とする。SDK は legacy を受けない。適合。

- [x] S-012 §6 L1137-1140, §6.1.1 L1197-1198, App. E L3561-3564, L3573-3575 「option to generate elliptic curves ... is removed ... binary curves ... deprecated」
      SP 800-186 Table 2 (L590-609)・§3.2.1.3-5 (L752-925)・§3.3 binary deprecated (L1210-1216)
      → R-015 The ECDSA implementation SHALL use only the SP 800-186 §3.2.1 domain parameters for P-256, P-384 and P-521 and SHALL NOT accept generated or explicit curve parameters. (ubiquitous)
      現状: 3 曲線の p, n, b, Gx, Gy を SP 800-186 の値と機械照合して全一致(出力と位置は機械検査節)。explicit パラメーターは
      chv_curve_of(chainverify_ecdsa.c:94-)が namedCurve 以外を拒否。二進体曲線は非実装。適合(引用先の差し替えは R-001)。

- [x] S-013 §6.1.1 L1197-1198 / SP 800-186 Executive Summary (L351-352)・App. H.2 (L3000-3004) 「secp256k1 ... is allowed to be used for blockchain-related applications」
      → R-016 The SDK SHALL NOT present BIP-340 Schnorr over secp256k1 as a FIPS 186-5 signature algorithm. (ubiquitous)
      現状: `src/crypto/asymmetric/ecc/secp256k1/`, `bip340/` は Nostr 用 Schnorr。SP 800-186 は secp256k1 曲線をブロックチェーン用途に限って許すが、
      BIP-340 Schnorr は 186-5 の 3 方式(RSA/ECDSA/EdDSA)のいずれでもない。決定: FIPS 186-5 範囲外として新台帳の対象外節に理由付きで記録。

- [x] S-014 §6.4 L1294, L1299-1302, §5.4(b) L1056-1060, §5.4.1 L1111-1121 「An approved hash function or an XOF shall be used ... SHAKE128 or SHAKE256 ... 256 or 512 bits」
      → R-017 WHERE SHAKE is supported for ECDSA or RSASSA-PSS, the implementation SHALL use 256-bit SHAKE128 or 512-bit SHAKE256 output. (optional)
      → R-018 IF a certificate signature algorithm names ECDSA or RSASSA-PSS with SHAKE, THEN the verifier SHALL reject it as unsupported. (unwanted)
      現状: src に SHAKE 実装なし(grep "shake" 0 件)。sigalgoid.c の表(L24-51)に SHAKE 系 OID なし → sao_table_find が 0(sigalgoid.c:57-67)。
      決定: 非対応を維持(TLS 1.3 の SignatureScheme に ECDSA/PSS+SHAKE は無い。新規 MAY)。

- [x] S-030 SP 800-131Ar2 §9 L1256-1266 「SHA-1 for digital signature verification: ... SHA-1 is allowed for legacy use」
      → R-038 IF a certificate signature algorithm uses SHA-1, THEN the verifier SHALL reject it. (unwanted)
      現状: sigalgoid.c の表(L24-51)に sha1WithRSAEncryption / ecdsa-with-SHA1 なし → 未知 OID として拒否(sigalgoid.c:57-67)。
      186-5 §5.4(c)・§6.4 の「承認ハッシュ」で SHA-1 を検証に使うのは 131Ar2 の legacy use のみ。決定: legacy use は採らない。

### RSA 検証

- [x] S-015 §5.4(g) L1066-1071 「sLen shall satisfy 0 ≤ sLen ≤ hLen ... This inequality shall also be checked during the signature verification process」
      → R-019 WHEN verifying RSASSA-PSS the verifier SHALL reject the signature if the salt length exceeds hLen of the expected hash. (event)
      現状: emsa_pss_verify は cfg->salt_len 位置の 0x01 を確認するので回収 sLen = cfg->salt_len(pss.c:36-44, 101-110)。
      cfg->salt_len ≤ cfg->h.len の検査は無い(pss_room_ok pss.c:64-66 は emLen 側のみ)。呼び出し側は sLen=hLen に固定
      (rsa_pss_verify.c:106, sigalgoid_pss)。F186-026 が [~] のまま。決定: 設計メモ D-S015(検証器で拒否を実装)。

- [x] S-016 §5.4(h) L1072-1106, 脚注 7 L1077-1079, L1126-1127 「the algorithm identifier extracted from DigestInfo shall be examined ... length of the digest value ... shall be ... equal」
      → R-020 WHEN verifying RSASSA-PKCS1-v1_5 the verifier SHALL accept only if the DigestInfo algorithm identifier and digest length match the expected hash. (event)
      現状: 再エンコードして EM 全体を定数時間比較(rsa_verify.c:49-62, 122-132。比較は ct_equal :72-78)。脚注 7 により (h) は
      復号方式にだけ掛かり、比較方式では期待ハッシュの DigestInfo を自前で組むため OID・長さ一致が構成上成立。適合(F186-027 の引用を §5.5(f)→§5.4(h) に更新)。

- [x] S-017 §5.1 L974-976 「a modulus whose bit length is an even integer and greater than or equal to 2048 bits」(186-4: 1024/2048/3072)
      SP 800-131Ar2 Table 2 (L708-727)・§3 verification (L762-781) 「RSA: len(n) ≥ 2048 Acceptable ... 1024 ≤ len(n) < 2048 Legacy use」
      → R-021 IF an RSA public key modulus is shorter than 2048 bits, THEN the verifier SHALL reject the key. (unwanted)
      → R-022 The verifier SHALL accept moduli of 2048 bits or more up to its supported maximum, without requiring an even bit length. (ubiquitous)
      現状: SPKI で 256 オクテット下限(rsa_pubkey.c:46-58)。先頭オクテット非零なので 2041-2047 ビットの法も通る。偶数ビット長の検査なし。
      上限は BN_LIMBS*8 オクテット(rsa_verify.c:90, rsa_pss_verify.c:49)。ビット長を数える関数は SPKI 側にまだ無い(予定。
      rsa_pss_verify.c:30-36 の rsa_modbits は PSS 内部の static)。186-5 の偶数・2048 の規定は鍵生成側、検証側の基準は
      SP 800-131Ar2 の len(n) ≥ 2048(legacy use の 1024..2047 は受けない)。決定: 設計メモ D-S017。

- [x] S-018 §5.4(e) L1063 「The exponent e shall be an odd, positive integer such that 2^16 < e < 2^256」(186-4 は付録 B.3.1 の鍵生成基準のみ)
      → R-023 IF an RSA public exponent is even or outside (2^16, 2^256), THEN the verifier SHALL reject the signature. (unwanted)
      現状: SPKI は奇数かつ 3 ≤ e < 2^64 を受理(rsa_pubkey.c:62-73)が、検証プリミティブは e = 65537 のみ受理
      (rsa_e_is_f4 rsa_verify.c:69, 112; rsa_pss_verify.c:52)。使用時点で適合。テスト test_rsa_e_gate(rsa_verify_test.c:121)。

### DSA

- [x] S-019 §1 L340-342, §4 L945-949, App. E L3554-3557 「This standard no longer approves the DSA for digital signature generation. However, the DSA may be used to verify signatures generated prior」
      → R-024 The SDK SHALL NOT generate DSA signatures. (ubiquitous)
      → R-025 IF a certificate or handshake presents a DSA signature algorithm, THEN the verifier SHALL reject it. (unwanted)
      現状: DSA 実装なし。sigalgoid.c の表(L24-51)に id-dsa-with-sha* なし → 未知 OID として拒否(sigalgoid.c:57-67)。
      決定: 旧署名の検証 may は採らない(TLS 1.3 / 現行 PKI 用で DSA 証明書を扱う理由がない)。

### EdDSA(186-5 新規 §7)

- [x] S-020 §7.1 L1415-1441 「For Ed25519, SHA-512 shall be used」+ パラメーター(c=3, b=256)/ SP 800-186 Table 2 Edwards25519 → EdDSA (L609)
      → R-026 The Ed25519 implementation SHALL use Edwards25519 with SHA-512 as H. (ubiquitous)
      現状: SHA-512(ed25519_sign.c:79-88, ed25519_sign_sc.c:76-83)、L 定数(ed25519_sign.c:10-14)。rfc8032.md 8032-001/002 [x]。適合。

- [x] S-021 §7.1 L1437, §7.6 input 4 L1520-1521, §7.7 input 4 L1563-1564 「For Ed448, SHAKE256 ... context ... maximum length of 255 octets」
      → R-027 IF a peer offers an Ed448 key or signature, THEN the SDK SHALL reject it as unsupported. (unwanted)
      現状: Ed448 と SHAKE256 は未実装。sigalgoid.c の表に id-Ed448 なし → 署名アルゴリズムとして拒否。spki.c:30, 58-60 は id-Ed448 を
      SPKI の鍵種別として認識するが、使い道は pathvalidate.c:171-173 の keyUsage 判定だけで署名検証には繋がらない。
      決定: 設計メモ D-S021(対象外)。

- [x] S-022 §7.2 L1443-1462, §7.3 L1464-1491 「If the resulting value is ≥ p, decoding fails ... no square root ... if x = 0 and x0 = 1, point decoding fails」
      → R-028 IF an encoded point has y ≥ p, has no square root, or has x = 0 with x0 = 1, THEN the decoder SHALL fail. (unwanted)
      現状: y_is_canonical(ed25519_field_ed.c:80-94)、decode_xy(:96-106)の recover_x 失敗、decode_sign_fails(:56-59)。
      rfc8032.md 8032-006/007 [x]。SP 800-186 D.1.3.1 の部分検証(座標が [0, p-1]、曲線上)を満たす。適合。

- [x] S-023 §7.7 step 1 L1569-1571 「Verify that the integer t is in the range of 0 ≤ t < n ... If any of the decodings fail, output "reject"」
      → R-029 IF S ≥ n or R or Q fails to decode, THEN the verifier SHALL reject the signature. (unwanted)
      現状: S < L 検査(ed25519_sign_sc.c:117-119)、Q デコード(:120-122)、R デコード(ed25519_sign.c:106-112)。8032-013/018 [x]。適合。

- [x] S-024 §7.7 step 3 L1576-1578, input 3 L1562 「[2^c t]G = [2^c]R + [2^c u]Q' ... sufficient, but not required, to instead check [t]G = R + [u]Q'」/「Q that is valid for domain parameters D」
      SP 800-186 D.1.3.2 (L2285-2298) 「If Q = (0,1), output REJECT. Verify that n Q = (0,1)」
      → R-030 The verifier SHALL accept only if the cofactorless equation [S]B = R + [k]A holds. (ubiquitous)
      → R-031 IF A or R is a small-order point, THEN the verifier SHALL reject the signature. (unwanted)
      現状: 余因子なし式 + A・R の小位数点拒否(ed25519_sign.c:98-103, 118-130)。テスト ed25519_sign_test.c:116
      (test_ed25519_verify_rejects_small_order_key)、:129(test_ed25519_verify_rejects_small_order_r)。
      SP 800-186 との関係: A は D.1.3.1 部分検証(S-022)+ 小位数拒否。D.1.3.2 の全検証(nQ = 単位元)は混合位数の A も拒否するが、
      SDK は小位数(純ねじれ)のみ拒否 → 部分検証より厳しく全検証より緩い。R の小位数拒否は 186-5 に無い追加の拒否。
      決定: 設計メモ D-S024(厳しい側を維持して記録)。

- [x] S-025 §7.4 L1493-1504, App. A.2.3 step 1 L2298-2300 「public keys have exactly b bits ... signatures have exactly 2b bits ... Obtain a string of b bits from an approved DRBG」
      → R-032 WHERE the SDK generates an Ed25519 key pair, it SHALL take the 32-byte private key from an approved DRBG of ≥ 128-bit strength. (optional)
      → R-039 IF an Ed25519 public key is not 32 octets or a signature is not 64 octets, THEN the verifier SHALL reject it. (unwanted)
      現状: 鍵生成: ed25519_keypair / ed25519_sign は呼び出し側の seed を受けるだけ(ed25519_sign_sc.c:58-106)。本番の呼び出し元なし
      (使用は tests/crypto/bssl_ed25519_test.c:37 等)。本番は検証専用。長さ: certverify.c:141(鍵 32+1)、:160(署名 64)、
      chainverify.c:150-152(chv_ed25519_shape)。決定: 鍵生成は対象外(ECDSA と同じ扱い、F186-007 相当)。長さ検査は適合。

- [x] S-026 §7.6 L1511-1555 「r = SHA-512(hdigest2 || M) ... digest = SHA-512(R || Q || M) ... S = (r + digest × s) mod n」
      → R-033 WHEN signing with Ed25519 the signer SHALL compute R and S as in 186-5 §7.6 (= RFC 8032 §5.1.6). (event)
      現状: ed25519_sign(ed25519_sign_sc.c:85-106)、RFC 8032 TEST 1-3/1024/SHA(abc) 一致(8032-010/011/016/017 [x])。本番未使用。適合。

- [x] S-027 §7.8 L1581-1689 「HashEdDSA ... Ed25519ph and Ed448ph ... dom2(1, context)」
      → R-034 IF a signature is presented as Ed25519ph or Ed448ph, THEN the verifier SHALL reject it as unsupported. (unwanted)
      現状: 未実装。X.509(RFC 8410)と TLS 1.3 は PureEdDSA のみで、ph の OID・SignatureScheme が無く到達経路なし。
      決定: 対象外(186-5 §7.8.3: 衝突耐性を失うので採る利点も小さい)。

- [x] S-028 §7.5 L1506-1509 → §6.2.2, §6.2 L1237-1238 「Key pair management requirements for EdDSA are the same as for ECDSA」
      → R-035 The SDK SHALL use an Ed25519 key only for Ed25519 signature verification and never for X25519 key agreement. (ubiquitous)
      現状: Ed25519 公開鍵は証明書の SPKI からのみ取り出し検証に使う(certverify.c:140-166, chainverify.c:149-158)。X25519 は別鍵。適合。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | R-001 | - (文書) | - (文書の引用の差し替え。grep の計数が 0 になることで確かめる) |
| S-002 | R-002 | - (状態なし) | rfc6979_test: test_rfc6979_sample_k; p256sign_test.c:14-15 の期待値 |
| S-003 | R-003, R-004 | - (状態なし) | - (呼び出し元 2 箇所の監査で確かめる。実行時に観測できる性質ではない) |
| S-004 | R-005 | - (状態なし) | rfc6979_test: test_rfc6979_k_in_range_boundaries |
| S-005 | R-006 | - (状態なし) | p256sign_test: test_p256sign_s_zero_candidate_unsuitable(:153)。r=0 側は到達確率 ~2^-256 で発火不能 |
| S-006 | R-007 | - (状態なし) | p256sign_test: test_p256sign_low_s(:94)、PS_NHALF(:27-29) |
| S-007 | R-008 | - (状態なし) | - (プロセス内では検査しない: レビューで確認。返った後のフレームを読むのは未定義動作で、本体にテスト用フックを足さない。D-S007) |
| S-008 | R-009 | - (状態なし) | - (事前計算の API が存在しないことは API の形で決まり、テストで観測する対象がない) |
| S-009 | R-010 | - (状態なし) | 既存の定数時間テスト(p256_ct_public による declassify の範囲) |
| S-010 | R-011, R-012 | - (状態なし) | 書く: P-384 で x = p / y = p の公開鍵を拒否、x = p-1 系の正常鍵は受理 |
| S-011 | R-013, R-014 | - (状態なし) | chainverify_test: test_chainverify_unknown_curve(:196) |
| S-012 | R-015 | - (状態なし) | p256/p384/p521_point_test(G が曲線上・nG = 無限遠)+ 機械検査節の定数照合 |
| S-013 | R-016 | - (文書) | - (文書上の分類。コードの振る舞いは変わらない) |
| S-014 | R-017, R-018 | - (状態なし) | 書く: sigalgoid で id-ecdsa-with-shake256 等が lookup 0 |
| S-015 | R-019 | - (状態なし) | 書く: sLen = hLen 受理 / hLen+1 拒否 |
| S-016 | R-020 | - (状態なし) | rsa_verify_test, wyc_rsa_pkcs1_test |
| S-017 | R-021, R-022 | - (状態なし) | 書く: 2047 ビット法の拒否 / 2048 ビット法の受理 / 2049 ビット(奇数長)法の受理 |
| S-018 | R-023 | - (状態なし) | rsa_verify_test: test_rsa_e_gate(:121) |
| S-019 | R-024, R-025 | - (状態なし) | 書く: sigalgoid で id-dsa-with-sha256 が lookup 0 |
| S-020 | R-026 | - (状態なし) | rfc8032 系テスト(8032-001/002) |
| S-021 | R-027 | - (状態なし) | 書く: sigalgoid で id-Ed448(1.3.101.113)が lookup 0、TLS の ed448(0x0808)が CertificateVerify で拒否 |
| S-022 | R-028 | - (状態なし) | rfc8032 系テスト(8032-006/007) |
| S-023 | R-029 | - (状態なし) | rfc8032 系テスト(8032-013/018) |
| S-024 | R-030, R-031 | - (状態なし) | ed25519_sign_test.c:116, :129 |
| S-025 | R-032, R-039 | - (状態なし) | R-032: - (鍵生成は対象外で本番コードなし)。R-039: 書く(31/33 バイト鍵・63/65 バイト署名の拒否) |
| S-026 | R-033 | - (状態なし) | bssl_ed25519_test |
| S-027 | R-034 | - (状態なし) | - (ph の OID も SignatureScheme も存在せず、入力として与える手段がない) |
| S-028 | R-035 | - (状態なし) | - (API の形による性質。Ed25519 鍵を X25519 に渡す経路がコードに無い) |
| S-029 | R-036, R-037 | - (状態なし) | 書く: p256sign_sign が d = 0、d = n、d = n+1 で 0 を返し署名しない、d = 1 と d = n-1 は署名する。cert_seed に範囲外の d を入れた server init で証明書・CertificateVerify が作られない。certreload で範囲外の鍵の読み込みが失敗し旧鍵が残る |
| S-030 | R-038 | - (状態なし) | 書く: sigalgoid で sha1WithRSAEncryption / ecdsa-with-SHA1 が lookup 0 |

形式手法の列: どの要件も状態遷移・並行を持たないため TLA+ は不要。Lean も、この差分には新しい暗号的不変条件が無いので不要(TDD 層)。
S-029 の「再読み込み失敗で旧鍵が残る」は certreload の状態を持つが、成功/失敗の 2 分岐で TLA+ に載せる規模ではない。

## 機械検査(2026-12-09)

ID の数と欠番:

```
$ python3 -I tasks/loopeng/fips1865-srcheck.py tasks/loopeng/Fips1865-delta.extract.md
  (「## 台帳」節の `- [x] S-NNN` 行と `→ R-NNN` を数え、1..max の欠番・重複とマトリクスの欠落を出す)
S: 30 checked, 0 open, max S-030, gaps [], dup []
R: 39, max R-039, gaps [], dup []
matrix rows: 30, S missing from matrix [], R missing from matrix []
```

R-001 の計数:

```
$ grep -rn 'FIPS 186-4' src | wc -l ; grep -rl 'FIPS 186-4' src | wc -l
41
30
$ grep -rn 'FIPS 186-4' tests | wc -l ; grep -rl 'FIPS 186-4' tests | wc -l
29
20
$ grep -rn '186-4' tests | wc -l ; grep -rl '186-4' tests | wc -l
36
22
$ grep -rln 'FIPS 186-4\|fips186-4' docs
docs/features/README.md
docs/features/fips186-4.md
docs/features/rfc5758.md
docs/features/FORMAT.md
docs/design/specs.md
docs/security/limitations/crypto.md
```

曲線定数(SP 800-186 §3.2.1.3-5 の 16 進表記を 64 ビットごとに切り、各 limb が曲線ディレクトリ内に現れるかを照合。位置は特徴的な limb の行):

```
P-256 p  OK  p256_field.c:8,19
P-256 n  OK  p256_field.c:11,27
P-256 b  OK  p256_point.c:7-8
P-256 Gx OK  p256_point.c:11-12
P-256 Gy OK  p256_point.c:13-14
P-384 p  OK  p384_field.c:5,15
P-384 n  OK  p384_field.c:8-9,24
P-384 b  OK  p384_point.c:6-8
P-384 Gx OK  p384_point.c:11-12
P-384 Gy OK  p384_point.c:13-14
P-521 p  OK  p521_field.c:5-6(~0ULL ×8 + 0x1ff)
P-521 n  OK  p521_field.c:9-11
P-521 b  OK  p521_point.c:12-13
P-521 Gx OK  p521_point.c:17-19
P-521 Gy OK  p521_point.c:22-24
```

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001..S-030、R-001..R-039。機械検査節の出力)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: §1(S-001,002,019) §2 用語(要件なし) §3(持ち越し, S-009) §4(S-019)
      §5.1(S-017, 持ち越し) §5.2-5.3(持ち越し) §5.4(a)(d)(f)(鍵生成・RBG は対象外のまま) (b)(S-014) (c)(持ち越し) (e)(S-018) (g)(S-015) (h)(S-016) §5.4.1(S-014)
      §6 前文(S-009,012) §6.1-6.1.2(S-011,012, 持ち越し) §6.2(S-028, 持ち越し) §6.3(S-002,007,008) §6.4(S-002,014) §6.4.1(S-005,006,007,029) §6.4.2(S-010, 持ち越し) §6.5(持ち越し)
      §7.1(S-020,021) §7.2-7.3(S-022) §7.4(S-025) §7.5(S-028) §7.6(S-026) §7.7(S-023,024) §7.8(S-027)
      App. A.1(RSA 鍵生成: 対象外) A.2.1-2(ECDSA 鍵生成: 対象外) A.2.3(S-025) A.3.1-3.2(乱数 k: 非使用) A.3.3(S-003,004,029) A.4(鍵生成用: 対象外)
      App. B.1-B.2(持ち越し) B.3-B.10・C(素数生成: 対象外) D(参考文献) E(差分の起点)
      SP 800-186: Table 2(S-012,013,020) §3.2.1.3-5(S-012) §3.3(S-012) D.1.1(S-010) D.1.3(S-022,024) D.2.1(持ち越し) F.1(持ち越し) H.2(S-013)。
      SP 800-131Ar2: Table 2・§3(S-011,017) §9 SHA-1(S-030)。
- [x] 信頼境界: (1) ネットワークから来る署名値・公開鍵(証明書 SPKI、CertificateVerify)→ 検証器(ECDSA/RSA/Ed25519)。
      (2) アプリ・運用者が渡す秘密鍵 d → P-256 署名器。入口は 4 つ: 公開 API wired_srvboot_id.cert_seed(srvboot.h:32、
      srvrun_own.c:60 がコピー)、公開 API wired_server_init_in.cert_seed(server.h:187)、デモ鍵(srvdemo.c:31)、
      PEM 再読み込み(certreload.c:80 → eckey.c:68 → certreload.c:123)。sink は sdrv_init(sdrv.c:181 → :47, sdrv_flight_emit.c:120)と
      certcache_build(certcache.c:38)で、すべて p256sign_sign(sign.c:67)に至る。
      (3) 署名器 → ネットワーク(署名値の公開)。
- [x] STRIDE を信頼境界ごとに当てた
      境界(1) 検証入力:
      - S なりすまし: S-010(公開鍵の範囲検査)、S-015(PSS sLen)、S-019/S-021/S-027/S-030(未対応方式の拒否)、S-024
      - T 改ざん: 署名改ざん拒否は持ち越し(F186-014/015)。S-016(DigestInfo)、S-023(S < n・デコード失敗)、S-025(長さ)
      - R 否認: 該当なし: 検証プリミティブは入力を受けて真偽を返すだけで、誰が何を送ったかの記録を持たない。否認防止の証跡は上位の PKI・運用者のログが担う(§3.3 保証、対象外)
      - I 情報漏洩: 該当なし: 検証の入力(公開鍵・署名・ハッシュ)はすべて公開値で、秘密を扱わない(p256/ecdsa_verify.c:6-7 の注記どおり可変時間で可)
      - D サービス拒否: S-017(法の上限 BN_LIMBS*8 で計算量を有界化)、S-018(e=65537 固定で modexp を有界化)
      - E 権限昇格: S-010/S-024(不正な鍵での受理 = 認証突破)、S-011(弱い曲線の受理)、S-017(短い法の受理)
      境界(2) 秘密鍵 → 署名器:
      - S なりすまし: S-029(範囲外の d では署名が意図した公開鍵に対応しない。4 つの入口すべてについて署名器の手前で拒否)。鍵の由来の保証は §3.1 / SP 800-89 の運用者側(F186-021、対象外)
      - T 改ざん: S-029(鍵ファイルの書き換えや cert_seed の誤設定で d = 0 や d ≥ n が入る。署名器で拒否、再読み込みは読み込み段でも拒否)、S-009(fault 注入。定数時間を維持、自己検証は入れない)
      - R 否認: 該当なし: 署名器は署名を返すだけで操作記録を持たない。鍵の読み込みや交換の記録は certreload を使う運用者のログの役目
      - I 情報漏洩: S-007(k・k^-1・d のコピー・DRBG 状態の残留)、S-009(サイドチャネル)、S-008
      - D サービス拒否: S-005(再抽選ループは確率上有限)、S-029(不正な鍵の読み込み失敗で旧鍵を使い続け、署名が止まらない)
      - E 権限昇格: 該当なし: 署名器は権限を判定しない。鍵を渡せる者は既に署名権限を持つ
      境界(3) 署名値の公開:
      - S なりすまし: 該当なし: 署名値は送る側が作る公開値で、この境界で相手を確かめる処理はない
      - T 改ざん: 該当なし: 送った後の改ざんは受信側の検証(境界(1)に相当する相手側の処理)が見つける
      - R 否認: 該当なし: 署名値そのものが署名者の証跡で、送信側で追加に残すものはない
      - I 情報漏洩: S-006(low-S の選択は定数時間 cmov、sign.c:31-36)、S-002(決定的 k は乱数品質に依存しない)
      - D サービス拒否: 該当なし: 署名値は固定長(DER で最大 72 オクテット、p256cert.c:12)で、送り先の資源を増やさない
      - E 権限昇格: 該当なし: 公開値の送信で、SDK 側の権限状態は変わらない
- [x] CWE: パースと長さ算術あり
      - CWE-125/787 境界外読み書き: S-015(salt_len > db_len での減算は pss_room_ok が防ぐ。sLen ≤ hLen 追加で二重化)、S-017(法の上限)、S-025(Ed25519 の長さ)
      - CWE-190/191 整数オーバーフロー: S-015(同上の減算)、S-023(S と L の比較はバイト列比較)
      - CWE-20 入力検証不備: S-010(P-384 座標の範囲)、S-017(ビット長)、S-018、S-022、S-029(秘密鍵 d の範囲)
      - CWE-347 署名検証不備: S-015, S-016, S-023, S-024
      - CWE-327 弱い暗号: S-011, S-014, S-017, S-019, S-030
      - CWE-226/244 秘密の残留: S-007
      - CWE-1240/208 サイドチャネル・fault: S-009
- [x] 境界と失敗時の意味論:
      判定「ECDSA 公開鍵の部分検証」(S-010):
      - 空・未設定: 該当なし: 固定長バイト配列で受ける(ecdsa_p384_verify の px/py 48 バイト)ので空の入力が存在しない
      - 取得失敗・エラー: fail-close(0 を返す)
      - エラーを真偽値に畳んで否定していないか: 該当なし: 範囲・曲線の検査は失敗の種類を持たない純粋な比較で、0/1 の合成だけ
      - 境界の向き: x = p-1 は曲線上なら受理、x = p は拒否(R-012。テスト境界)
      - 値を決めるのは誰か: 証明書の発行者または相手
      - 境界をまたぐ表現の約束: SEC1 非圧縮・圧縮で検査経路が異なる(ec_pubkey_p384.c:91 vs :102-107)。検証器側で範囲検査すれば両経路が揃う
      - 死んだ設定・効いていない設定: 該当なし: この判定に設定値はない
      判定「秘密鍵 d の範囲」(S-029):
      - 空・未設定: cert_seed の NULL は検査せず呼び出し側の契約(非 NULL、32 バイト)とし、公開ヘッダーに明記する(D-S029 (3))。
        鍵ファイルが無い・PEM が無いときは certreload_next_key が失敗(certreload.c:79)
      - 取得失敗・エラー: fail-close。署名器は署名せず 0、再読み込みは新しい鍵を採らず旧鍵を使い続ける(R-037)
      - エラーを真偽値に畳んで否定していないか: 現状 p256sign_sign は常に 1 で、pc_sigval は void、cvecdsa_build は cvec_sign の結果を
        見ない(cvecdsa.c:43)。失敗が成功として畳まれる形なので、D-S029 (1) で失敗を通す(確定)。certreload_load_key は長さ不正と範囲外が同じ 0 で、区別は不要
      - 境界の向き: d = 0 拒否、d = 1 受理、d = n-1 受理、d = n 拒否
      - 値を決めるのは誰か: アプリ(cert_seed を埋める)と運用者(鍵ファイル)。ファイルを書き換えられる者
      - 境界をまたぐ表現の約束: 32 オクテット big-endian。PEM は RFC 5915(eckey.c:19-28)、cert_seed も同じ表現(srvboot.h:32)
      - 死んだ設定・効いていない設定: 現状 ps_k_suitable の mod n 還元(sign.c:59-60)は、範囲検査を入れると d < n なので恒等になる
      判定「PSS の sLen」(S-015):
      - 空・未設定: sLen = 0 は許容(0 ≤ sLen)。cfg 経由で固定
      - 取得失敗・エラー: fail-close
      - エラーを真偽値に畳んで否定していないか: 該当なし: 長さの比較だけで失敗の種類を持たない
      - 境界の向き: sLen = hLen は受理、hLen+1 は拒否
      - 値を決めるのは誰か: 証明書の RSASSA-PSS-params → sigalgoid_pss が hLen 以外を拒否、検証器でも拒否(R-019)
      - 境界をまたぐ表現の約束: 186-5 は「回収した実長」、実装は「期待長」で読む。期待長が hLen 以下なら同値
      - 死んだ設定・効いていない設定: 該当なし: cfg の salt_len は呼び出し側が毎回渡し、既定値を持たない
      判定「RSA 法の長さ」(S-017):
      - 空・未設定: 長さ 0 は next_int で拒否(rsa_pubkey.c:20-22)
      - 取得失敗・エラー: fail-close
      - エラーを真偽値に畳んで否定していないか: 該当なし: 長さと奇数性の比較だけ
      - 境界の向き: 2047 ビット拒否、2048 ビット受理(R-021/R-022。オクテット判定からビット判定へ)
      - 値を決めるのは誰か: 証明書
      - 境界をまたぐ表現の約束: 先頭 0x00 パディング除去(strip_pad、rsa_pubkey.c:6-13)後の値から最上位ビット位置で数える(予定: ビット長を数える関数はまだ無い、D-S017)
      - 死んだ設定・効いていない設定: 該当なし: 下限は定数 RSA_PUBKEY_MIN_N で設定化されていない
      判定「RSA の公開指数」(rsa_e_is_f4, rsa_verify.c:69, S-018):
      - 空・未設定: e_len = 0 は e_len == 3 を満たさず拒否
      - 取得失敗・エラー: fail-close(0)
      - エラーを真偽値に畳んで否定していないか: 該当なし: バイト比較だけ。呼び出し側(rsa_verify.c:112, rsa_pss_verify.c:52)は否定せずそのまま返す
      - 境界の向き: 01 00 01 のみ受理。先頭 0x00 付きの 4 バイト表現は長さで拒否(test_rsa_e_gate)
      - 値を決めるのは誰か: 証明書
      - 境界をまたぐ表現の約束: SPKI 側で符号パッド 1 個を除いたバイト列(rsa_pubkey.c:6-13)を渡す
      - 死んだ設定・効いていない設定: SPKI 側の e 許容範囲(3..2^64、rsa_pubkey.c:62-73)は、検証側が 65537 しか受けないので実質効いていない(設計メモ 5)
      判定「PKCS#1 v1.5 の EM 比較」(rsa_check, rsa_verify.c:122-132, S-016):
      - 空・未設定: n_len は sizes_bad で 11 + 19 + hash_len 以上が保証され、空の EM は作れない(rsa_verify.c:89-105)
      - 取得失敗・エラー: fail-close。s ≥ n は比較前に拒否(rsa_verify.c:142)
      - エラーを真偽値に畳んで否定していないか: 該当なし: ct_equal(:72-78)は差分の OR が 0 かを返すだけ
      - 境界の向き: 全 n_len オクテットの完全一致のみ受理
      - 値を決めるのは誰か: 相手(署名値)
      - 境界をまたぐ表現の約束: bn_to_be で n_len オクテットに左詰め 0 を補う(rsa_verify.c:129)
      - 死んだ設定・効いていない設定: 該当なし: 設定値を持たない
      判定「署名アルゴリズム OID の照合」(x509_sigalg_lookup, sigalgoid.c:57-74, S-014/S-019/S-021/S-030):
      - 空・未設定: 空 OID は表のどれとも一致せず 0
      - 取得失敗・エラー: fail-close。表にない OID は 0(sigalgoid.c:66)で、呼び出し側は証明書を拒否
      - エラーを真偽値に畳んで否定していないか: 該当なし: 一致/不一致の 2 値。PSS だけ params の解析結果をそのまま返す(:70-72)
      - 境界の向き: 完全一致のみ(der_oid_equal)。接頭辞一致は受けない
      - 値を決めるのは誰か: 証明書
      - 境界をまたぐ表現の約束: DER の OID 内容オクテット(タグ・長さを除く)で比較
      - 死んだ設定・効いていない設定: ecdsa-with-SHA224(sigalgoid.c:7, 表 L28-31)は照合で通るが chainverify の min_hash で必ず拒否される。意図(rfc5758.md:30 の記録どおり、認識した上で拒否)
      判定「Ed25519 のデコード」(ed_ge_decode, R-028):
      - 空・未設定: 該当なし: 32 オクテット固定の配列で受け、長さは S-025 の呼び出し側で検査済み
      - 取得失敗・エラー: fail-close(0)。y が非正規、平方根なし、x = 0 かつ x0 = 1 の 3 通りとも 0
      - エラーを真偽値に畳んで否定していないか: 該当なし: 3 通りの失敗は区別せずすべて拒否で、呼び出し側は否定しても意味が変わらない(`!decode` で拒否)
      - 境界の向き: y = p-1 受理(曲線上なら)、y = p 拒否
      - 値を決めるのは誰か: 相手(署名の R、証明書の A)
      - 境界をまたぐ表現の約束: リトルエンディアン、最上位ビットが x0(§7.2)
      - 死んだ設定・効いていない設定: 該当なし: 設定値を持たない
      判定「Ed25519 の小位数判定」(ed_ge_is_small_order, ed25519_field_ed.c, S-024):
      - 空・未設定: 該当なし: デコード済みの点だけを受ける
      - 取得失敗・エラー: fail-close(小位数なら拒否)
      - エラーを真偽値に畳んで否定していないか: 該当なし: [8]P を計算して単位元のエンコードと比べる純粋計算で、失敗の経路を持たない。呼び出し側の `!ed_ge_is_small_order`(ed25519_sign.c:102)は「小位数でない」の意味そのままで、エラーを成功に読み替える余地がない
      - 境界の向き: 位数 1, 2, 4, 8 の点を拒否、混合位数の点は受理(D-S024)
      - 値を決めるのは誰か: 相手
      - 境界をまたぐ表現の約束: 内部表現(拡張座標)をエンコードしてから比較
      - 死んだ設定・効いていない設定: 該当なし: 設定値を持たない
      判定「決定的 k の適否」(S-005):
      - 空・未設定: 該当なし: 入力は固定長の d と H で、空の場合がない
      - 取得失敗・エラー: 186-5 は失敗を返せ、実装は再抽選(D-S005 で逸脱として記録)
      - エラーを真偽値に畳んで否定していないか: p256sign_sign は常に 1(sign.c:77)。再抽選を採るので失敗経路は持たない
      - 境界の向き: r = 0, s = 0 のみ
      - 値を決めるのは誰か: SDK(鍵とハッシュから決定的)
      - 境界をまたぐ表現の約束: 該当なし: SDK 内部で閉じた値で、外部表現をまたがない
      - 死んだ設定・効いていない設定: cvecdsa_build の「signing fails」分岐は到達不能(cvecdsa.h:13)。記録のみ
      判定「EdDSA の受理式」(S-023/S-024):
      - 空・未設定: msg_len = 0 は有効(RFC 8032 TEST 1)
      - 取得失敗・エラー: fail-close
      - エラーを真偽値に畳んで否定していないか: 該当なし: エンコードの一致比較(bytes_equal)だけ
      - 境界の向き: S = L-1 受理、S = L 拒否
      - 値を決めるのは誰か: 相手
      - 境界をまたぐ表現の約束: リトルエンディアン(§7.2)
      - 死んだ設定・効いていない設定: 該当なし: 設定値を持たない
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - 検証器(ECDSA/RSA/Ed25519)はすべて fail-close(0)。未知アルゴリズム(DSA, SHAKE, Ed448, ph, SHA-1)も未知 OID として拒否で揃う。
      - 鍵の読み込み(S-029)は fail-close + 旧鍵維持。
      - Ed25519 の小位数拒否(S-024)は 186-5 より厳しい側に倒れる → 意図(D-S024)。
      - 署名器は r/s = 0 で失敗せず再抽選(S-005)→ 186-5 と不一致だが意図(D-S005)。

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

決定(コーディネーター、2026-12-09):

- D-S001 superseded (2026-12-10): fips186-4.md は閉じずに削除した(コード・テストが旧 ID を引いていないため、no-compat 規則)。下の決定は記録として残す。
- D-S001 決定: `docs/features/fips186-5.md` を新設し、変更のない行は新しい ID 接頭辞 `F1865-` で写す。`fips186-4.md` は消さずに
  先頭へ `closed (YYYY-MM-DD), successor: fips186-5.md` を入れて閉じる。理由: 186-4 は 2024-02 に廃止。no-compat 規則で引用を現行版に揃えつつ、
  閉じた台帳は履歴として残す(ledger 規律)。186-4 の節番号は移行時に読み替える(§5.5 → §5.4、App. C.1 → B.1、App. D → SP 800-186)。
  F186-028 は ECDSA 側が chainverify_ecdsa.c:68-81, 107 で強制されているので [x] で写す(RSA 側の should は未解決として残す)。
- D-S005 決定: r = 0 / s = 0 で RFC 6979 §3.4 の再抽選を維持し、186-5 §6.4.1 step 11 からの逸脱として記録する。
  理由: 到達確率は ~2^-256。186-5 §6.3.2 が参照先とする RFC 6979 自体の手順で、出力は常に有効な署名。
- D-S006 決定: low-S 出力を維持し、逸脱として記録する。理由: 検証器はどちらの s も受け付け、TLS/X.509 の相互運用に影響がない。
- D-S007 決定: 実装する。消去の深さは「k、k^-1、d のコピー、DRBG の K/V、k·G の途中値を所有する関数」まで。S-007 に列挙した
  sign.c・rfc6979.c・hmac.c(kb, inner, feed_pad の b)・p256_field_fp.c の mont_inv(e, acc, tbl)・p256fixed.c(acc, nxt, tp, madd の一時値,
  select のマスク, to_affine の zi, zi2)の各関数が、自分のローカルを返る前に `bytes_wipe` で消す。呼び出し側は呼び出し先のフレームに
  届かないので、まとめて消す場所は作れない。
  消さないもの: 体演算の末端ヘルパー(mont_mul、mont_sqr4、p256_fp_mul_n ほか)のローカルと、SHA-256 の W[] と連鎖状態。
  理由: 検証側とも共有するホットパスで、呼び出しごとの消去は検証の速度も落とす。これらのフレームは同じ署名処理の次の呼び出しで上書きされる。
  費用(受け入れる残留): 最後に呼ばれた末端ヘルパーの 1 フレーム分の中間値と、HMAC の最後の SHA-256 状態が、次にスタックが使われるまで残る。
  テスト: プロセス内では検査しない。レビューで確認する(S-007 の一覧と各関数の返り直前の bytes_wipe を突き合わせる)。理由: 返った後の
  呼び出し先フレームを読むのは未定義動作で、テスト用フックを本体に足すと本番コードに観測点が残る。消去が最適化で消えないことは
  bytes_wipe の volatile 書き込み(bytes.h:128-133)が保証する。
- D-S009 決定: 署名後の自己検証は実装しない。理由: 186-5 が fault 攻撃を懸念として挙げる対象は組み込み・IoT・スマートカード
  (L1148-1156、§7.1 L1422-1428)で、SDK はサーバーを対象とする。fault を受けやすいハードウェアに配備するときは追加すること。
- D-S010 決定: P-384 の公開鍵検証に、SP 800-186 D.1.1.1 step 2 の範囲検査(両座標 < p)を P-256・P-521 と同じく加え、テストで固定する。
  注: SP 800-186 の D.1.2 は Montgomery 曲線の節(L2222)。短 Weierstrass の P 曲線は D.1.1.1(L2193-2206)なので、引用は D.1.1.1 とする。
- D-S015 決定: 実装する。PSS 検証で sLen > hLen を拒否する。理由: 186-5 §5.4(g) で検証時の SHALL が新設された。
- D-S017 決定: 実装する。RSA の法の下限をビット単位(≥ 2048)で検査する。ビット長を数える関数は新設する。理由: SP 800-131Ar2 の
  Acceptable 下限。偶数ビット長は鍵生成の規定(186-5 §5.1)で、検証側には課さない。
- D-S021 決定: Ed448 は対象外。理由: signature_algorithms で提示していない。追加するときに再開する。
- D-S024 決定: Ed25519 の小位数 A・R 拒否を厳しい側として維持し、記録する。理由: 186-5 §7.7 はどちらの式も許し、
  拒否側に倒すのは fail-close で安全。SP 800-186 D.1.3.2 の全検証(混合位数も拒否)までは求めない。
- D-S029 決定: 実装する。範囲検査は、どの入口からでも d が署名に初めて使われる前に必ず通る p256sign_sign(sign.c:67、
  p256sign_k_retry を呼ぶ :70 の前)に置き、d = 0 または d ≥ n なら署名せず 0 を返す(fail closed)。sdrv_init・srvboot_init は
  certcache_build(certcache.c:28-38)を覆わないので、そこに置くと漏れる。理由: 186-5 §6.4.1 は d ∈ [1, n-1] を入力条件とし、
  A.3.3 の int2octets も d < n を前提とする。範囲外の d は黙って還元され、k の導出だけ還元前の値を使うので、署名が 186-5 の決定的 ECDSA と一致しなくなる。
  費用: 今は失敗を表せない経路に失敗を通す必要がある。pc_sigval(p256cert.c:14、void)→ p256cert_build、cvec_sign の結果を
  cvecdsa_build(cvecdsa.c:43)で見る、sdrv_build_cert(sdrv.c:37-50)と certcache_build が証明書なしを扱う。
  加えて certreload は wired_eckey_p256_priv(eckey.c:68)の段で同じ検査をして、範囲外の鍵なら読み込みを失敗させ旧鍵を残す(R-037)。
  この 2 段目は再読み込みの意味のためで、署名の安全性は 1 段目だけで成り立つ。
  コーディネーター確定(2026-12-09):
  (1) 決定: 失敗を p256sign_sign → pc_sigval → cvecdsa_build / sdrv_build_cert / certcache_build へ通す変更を費用として受け入れる。
      拒否された d ではハンドシェイクも証明書の生成も閉じて失敗し、署名は決して作らない。
  (2) 決定: 2 段とも置く。eckey 段は、不正な鍵の再読み込みを確定前に拒否し旧鍵を残すため。署名器段は cert_seed 経路のため。
  (3) 決定: cert_seed の NULL は検査しない。呼び出し側の契約(非 NULL、32 バイト)とする。理由: 公開ヘッダーの契約で足りる。
      現状のヘッダーは「32 bytes」だけで非 NULL を書いていない(srvboot.h:32、server.h:187)。計画に加える: 両ヘッダーの cert_seed の
      doc に「non-null, 32 bytes, big-endian, 1 <= d <= n-1」を明記する。

補足:

1. S-002/S-005/S-006: 三つとも「186-5 で決定的 ECDSA が本文に入った」ことから生じる。S-002 は逸脱の解消、S-005・S-006 は記録する逸脱。
2. S-003: TLS の ecdsa_secp256r1_sha256 以外(例: P-256 + SHA-384)は SDK が署名しない。新しい呼び出し元を足すときは R-004 の監査をやり直す。
3. S-007: Ed25519 署名は本番未使用(S-025)なので、消去は P-256 署名器が先。
4. S-012: 定数の照合は機械検査節。P-521 の p は全ビット 1 なので limb 照合では特徴が出ず、p521_field.c:5-6 の ~0ULL ×8 + 0x1ff を目視でも確認した。
5. S-018: SPKI 段の e 許容範囲(3..2^64)と検証段(65537 のみ)が二重。186-5 の範囲は検証段で満たす。SPKI 段を合わせるかは任意。
6. S-011/S-017/S-030: SP 800-131Ar2 は検証で legacy use(RSA 1024..2047、ECDSA 160..223、SHA-1)を許すが、SDK は受けない。許可(may)を採らないだけで、規範違反ではない。
7. 未取得は SP 800-89 のみ。保証の要件は対象外なので台帳の判断には効かない。
8. レビュー対応(2026-12-09、loop-engineering-reviewer): S-029・S-030 を追加、R-008 を所有関数ごとの消去に書き換え、R-004 を呼び出し元監査に変更、
   R-039(Ed25519 の長さ)を S-025 に追加、テスト列の「-」すべてに理由、該当なし全件に理由、判定 5 件(e、EM 比較、OID 照合、デコード、小位数)を追加。
   R-001 の計数はレビューの「tests 36 行 / 10 ファイル」を再現できなかった。"186-4" で数えると 36 行 / 22 ファイル、"FIPS 186-4" で 29 行 / 20 ファイル。
9. 再レビュー対応(2026-12-09): R-036 を入口によらない形に書き換え、d の入口 4 つと sink を列挙し、検査の場所を p256sign_sign に決めた(D-S029)。
   消去の深さと末端ヘルパーを消さない費用を D-S007 に記録し、S-007 のテストは「レビューで確認」とした。p256fixed の一時値の行を固定した。
   機械検査を tasks/loopeng/fips1865-srcheck.py に向けた。S-017 のビット長関数は「予定」と明記した。
