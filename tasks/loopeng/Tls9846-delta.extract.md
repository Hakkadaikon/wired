closed (2026-12-10), successor: docs/features/rfc9846.md
# 抽出台帳: Tls9846-delta (RFC 8446 → RFC 9846、TLS 1.3 bis の差分)

元仕様: RFC 9846 "The Transport Layer Security (TLS) Protocol Version 1.3"(July 2026)/ `tasks/specs/rfc9846.txt`(L は特記なき限りこのファイルの行番号。1 行目は BOM だけの行で、`sed -n 6,7p tasks/specs/rfc9846.txt` が "Request for Comments: 9846" と "Obsoletes: ..." を返す数え方)。範囲: src/tls の QUIC サーバー(sdrv/server)と TCP の TLS クライアント(tcpclient。決定 Q1)のうち、8446→9846 の差分が触れるところ。TCP クライアントの TLS 1.3 クライアント役割全体の抽出はこの台帳ではなく `tasks/loopeng/Tls13Client.extract.md`(fix-plan K-4 に積む。決定 E7)。旧: `tasks/specs/rfc8446.txt`、差分 `tasks/specs/rfc8446.8446-9846.diff`、features 台帳 `docs/features/rfc8446.md`(8446-001〜139、書式 `docs/features/FORMAT.md`)。
RFC 8446 の errata 一覧: https://errata.rfc-editor.org/search/?rfc_number=8446 を 2026-12-09 に WebFetch で取得(TLS 検証あり。要約モデル経由の言い換えなので、ID と節の対応は設計メモ 2 の範囲でだけ使う)。
走査アンカー: 両版を節単位に切り(見出しの一致で対応づけ、改番は表で確定)、節ごとに文単位の差分 → 語単位の差分を取り、「master→main」「(EC)DHE→asymmetric key exchange」「vector/set→list」「in order to→to」と節番号だけの置換を機械的に落とした残り 853 断片を全件読んだ(参考文献 §12 は文献リストなので除外し、§1.2 の変更一覧と §11.1 で突き合わせた)。各 S-ID は SDK が実装する範囲(src/tls のサーバーと TCP クライアント、QUIC-TLS)に触れる規範・ワイヤ形式・コードポイント・アラート・状態の変更 1 つ。機械検査: `python3 -I tasks/loopeng/tls9846-check.py`(未チェック数、S-ID の欠番・重複、差分の全 hunk が S-ID の L 範囲か下の「編集のみの節(機械検査用)」に収まるか。BCP 14 の語が増減した箇所は S-ID の L 範囲に入っていないと失敗する)。出力は「閉じる前のチェック」に貼った。

## 9846 が obsolete / update する RFC と、取り込んだ更新

- Obsoletes: 5077, 5246, 6961, 7627, 8422, 8446(L6-7、L263)。8446 時点の Obsoletes 5077/5246/6961 に 7627(EMS)と 8422(TLS 1.2 以前の ECC)が加わった。
- Updates: 5705, 6066(8446 と同じ)。5705 への更新内容が増えた:「エクスポーターは文脈なしと空の文脈を区別しない」(L267、§7.5 L4320-4325)。
- RFC 8996(TLS 1.0/1.1 の廃止)を本文に取り込んだ: §1.2 L316-317、§4.2.3 L1415、Appendix E.5 L6416-6431(S-033)。
- RFC 9963(TLS 1.3 の RSASSA-PKCS1-v1_5 旧コードポイント)に合わせて「CertificateVerify の RSA は PSS 必須」の文を削除(§1.2 L355、S-026)。
- RFC 9847(IANA レジストリ更新)に Recommended 欄の手続きを合わせた(§11.1 L4792-4794)。RFC 8447 は §11 の来歴として参照するだけ。
- RFC 9325(BCP 195 の TLS 推奨)は 9846 に一度も出てこない(grep 0 件)。取り込みも参照もない。
- RFC 8446 errata: 9846 は errata ID を本文で挙げない。差分と errata 一覧の突き合わせで、本文に入ったと判断したもの(設計メモ 2)。**この一覧は未照合: 新台帳が errata ID を引くときに、その ID を errata のページで 1 件ずつ確かめる(to verify one by one against the errata page when the new ledger cites an erratum ID)。**
  - Verified: 5483(X25519 公開値は K_A/K_B)、5868(ECDSA-Sig-Value は RFC 4492)、6123(省略可能なのはクライアント認証だけ)、6142(チケットは発行後 7 日を超えて「使わない」)、6146、7250(再開しないクライアントは NST を黙って無視)、7303(close_notify は warning)、8423(ClientHello.extensions の下限 7)、8799(図 3 の psk_key_exchange_modes)、8803(E.1 の束縛は NST 由来の PSK だけ)、5976、6122、6139、6141、7774。8795 も入った: 決定。9846 §4.7.2 L3328-3330 が「A client that receives a post-handshake CertificateRequest message without having sent the "post_handshake_auth" extension MUST send an "unexpected_message" fatal alert」と post-handshake を足しており、errata の訂正(この制限はアプリケーショントラフィック鍵の下の CertificateRequest にだけ当たる)と同じ意味になった。SDK への影響はない(ハンドシェイク後の CertificateRequest は QUIC が禁じ、TCP クライアントは post_handshake_auth を送らず、受ければ失敗にする)。
  - Held for Document Update: 5682(CertificateRequest.extensions の下限 0)、5874(長さ 0 のアプリケーションデータの意味)、6136、6140(フォールバックチェーンの SHA-1 を MUST NOT)、6151(§4.5 の表のハンドシェイク後の鍵)、6820(unsupported_extension の対象メッセージ。狭めずに HRR/EE を足す形で入った)、7003(NST 送信の条件)、7073(§4.5 のハンドシェイク後認証の例外)、8794(EndOfEarlyData* の任意化)、5627、5717、6125、6135、6138、6147、6204、6205。6401 は入っていない(差分に該当文なし)。
  - Rejected の 8411(NamedGroupList の上限)は bis に回すと書かれていたが、9846 の `NamedGroup named_group_list<2..2^16-1>` は変わっていない(差分なし)。
- 9846 自身が挙げる技術的変更の一覧は §1.2 L313-359(KeyShare の再利用禁止、TLS 1.0/1.1 禁止、PSK と HRR のハッシュ、NST の無視、鍵使用上限を MUST に、KeyUpdate 回数の上限、close_notify の level、user_canceled、general_error、CR/CH/NST の extensions 長、非対称鍵交換の一般化、トランスクリプトと将来仕様、RSA PSS 文の削除)。全項目に S-ID か編集のみの判断が付いていることを「閉じる前のチェック」で確かめた。

## 節番号の対応表(8446 → 9846。引用の付け替え用)

番号が同じ節(1, 1.1, 2, 2.1-2.3, 3, 3.1-3.8, 4, 5, 5.1-5.5, 6, 6.1, 6.2, 7, 7.1-7.5, 7.4.1, 7.4.2, 8, 8.1-8.3, 9, 9.1-9.3, 10, 11, 12, 12.1, 12.2, Appendix A, A.1, A.2, Appendix B, B.1-B.4 と B.3.x, Appendix C, C.1-C.5)は載せない。ただし 7.4 は題が「(EC)DHE Shared Secret Calculation」から「Asymmetric Shared Secret Calculation」に、C.4 は「Client and Server Tracking Prevention」に変わった。

| 8446 | 9846 | 題(変わったものは → で) |
|---|---|---|
| 1.2 | 1.3 | Major Differences from TLS 1.2 |
| 1.3 | 1.4 | Updates Affecting TLS 1.2 |
| (なし) | 1.2 | Relationship to RFC 8446(新設) |
| 4.4.1 | 4.1 | The Transcript Hash(前へ移動) |
| 4.1 | 4.2 | Key Exchange Messages |
| 4.1.1 | 4.2.1 | Cryptographic Negotiation |
| 4.1.2 | 4.2.2 | Client Hello |
| 4.1.3 | 4.2.3 | Server Hello |
| 4.1.4 | 4.2.4 | Hello Retry Request |
| 4.2 | 4.3 | Extensions |
| 4.2.1 | 4.3.1 | Supported Versions |
| 4.2.2 | 4.3.2 | Cookie |
| 4.2.3 | 4.3.3 | Signature Algorithms |
| 4.2.4 | 4.3.4 | Certificate Authorities |
| 4.2.5 | 4.3.5 | OID Filters |
| 4.2.6 | 4.3.6 | Post-Handshake Client Authentication → Post-Handshake Certificate-Based Client Authentication |
| 4.2.7 | 4.3.7 | Supported Groups |
| 4.2.8 | 4.3.8 | Key Share |
| 4.2.8.1 | 4.3.8.1 | Diffie-Hellman Parameters |
| 4.2.8.2 | 4.3.8.2 | ECDHE Parameters |
| 4.2.9 | 4.3.9 | Pre-Shared Key Exchange Modes |
| 4.2.10 | 4.3.10 | Early Data Indication |
| 4.2.11 | 4.3.11 | Pre-Shared Key Extension |
| 4.2.11.1 | 4.3.11.1 | Ticket Age |
| 4.2.11.2 | 4.3.11.2 | PSK Binder |
| 4.2.11.3 | 4.3.11.3 | Processing Order |
| 4.3 | 4.4 | Server Parameters |
| 4.3.1 | 4.4.1 | Encrypted Extensions |
| 4.3.2 | 4.4.2 | Certificate Request |
| 4.4 | 4.5 | Authentication Messages |
| 4.4.2 | 4.5.1 | Certificate |
| 4.4.2.1 | 4.5.1.1 | OCSP Status and SCT Extensions |
| 4.4.2.2 | 4.5.1.2 | Server Certificate Selection → Certificate Selection(4.4.2.3 と統合) |
| 4.4.2.3 | 4.5.1.2 | Client Certificate Selection → Certificate Selection(同上) |
| 4.4.2.4 | 4.5.1.3 | Receiving a Certificate Message |
| 4.4.3 | 4.5.2 | Certificate Verify |
| 4.4.4 | 4.5.3 | Finished |
| 4.5 | 4.6 | End of Early Data |
| 4.6 | 4.7 | Post-Handshake Messages |
| 4.6.1 | 4.7.1 | New Session Ticket Message |
| 4.6.2 | 4.7.2 | Post-Handshake Authentication |
| 4.6.3 | 4.7.3 | Key and Initialization Vector Update |
| (なし) | 11.1 | Changes for this RFC(新設) |
| (なし) | Appendix D | Updates to TLS 1.2(新設。master→main の改名) |
| Appendix D | Appendix E | Backward Compatibility |
| D.1–D.5 | E.1–E.5 | (題は同じ) |
| Appendix E | Appendix F | Overview of Security Properties |
| E.1, E.1.1 | F.1, F.1.1 | Handshake / Key Derivation and HKDF |
| E.1.2 | F.1.2 | Client Authentication → Certificate-Based Client Authentication |
| E.1.3–E.1.6 | F.1.3–F.1.6 | (題は同じ) |
| E.2, E.2.1, E.3 | F.2, F.2.1, F.3 | (題は同じ) |
| E.4 | F.4 | Side-Channel Attacks → Side Channel Attacks |
| E.5, E.5.1, E.6 | F.5, F.5.1, F.6 | (題は同じ) |
| E.7 | F.7 | Sharing PSKs → Sharing PSKs Across Protocol Versions |
| (なし) | F.8 | External PSKs and Rerouting(新設) |
| (なし) | F.9 | Misbinding When Using Self-Signed Certificates or Raw Public Keys(新設) |
| E.8 | F.10 | Attacks on Static RSA |

引用の付け替えで注意: 8446 の「4.4.1」は 9846 の「4.1」、8446 の「4.1.x」は 9846 の「4.2.x」で、同じ文字列「4.1」「4.2.x」が両版で別の節を指す。機械置換は 1 パスで新旧を同時に引く表引きにし、連鎖置換(4.1→4.2→4.3)をしないこと。

## 台帳

- [x] S-001 §4.2.2 L1250-1255 「A server which receives a legacy_version value not equal to 0x0303 MUST abort the handshake with a "protocol_version" alert.」
      → IF a ClientHello's legacy_version is not 0x0303, THEN the server SHALL abort the handshake with protocol_version (alert 70). (unwanted)
      現状: 満たさない。`src/tls/handshake/core/sdrv/sdrv_ch_require.c:83-86` のコメントが「legacy_version ... are ignored」と明言し、CH のゲート表 `sdrv_ch_require.c:233-253` に legacy_version を見るゲートがない。8446-029 の文面もこれと食い違う(設計メモ 3)。
- [x] S-002 §4.2.3 L1352-1356 「A client which receives a TLS 1.3 Server Hello with a legacy_version value not equal to 0x0303 MUST abort the handshake with a "protocol_version" alert.」
      → IF a TLS 1.3 ServerHello's legacy_version is not 0x0303, THEN the client SHALL abort the handshake (protocol_version). (unwanted)
      現状: 満たす(中止は)。`src/tls/handshake/core/tls/serverhello.c:115-118` sh_legacy_version_ok、`:133-140` sh_version_ok。TCP クライアントはアラートを送らず状態を TLSC_ERR にする(`src/tls/handshake/roles/tcpclient/tlsc.c:7-12`)。アラートを送らないことは S-020 と同じ扱い。
- [x] S-003 §4.2.3 L1378-1381 「If a TLS 1.3 ServerHello is received with any other value in this field [legacy_compression_method], the client MUST abort the handshake with an "illegal_parameter" alert.」
      → IF a TLS 1.3 ServerHello's legacy_compression_method is not 0, THEN the client SHALL abort the handshake (illegal_parameter). (unwanted)
      現状: 満たさない。`serverhello.c:10-21` sh_prefix は圧縮方式の 1 バイトを読み飛ばすだけ(`*exts = p + 3`)。TCP クライアント(`tlsc_flight.c:28-33` tlsc_sh_shape)はこのパーサーを使う。
- [x] S-004 §4.2.2 L1237・Appendix B.3.1 L5690 `Extension extensions<7..2^16-1>;`(8446 は <8..>。errata 8423)
      → WHEN a ClientHello carries an extensions block of 7 bytes or more that frames correctly, the server SHALL NOT reject it for its length alone. (event)
      現状: 満たす。`src/tls/handshake/core/sdrv/sdrv_ch_decode.c:30-48` は枠の一致だけを見て下限を持たない。クライアントの CH(`clienthello.c`)は常に 7 バイトを超える。
- [x] S-005 §4.4.2 L2667・Appendix B.3.2 L5923 CertificateRequest `Extension extensions<0..2^16-1>;`(8446 は <2..>。errata 5682)
      → The server SHALL build CertificateRequest.extensions within <0..2^16-1>, and a receiver SHALL accept an empty extensions block on the length rule alone. (ubiquitous)
      現状: 満たす。サーバーは signature_algorithms を必ず入れる(`sdrv_flight_emit.c:82` 付近)。受信側は TCP クライアントがクライアント認証を持たず CertificateRequest を unexpected として落とす(`tlsc_msgbuf.c:12-34`。旧版からの挙動で差分の対象外。確認質問 Q4)。
- [x] S-006 §4.7.1 L3252・Appendix B.3.4 NewSessionTicket `Extension extensions<0..2^16-1>;`(8446 は <0..2^16-2>)
      → The server SHALL encode NewSessionTicket.extensions within <0..2^16-1>. (ubiquitous)
      現状: 満たす。`src/tls/handshake/core/tls/newsessionticket.c:67` 付近で early_data 拡張だけを入れる。NST を解析するのは `tlsext_early_data_nst_parse`(`src/tls/ext/tlsext/earlydata.c:37`)だけで、上限を検査しない。
- [x] S-007 §4.3 L1559-1562 「Unless otherwise specified, trailing data is forbidden. That is, senders MUST NOT include data after the structure in the "extension_data" field.」
      → The system SHALL emit every extension_data exactly the length of its structure. (ubiquitous)
      現状: 満たす(組み立て側は定数長の書き込み)。例 `src/tls/handshake/core/tls/ext_versions.c:6-15`。
- [x] S-008 §4.3 L1562-1566 「When processing an extension, receivers MUST abort the handshake with a "decode_error" alert if there is data left over after parsing the structure. This does not apply if the receiver does not implement or is configured to ignore an extension.」
      → IF an extension the system processes has bytes left after its structure, THEN the system SHALL abort the handshake with decode_error. (unwanted)
      現状: 一部満たす。パーサーごと(2026-12-09 にコードを読んだ結果。設計メモ 4):
      - サーバー CH のベクター形 6 拡張(supported_groups, signature_algorithms, signature_algorithms_cert, supported_versions, psk_key_exchange_modes, key_share): 満たす。`sdrv_ch_shape.c:22-71`、`sdrv_impl.h:180-186`(`sdrv_entry_end(...) != d.n` で拒否、decode_error 50)。
      - サーバー CH の pre_shared_key: 満たす。`sdrv_ch_psk.c:36-55`(binders が枠を満たし、ID 数と一致)。
      - サーバー CH の server_name: 満たす。`src/tls/ext/salpn/sni_extract.c:8-30`(リスト長 == 拡張長、エントリ 1 つがリストを満たす)、不一致は `sdrv_hrr.c:27-35` で decode_error(50)。証明書を持たない構成(`sdrv_psk.c:72-74`)では解析しない(9846 の「実装しない拡張には当てない」例外)。
      - サーバー CH の ALPN: 満たさない。`src/tls/ext/salpn/salpn_raw_impl.h:40-47` salpn_raw_list_end は `end <= len` で、ProtocolNameList の後ろの余りバイトを許す。`salpn_raw_server.c:16-24` salpn_raw_list_ok もリストの内側だけを見る。不正な形は SALPN_NONE に畳まれ、decode_error ではなく no_application_protocol(120)になる(`sdrv_psk.c:36-41` のコメント)。
      - サーバー CH の cookie: 拒否はするがアラートが違う。`sdrv_hrr.c:62-84` sdrv_cookie_echoed は拡張全体のバイト一致で余りを拒否するが、`:86-94` が illegal_parameter(47)を返す。
      - サーバー CH の early_data: 満たさない。`sdrv_early.c:99-109` sdrv_early_data_wanted は拡張の有無だけを見て、extension_data が空(長さ 0)であることを確かめない。
      - サーバー CH の quic_transport_parameters: RFC 9000 §18 の規則で別に検査(`src/tls/ext/tparam/`、RFC 9000 台帳)。この台帳では見ない。
      - TCP クライアントの EE: ALPN は満たす(`tlsc_ee.c:29-33` で期待するバイト列との完全一致)。server_name と supported_groups は中身を解析しない(`tlsc_ee.c:36-38`。中身を処理しないので 9846 の例外に当たる。ただし EE の server_name は空であるべき(RFC 6066 §3)で、空かどうかは確かめていない)。
      - TCP クライアントの SH の supported_versions: 満たす(中止はする)。`serverhello.c:24-29` take_version は長さ 2 のときだけ版を取り、余りがあれば版 0 のまま `sh_version_ok` で落ちる。アラートは送らない(S-020)。
      - TCP クライアントの SH の key_share: 満たさない。`ext_keyshare.c:41-47` entry_hdr_ok が `4 + klen <= n` で、KeyShareEntry の後ろの余りバイトを許す。`serverhello.c:70-83` sh_walk も拡張ブロック末尾の 1〜3 バイトの端数を読み飛ばす(拡張ブロックの枠の問題で、拡張の余りとは別)。
- [x] S-009 §4.3 L1572-1577・§6.2 L3988-3994 拡張の応答を送ってよいのは要求に応えるときだけ(ServerHello, EncryptedExtensions, HelloRetryRequest, Certificate)。unsupported_extension の対象が「ServerHello, HelloRetryRequest, EncryptedExtensions, or Certificate」に広がった(8446 は ServerHello と Certificate。errata 6820)
      → IF a ServerHello, HelloRetryRequest, EncryptedExtensions or Certificate carries an extension the receiver did not offer, THEN the receiver SHALL abort with unsupported_extension. (unwanted)
      現状: サーバーは満たす(クライアント Certificate のエントリ拡張を CAUTH_UNSUPPORTED_EXTENSION(110)で拒否、`server_impl.h:51`、8446-135)。TCP クライアントは満たさない:
      - EE は満たす: `tlsc_ee.c:9-11, 48-71`(許した型以外は拒否)。HRR は受けた時点で失敗(`tlsc_flight.c:29` hrr_is_hello_retry)。
      - ServerHello は満たさない: `serverhello.c:61-67` sh_ext は key_share と supported_versions 以外の型を黙って読み飛ばし、提示していない拡張(pre_shared_key を含む)で中止しない。
      - Certificate は満たさない: `cert.c:50-61` take_entry はエントリの extensions の長さを `ext_len` に記録するだけで、TCP クライアント(`tlsc_cert.c:45-48`)はそれを確かめない。CH は status_request も signed_certificate_timestamp も送らないので、空でないエントリ拡張はすべて未提示の拡張。
      決定(E3): 両方に unsupported_extension(110)の中止を実装する。理由: 9846 §6.2 が対象メッセージを明示し直した差分に触れる。ServerHello と Certificate の規則自体は 8446 からあるが、E7 の境界(差分が触れるなら この台帳)により、この台帳で扱う。
- [x] S-010 §4.3.7 L2112-2113 「The "named_group_list" MUST NOT contain any duplicate entries.」(送信側)
      → The system SHALL NOT send a named_group_list with a duplicate entry. (ubiquitous)
      現状: 満たす。サーバーの EE の supported_groups(`src/tls/handshake/roles/eebuild/eebuild.c`、8446-108)と TCP クライアントの CH は定数の並び。
- [x] S-011 §4.3.7 L2113-2115 「A recipient MAY abort a connection with a fatal "illegal_parameter" alert if it detects a duplicate entry.」
      → WHERE duplicate detection is enabled, IF a received named_group_list has a duplicate entry, THEN the system SHALL abort with illegal_parameter. (optional)
      現状: 検出しない。`sdrv_ch_shape.c:27` は supported_groups の形だけを見る。決定(Q2、2026-12-09 コーディネーター): 実装する。受け取った重複を検出して illegal_parameter(47)で中止する。理由: MAY だが走査は chguard_no_dup_ext と同じ形で安く、重複のあるリストを受理する利点がない。コーディネーターの指示は「受け取った key_share の重複グループ」で、これは 9846 §4.3.8 の既存の MAY(「Servers MAY check for violations of these rules」、同じグループの KeyShareEntry を複数)に当たる。9846 で新しく入った MAY は supported_groups の named_group_list の重複(この S-011)なので、両方に当てる(設計メモ 9)。
- [x] S-012 §4.3.8 L2190-2191 「Clients and Servers MUST NOT reuse a key share for multiple connections.」
      → The system SHALL generate a fresh ephemeral key share for every connection, in both roles. (ubiquitous)
      現状: 満たす(既定の起動経路で)。サーバー x25519 は `src/app/http3/server/srvboot/srvboot.c:134-142` srvboot_fresh_share、secp256r1 は `sdrv_p256.c:74-80`、TCP クライアントは `tlsc.c:49,54-59`(rng から接続ごと)。ただし `src/tls/handshake/roles/server/server.h:177` の wired_server_init_in は x25519 の組を「static ECDHE pair」と書き、`server.c:83` は呼び出し元の組をそのまま写す。鮮度を担うのは srvboot で、wired_server_init 単体の契約には書かれていない(設計メモ 5)。決定(Q3): 鍵の組の引数は残し、公開ヘッダー(`server.h` の wired_server_init_in の doc)に「接続ごとに新しい組を渡すこと。srvboot がこの契約に従う経路」と書く。理由: 鍵の組を API から外すより変更が小さく、既存の唯一の呼び出し経路(srvboot)がすでに契約を満たす。「static ECDHE pair」の文言はこのとき消す。テスト用の QUIC クライアント `tlsdriver.c:5-16` は呼び出し元の鍵を使う(テスト専用。設計メモ 1)。8446-132 の文面はサーバーだけで、両役割に広げる。
- [x] S-013 §4.3.8 L2191-2193 「Because [RFC8446] permitted reuse, receiving implementations MUST permit reuse by the peer in order to prevent interoperability issues.」
      → WHEN the peer's key share repeats one seen on an earlier connection, the system SHALL accept it. (event)
      現状: 満たす。相手の鍵共有を記録・比較する処理はない(grep で該当なし)。
- [x] S-014 §4.3.8 L2172-2177 「Servers that wish to respect the client's group preferences SHOULD first select a group based on "supported_groups" and then either send a ServerHello or a HelloRetryRequest depending on the contents of KeyshareClientHello.」
      → The server SHALL choose the first group in the client's supported_groups that it supports, then answer with ServerHello when the client sent a share for that group and with HelloRetryRequest otherwise. (ubiquitous。決定 Q2 で常時有効)
      現状: 満たさない(決定により要件になった)。サーバーは設定したグループの鍵共有を取り、なければ x25519 既定のときだけ secp256r1 の鍵共有に切り替える(`sdrv_p256.c:108-116`)。supported_groups の順を見ない。決定(Q2): SHOULD に従う。supported_groups の順でサーバーが扱える最初のグループを選び、そのグループの鍵共有があれば ServerHello、なければ HelloRetryRequest。理由: クライアントの優先を尊重するとコーディネーターが決めたので、条件付き SHOULD の条件が成り立つ。代償(受け入れる): クライアントの第 1 希望のグループの鍵共有がない ClientHello には HelloRetryRequest を返すので 1 往復増える。HRR を返した接続では 0-RTT を受けない(8446-112 / 9846 §4.3.10)ので、再開でも早期データが捨てられる。今は鍵共有のあるグループで即答していたので、この 2 つは挙動の変化として新台帳とリリースノートに書く。
- [x] S-015 §4.3.11.2 L2623-2633 「this hash will be computed using the hash associated with the PSK ... the "message_hash" will be hashed with the negotiated function, which may or may not match the hash associated with the PSK.」
      → The server SHALL compute the binder over the truncated transcript with the PSK's hash, and the HelloRetryRequest message_hash with the negotiated hash. (ubiquitous)
      現状: 満たす。ハッシュの長さが交渉したスイートと違うチケットは使わない(`sdrv_early.c:168-177` sdrv_ticket_usable)ので、PSK のハッシュと交渉したハッシュは常に一致し、binder は `sdrv_psk.c:216-220` が交渉したスイートで計算する。message_hash は `sdrv_hrr.c:49-55`。8446-054/114 の文面はそのまま使える。
- [x] S-016 §4.1 L1094-1103 「TLS extensions may add or remove messages, in which case the transcript hash will reflect the modified sequence. ... based on the negotiated hash, once the hash has been selected in the ServerHello.」
      → The system SHALL hash the handshake messages actually sent or received, with the hash selected in the ServerHello. (ubiquitous)
      現状: 満たす。メッセージ列を変える拡張は実装していない。`transcript_hash_suite` は交渉後のスイートで計算(`sdrv_psk.c:219`、`sdrv_flight.c:57`)。
- [x] S-017 §4.4.2 L2712-2717 「servers which are authenticating with an external PSK MUST NOT send the CertificateRequest message in the main handshake or request post-handshake authentication.」
      → WHILE authenticating with an external PSK, the server SHALL NOT send CertificateRequest. (state)
      現状: 該当なし。外部 PSK を提供していない(8446 台帳の対象外 §2.2/E.1)。再開 PSK の側は 8446-058/134 で満たす。
- [x] S-018 §4.7.1 L3194-3197 「If the client's hello contained a suitable "psk_key_exchange_modes" extension, the server MAY send a NewSessionTicket message」(errata 7003)
      → The server SHALL send NewSessionTicket only when the ClientHello listed a psk_key_exchange_mode the server resumes with. (ubiquitous)
      現状: 満たす。`src/app/http3/server/srvloop/respond_ticket.c:40-43`(psk_dhe_ke が条件)。8446-111 と重なる。
- [x] S-019 §4.7.1 L3203-3206 「Clients which receive a NewSessionTicket message but do not support resumption MUST silently ignore this message. Resumption MAY be done while the original connection is still open.」(errata 7250。後段の MAY は再開する側の任意で、再開しない TCP クライアントには当たらない)
      → WHEN a client without resumption receives NewSessionTicket, it SHALL ignore the message without an error. (event)
      現状: 満たす。`tlsc_msgbuf.c:6-10` tlsc_on_nst。
- [x] S-020 §6.1 L3836-3846・L3853 「This alert [close_notify] MUST be sent with AlertLevel=warning.」(errata 7303)と「user_canceled ... MUST be followed by a "close_notify"」(8446 は SHOULD)。8446 の同じ段落にあった「Any data received after a closure alert has been received MUST be ignored」は L3836-3838 に残る(移動のみ。8446 では「Either party MAY initiate a close ...」の段落にあり、その削除位置が L3853)
      → WHEN the system sends close_notify it SHALL use AlertLevel warning(1), and WHEN it sends user_canceled it SHALL follow it with close_notify. (event)
      範囲: TCP クライアントについて範囲内(決定 Q1)。QUIC は対象外(アラートレコードを使わない。RFC 9001 §4.8、8446-081)。
      現状: TCP クライアントは満たさない(送信を持たない)。アラートを一切送らない(`src/tls/handshake/roles/tcpclient/` に送信箇所なし)。close_notify の送信そのもの(§6.1 L3856-3857 の旧版からの MUST)は fix-plan section K の項目で、この行はその実装が守る形(level=warning、user_canceled の後に close_notify)を固定する。user_canceled は送らないと決める(TCP クライアントには操作の取り消しがない)。
- [x] S-021 §6.1 L3847-3850 「Receiving implementations SHOULD continue to read data from the peer until a "close_notify" is received, though they MAY log or otherwise record them.」(user_canceled を受けた側)
      → WHEN the TCP client, in state TLSC_DONE, receives a protected user_canceled alert, it SHALL keep reading until close_notify instead of failing; a user_canceled received before TLSC_DONE (plaintext in TLSC_WAIT_SH, or protected during the handshake) SHALL stay fatal. (event)
      現状: 満たさない。`src/tls/handshake/roles/tcpclient/tlsc_record.c:20-32` は close_notify 以外のアラートをすべて TLSC_ERR にする。決定(Q5): user_canceled(90)を受けたら失敗にせず、close_notify が来るまで読み続ける。打ち切りは TCP クライアントの既存の期限、`wired_https_opt.timeout_ms` から `src/app/https/client/https.c:56` で設定する要求全体の期限 `r->deadline_ms` に任せる(`https.c:90-91` の wired_https_step が超過で WIRED_HTTPS_E_TIMEOUT)。理由: 新しいタイマーを足さずに上限が付く。注意: これは読み取りごとのタイムアウトではなく要求全体の期限で、tlsc 自身は時間を持たない。tlsc を HTTPS 以外から使うときは呼び出し元が期限を持つこと。
      ハンドシェイク中を除く理由(E4): `tlsc_record.c:69-74` tlsc_outer_ok は TLSC_WAIT_SH の間、保護されていないアラートレコードを受け付ける。ここで読み続けると、経路上の誰でも作れる平文の user_canceled で接続を宙づりにできる。ハンドシェイク中の保護されたアラートも、9846 の「after the handshake is complete」の文脈(L3842-3845)から外れるので、今どおり致命的にする。
      失敗時の意味論(E5。この表をそのまま TDD のテストリストにする):

      | user_canceled を受けた時点 | 次に来るもの | 結果 |
      |---|---|---|
      | ハンドシェイク中(TLSC_WAIT_SH の平文、または TLSC_WAIT_EE〜WAIT_FIN の保護済み) | (問わない) | 受けた時点で TLSC_ERR(今と同じ) |
      | TLSC_DONE(保護済み、level warning) | close_notify | TLSC_CLOSED(正常終了) |
      | TLSC_DONE | アプリケーションデータ | 受け取って読み続ける(9846「continue to read data」) |
      | TLSC_DONE | close_notify 以外のアラート(2 つ目の user_canceled を含む) | TLSC_ERR |
      | TLSC_DONE | level fatal(2)の user_canceled | TLSC_ERR(fatal は読み続けない) |
      | TLSC_DONE | 何も来ない | 要求全体の期限 `r->deadline_ms` で WIRED_HTTPS_E_TIMEOUT |
- [x] S-022 §6 L3822・§6.2 L4012-4015・Appendix B.2 `general_error(117)` 「Sent to indicate an error condition in cases when either no more specific error is available or the senders wishes to conceal the specific error code. Implementations SHOULD use more specific errors when available.」
      → The system SHALL recognize alert 117 as general_error and SHALL prefer a more specific alert when it sends one. (ubiquitous)
      現状: 送信は満たす(サーバーの err_crypto に 117 を渡す箇所なし)。受信は TCP クライアントが全アラートを失敗にするので結果は正しい。名前の表 `src/app/http3/server/srvrun/srvrun_raw.c:66` 付近に 117 の行がない(診断表示だけ。決定: 行を足す)。
- [x] S-023 §4.7.3 L3373-3374 「Until receiving a subsequent KeyUpdate from the peer, the sender MUST NOT send another KeyUpdate with request_update set to "update_requested".」と L3375-3377 の「including unrelated KeyUpdates」
      → WHILE an update_requested KeyUpdate it sent is unanswered, the system SHALL NOT send another update_requested KeyUpdate. (state)
      範囲: TCP クライアントについて範囲内(決定 Q1)。QUIC は対象外(TLS の KeyUpdate を禁じる。RFC 9001 §6、8446 台帳の対象外 §4.6.3)。
      現状: TCP クライアントは満たす(KeyUpdate を送らないので 2 通目もない)。受信は未実装で、受けると失敗にする(`tlsc_msgbuf.c:12-25`)。受信の実装は fix-plan section K の項目。決定: 受信を実装するときも、応答の KeyUpdate は update_not_requested で送る(自分から update_requested を送らない)ので、この規則は構造で守る。
- [x] S-024 §4.7.3 L3395-3410 「sending implementations MUST NOT allow the epoch ... to exceed 2^48-1 ... receiving implementations MUST NOT enforce this rule. If a sending implementation receives a KeyUpdate with request_update set to "update_requested", it MUST NOT send its own KeyUpdate if that would cause it to exceed these limits and SHOULD instead ignore the "update_requested" flag.」
      → The system SHALL NOT let its sending epoch exceed 2^48-1, SHALL NOT reject a peer epoch above it, and SHALL ignore update_requested when answering would exceed it. (ubiquitous)
      範囲: TCP クライアントについて範囲内(決定 Q1)。QUIC は対象外(Key Phase には別の上限規則がない。RFC 9001 §6)。
      現状: 送り側は満たす(KeyUpdate を送らないので epoch は増えない)。受け側の「MUST NOT enforce」は、KeyUpdate を受けると失敗にする今の挙動が上限以前の問題で、fix-plan section K の受信実装で満たす。決定: 受信を実装するとき epoch の上限を検査しない。update_requested への応答で送り側の epoch が 2^48-1 を超えるなら応答しない(SHOULD どおり無視)。
- [x] S-025 §5.5 L3743-3745 「Implementations MUST either close the connection or do a key update as described in Section 4.7.3 prior to reaching these limits.」(8446 は SHOULD do a key update)
      → WHEN the records the system has sealed under one write key approach the AEAD limit (2^24.5 full-size records for AES-GCM), the system SHALL close the connection or update the key before reaching it. (event)
      範囲: 書き込み側(封をする側)だけ。受け取った記録の数は数えない(S-046)。`tlsrec_dir` の rd 側(`tlsrec_open.c:29` の通番の折り返し検査)は変えない。
      現状: QUIC は満たす(RFC 9001 §6.6 の機密性の上限。`src/tls/keys/keyupdate/aeadlimit.c:3` aead_needs_update は暗号化したパケット数を数え、`src/app/http3/server/srvloop/send.c:115-145` の ku_limit_gate / ku_limit_near_stuck が送信の前に鍵を更新するか止める。`srvrun_aead.c:20-25` は完全性の上限(復号の失敗の数)で別物)。TCP クライアントは満たさない: `src/tls/record/tlsrec.c:57` は wr 側の通番が 2^64-1 に達したときだけ封をやめ、TLS_AES_128_GCM_SHA256 の上限(`tlsrec.h:5`)を数えない。決定: wr 側の通番が上限に届く前に接続を閉じる(KeyUpdate の送信は実装しない。S-023)。
- [x] S-026 §4.5.2 L3090(削除の位置。8446 §4.4.3 L3913-3915)「RSA signatures MUST use an RSASSA-PSS algorithm, regardless of whether RSASSA-PKCS1-v1_5 algorithms appear in "signature_algorithms".」を RFC 9963 に合わせて削除
      → The system SHALL accept in CertificateVerify only the signature schemes it offered or listed, which for RSA remain the RSASSA-PSS schemes. (ubiquitous)
      現状: 満たす。`src/tls/handshake/core/tls/certverify.c:125-135`(PSS だけ)、TCP クライアントは提示したスキームだけ(`tlsc_flight.c:72-82`)、サーバーのクライアント認証は `server_cauth_cv.c:14-18`。決定: RFC 9963 の旧コードポイントは提示しない。8446-033 は文面の根拠がなくなるので、要件を「提示したスキームだけ」に書き換えて引き継ぐ(設計メモ 6)。
- [x] S-027 §4.5.1.2 L2921-2926 「The end-entity certificate MUST allow the key to be used for signing with a signature scheme indicated in the peer's "signature_algorithms" extension ... the digitalSignature bit MUST be set if the Key Usage extension is present, and the public key ... MUST be compatible with some supported signature scheme.」(8446 はサーバーの証明書だけ。9846 はクライアントにも)
      → The system SHALL send an end-entity certificate whose key usage (if present) sets digitalSignature and whose key fits a scheme the peer offered, in both roles. (ubiquitous)
      現状: 自前の自己署名証明書は keyUsage 拡張を持たない(`src/crypto/pki/cert/p256cert/p256cert.c` に該当 OID なし)ので満たす。運用者が渡すチェーン(`server.h:180-183` chain、`srvrun_own.c:41` srvrun_own_chain で写す)は満たさない: src/tls と src/app に送る側の keyUsage の検査はなく、あるのは受ける側の `pathvalidate.c:242` castore_leaf_ku_signs だけ。決定(B1、Q6 と同じ形): 読み込み時に葉の keyUsage を既存の castore_leaf_ku_signs で判定し、keyUsage があって digitalSignature が立っていなければ拒否する(fail closed、理由をログに出す)。解析できない葉も拒否する。TCP クライアントは証明書を送らない。受信側の検査は `pathvalidate.c` castore_leaf_ku_signs(RFC 9295 の台帳)。
- [x] S-028 §4.5.1.2 L2927-2930 「If the peer sent a "certificate_authorities" extension, at least one of the certificates in the certificate chain SHOULD be issued by one of the listed CAs.」(8446 ではクライアントの規則。9846 でサーバーにも)
      → WHERE the server holds more than one chain, it SHALL prefer a chain issued by a CA the client listed. (optional)
      現状: 該当なし。サーバーは運用者が設定したチェーンを 1 本だけ返す(8446 台帳の対象外 §4.2.4)。決定: 対象外のまま、根拠を 9846 §4.5.1.2 に付け替える。
- [x] S-029 §4.5.1.2 L2950-2961 サーバーが相手の通知したアルゴリズムだけのチェーンを作れないときのフォールバックチェーン「MUST NOT use the deprecated SHA-1 hash, unless the client specifically advertises that it is willing to accept SHA-1」(8446 は SHOULD NOT/MAY/MUST NOT の三段。errata 6140)
      → IF the server sends a fallback chain, THEN it SHALL NOT contain a SHA-1 signature unless the client advertised a SHA-1 scheme. (unwanted)
      現状: 該当なし(選択はしない)。自前の証明書は ecdsa_secp256r1_sha256。運用者のチェーンは検査しない(満たさない)。決定(Q6): チェーンの読み込み時に SHA-1 の署名(sha1WithRSAEncryption、ecdsa-with-SHA1 など)を含む証明書があれば拒否し(fail closed)、理由をログに出す。理由: SDK は SHA-1 を提示するクライアントに合わせたチェーンの選択をしないので、「クライアントが SHA-1 を通知した場合」の例外を使う場面がない。読み込み時に落とせば接続ごとの判定が要らない。 解析できない、または知らない署名 OID の証明書も拒否する(E8。許可リストで判定し、未知 → 拒否)。アンカーと自己署名の証明書は S-047 の例外どおり判定しない。
- [x] S-030 §4.5.1.2 L2965-2969・L2977(8446 §4.4.2.4 にあった同じ規則の削除の位置) 「If the receiver cannot construct an acceptable chain using the provided certificates and decides to abort the handshake, then it MUST abort the handshake with an appropriate certificate-related alert (by default, "unsupported_certificate")」(8446 はクライアントが受ける側だけ。9846 で受け手一般)
      → IF the system cannot build an acceptable chain from the peer's certificates, THEN it SHALL abort with a certificate-related alert. (unwanted)
      現状: 満たす。サーバーのクライアント認証は bad_certificate(42、`server_impl.h:47`)。TCP クライアントは TLSC_ERR_CERT(アラートは送らない。S-020)。
- [x] S-031 §4.3.3 L1934-1940 「A certificate that begins a certification path MAY use a signature algorithm that is not advertised as being supported in the "signature_algorithms" and "signature_algorithms_cert" extensions.」(8446 は signature_algorithms だけ)
      → WHEN a chain's trust anchor or self-signed certificate uses a scheme absent from signature_algorithms and signature_algorithms_cert, the system SHALL NOT reject the chain for that reason. (event)
      現状: 満たす。アンカーの署名は検証しない(`pathvalidate.c:274` castore_anchor_signs の周辺、RFC 9295 台帳の設計メモ 3)。
- [x] S-032 §4.3.8.2 L2276-2290 公開値の検証は「Appendix D.1 of [ECDP]」(SP 800-186。8446 は X9.62 の 4.3.7)、X25519 の公開値は「the K_A or K_B value described in Section 6 of [RFC7748]」(errata 5483)
      → The system SHALL validate a secp256r1 share per SP 800-186 Appendix D.1 (on-curve, not the identity) and SHALL treat an X25519 share as RFC 7748 K_A/K_B. (ubiquitous)
      現状: 満たす。`sdrv_p256.c:100-105` sdrv_p256_share_ok(8446-110)、x25519 は 32 バイトの文字列(8446-039)。引用の付け替えだけ。
- [x] S-033 Appendix E.5 L6416-6431 「SSL 2.0, SSL 3.0, TLS 1.0, and TLS 1.1 ... MUST NOT be negotiated for any reason ... Implementations MUST use 0x0303 for the ClientHello.legacy_version and ServerHello.legacy_version. Implementations receiving Hello messages with other version numbers MUST abort the handshake as described in Section 4.2.2 and Section 4.2.3.」(RFC 8996 の取り込み。8446 は 0x0300 以下の禁止だけ)
      → The system SHALL write 0x0303 as legacy_version in every ClientHello, ServerHello and HelloRetryRequest and SHALL NOT negotiate any version below TLS 1.3. (ubiquitous)
      現状: 満たす(書く側)。`src/tls/handshake/roles/shbuild/shbuild.c:12`、`src/tls/handshake/core/hrr/hrr_build.c:20`、`clienthello.c:32`。受ける側は S-001(サーバー、満たさない)と S-002(クライアント、満たす)。サーバーは supported_versions に 0x0304 がなければ protocol_version(`sdrv_ch_require.c:88-97`)。
- [x] S-034 §4.2.3 L1415-1422 「[RFC8996] and Appendix E.5 forbid the negotiation of TLS versions below 1.2. However, server implementations which do not follow that guidance MUST set the last 8 bytes of their ServerHello.random value to the bytes: 44 4F 57 4E 47 52 44 00」
      → IF the client receives a ServerHello whose random ends in a downgrade sentinel, THEN it SHALL abort (illegal_parameter, RFC 9846 L1422-1426). (unwanted)
      現状: 満たす(クライアント)。`serverhello.c:120-131` sh_downgrade_sentinel。サーバーは TLS 1.3 だけなので送る規則は該当なし(8446 台帳の対象外 §4.1.3)。
- [x] S-035 §7.4.2 L4264-4291 secp256r1 の ECDH は「Sections 5.6.1.2 and 5.7.1.2 of [KEYAGREEMENT] using the Elliptic Curve Cryptography Cofactor Diffie-Hellman Primitive」、Z は「the Field-Element-to-Byte conversion specified in Appendix C.2 of [KEYAGREEMENT]」で切り詰めない(8446 は IEEE 1363 ECKAS-DH1)
      → The system SHALL compute the secp256r1 shared secret as the SP 800-56A cofactor ECDH Z, encoded as a fixed-length 32-byte x-coordinate. (ubiquitous)
      現状: 満たす。P-256 の補因子は 1 なので出力は 8446 と同じ(8446-121)。引用の付け替えだけ。
- [x] S-036 §7.1 L4041-4049 「Any extensions to TLS which use "HKDF-Expand-Label" use the HkdfLabel definition associated with the version of TLS with which they are being used.」
      → WHEN a TLS extension or QUIC derives a key with HKDF-Expand-Label over TLS 1.3, the system SHALL use the TLS 1.3 HkdfLabel ("tls13 " prefix). (event)
      現状: 満たす。QUIC の "quic key"/"quic iv"/"quic hp"/"quic ku" は同じ HkdfLabel(8446-083、RFC 9001 台帳)。DTLS は実装しない。
- [x] S-037 §7.5 L4320-4325 「If no context is provided, the context_value is zero length. Consequently, providing no context computes the same value as providing an empty context.」と「Future specifications MUST NOT define a use of exporters that permit both an empty context and no context with the same label.」
      → The exporter SHALL compute the same output for an absent context and an empty context. (ubiquitous)
      現状: 満たす。`src/tls/handshake/core/tls/exporter.c:21-39` は context の span を常にハッシュする(長さ 0 なら Hash(""))。利用者は WebTransport(`src/app/webtransport/exporter/exporter.c:42-55`)。8446 台帳の対象外「§7.5 エクスポーターを提供していない」は今の実装と食い違う(設計メモ 7)。
- [x] S-038 §7.3 L4245-4246 「Alerts are sent with the then-current sending key (or as plaintext if no such key has been established.)」
      → WHEN the system sends a TLS alert record, it SHALL protect it with the current sending key, or send it in plaintext before any key exists. (event)
      現状: 該当なし。QUIC は CONNECTION_CLOSE をパケット保護の段で運ぶ(8446-081)。TCP クライアントはアラートを送らない(S-020)。
- [x] S-039 §9.3 L4631-4633 「A client sending a ClientHello MUST support all non-GREASE [RFC8701] parameters advertised in it.」
      → The client SHALL advertise in ClientHello only parameters it supports, GREASE values aside. (ubiquitous)
      現状: 満たす。TCP クライアントの CH は x25519・TLS_AES_128_GCM_SHA256・自分が検証できる署名スキームだけ(`clienthello.c`、`ext_algs.c:30,44`)。
- [x] S-040 Appendix F.1 L6505-6520 「private keys corresponding to key shares, shared secrets, and keys derived in the TLS key schedule other than binder_key, resumption_secret, and PSKs derived from the resumption_secret also need to be erased.」
      → WHEN a secret is no longer needed (the key-share private key and the ECDHE shared secret once the handshake secret is derived), the system SHALL erase it. (event)
      現状: 一部満たす。TCP クライアントはハンドシェイク完了時に秘密鍵とハンドシェイクのシークレットを消す(`tlsc_flight.c:145-148`、共有シークレットは `:57`)。サーバーは接続のスロットを解放するときに wired_server 全体を消す(`src/app/http3/server/srvrun/srvrun_free.c:127-129`)。sdrv の server_priv と ecdhe_secret(`sdrv_flight.c:54-57`)は接続の寿命の間メモリに残る。決定(Q7): server_priv(sdrv と wired_server の両方)と ecdhe_secret をハンドシェイク完了時に消す(接続解放時ではなく)。理由: 9846 F.1 は一時鍵が残ると長期鍵と同じになると書き、ハンドシェイク後に使う箇所がない(server_srv.c:30-39 の再利用はハンドシェイク中)。TCP クライアント(`tlsc_flight.c:145-148`)と揃う。8446-119 の文面を広げる(設計メモ 8)。
- [x] S-041 §7.1 L4097-4100・§1.2 L310-312・Appendix D 「The key derivation labels use the string "master" even though the values are referred to as "main" secrets.」
      → The system SHALL keep the derivation labels "e exp master", "exp master" and "res master" byte-for-byte while documentation names the secrets main/exporter/resumption secret. (ubiquitous)
      現状: 満たす。`src/tls/handshake/roles/server/server_early.c:22`("res master")、`exporter.c:16`("exp master")。名前の変更は台帳とコメントの文面(8446-074/075/088/089/090)にだけ及ぶ(設計メモ 6)。
- [x] S-042 §4.5 L2733-2780 表 2 のハンドシェイク後の Base Key が [sender]_application_traffic_secret_N に(8446 は client_application_traffic_secret_N。errata 6151)、§4.5 の暗号化鍵の「except for post-handshake authentication」(errata 7073)
      → WHERE post-handshake authentication is implemented, the system SHALL key its Finished on the sender's application traffic secret. (optional)
      現状: 該当なし。QUIC はハンドシェイク後の CertificateRequest を禁じる(RFC 9001 §4.4、8446 台帳の対象外 §4.6.2)。TCP クライアントは post_handshake_auth を送らない。
- [x] S-043 §4.7.1 L3258-3260 「Clients MUST NOT use tickets for longer than 7 days after issuance」(8446 は cache。errata 6142)と Appendix C.4 L6192-6203「Client applications SHOULD NOT offer tickets across connections that are meant to be uncorrelated.」「It is RECOMMENDED that the labels for external identities be selected so that they do not provide additional information about the identity of the user.」
      → WHERE the client resumes, it SHALL NOT offer a ticket older than 7 days from issuance nor across connections meant to be uncorrelated. (optional)
      現状: 該当なし。TCP クライアントは再開しない(S-019)、外部 PSK もない。テスト用 QUIC クライアントは対象外(設計メモ 1)。
- [x] S-044 §2 L466-472・§4.2.1・§4.3.9 L2316-2318・§7.4 「asymmetric key exchange includes Diffie-Hellman over either finite fields or elliptic curves. Other extensions define the use of key-encapsulation mechanisms (KEMs).」(「groups」「psk_dhe_ke」は歴史的な名前)
      → WHERE a KEM group is added later, the system SHALL route it through the same key_share/supported_groups negotiation and key schedule input as the DH groups. (optional)
      現状: 該当なし(x25519 と secp256r1 だけ)。今は要件を立てるだけ。台帳の文面の「(EC)DHE」を「非対称鍵交換」に読み替える(編集。設計メモ 6)。
- [x] S-045 §5.5 L3745-3747 「Note that it is not possible to perform a KeyUpdate for early data; therefore, implementations MUST NOT exceed the limits when sending early data.」(新規)
      → WHILE the system sends early data, it SHALL NOT seal more records under the early-data key than the AEAD limit allows. (state)
      現状: 該当なし(構造で満たす)。QUIC サーバーは 0-RTT を受けるだけで送らない。TCP クライアントは early_data を提示しない(`clienthello.c`)。決定: 早期データの送信は実装しない。実装するときはこの行を S-025 と同じ wr 側の数え方で満たす。
- [x] S-046 §5.5 L3747-3748 「Receiving implementations SHOULD NOT enforce these limits, as future analyses may result in updated values.」(新規)
      → The system SHALL NOT fail a connection because the peer sealed more records under one key than the AEAD limit. (ubiquitous)
      現状: 満たす。QUIC の上限は送った数だけ(`aeadlimit.c:3`)。受信側の `aead_integrity_exceeded`(`aeadintegrity.h:20`)は RFC 9001 §6.6 の完全性の上限(復号に失敗した数)で、この規則の対象外。TCP クライアントの rd 側は通番の折り返し(2^64)でだけ止める(`tlsrec_open.c:29`)。決定: そのまま。S-025 の実装で rd 側に上限を足さない。
- [x] S-047 §4.5.1.2 L2948-2951 「All certificates provided by the sender MUST be signed by a signature algorithm advertised by the peer, if it is able to provide such a chain (see Section 4.3.3). Certificates that are self-signed or certificates that are expected to be trust anchors are not validated as part of the chain and therefore MAY be signed with any algorithm.」(8446 はサーバーだけ。9846 で送り手一般)
      → WHEN the system can provide a chain signed only with algorithms the peer advertised, it SHALL send that chain. (event)
      現状: 満たす(選ぶ余地がない)。サーバーは自前の自己署名証明書(例外に当たる)か、運用者が設定したチェーン 1 本(`server.h:180-183`)だけを持つ。1 本が相手の通知に合わなければ「such a chain を用意できない」場合で、S-029 のフォールバックに当たる。TCP クライアントは証明書を送らない。決定: チェーンを複数持たない(S-028 と同じ)。運用者のチェーンの SHA-1 は S-029(決定 Q6)で読み込み時に拒否する。
- [x] S-048 §4.5.1.2 L2962-2963 「If the sender is the client, the client MAY use a fallback chain as above or continue the handshake anonymously.」(8446 はクライアントの規則を別に持たなかった)
      → WHEN the TCP client receives a CertificateRequest, it SHALL continue the handshake anonymously (an empty Certificate). (event)
      現状: 該当する処理がない。TCP クライアントは TLSC_WAIT_CERT で Certificate 以外を受けると失敗する(`tlsc_msgbuf.c:17-34` の段の表と tlsc_dispatch)ので、CertificateRequest で中止する。CertificateRequest への応答は fix-plan section K の項目。決定: 応答を実装するときは匿名で続ける(証明書を持たないので、フォールバックチェーンは使わない)。
- [x] S-049 §6.1 L3869-3875 「Application protocols MAY choose to flush their send buffers and immediately send a "close_notify" upon receiving a "close_notify", but this allows an attacker to influence the data that the peer receives by delaying the "close_notify" ...」(新規)
      → WHEN the TCP client receives close_notify, it SHALL stop reading. (event)(「その後アプリケーションデータを送らない」は RFC の文ではなく、この台帳の決定で、下の決定に書く)
      現状: 一部満たす。close_notify を受けると state を TLSC_CLOSED にする(`tlsc_record.c:22-33` tlsc_closing・tlsc_on_alert、`tlsc.h:24`)。close_notify の送信は持たない(S-020、fix-plan section K)。決定: close_notify を受けた後はアプリケーションデータを送らない。受けた時点で送信バッファを flush しない(HTTPS クライアントは応答を読む段で送るものがない)。fix-plan section K で close_notify の送信を実装するときは、受けた後に自分の close_notify を 1 度だけ送って閉じる。この MAY の「flush してから送る」は採らない。
- [x] S-050 §4.5.1.2 L2931-2938 「If the CertificateRequest message contained a non-empty "oid_filters" extension, the end-entity certificate MUST match the extension OIDs that are recognized by the client」(8446 §4.4.2.3 からの移動。文面は同じで、「クライアントが送る証明書に追加で当たる規則」として節が変わった)
      → WHERE the TCP client sends a certificate, it SHALL send one that matches the recognized OIDs of a non-empty oid_filters. (optional)
      現状: 該当なし。TCP クライアントは証明書を送らない。決定: CertificateRequest には匿名で応答する(S-048)ので、証明書を送る経路を作らない。
- [x] S-051 §1 L249-251 「Application protocols using TLS MUST specify how TLS works with their application protocol, including how and when handshaking occurs, and how to do identity verification.」(新規)
      → The system SHALL bind TLS to each application protocol it ships as that protocol's specification defines. (ubiquitous)
      現状: 満たす(上位の仕様が定める)。QUIC は RFC 9001、HTTPS クライアントは RFC 9110 §4.3.4 のホスト名の照合(`tlsc` の host 検査、TLSC_ERR_CERT)。決定: SDK のコードの要件は増やさない。新しい上位プロトコルを足すときにその仕様の結び付け方を台帳に書く。

### 編集のみ(SDK の挙動に影響しない。9846 の節番号)

§1(目的の言い換え、RFC 9525 への言及、「Application protocols using TLS MUST specify ...」は TLS を使う上位仕様への要求で QUIC は RFC 9001 が担う)、§1.3/§1.4(語句と節参照)、§2(client authentication が任意、図 3 の psk_key_exchange_modes、「out of band」→「externally」)、§2.3(EndOfEarlyData* の任意化、0-RTT の前方秘匿性の説明)、§3/§3.2/§3.4/§3.6(vector→list、[[ ]] の説明の移動)、§4(「unless modified by a TLS extension」)、§4.2.1(groups の歴史的注記)、§4.2.4(「As with the ServerHello」の削除)、§4.3(表 1 の更新: server_name に CR、certificate_authorities に CT、cached_info は CH,EE、signed_certificate_timestamp と max_fragment_length が表から消え、compress_certificate・record_size_limit・delegated_credential・supported_ekt_ciphers・transparency_info・external_id_hash・external_session_id・quic_transport_parameters・ticket_request・ech_outer_extensions・encrypted_client_hello が載った。サーバーの CH 不正拡張の判定 `chguard.c:84-94` は oid_filters だけで変更不要)、§4.3.1(HRR の判定を supported_versions より先に。TCP クライアントは `tlsc_flight.c:29` で満たす)、§4.3.2(DTLS の参照)、§4.3.3(参照先の付け替え。SP 800-186、RFC 4492、RFC 3279、MGF1)、§4.3.5、§4.3.6(題名)、§4.3.10(「accepted a PSK cipher suite and」の削除、外部 PSK の関連値の段落削除。errata 6138/6147)、§4.3.11(Server Name Indication、OfferedPsks.identities)、§4.3.11.1(鍵共有も相関の手がかり)、§4.5.1(certificate-based の語の追加)、§4.5.1.3、§4.5.2(「(defined below)」)、§4.5.3、§4.7.2(「or from other responses」)、§5/§5.1(長さ 0 のアプリケーションデータの定義。errata 5874)、§5.3、§5.4、§7.1(図 5、注記)、§7.3(表 3 の行名)、§7.4.1、§8(0-RTT の再送攻撃の説明の書き換え、RFC 8470)、§8.1(単回チケットと前方秘匿性)、§8.2、§8.3、§9.2(Negotiated Groups→Supported Groups)、§10、§11/§11.1(IANA)、Appendix A.2(図の語)、Appendix B.1(heartbeat の削除)、B.3(「remaining」)、B.4(表番号)、Appendix C(RFC 8448)、C.1(CSPRNG、RFC 8937)、C.2(同じ証明書をクライアントとサーバーで使う注意)、C.3(証明書圧縮、決定的署名の注意)、C.5、Appendix D(TLS 1.2 の master→main 改名。TLS 1.2 は実装しない)、Appendix E/E.1/E.2/E.4(節参照、EMS の改名)、Appendix F.1(前方秘匿性の説明。消去は S-040)、F.1.1、F.1.2、F.1.4、F.1.5、F.2、F.3、F.5(0-RTT のキャッシュ漏えいの例)、F.5.1、F.6、F.8(外部 PSK の再経路。外部 PSK なし)、F.9(自己署名証明書・RPK の誤束縛。RPK なし。決定 Q8: 既定の自己署名証明書の注意を文書に書くだけ)、F.10、Contributors。

下の 1 行は `tasks/loopeng/tls9846-check.py` が読む。ここに挙げた節では、S-ID の L 範囲の外にある差分を編集(上の段落の言い換え・参照の付け替えに加え、全節に及ぶ機械的な置換: 節番号、master→main、(EC)DHE→非対称鍵交換、vector→list、in order to→to、ページの区切り)として扱う。BCP 14 の語(MUST/SHOULD/MAY ほか)が増減した箇所はこの行では吸収できず、S-ID の L 範囲に入らないと検査が落ちる(例外は §1.2 の変更一覧と §11/§11.1 の IANA 手続きだけで、検査スクリプトの NOT_IMPL に理由つきで固定した)。front は RFC の頭書き、§12 は参考文献。

編集のみの節(機械検査用): 1, 1.2, 1.3, 1.4, 2, 2.1, 2.2, 2.3, 3, 3.2, 3.4, 3.6, 4, 4.1, 4.2, 4.2.1, 4.2.2, 4.2.3, 4.2.4, 4.3, 4.3.1, 4.3.2, 4.3.3, 4.3.4, 4.3.5, 4.3.6, 4.3.7, 4.3.8, 4.3.8.1, 4.3.8.2, 4.3.9, 4.3.10, 4.3.11, 4.3.11.1, 4.3.11.2, 4.3.11.3, 4.4, 4.4.1, 4.4.2, 4.5, 4.5.1, 4.5.1.1, 4.5.1.2, 4.5.1.3, 4.5.2, 4.5.3, 4.6, 4.7, 4.7.1, 4.7.2, 4.7.3, 5, 5.1, 5.2, 5.3, 5.4, 5.5, 6.2, 7.1, 7.2, 7.3, 7.4, 7.4.1, 7.5, 8, 8.1, 8.2, 8.3, 9.1, 9.2, 9.3, 10, 11, 11.1, 12, 12.1, 12.2, A, A.1, A.2, B.1, B.2, B.3, B.3.1, B.3.2, B.3.4, B.4, C, C.1, C.2, C.3, C.4, C.5, D, E, E.1, E.2, E.3, E.4, E.5, F, F.1, F.1.1, F.1.2, F.1.3, F.1.4, F.1.5, F.1.6, F.2, F.2.1, F.3, F.4, F.5, F.5.1, F.6, F.7, F.8, F.9, F.10, front

## 旧台帳(docs/features/rfc8446.md)の行の扱い

- そのまま写せる行(文面の要件が変わらず、節番号だけ表で付け替える): 下の「文面が変わる行」以外の 8446-001〜139 すべて。
- 文面が変わる行(新しい台帳では delta の S-ID を元に書き直す): 8446-029(S-001)、8446-033(S-026)、8446-074/075/088/089/090(S-041、シークレットの名前)、8446-119(S-040)、8446-132(S-012、両役割へ)。
- 対象外の節で文面が古くなる行: 「(§7.5) 鍵素材のエクスポーター ... 提供もしていない」(S-037。提供している)、「(§4.1.3, Appendix D.1–D.2, D.5) ...」(9846 では §4.2.3・E.1・E.2・E.5 で、サーバーが受ける legacy_version の MUST が入った。S-001/S-033)、「(§5 ...)」「(§6)」「(§6.1)」(QUIC のサーバーだけを範囲にしていたから対象外だった。決定 Q1 で TCP クライアントを範囲に入れるので、TCP クライアントについては要件に戻す。QUIC については対象外のまま)、「(§4.2.4)」「(§4.4.2, §4.4.2.2)」(S-028/S-029 の根拠の付け替え)。
- 旧台帳の ID を引く箇所(閉じても残す根拠): `grep -rn -E "8446-[0-9]{3}" src tests docs` で src 1 件(`src/tls/handshake/core/sdrv/sdrv_p256.c:121`)、tests 15 件(`tests/tls/sdrv_test.c` 11、`tests/tls/newsessionticket_test.c` 2、`tests/tls/server_test.c` 1、`tests/transport/zerortt_seen_test.c` 1)、docs 6 件(`docs/security/limitations/crypto.md` 3、`docs/verification/interop.md` 3)。
- 「RFC 8446」の引用の数(引用の付け替えタスク用、2026-12-09 に grep): ファイル数 src 181 / tests 68 / docs 75 / guide 3 / examples 1、計 328 ファイル。行数 src 551 / tests 341 / docs 450 / guide 5 / examples 1(tests は 2026-12-10 に `grep -rln -E "RFC ?8446" tests | wc -l` = 68、`grep -rh -E "RFC ?8446" tests | wc -l` = 341 で再計測、変化なし)。節番号つきの引用 1239 件のうち、節番号が変わる 4.x と Appendix D/E が 852 件、変わらない節が 387 件。多い順に 4.6.1(121)、7.1(113)、B.4(64)、4(62)、4.1.2(61)、4.1.4(59)、4.4.2(51)、4.2.10(49)、4.4.1(43)。

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | S-001 の EARS | 該当なし: TDD 経路 || `test_sdrv_ch_legacy_version_not_0303_rejected` 他 3 (8624244) |
| S-002 | S-002 の EARS | 該当なし: TDD 経路 | |
| S-003 | S-003 の EARS | 該当なし: TDD 経路 || `test_serverhello_compression_nonzero`, `test_tlsc_sh_9846_checks` (aeef59e) |
| S-004 | S-004 の EARS | 該当なし: TDD 経路 | |
| S-005 | S-005 の EARS | 該当なし: TDD 経路 | |
| S-006 | S-006 の EARS | 該当なし: TDD 経路 | |
| S-007 | S-007 の EARS | 該当なし: TDD 経路 | |
| S-008 | S-008 の EARS | 該当なし: TDD 経路 || server: Task 5 の 3 件 (9a1cba7、interop 待ち `[~]`)。TCP client: `test_tlsc_sh_9846_checks`, `test_tlsc_ee_sni_nonempty` (aeef59e, a2b79d8) |
| S-009 | S-009 の EARS | 該当なし: TDD 経路(TCP クライアントの SH と Certificate、決定 E3) || `test_serverhello_unknown_ext`, `test_serverhello_psk_recorded`, `test_tlsc_cert_entry_ext_refused`, tlsdriver の alert 4 件 (aeef59e, 5258681, a2b79d8) |
| S-010 | S-010 の EARS | 該当なし: TDD 経路 | |
| S-011 | S-011 の EARS | 該当なし: TDD 経路 || `test_chguard_groups_unique`, `test_sdrv_ch_dup_group_rejected` 他 (e75d853) |
| S-012 | S-012 の EARS | 該当なし: TDD 経路 || server: `test_srvrun_boot_x25519_share_fresh_per_connection` (2ae5484)。TCP client は `[~]` |
| S-013 | S-013 の EARS | 該当なし: TDD 経路 | |
| S-014 | S-014 の EARS | 該当なし: TDD 経路 || `test_sdrv_ch_group_preference_hrr` 他 7 (27ce3a9, c897c9d) |
| S-015 | S-015 の EARS | 該当なし: TDD 経路 | |
| S-016 | S-016 の EARS | 該当なし: TDD 経路 | |
| S-017 | S-017 の EARS | 該当なし: 対象外 | |
| S-018 | S-018 の EARS | 該当なし: TDD 経路 | |
| S-019 | S-019 の EARS | 該当なし: TDD 経路 | |
| S-020 | S-020 の EARS | 該当なし: TDD 経路(TCP クライアント。fix-plan section K の close_notify 送信と一緒に) | |
| S-021 | S-021 の EARS | 該当なし: TDD 経路(S-021 の失敗時の意味論の表がテストリスト) || `test_tlsc_user_canceled_table`, `test_https_user_canceled_then_timeout` (24eff85, 0561296) |
| S-022 | S-022 の EARS | 該当なし: TDD 経路 | |
| S-023 | S-023 の EARS | 該当なし: TDD 経路(TCP クライアント。fix-plan section K の KeyUpdate 受信と一緒に) | |
| S-024 | S-024 の EARS | 該当なし: TDD 経路(TCP クライアント。fix-plan section K の KeyUpdate 受信と一緒に) | |
| S-025 | S-025 の EARS | 該当なし: TDD 経路 || `test_tlsrec_seal_limit` (7b77a7b) |
| S-026 | S-026 の EARS | 該当なし: TDD 経路 | |
| S-027 | S-027 の EARS | 該当なし: TDD 経路 || server: `chainpol_test.c`、srvrun/certreload の拒否テスト (fd2a6e2, 3872ef9)。TCP client は K-3 |
| S-028 | S-028 の EARS | 該当なし: 対象外 | |
| S-029 | S-029 の EARS | 該当なし: TDD 経路(読み込み時の拒否、決定 Q6) || `chainpol_test.c` の受理/拒否 (fd2a6e2, 3872ef9) |
| S-030 | S-030 の EARS | 該当なし: TDD 経路 | |
| S-031 | S-031 の EARS | 該当なし: TDD 経路 | |
| S-032 | S-032 の EARS | 該当なし: TDD 経路 | |
| S-033 | S-033 の EARS | 該当なし: TDD 経路 | |
| S-034 | S-034 の EARS | 該当なし: TDD 経路 | |
| S-035 | S-035 の EARS | 該当なし: TDD 経路 | |
| S-036 | S-036 の EARS | 該当なし: TDD 経路 | |
| S-037 | S-037 の EARS | 該当なし: TDD 経路 | |
| S-038 | S-038 の EARS | 該当なし: TDD 経路(TCP クライアント。fix-plan section K の close_notify 送信と一緒に) | |
| S-039 | S-039 の EARS | 該当なし: TDD 経路 | |
| S-040 | S-040 の EARS | 該当なし: TDD 経路 || server: `test_server_ecdhe_wiped_on_confirm` (2ae5484, スタックの複製は次の commit)。残り: 確認後も hs_secret / s_hs_traffic / sched を保持 |
| S-041 | S-041 の EARS | 該当なし: TDD 経路 | |
| S-042 | S-042 の EARS | 該当なし: 対象外 | |
| S-043 | S-043 の EARS | 該当なし: 対象外 | |
| S-044 | S-044 の EARS | 該当なし: 対象外 | |
| S-045 | S-045 の EARS | 該当なし: 対象外(早期データを送らない) | |
| S-046 | S-046 の EARS | 該当なし: TDD 経路(S-025 の実装が rd 側を数えないことの回帰テスト) || `test_tlsrec_open_past_seal_limit` (7b77a7b) |
| S-047 | S-047 の EARS | 該当なし: 対象外(チェーン 1 本で選ばない) || server: 末尾 self-issued 例外のテスト (fd2a6e2)。self-issued ⊇ self-signed を意図的に許容 |
| S-048 | S-048 の EARS | 該当なし: TDD 経路(TCP クライアント。fix-plan section K の CertificateRequest 応答と一緒に) | |
| S-049 | S-049 の EARS | 該当なし: TDD 経路(TCP クライアント。fix-plan section K の close_notify 送信と一緒に) || 受信側: close_notify 後のレコードを捨てる行を `test_tlsc_user_canceled_table` に (0561296)。送信側は K-1 |
| S-050 | S-050 の EARS | 該当なし: 対象外(証明書を送らない) | |
| S-051 | S-051 の EARS | 該当なし: 対象外(上位の仕様の要件) | |

状態機械に触れる差分は S-021(TCP クライアントのアラート処理。失敗時の意味論の表 6 行をそのまま TDD のテストリストにする)、S-023/S-024(KeyUpdate。fix-plan section K の受信実装と一緒に)、S-014(サーバーのグループ選択で、ServerHello か HelloRetryRequest かの分岐が変わる。HRR 後の 0-RTT 拒否は既存の状態のまま)だけで、どれも状態 1 つの分岐の追加か選択関数の差し替え。TLA+ を当てるほどの並行・順序の問題はないので全行 TDD 経路(rfc-and-verification-layers.md の層の選び方)。ワイヤ形式に触れる S-001/S-003/S-008/S-009/S-011/S-014 は、RFC のバイト列か実在する相手の捕捉で片側を固定したテストができるまで `[~]` に留める。

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001〜S-051)。機械検査 `python3 -I tasks/loopeng/tls9846-check.py` の出力(2026-12-09):
      ```
      S-IDs: 51 (S-001..S-051)
      unchecked: 0 []
      gaps: []  duplicates: []
      editorial sections listed: 120
      hunks: total 256, reflow-only 53, mapped 203, unmapped 0
      RESULT: PASS
      ```
      検査自体の強さ: S-049 の L 範囲を消すと L3869 の MAY が UNMAPPED で落ち、S-010 を `[ ]` にすると unchecked 1、S-033 を欠番にすると gaps に出ることを確かめた。行単位の照合なので、1 行を 2 つの S-ID が分け合うとき(L3747 の S-045/S-046)は片方の範囲を消しても通る(スクリプトの shortcut コメント)。また hunk の照合が捕まえるのは BCP 14 の語の増減だけで、主語・目的語の変化(S-047 の server→sender、S-009 の対象メッセージの一覧)は語が変わらないので編集のみの節の一覧を素通りする。これは文単位の再読で補った: 再レビュー(2026-12-10)が 9846 で新しく現れた規範の文 76 件を S-ID と突き合わせ、拾い残しはなかった
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: 節の対応表の全 133 節(8446)/137 節(9846)を差分にかけ、差分のあった 109 節を読んだ(節の数は `awk 'NR>150' tasks/specs/rfc8446.txt | grep -cE '^(Appendix )?[0-9A-Z]+(\.[0-9]+)*\.  \S'` と同じ式を rfc9846.txt に当てて 133/137。行の差分が触れる節は検査スクリプトの数え方で 122 節で、109 との差は節番号と機械的な置換だけの節)。§1.2 の技術的変更 15 項目の行き先: KeyShare 再利用 S-012/S-013、TLS 1.0/1.1 S-033/S-034、PSK と HRR のハッシュ S-015、NST の無視 S-019、鍵使用上限 S-025/S-045/S-046、KeyUpdate の上限 S-023/S-024、close_notify の level S-020、user_canceled S-020/S-021、general_error S-022、CR の extensions S-005、CH の extensions S-004、NST の extensions S-006、非対称鍵交換 S-044、トランスクリプト S-016、RSA PSS S-026。§1.2 に載らない規範の変更(S-001〜S-003、S-007〜S-011、S-014、S-017、S-018、S-027〜S-031、S-037、S-040、S-047〜S-051)は差分の通読と機械検査の BCP 14 の照合で拾った。
- [x] 信頼境界: (1) 相手が送るハンドシェイクメッセージ(サーバーが受ける ClientHello とクライアントの Certificate、TCP クライアントが受ける ServerHello/EE/Certificate/CV/Finished/NST)、(2) TCP クライアントが受けるアラートとレコード、(3) 運用者が渡す設定(証明書チェーン、wired_server_init の鍵の組)
- [x] STRIDE を信頼境界ごとに当てた(境界: 相手のハンドシェイクメッセージ)
      - S なりすまし: S-027, S-030, S-031(証明書の用途と鎖の検証。差分は受け手の範囲を広げただけ)
      - T 改ざん: S-001, S-003, S-033, S-034(ダウングレードの手がかりになる版と圧縮の欄を拒否)
      - R 否認: 該当なし: 差分は証跡を扱わない
      - I 情報漏洩: S-012, S-040(鍵共有の再利用と残留は前方秘匿性を損なう)
      - D サービス拒否: S-011(重複の多いリストの走査は長さに比例。上限は拡張長 2^16)、S-008(余りバイトは長さで止まる)
      - E 権限昇格: 該当なし: 差分に権限の段がない。クライアント認証の扱い(S-017)は外部 PSK を持たないので到達しない
- [x] STRIDE(境界: TCP クライアントが受けるアラートとレコード)
      - S なりすまし: S-021。アラートがいつも保護の内側にあるわけではない: `tlsc_record.c:69-74` tlsc_outer_ok は TLSC_WAIT_SH の間、平文のアラートレコードを受け付ける(9846 §7.3「or as plaintext if no such key has been established」)。平文のアラートは経路上の誰でも作れるので、読み続ける扱い(S-021)は TLSC_DONE で保護された user_canceled に限り、平文の、またはハンドシェイク中の user_canceled は今どおり致命的にする(S-021 の EARS と表)。close_notify も TLSC_DONE でだけ受ける(`tlsc_record.c:22-24`)
      - T 改ざん: S-021(user_canceled を受けて読み続けても、続くデータは同じ鍵で認証される)
      - R 否認: S-021(「MAY log」。ログは任意で、SDK は残さない。理由: 相手が取り消したことは接続の結果 TLSC_CLOSED/TIMEOUT として呼び出し元に返り、否認の争いになる証跡を SDK が持つ場面がない)
      - I 情報漏洩: S-022(general_error は送り手が詳細を隠す用途。受け手の扱いは失敗で同じ)
      - D サービス拒否: S-021(user_canceled の後に close_notify が来ない相手は要求全体の期限 `r->deadline_ms` で打ち切る(決定 Q5)。読み続ける間に新たに確保する資源はない)、S-025(送り側の上限)
      - E 権限昇格: 該当なし: アラートは状態を進めない
- [x] STRIDE(境界: 運用者の設定)
      - S なりすまし: S-029(運用者のチェーンの SHA-1)
      - T 改ざん: 該当なし: 設定は信頼する入力
      - R 否認: 該当なし: 設定は運用者自身が渡すもので、渡した事実を争う相手がいない。S-029 の拒否は理由をログに出す(決定 Q6)ので、拒否された設定は運用者が確かめられる
      - I 情報漏洩: S-012(固定の鍵の組を渡す経路)
      - D サービス拒否: 該当なし: 設定は起動時に 1 度読むだけで、相手から届く入力ではない。S-029 の読み込み時の拒否はサーバーを起動させない方向に倒れるが、これは運用者の設定の誤りを起動時に知らせる意図した失敗(決定 Q6 の fail closed)
      - E 権限昇格: S-027(用途に合わない鍵のチェーンを読み込み時に拒否する。決定 B1)
- [x] CWE: 入力のパースや長さ・オフセットの算術があれば、カテゴリごとに S-ID か「該当なし: 理由」
      - CWE-125/787 境界外読み書き: S-003(sh_prefix は圧縮方式のバイトを `p + 3 > b.n` で範囲内と確かめてから読む位置にある)、S-008(余りバイトの判定は枠の終端の比較)
      - CWE-190 整数オーバーフロー: S-024(epoch 2^48-1 は u64 に収まる。該当実装なし)、S-025(AEAD の上限は通番 u64 の比較で表せる)
      - CWE-20 入力検証不備: S-001, S-003, S-008, S-011
      - CWE-130 長さ欄の不一致: S-004, S-005, S-006, S-008
      - CWE-226/244 消去されない機微情報: S-040
      - CWE-323 鍵の再利用: S-012
- [x] 境界と失敗時の意味論: 判定ごとに問いを当てた
      - 判定 legacy_version(S-001/S-002):
        - 空・未設定: 2 バイトに満たない CH は decode_error が先に落とす(`sdrv_ch_decode.c:57-64`)
        - 取得失敗・エラー(fail-open / fail-close): fail-close(中止)
        - エラーを真偽値に畳んで否定していないか: サーバーのゲートはアラート番号を last_error に入れて 0 を返す形(`sdrv_ch_reject`)で揃える
        - 境界の向き: 0x0303 と一致のみ通す(0x0304 も拒否。9846 が「not equal」)
        - 値を決めるのは誰か: 相手(信頼しない)
        - 境界をまたぐ表現の約束: ビッグエンディアン 2 バイト
        - 死んだ設定・効いていない設定: `sdrv_ch_require.c:83-86` の「ignored」コメントは S-001 を実装すると嘘になる。消す
      - 判定 legacy_compression_method(S-003): 空は sh_prefix の長さ検査で先に落ちる / fail-close / 真偽値で返すが呼び出し元は TLSC_ERR に倒す / 0 と一致のみ / 相手 / 1 バイト / 該当なし
      - 判定 拡張の余りバイト(S-008): 空の extension_data は構造ごとに可否が違う(early_data は空が正) / fail-close(decode_error) / `sdrv_vec_ok` は 0 を返し呼び出し元が 50 を付ける / 余り 0 のみ通す / 相手 / 各拡張の長さ欄 / 「実装しない拡張には当てない」(9846 の例外)を守ること
      - 判定 named_group_list の重複(S-011): 空のリストは shape の min=1 で先に落ちる / fail-close(決定 Q2: illegal_parameter で中止) / 他のゲートと同じく last_error にアラートを入れて 0 / 重複 0 のみ通す / 相手 / 2 バイトの値の一致 / 該当なし
      - 判定 鍵共有の鮮度(S-012): rng の失敗は srvboot_fresh_share が 0 を返し接続を作らない(fail-close)/ 該当なし / 接続ごと / 鍵を渡すのは srvboot か wired_server_init の呼び出し元 / 32 バイト / wired_server_init_in の鍵の組は srvboot 経由では上書きされて使われない。決定 Q3 で、公開ヘッダーに「接続ごとに新しい組」の契約を書く
      - 判定 user_canceled(S-021): アラート本体 2 バイト未満は失敗 / 意図した fail-open(決定 Q5: 読み続け、要求全体の期限で打ち切る) / 該当なし / description 90 のときだけ読み続ける / 相手 / 2 バイト / 該当なし
      - 判定 AEAD の上限(S-025): 通番 0 から / fail-close(封をやめて接続を閉じる) / tlsrec_seal は 0 を返す既存の形に揃える / 上限の手前で止める(到達前に) / SDK の定数 / u64 の通番 / 該当なし
      - 判定 シークレットの消去(S-040): 該当なし(判定ではなく時点の選択)。Q7
      - 判定 未提示の拡張(S-009、TCP クライアントの SH と Certificate のエントリ):
        - 空・未設定: 拡張ブロックが空なら判定に入らない(SH は key_share が無いので sh_walk が 0 を返して先に落ちる)。空でないエントリ拡張は、CH が status_request も SCT も提示しないので必ず未提示
        - 取得失敗・エラー(fail-open / fail-close): fail-close(unsupported_extension 110 の扱いで中止。TCP クライアントはアラートを送らず TLSC_ERR)
        - エラーを真偽値に畳んで否定していないか: sh_ext は void で今は結果を返さない。実装では「提示した型の表に無い」を 0 で返し、sh_walk が 0 に倒す
        - 境界の向き: 提示した型(key_share、supported_versions)だけ通す。許可リスト
        - 値を決めるのは誰か: 相手(信頼しない)。提示した型の表は SDK の定数
        - 境界をまたぐ表現の約束: 2 バイトの ExtensionType、ビッグエンディアン
        - 死んだ設定・効いていない設定: `cert.c:60` の ext_len は記録されるだけで誰も読まない。判定に使う
      - 判定 グループの選択(S-014、決定 Q2 で常時有効):
        - 空・未設定: pre_shared_key の無い CH で supported_groups が無ければ missing_extension(109、`sdrv_ch_require.c:107-119`)、空のリストは shape の min=1 で decode_error として先に落ちる。pre_shared_key があって supported_groups が無い CH は、今の `sdrv_p256.c:108-116` と同じ扱いに残す(この判定の変更は並びの順だけ)
        - 取得失敗・エラー: 共通のグループが無ければ handshake_failure(今と同じ、fail-close)
        - エラーを真偽値に畳んで否定していないか: 選択関数はグループ番号を返し、0 を「共通なし」に使う(0 は SDK が実装するグループに無い値)
        - 境界の向き: クライアントの並びの先頭から、SDK が実装するグループで最初に当たったもの
        - 値を決めるのは誰か: 並びは相手、実装するグループの集合は SDK の定数。運用者の設定はない(常時有効)
        - 境界をまたぐ表現の約束: 2 バイトの NamedGroup
        - 死んだ設定・効いていない設定: 該当なし。代償は HRR の 1 往復と HRR 後の 0-RTT 拒否(S-014 の行)
      - 判定 SHA-1 の署名の拒否(S-029、決定 Q6、読み込み時):
        - 空・未設定: チェーンが空なら自前の自己署名証明書(ecdsa_secp256r1_sha256)を使うので判定に入らない
        - 取得失敗・エラー: fail-close。証明書の signatureAlgorithm を解析できない、または OID を知らないときも拒否する(未知 → 拒否)。理由: 知らない OID を通すと SHA-1 の別名や将来の弱い OID が素通りする
        - エラーを真偽値に畳んで否定していないか: 「SHA-1 か」ではなく「許可した OID の表にあるか」を返す形にする。解析失敗も表に無いので拒否に倒れ、否定の取り違えが起きない
        - 境界の向き: 許可リスト(sha256/384/512 の RSA PKCS#1 v1.5・RSASSA-PSS・ECDSA、Ed25519)。アンカーと自己署名は S-047 の例外どおり検査しない
        - 値を決めるのは誰か: 運用者(信頼するが誤りうる)。許可リストは SDK の定数
        - 境界をまたぐ表現の約束: DER の AlgorithmIdentifier の OID バイト列の完全一致
        - 死んだ設定・効いていない設定: 該当なし
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか
      - サーバーの CH ゲート(版・圧縮・拡張の形・重複・不正拡張)はすべて fail-close で、アラートは last_error に入れる形。S-001/S-011 を足しても同じ形に揃う
      - TCP クライアントはどの失敗もアラートを送らず TLSC_ERR/TLSC_ERR_CERT に倒す(fail-close、送信なし)。S-021 だけが「閉じずに読み続ける」方向で、これは 9846 の SHOULD による意図した開き方(要件として立てた)
      - 鍵の上限: QUIC は AEAD_LIMIT_REACHED で閉じる、TCP クライアントは通番の折り返しでだけ止まる。揃っていない(S-025 として要件化)。どちらも送った側だけを数え、受けた側は数えない(S-046)
      - 未提示の拡張(S-009): サーバーは 110 で中止、TCP クライアントは今は黙って読み飛ばす(fail-open)。S-009 の決定で fail-close に揃える
      - 運用者の設定(S-029): 解析できない・未知の署名 OID も拒否(fail-close)。チェーンの読み込みの他の失敗(長さの不正)と同じく起動を止める

## 決定(2026-12-09、コーディネーター)

元は確認質問 Q1〜Q8。すべて決定済み。

- Q1 決定: 新しい台帳(rfc9846.md)の範囲に TCP の TLS クライアント(`src/tls/handshake/roles/tcpclient/`、`src/app/https/client/` が使う)を入れる。理由: src に入って出荷されている。旧台帳の対象外のうち、QUIC のサーバーだけを範囲にしていたから成り立っていた §5(レコード層)・§6(AlertLevel)・§6.1(終了アラート)は、TCP クライアントについては範囲に戻る。S-020/S-021/S-023/S-024/S-025/S-038 と、レビューで足した S-046/S-048/S-049 は TCP クライアントの分が分母に入る(各行の「範囲」と、トレーサビリティ・マトリクスで TDD 経路にした行。QUIC の分は対象外のまま)。
- Q2 決定: 受け取った鍵共有の重複グループを検出して illegal_parameter で中止する(S-011、設計メモ 9)。クライアントのグループ優先の SHOULD に従う(S-014)。理由は各 S-ID の行。
- Q3 決定: wired_server_init の鍵の組の引数は残し、公開ヘッダーに「接続ごとに新しい組」の契約を書く。srvboot が契約どおりの経路(S-012)。
- Q4 決定: 8446→9846 の差分の外にある TCP クライアントの穴は、この台帳ではなく `tasks/fix-plan-2026-11-20.md` の fix-plan section K に置く(下の「対象外(fix-plan section K へ)」)。
- E7 決定(境界): この台帳は 8446→9846 の差分だけを扱う。TCP クライアントの TLS 1.3 クライアント役割全体の抽出は別の 0 段の台帳 `tasks/loopeng/Tls13Client.extract.md` で、fix-plan K-4 に積んである(この台帳では書かない)。旧版からあるクライアント側の穴は、差分が触れないかぎり Tls13Client へ回す。差分が触れる穴(S-009 の SH と Certificate の未提示拡張、S-021、S-025、S-048、S-049)はこの台帳に残す。
- Q5 決定: user_canceled の後は close_notify まで読み続け、打ち切りは既存の要求全体の期限 `wired_https_opt.timeout_ms` → `r->deadline_ms`(`https.c:56, 90-91`)に任せる(S-021)。
- Q6 決定: 運用者のチェーンに SHA-1 の署名があれば読み込み時に拒否する(fail closed、ログに残す)(S-029)。
- Q7 決定: server_priv と ecdhe_secret はハンドシェイク完了時に消す(接続解放時ではなく)(S-040)。
- Q8 決定: F.9(自己署名証明書や RPK での誤束縛)は文書だけ。理由: external_id_hash も RPK も実装しない。既定の自己署名証明書(`p256cert.c`)を使う構成の注意を運用者向けの文書に書き、コードの要件は立てない。

## 対象外(fix-plan section K へ)

8446→9846 の差分ではなく、旧版から続く TCP クライアントの未実装。決定 Q4 により、この台帳では要件を立てず、`tasks/fix-plan-2026-11-20.md` の fix-plan section K で扱う。実装の前に K-4(`tasks/loopeng/Tls13Client.extract.md`)で要件を裏付ける:

- K-2 KeyUpdate の受信(8446 §4.6.3 / 9846 §4.7.3 の受信側 MUST)。今は `tlsc_msgbuf.c:12-25` が受けると失敗にする。実装時は S-023/S-024 を合わせて当てる。
- K-1 close_notify の送信(8446/9846 §6.1「Each party MUST send a "close_notify" alert before closing its write side」、L3856-3857)。今は TCP クライアントがアラートを一切送らない。実装時は S-020(level warning)、S-038(現在の送信鍵で保護)、S-049(受けた後に 1 度だけ送る)を当てる。
- K-3 CertificateRequest への応答(クライアント認証)。今はメインのハンドシェイクで CertificateRequest を受けると失敗にする(`tlsc_msgbuf.c:17-34`)。実装時は S-005(extensions の下限 0)、S-027(digitalSignature)、S-047(L2948: 送る証明書は相手が通知したアルゴリズムで署名。匿名なら送る証明書がない)、S-048(L2962-2963: 匿名で続ける)、S-050(oid_filters)を当てる。
- K-4 TCP クライアントの役割での TLS 1.3 全体の抽出(`tasks/loopeng/Tls13Client.extract.md`)。この台帳の境界は決定 E7。

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. 範囲。「SDK が実装するもの」は src/tls のサーバー(sdrv、server)、TCP クライアント(tcpclient)、QUIC-TLS の結線(鍵更新、トランスポートパラメーター)。`src/tls/handshake/core/tlsdriver/` と `src/tls/handshake/roles/client/clientwire.c` は呼び出し元が clientwire だけのテスト用 QUIC クライアント(ゼロの random、呼び出し元の鍵)で、要件の対象から外した。決定 Q1 で範囲に入れたのは TCP クライアントだけで、このテスト用クライアントは外したまま。
2. errata の対応は WebFetch の要約(言い換え)と差分を突き合わせた結果で、原文の照合ではない。新台帳に errata ID を書くときは errata のページで 1 件ずつ確かめる。8411(NamedGroupList の上限)は 9846 でも直っていない。
3. S-001 と 8446-029。8446-029 は「バージョンの希望は supported_versions だけから判断する」で、9846 でもその文は残る(§4.3.1)。追加されたのは「legacy_version ≠ 0x0303 なら中止」で、判断の根拠ではなく受理の前提。ゲートの位置は decode の直後(`SDRV_CH_GATES` の 2 番目)が自然だが、HRR 後の 2 回目の CH にも当たることを確かめる。
4. S-008 の監査(2026-12-09)。各パーサーが「消費したバイト数 == extension_data の長さ」を確かめるかを読んだ。満たさないのは ALPN(余りを許し、不正を no_application_protocol に畳む)、early_data(空を確かめない)、TCP クライアントの SH の key_share(余りを許す)。cookie は拒否するがアラートが illegal_parameter。直すときは、ALPN の不正な形を decode_error にすると「拡張なし・合う名前なし」(no_application_protocol)と分かれる点に注意する。quic_transport_parameters は RFC 9000 台帳の範囲で、この監査に含めない。
5. S-012 の根拠。srvboot.c:134-137 のコメントが V-0374/V-0379 を挙げ、接続ごとの鮮度を srvboot に置いた経緯を書いている。wired_server_init を srvboot 以外から呼ぶのは `wired_srvboot_cert_sha256`(`srvdemo.c:38-50`、証明書のハッシュだけを取り、ハンドシェイクはしない)だけ。
6. 名前の変更(master→main、(EC)DHE→非対称鍵交換、vector→list)は要件ではない。新台帳では 8446-074/075/088/089/090 の文面の「Master Secret」「resumption_master_secret」を「Main Secret」「resumption_secret」に直し、ラベル文字列は S-041 の行で固定する。8446-033 は「RSA は PSS を使わなければならない」の根拠が消えるので、「提示したスキームだけを受ける」(S-026)へ書き換える。src の識別子(`master.c`、`tls_exporter_master_secret_suite`)の改名は任意で、この台帳の要件にはしない。
7. 8446 台帳の対象外「(§7.5) 鍵素材のエクスポーター。QUIC はエクスポーターのインターフェースを必要とせず、提供もしていない」は、WebTransport が exporter.c を使う今の実装と食い違う。新台帳では §7.5 を要件に戻す(S-037 と、exporter_secret を既定にする §7.5 の MUST)。
8. S-040 のサーバー側。9846 F.1 は「消去されないと長期鍵と同じになる」と書くが、時点は指定しない。接続の寿命の間に残るのは server_priv(sdrv と wired_server の 2 か所、`server.c:83`)と ecdhe_secret。今はどちらも接続の解放で消える。決定 Q7 で、消す時点をハンドシェイク完了時に早める。ecdhe_secret をハンドシェイク中に読むのは `server_srv.c:34-46` srv_derive_hs(Handshake 鍵の導出)だけ。
9. S-011 と鍵共有の重複。9846 §4.3.7 の新しい MAY は named_group_list(supported_groups)の重複。決定 Q2 の文言「受け取った key_share の重複グループ」は、§4.3.8 の既存の規則(クライアントは同じグループの KeyShareEntry を複数送ってはならず、サーバーはその違反を検査して illegal_parameter で中止してよい。8446 から文面は変わらない)に当たる。両方を検出する。今のサーバーは key_share の中から目的のグループを最初に見つけた 1 つだけ取る(`ext_keyshare.c:108-134` ks_find_group)ので、同じグループの 2 つ目は見ていない。
