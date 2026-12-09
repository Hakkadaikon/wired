# 抽出台帳: MoqUri

元仕様: draft-jennings-moq-uri-01 "MOQT URI and Discovery" / `tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt`(840 行) /
https://www.ietf.org/archive/id/draft-jennings-moq-uri-01.txt (2026-12-09 取得)。以下、行番号 `L<n>` は断りが無ければこの txt の行。

依存仕様(実装スライスで使う規則だけ抽出):

- RFC 3986: `tasks/loopeng/moq-uri/rfc3986.txt`(https://www.rfc-editor.org/rfc/rfc3986.txt から 2026-12-09 取得、3419 行。行番号は `3986 L<n>` でこの txt の行)
- RFC 8615: `tasks/loopeng/moq-uri/rfc8615.txt`(https://www.rfc-editor.org/rfc/rfc8615.txt から 2026-12-09 取得、675 行。`8615 L<n>`)
- draft-ietf-moq-transport-22: `tasks/specs/draft-ietf-moq-transport-22.txt`(`mt22 L<n>`)

走査アンカー:

- 規範語 grep `\b(MUST NOT|SHALL NOT|SHOULD NOT|MUST|SHALL|SHOULD|RECOMMENDED|MAY|OPTIONAL|REQUIRED)\b`(大文字のみ)の全ヒット
- 全 ABNF 規則(本 draft L197、RFC 3986 附属書 A の authority/userinfo/host/port/IP-literal/IPvFuture/reg-name/path-abempty/query/pct-encoded/unreserved/sub-delims)
- §4 の正規化手順の全文、§3.2 の発見順序の全文
- 規範語は無いが振る舞いを決める文(「default port of 443」「replacing the scheme」「not changed during normalization」「No moqt-specific DNS records are consulted」等)
- 目次 L79-L125 の全節(§1〜§12)を訪問済み
- 実装スライス(2026-12-09 ユーザー承認)の要求。出典は「スライス」と書く。承認の根拠はユーザー発言(2026-12-09)「1と2両方入れて。ietfのドラフトをエージェントループにしたがって分解/レビュー/TDD実装/テストの対応を台帳に記載...などで、漏れなく実装してほしいです」。これは (1) chat の relay リンク、(2) SDK のパーサ + AUTHORITY 照合 + --public-url を挙げ、発見(SVCB/SRV/mDNS)・URI-SAN・フラグメント・IDN 変換を「やらない」と明記した提案への返答

各 ID の書式: `S-NNN [Scope] 出典 条項/行 「原文抜粋」` → EARS。Scope は `SDK`(wired SDK `src/app/moqt/` の純関数と raw-QUIC ポリシー)、`chat`(moqt_chat のフロントエンド/サーバ)、`both`、`out`(スライス外。「対象外」節に理由と再開条件)。

各 ID は元仕様の最小単位1つ。EARS へ変換し終えたら `[x]`。
`[ ]` が1つでも残る、連番に欠番がある、または下の「閉じる前のチェック」に未記入があるうちは外ループ(EARS/TLA+)へ進めない。
1 ID が複数 EARS に割れてよい(正常系 + その unwanted など。過剰抽出は安全)。

## 台帳

### draft-jennings-moq-uri-01 §1 Introduction

- [x] S-001 [both] §1 L129-132, §3 L193-195 「An MOQT server is identified using a URI with the "moqt" scheme.」「identifies servers using the moqt URI scheme.  Clients establish MOQT sessions over native QUIC or over WebTransport」
      → The SDK and the chat client shall treat a moqt URI as the identifier of one MOQT server, dereferenceable over native QUIC or WebTransport. (ubiquitous)
- [x] S-002 [out] §1 L149-152 「Section 2.4 of [RFC9460] requires a mapping document for each URI scheme using SVCB ... For WebTransport, standard HTTPS resource record processing applies to the derived https URI.」
      → (SVCB マッピング文書であることの宣言。振る舞いは S-016, S-022, S-039..S-051 に分解済み) (ubiquitous)

### §2 Conventions and Definitions

- [x] S-003 [out] §2 L185-189 「"MUST", "MUST NOT" ... when, and only when, they appear in all capitals」
      → 規範語は大文字のときだけ規範として読む(本台帳の走査規則。振る舞いなし) (ubiquitous)

### §3 MOQT URI Scheme

- [x] S-004 [both] §3 L197 「moqt-URI = "moqt" "://" authority path-abempty [ "?" query ]」
      → When a string is parsed as a moqt URI, the parser shall accept it only if it is scheme "moqt" (case-insensitive), "://", an authority, a path-abempty and an optional "?" query. (event)
      → IF the scheme is not moqt, or "://" is missing, THEN the parser shall reject the string and produce no canonical form. (unwanted)
- [x] S-005 [both] §3 L199 「The authority portion MUST NOT contain an empty host portion.」
      → IF the host of the authority is empty (including after trailing-dot removal, S-027), THEN the parser shall reject the URI. (unwanted)
- [x] S-006 [both] §3 L199-201 「The moqt URI scheme supports the /.well-known/ path prefix defined in [RFC8615].」
      → The parser shall accept a path-abempty starting with "/.well-known/" like any other path, without special casing. (ubiquitous)
- [x] S-007 [both] §3 L203-205 「follows the generic URI syntax of [RFC3986] for the authority, path-abempty, and query components, including the use of reserved characters and percent-encoding」
      → The parser shall validate authority, path-abempty and query against the RFC 3986 character classes and pct-encoded rule (S-075..S-086). (ubiquitous)
      → IF any component holds a byte outside its RFC 3986 class or a "%" not followed by two HEXDIG, THEN the parser shall reject the URI. (unwanted)
- [x] S-008 [both] §3 L205-208 「A moqt URI can be converted to an https URI by replacing the scheme ... so the path-abempty and query components use the same syntax as https URIs.」
      → When a valid moqt URI is mapped for WebTransport, the mapper shall output "https://" followed by the input's authority, path-abempty and "?" query unchanged. (event)
      → IF the input is not a valid moqt URI, THEN the mapper shall output nothing and report failure. (unwanted)

### §3.1 Fragment Identifiers

- [x] S-009 [out] §3.1 L212-213 「The media type for resources identified by moqt URIs is application/moqt.」
      → (メディアタイプの宣言。SDK/chat は Content-Type を扱わない) (ubiquitous)
- [x] S-010 [both] §3.1 L215-217 「Fragment identifiers MAY be used with moqt URIs.  The fragment is not transmitted to the server」
      → The parser shall end the query at the first "#" and the SDK/chat shall never place the fragment in the https mapping, the AUTHORITY/PATH values or the canonical authority. (ubiquitous)
      → IF the chat join field or relay= value contains "#", THEN the chat client shall show an error and not connect (現行 joinForm.ts:16 の挙動を維持; 確認質問 Q1). (unwanted)
- [x] S-011 [out] §3.1 L229-231 「A moqt URI fragment MUST begin with a registered fragment type identifier, followed by a colon (:)」
      → When a client interprets a fragment, it shall require "<type>:<value>" with a registered type. (event)
- [x] S-012 [out] §3.1 L235-236 「Fragment type identifiers MUST consist of ASCII lowercase letters, digits, and hyphens (a-z, 0-9, -).」
      → IF a fragment type identifier contains a byte outside [a-z0-9-], THEN the client shall not interpret the fragment. (unwanted)

### §3.2 Dereferencing a MOQT URI

- [x] S-013 [chat] §3.2 L242-243 「The default operation for dereferencing a moqt URI is to establish a MOQT session to the identified server.」
      → When the user joins with a moqt URI, the chat client shall establish an MOQT session to the server that URI identifies. (event)
      → unwanted は S-117 に委譲(接続失敗は参加画面に既存の接続エラーを出し、別ホストへ再試行しない).
- [x] S-014 [out] §3.2 L249-250 「Native QUIC, where the client opens a QUIC connection directly to the authority of the moqt URI and negotiates a moqt/moqt-N ALPN.」
      → When a native client dereferences a moqt URI, it shall open QUIC to the authority with a moqt/moqt-N ALPN. (event)
- [x] S-015 [chat] §3.2 L252-255 「WebTransport, where the moqt URI is first mapped to an https URI ... establishes a WebTransport session over HTTP/3 (ALPN h3) or HTTP/2 (ALPN h2) to that https origin.」
      → When the chat client connects with a moqt URI, it shall first map it to https (S-008) and open the WebTransport session to that https URI. (event)
      → unwanted は S-117 に委譲(写像後の WebTransport 接続失敗).
- [x] S-016 [out] §3.2 L260-262 「when moqt-specific SVCB records are published for the authority (Section 6), the client MAY use them」
      → Where SVCB is supported, a native client may resolve the authority via _moqt SVCB records. (optional)
- [x] S-017 [out] §3.2 L262-265 「When those records are not available, the client falls back to SRV records (Section 7) or, on a local link, uses mDNS and DNS-SD」
      → IF no usable SVCB record exists, THEN a native client shall try SRV, or mDNS/DNS-SD on a local link. (unwanted)
- [x] S-018 [out] §3.2 L265-267 「Otherwise the client resolves the host subcomponent of the authority ... using DNS A [RFC1035] and AAAA [RFC3596] records.」
      → IF neither SVCB, SRV nor DNS-SD applies, THEN a native client shall resolve the host with A/AAAA. (unwanted)
- [x] S-019 [both] §3.2 L267-268 「If the port is omitted in the URI, a default port of 443 is used.」
      → While a moqt URI has no port, the SDK shall treat its port as 443 (canonical form S-026), and the chat client shall show the target as port 443 by default. (state)
- [x] S-020 [out] §3.2 L268-270 「The server's X.509 certificate MUST be validated against the original moqt URI authority as described in Section 5」
      → When a native client completes TLS, it shall validate the certificate against the original moqt authority. (event)
- [x] S-021 [SDK] §3.2 L270-271 「the URI MUST be normalized as specified in Section 4 before certificate comparison」
      → When the SDK compares a moqt authority with another, it shall compare only Section 4 canonical forms (スライスでは証明書でなく AUTHORITY 比較に適用; 設計メモ S-021). (event)
      → unwanted は S-098 の unwanted と S-115 に委譲(どちらかの正規化が失敗したら不一致 = 拒否).
- [x] S-022 [chat] §3.2 L285-290 「the client applies standard https processing to the derived https URI ... No moqt-specific DNS records are consulted on this path.」
      → When the chat client connects via WebTransport, it shall hand the derived https URI to the browser and consult no moqt-specific DNS records. (event)
      → unwanted は S-117 に委譲(ブラウザ側の名前解決・接続失敗).

### §4 URI Normalization

- [x] S-023 [SDK] §4 L294-297 「the URI, or part of the URI, is put in a canonical form and then bitwise compared」
      → The SDK shall compare two moqt authorities by bytewise equality of their canonical forms only. (ubiquitous)
- [x] S-024 [SDK] §4 L299-301 「The URI MUST be normalized using Case Normalization and Percent-Encoding Normalization as specified in Sections 6.2.2.1 and 6.2.2.2 of [RFC3986].」
      → When canonicalizing, the SDK shall apply RFC 3986 6.2.2.1 (S-087) and 6.2.2.2 (S-088), plus port normalization (S-026 default 443, S-082 leading zeros stripped — 本台帳の決定 M2, RFC 3986 に明文なし) and S-027, and no other RFC 3986 normalization. (event)
      → unwanted は S-106 と S-081 に委譲(正規化できない入力は失敗、出力なし).
- [x] S-025 [SDK] §4 L303-304 「The "." and ".." sequences have no special meaning in MOQT URIs and are not changed during normalization.」
      → The canonicalizer shall leave "." and ".." path segments byte-for-byte unchanged (RFC 3986 6.2.2.3 は適用しない, S-089). (ubiquitous)
- [x] S-026 [SDK] §4 L306-307 「If the port is missing, it MUST be replaced with the default port (443).」
      → When the authority has no port, or ":" with an empty port (S-090), the canonical form shall end in ":443". (event)
      → IF the port is non-numeric or above 65535, THEN canonicalization shall fail. (unwanted)
- [x] S-027 [SDK] §4 L309 「If the URI reg-name ends in a ".", that MUST be removed.」
      → When the host is a reg-name ending in ".", the canonicalizer shall remove that one trailing "." (IPv4/IP-literal には適用しない). (event)
      → IF the reg-name is empty after removal, or still ends in "." (確認質問 Q3), THEN canonicalization shall fail. (unwanted)
- [x] S-028 [SDK] §4 L311-312 「Internationalized Domain Names in the reg-name MUST be converted to IDNA format as defined in [RFC5890].」
      → IF the reg-name, after percent-decoding, contains any byte >= 0x80, THEN the canonicalizer shall fail instead of converting to IDNA (スライスの意図的逸脱; 設計メモ S-028). (unwanted)
- [x] S-029 [out] §4 L314-315 「Open Issue: Decide if wildcard certificates are allowed」
      → (未決事項。ワイルドカード証明書の扱いは決まっていない) (ubiquitous)

### §5 X.509 Certificate Matching

- [x] S-030 [out] §5 L322 「The CN-ID field as defined in [RFC9525] MUST NOT be used.」
      → A native client shall never match the certificate subject CN. (ubiquitous)
- [x] S-031 [out] §5 L324-325 「Clients MUST implement dNSName, uniformResourceIdentifier and iPAddress matching.」
      → A native client shall implement dNSName, URI and iPAddress SAN matching. (ubiquitous)
- [x] S-032 [out] §5 L327-332 「dNSName: The canonicalized dNSName from the certificate matches the host part of the authority from the canonicalized URI.」
      → When a dNSName SAN equals the canonical host, the native client shall accept the certificate. (event)
- [x] S-033 [out] §5 L341-343 「iPAddress: The host part of the authority from the canonicalized URI, parsed as an IP address, matches the iPAddress value」
      → When the canonical host parsed as an IP equals an iPAddress SAN, the native client shall accept the certificate. (event)
- [x] S-034 [out] §5 L345-347 「The canonicalized uniformResourceIdentifier MUST match the canonicalized URI with the query and fragment removed.」
      → When a URI SAN equals the canonical URI without query/fragment, the native client shall accept the certificate. (event)

### §5.1 WebTransport Certificate Validation

- [x] S-035 [chat] §5.1 L351-355 「the client validates the server certificate against that https URI using standard Web PKI procedures; the moqt-specific matching rules above do not apply」
      → When the chat client connects via WebTransport, certificate validation shall be the browser's Web PKI (or serverCertificateHashes) against the derived https URI, never the §5 moqt rules. (event)
      → unwanted は S-117 に委譲(Web PKI 検証失敗は既存の接続エラーとして出し、別ホストへ再試行しない).
- [x] S-036 [chat] §5.1 L355-356 「The TLS SNI extension MUST contain the host from the derived https URI.」
      → The derived https URI's host shall be byte-identical to the moqt URI's host, so the browser's SNI names that host. (ubiquitous)
- [x] S-037 [out] §5.1 L358-361 「On such connections the TLS SNI extension MUST contain the host from the original moqt URI.」
      → When a native client connects, its SNI shall be the original moqt host. (event)

### §5.2 SVCB and SRV Indirection

- [x] S-038 [out] §5.2 L365-368 「certificate matching MUST be performed against the authority from the original moqt URI, not the resolved target name.  The TLS SNI extension likewise MUST contain the original authority's host.」
      → IF SVCB/SRV redirects to another target, THEN a native client shall still use the original authority for SNI and certificate matching. (unwanted)

### §6 SVCB Records for MOQT

- [x] S-039 [out] §6 L374-378 「MOQT defines SVCB records [RFC9460] for native QUIC endpoints.  For WebTransport ... HTTPS resource records」
      → SVCB applies to native QUIC only; WebTransport uses HTTPS RRs. (ubiquitous)
- [x] S-040 [out] §6.1 L382-386 「_moqt.H when P is 443 or omitted ... _P._moqt.H when P is any other value.」
      → When a native client queries SVCB, it shall use owner name _moqt.H for port 443/omitted and _P._moqt.H otherwise. (event)
- [x] S-041 [out] §6.2 L399-401 「Every ServiceMode record MUST include an explicit alpn SvcParamKey listing all supported protocols.」
      → A publisher shall put alpn in every ServiceMode record. (ubiquitous)
- [x] S-042 [out] §6.2 L403-410 「moqt:  Connected with raw QUIC, published MOQT specification.  moqt-N ... draft version N」
      → ALPN "moqt" denotes the RFC, "moqt-N" draft N. (ubiquitous)
- [x] S-043 [out] §6.2 L412-414 「A client MUST treat a record whose alpn contains none of its supported identifiers as unusable」
      → IF a record lists no supported ALPN, THEN a native client shall ignore it. (unwanted)
- [x] S-044 [out] §6.2 L416-417 「TODO: Define ALPN identifier and record-placement rules for qmux」
      → (未定義。qmux 未成熟) (ubiquitous)
- [x] S-045 [out] §6.3 L421-424 「introduces no additional automatically mandatory SvcParamKeys ... Omitting alpn is equivalent to publishing a record with no supported protocols」
      → IF a record omits alpn, THEN a native client shall treat it as unusable. (unwanted)
- [x] S-046 [out] §6.4.1 L430-432 「The alpn SvcParamKey MUST be present ... The no-default-alpn SvcParamKey MUST NOT appear」
      → A publisher shall include alpn and never no-default-alpn. (ubiquitous)
- [x] S-047 [out] §6.4.2 L436-438 「port specifies the UDP port ... When absent, the port from the moqt URI is used, defaulting to 443.」
      → While a record has no port key, a native client shall use the URI port (default 443). (state)
- [x] S-048 [out] §6.4.2 L440-441 「Open Issue: ... reconsider our previous decision to sit on the HTTP port」
      → (未決事項。既定ポート 443 は再検討中; S-019/S-026 の値が将来変わる可能性) (ubiquitous)
- [x] S-049 [out] §6.4.3 L455-457 「ECH [RFC9580] MAY appear in SVCB records.  Clients that support ECH SHOULD use it」
      → Where a native client supports ECH and the record has ech, it should use ECH. (optional)
- [x] S-050 [out] §6.4.4 L461-462 「MAY be used to provide address hints ... Hints are advisory and do not replace A/AAAA resolution.」
      → A native client may use ipv4hint/ipv6hint but shall still resolve A/AAAA. (optional)
- [x] S-051 [out] §6.5 L466-470 「connects using any ALPN identifier from the record that it supports.  Selection ... is a matter of local client policy」
      → A native client shall connect with an ALPN it supports from the record. (ubiquitous)

### §7 SRV Records for MOQT

- [x] S-052 [out] §7 L474-478 「SRV records [RFC2782] provide port and target ... retained because it is required by DNS-SD」
      → (SRV の位置づけ。振る舞いは S-053..S-058) (ubiquitous)
- [x] S-053 [out] §7.1 L482-484 「SRV queries are performed at: _moqt._udp.H」
      → When a native client queries SRV, it shall use _moqt._udp.H. (event)
- [x] S-054 [out] §7.2 L490-491 「The target hostname and port from the SRV record MUST be used as the connection endpoint.」
      → When SRV records are found, a native client shall connect to the SRV target and port. (event)
- [x] S-055 [out] §7.2 L493-495 「The original moqt URI's host component MUST be used as the TLS SNI value and for certificate validation; it MUST NOT be replaced by the SRV target hostname.」
      → IF the SRV target differs from the URI host, THEN a native client shall still use the URI host for SNI and certificate validation. (unwanted)
- [x] S-056 [out] §7.2 L497-499 「SRV targets with a port of 0 and a dot (.) target ... MUST be treated as indicating no service.」
      → IF the SRV target is "." with port 0, THEN a native client shall treat the service as unavailable. (unwanted)
- [x] S-057 [out] §7.3 L511-513 「clients SHOULD prefer them over SRV records and MAY skip the SRV query entirely」
      → While usable SVCB records exist, a native client should prefer them and may skip SRV. (state)
- [x] S-058 [out] §7.3 L515-516 「Operators SHOULD publish SVCB records rather than (or in addition to) SRV records」
      → (運用者向け推奨) (ubiquitous)

### §8 mDNS and DNS-SD Discovery

- [x] S-059 [out] §8 L520-521 「mDNS [RFC6762] and DNS-SD [RFC6763] enable MOQT discovery on local links」
      → (位置づけ) (ubiquitous)
- [x] S-060 [out] §8.1 L528-533 「_moqt._udp ... A MOQT relay on the local network announces itself by publishing PTR, SRV, and TXT records ... in the .local. domain」
      → A local relay shall announce PTR/SRV/TXT under _moqt._udp.local. (ubiquitous)
- [x] S-061 [out] §8.2 L537-541 「The TXT record for a MOQT DNS-SD instance MUST contain the following key-value pair: alpn」
      → A local relay's TXT record shall contain alpn. (ubiquitous)
- [x] S-062 [out] §8.2 L543-544 「A client MUST treat an instance whose TXT record does not contain a recognized alpn value as unusable.」
      → IF the TXT alpn is missing or unrecognized, THEN a client shall ignore the instance. (unwanted)
- [x] S-063 [out] §8.3 L548-550 「the TXT record (Section 8.2) is the sole mechanism for conveying ALPN information in DNS-SD」
      → (DNS-SD では TXT だけが ALPN を運ぶ) (ubiquitous)

### §9 Operational Considerations

- [x] S-064 [out] §9 L567-571 「operators are encouraged to publish SVCB records for moqt authorities rather than relying on A or AAAA」
      → (運用者向け推奨) (ubiquitous)

### §10 Security Considerations

- [x] S-065 [chat] §10 L575-580 「ensure that the client connects to a MoQ server that is trusted ... trusted if they can prove that they have an appropriate PKI certificate for the moqt URI or ... the applications explicitly trusts relays on the local network」
      → Before the chat client connects to a relay taken from an invite link, it shall show the target relay so the user decides to trust it (S-105). (event)
      → unwanted は S-102 に委譲(利用者が Join を押さない限り接続しない).
- [x] S-066 [out] §10 L582-585 「push a policy list of trusted relays.  For non managed devices, the application needs to explicitly ask permission to use the relay on the local network.」
      → When a local relay is discovered, the application shall use a pushed trust list or ask permission. (event)
- [x] S-067 [out] §10 L590-593 「The authority component is sent in the TLS SNI extension ... Encrypted Client Hello (ECH) [RFC9580] can mitigate this exposure.」
      → (情報漏洩の注意。ECH は非実装) (ubiquitous)
- [x] S-068 [out] §10 L595-596 「The path-abempty and query components are visible to the relay that terminates the client's connection.」
      → (情報: path/query は中継に見える) (ubiquitous)
- [x] S-069 [out] §10 L598 「TODO: Expand this section with additional considerations.」
      → (未記述) (ubiquitous)
- [x] S-070 [out] §10 L600-601 「Use of self-signed certificates is out of scope for this specification」
      → (自己署名は本 draft の範囲外。chat の serverCertificateHashes 経路は WebTransport API の規定に従う) (ubiquitous)

### §11 IANA Considerations

- [x] S-071 [out] §11.1 L607-632 「Service Name: moqt ... Transport Protocol(s): udp ... Port Number: 443」
      → (IANA 登録依頼: _moqt._udp) (ubiquitous)
- [x] S-072 [out] §11.2 L636-654 「Scheme name: moqt  Status: Permanent」
      → (IANA 登録依頼: moqt スキーム) (ubiquitous)
- [x] S-073 [out] §11.3 L658 「TODO」
      → (ALPN 登録は未記述) (ubiquitous)

### 依存: RFC 3986

- [x] S-074 [both] 3986 §3.2 L947-949 「terminated by the next slash ("/"), question mark ("?"), or number sign ("#") character, or by the end of the URI」
      → The parser shall end the authority at the first "/", "?" or "#" after "://", or at the end of input. (ubiquitous)
- [x] S-075 [both] 3986 §3.2 / App.A L2717 「authority = [ userinfo "@" ] host [ ":" port ]」
      → The parser shall split the authority into optional userinfo (before the first "@"), host and optional ":" port. (ubiquitous)
- [x] S-076 [both] 3986 §3.2.1 L982-993 「Use of the format "user:password" in the userinfo field is deprecated ... should render userinfo in a way that is distinguished」
      → IF a moqt URI carries userinfo, THEN the SDK canonicalizer and the chat client shall reject it (仮決定; 確認質問 Q2). (unwanted)
- [x] S-077 [SDK] 3986 §3.2.2 L1001-1003, App.A L2719 「host = IP-literal / IPv4address / reg-name ... The host subcomponent is case-insensitive.」
      → The canonicalizer shall classify the host as IP-literal, IPv4address or reg-name and lowercase its ASCII letters. (ubiquitous)
- [x] S-078 [SDK] 3986 §3.2.2 L1043-1055 「IP-literal = "[" ( IPv6address / IPvFuture ) "]" ... should return an appropriate error for "address mechanism not supported"」
      → IF the IP-literal starts with "v"/"V" (IPvFuture), THEN canonicalization shall fail. (unwanted)
- [x] S-079 [SDK] 3986 §3.2.2 L1059-1061 「This syntax does not support IPv6 scoped addressing zone identifiers.」
      → IF an IP-literal contains "%" (a zone id), THEN canonicalization shall fail. (unwanted)
- [x] S-080 [SDK] 3986 §3.2.2 L1128-1133, L1155-1157 「may be followed by a single "." ... should limit these names to no more than 255 characters in length」
      → IF the reg-name exceeds 255 bytes after canonicalization, THEN canonicalization shall fail. (unwanted)
- [x] S-081 [SDK] 3986 §3.2.2 L1160-1170 「Non-ASCII characters must first be encoded according to UTF-8 ... and then each octet ... percent-encoded ... must be transformed to the IDNA encoding」
      → IF a pct-encoded host octet decodes to >= 0x80 or to a control byte (< 0x21 or 0x7F), THEN canonicalization shall fail (S-028 と同じ倒れ方). (unwanted)
- [x] S-082 [SDK] 3986 §3.2.3 L1190-1197 「port = *DIGIT ... should omit the port component and its ":" delimiter if port is empty or if its value would be the same as that of the scheme's default」
      → The canonicalizer shall accept only DIGIT ports with value <= 65535, write the port in decimal without leading zeros, and treat ":" with an empty port as missing (→ 443, S-026). (ubiquitous)
- [x] S-083 [both] 3986 §3.2 L966, App.A L2765 「the path component must either be empty or begin with a slash ("/") character」「path-abempty = *( "/" segment )」
      → IF the path after the authority is non-empty and does not begin with "/", THEN the parser shall reject the URI. (unwanted)
- [x] S-084 [both] 3986 §3.4 L1284-1291 「indicated by the first question mark ("?") character and terminated by a number sign ("#")」「query = *( pchar / "/" / "?" )」
      → The parser shall take the query from the first "?" up to "#" or end of input. (ubiquitous)
- [x] S-085 [SDK] 3986 §2.1 L646-654 「pct-encoded = "%" HEXDIG HEXDIG ... normalizers should use uppercase hexadecimal digits」
      → The canonicalizer shall write every remaining pct-encoded triplet with uppercase hex digits. (ubiquitous)
- [x] S-086 [SDK] 3986 §2.2 L687-694 「URIs that differ in the replacement of a reserved character with its corresponding percent-encoded octet are not equivalent」
      → IF a pct-encoded octet decodes to a reserved (gen-delims/sub-delims) character, THEN the canonicalizer shall keep it encoded. (unwanted)
- [x] S-087 [SDK] 3986 §6.2.2.1 L2216-2226 「the scheme and host are case-insensitive and therefore should be normalized to lowercase ... The other generic syntax components are assumed to be case-sensitive」
      → The canonicalizer shall lowercase the scheme and host, and shall leave path and query letter case unchanged. (ubiquitous)
- [x] S-088 [SDK] 3986 §6.2.2.2 L2230-2238 「normalized by decoding any percent-encoded octet that corresponds to an unreserved character」
      → When a pct-encoded octet decodes to an unreserved character, the canonicalizer shall replace the triplet with that character (in the host, before lowercasing). (event)
      → unwanted は S-086(予約文字は復号しない)と S-081(>= 0x80・制御バイトは失敗)に委譲.
- [x] S-089 [SDK] 3986 §6.2.2.3 L2249-2257 「URI normalizers should remove dot-segments by applying the remove_dot_segments algorithm」
      → The canonicalizer shall not apply remove_dot_segments (draft §4 L303-304 が優先, S-025). (ubiquitous)
- [x] S-090 [SDK] 3986 §6.2.3 L2259-2280 「an explicit ":port", for which the port is empty or the default for the scheme, is equivalent to one where the port and its ":" delimiter are elided」「a URI that uses the generic syntax for authority with an empty path should be normalized to a path of "/"」
      → The canonicalizer shall treat an empty port as missing, and shall not rewrite an empty path to "/" (draft §4 が列挙しない scheme-based 正規化は行わない; 確認質問 Q4). (ubiquitous)
- [x] S-091 [chat] 3986 §7.6 L2514-2534 「it can be used to construct a URI intended to mislead a human user ... distinguishing the various components of the URI when they are rendered」
      → When the chat client shows a relay from a link, it shall render the host[:port] as its own element, separate from path/query. (event)
      → unwanted は S-076(userinfo は拒否)と S-102 の unwanted(host を導けない値はエラー表示で Join 不可)に委譲.

### 依存: RFC 8615

- [x] S-092 [both] 8615 §3 L138-140 「A well-known URI is a URI [RFC3986] whose path component begins with the characters "/.well-known/", provided that the scheme is explicitly defined to support well-known URIs.」
      → The parser shall accept a moqt path starting with "/.well-known/" (S-006). (ubiquitous)
- [x] S-093 [out] 8615 §3 L197-203 「"/.well-known/example" is a well-known URI, whereas "/foo/.well-known/example" is not」
      → (well-known リソースの提供・登録はスライスに無い) (ubiquitous)

### 依存: draft-ietf-moq-transport-22

- [x] S-094 [both] mt22 §6.1 L2365-2376 「moqt-URI = "moqt" "://" authority path-abempty [ "?" query ] ... MUST NOT contain an empty host portion」
      → The parser's grammar shall be identical to mt22 §6.1 (本 draft §3 と同文; S-004/S-005). (ubiquitous)
- [x] S-095 [both] mt22 §6.1.2 L2436 「If the port is omitted in the URI, a default port of 443 is used.」
      → (S-019 と同じ。既定ポートは両文書で 443) (ubiquitous)
- [x] S-096 [both] mt22 §6.2.1 L2497-2503 「constructs an https URI from the moqt URI by replacing the scheme with https.  For example, moqt://example.com/path becomes https://example.com/path.」
      → When mapping moqt to https, the mapper shall output exactly "https" + the input after "moqt" (e.g. moqt://example.com/path → https://example.com/path), and the chat client shall send its extended CONNECT to that URI. (event)
      → unwanted は S-008 の unwanted に委譲(不正な moqt URI は写像しない).
- [x] S-097 [SDK] mt22 §6.2.2 L2507-2510 「the authority, path-abempty and query portions of the URI are transmitted in Setup Options」
      → While a session is raw QUIC, the SDK server shall read the client's URI authority from the AUTHORITY Setup Option (moqctl.h:168-177 の has_authority/authority). (state)
- [x] S-098 [SDK] mt22 §9.1.1 L3932-3945 「when an AUTHORITY option is received by a server but the server does not support the specified authority, the session MUST be closed with INVALID_AUTHORITY ... the client MUST set the AUTHORITY option to the authority portion of the URI」
      → When a raw-QUIC client's well-formed AUTHORITY canonicalizes to a value different from the server's configured canonical authority, the SDK shall close the session with INVALID_AUTHORITY (0x19). (event)
      → IF a well-formed AUTHORITY fails canonicalization (S-028/S-076/S-078/S-079/S-080/S-081), THEN the SDK shall close with INVALID_AUTHORITY, not accept it (仮決定; 確認質問 Q5). (unwanted)
- [x] S-099 [out] mt22 §9.1.2 L3956-3962 「the client MUST set the PATH option to the path-abempty portion of the URI; if query is present, the client MUST concatenate ?, followed by the query」
      → When a native client sends SETUP, it shall set PATH to path-abempty ["?" query]. (event)
- [x] S-100 [chat] mt22 §9.2 L4127-4131 「The client MUST use this URI for the new session if provided ... The new session URI SHOULD use the same scheme as the current URI」
      → When the chat client receives a GOAWAY whose New Session URI is a moqt URI, it shall map it to https (S-096) before reconnecting. (event)
      → IF the New Session URI is neither a valid moqt nor https URI, THEN the chat client shall not connect to it and shall report the failure. (unwanted)

### 実装スライス(2026-12-09 承認)由来

- [x] S-101 [chat] スライス(1) 「invite link carries relay=moqt://host[:port]/path」
      → When the chat client builds an invite link, it shall add relay=<the current server URL in moqt form> beside room= and host=. (event)
      → unwanted は S-113 に委譲.
- [x] S-102 [chat] スライス(1) 「invite link carries relay=...」(受け側)
      → When the page loads with relay=, the chat client shall prefill the server URL field with it and shall not connect until the user presses Join. (event)
      → IF relay= fails urlError, THEN the chat client shall show the error and keep Join disabled. (unwanted)
- [x] S-103 [chat] スライス(1) 「the join URL field accepts moqt://」
      → The join URL check shall accept moqt:// and https:// URIs. (ubiquitous)
      → IF the scheme is any other, THEN the join URL check shall return an error naming the accepted schemes. (unwanted)
- [x] S-104 [chat] スライス(1) 「the client maps moqt:// to https:// per the draft for WebTransport」
      → When the chat client connects with a moqt URI, it shall pass the S-096 https mapping to the WebTransport constructor and the NIP-98 session request. (event)
      → unwanted は S-114 に委譲.
- [x] S-105 [chat] スライス(1) 「the join screen shows the target relay before connecting」
      → While the join screen is shown, it shall display the target relay host and port (443 when omitted) derived from the URL field. (state)
- [x] S-106 [SDK] スライス(2) 「a pure moqt:// URI parse + canonicalize module」
      → The SDK canonicalizer shall be a pure function from an input span to a caller-provided output buffer, using only util/ helpers (freestanding, no allocation). (ubiquitous)
      → IF the output buffer is too small for the canonical form, THEN the canonicalizer shall fail and report no length (部分出力を成功扱いにしない). (unwanted)
- [x] S-107 [SDK] スライス(2) 「a helper so the raw-QUIC PATH/AUTHORITY policy (moqraw_policy) can compare a client's AUTHORITY against the server's configured canonical authority」
      → Where a server sets a configured canonical authority, the SDK shall provide an accept_authority hook (moqraw.h:30-43) that returns 1 only when the received AUTHORITY's canonical form equals it bytewise. (optional)
      → When the server starts with a configured authority, the SDK shall canonicalize it once and compare received values against that canonical form. (event)
      → IF the configured authority fails canonicalization at startup, THEN startup shall fail (受理側に倒れる死に設定を作らない). (unwanted)
- [x] S-108 [SDK] スライス(2) 「the moqt->https mapping」
      → The SDK shall provide the S-096 mapping as a pure function into a caller buffer, failing on invalid input or a short buffer. (ubiquitous)
- [x] S-109 [chat] スライス(2) 「moqt_chat server --public-url ... accepts moqt:// and logs the canonical URI」
      → When --public-url (or WIRED_PUBLIC_URL) is a moqt URI, the chat server shall accept it and log its canonical form at startup. (event)
      → IF the moqt --public-url fails canonicalization or carries a path, query or fragment (確認質問 Q8), THEN the chat server shall exit with an error (現行 chatcfg.c:83-85 と同じ倒れ方). (unwanted)
- [x] S-110 [chat] スライス(2) と chatadmit.c:38-42 「NIP-98 "u": --public-url + the CONNECT :path, byte for byte.」
      → While --public-url is a moqt URI, the chat server shall build the NIP-98 "u" from its https mapping (S-096), so it matches the URL the browser signed. (state)
- [x] S-111 [both] スライス(1)(2) の往復
      → For every URL the chat accepts, mapping https→moqt (S-101) then moqt→https (S-096) shall return the original string byte-for-byte, for every URL S-113 does not exclude. (ubiquitous)
- [x] S-112 [SDK] mt22 §9.1.1 L3932-3937 「It MUST NOT be used by the server, or when WebTransport is used.  When ... an AUTHORITY option is received while WebTransport is used ... the session MUST be closed with INVALID_AUTHORITY.」
      → IF a client SETUP on a WebTransport session carries AUTHORITY and no PATH (PATH があれば INVALID_PATH が先), THEN the SDK shall close the session with INVALID_AUTHORITY (0x19), without consulting the canonical-authority helper (既存 moqraw.h:64-66, moqraw.c:189-193 の挙動を維持). (unwanted)
- [x] S-113 [chat] スライス(1) S-101 の unwanted(決定 B2、Q13)
      → IF the URL field fails urlError, THEN the share link shall carry no relay=. (unwanted)
      → When the URL field passes urlError, the share link shall carry relay= as its canonical moqt form (httpsToMoqt(relayHttps(url))), or as the mapped https URL when no moqt form exists, so parseRoomLink always accepts the link (決定: Task 5 レビュー I-1). (event)
      → https→moqt は draft が定義しない。S-096 のスキーム置換の逆で、userinfo もフラグメントも無い https URL にだけ適用する. (ubiquitous)
- [x] S-114 [chat] スライス(1) S-104 の unwanted(決定 B2)
      → IF the moqt→https mapping fails at the connect entry, THEN the chat client shall show the validation error and shall never open a WebTransport session. (unwanted)
- [x] S-115 [SDK] §4 L294-297 「put in a canonical form and then bitwise compared」(冪等性と比較関係、決定 B4)
      → For every x the canonicalizer accepts, canon(canon(x)) shall equal canon(x) bytewise. (ubiquitous)
      → The SDK's AUTHORITY comparison relation shall be exactly: both sides canonicalize successfully and canon(a) == canon(b) bytewise; any canonicalization failure is not-equal. (ubiquitous)
- [x] S-116 [chat] mt22 §9.2 L4129-4131 「If the URI is zero bytes long, the current URI is reused instead.」
      → When a GOAWAY carries a zero-length New Session URI, the chat client shall reconnect to the current URI, mapping it moqt→https (S-096) first when it is a moqt URI (既存 useMoqtChat.ts:889 `const next = newUri || args.url;`). (event)
      → unwanted は S-114 に委譲(写像失敗はセッションを開かない).
- [x] S-117 [chat] S-013/S-015/S-022/S-035 の unwanted(決定 B2)
      → IF the WebTransport connect to the mapped https URI fails (DNS, transport or Web PKI failure), THEN the chat client shall surface the existing connect error on the join screen and shall not retry against another host. (unwanted)

## 対象外(Scope=out)

再開条件が満たされたら Scope を変え、EARS を見直す。

| S-ID | 内容 | 理由 | 再開条件 |
|---|---|---|---|
| S-002 | SVCB マッピング文書の宣言 | 宣言文。振る舞いは個別 ID に分解済み | 無し(分解先 S-016, S-022, S-039..S-051 の条件に従う) |
| S-003 | BCP 14 の読み方 | 抽出規則で、振る舞いが無い | 無し |
| S-009 | application/moqt メディアタイプ | SDK/chat は Content-Type を扱わない | moqt リソースを HTTP 等で Content-Type 付きで配る機能を作るとき |
| S-011, S-012 | フラグメント型の構文と意味 | 登録済みの型が無く、chat はフラグメントを解釈しない(WebTransport も `#` を拒否) | フラグメント型が IANA 登録され、chat か SDK がそれを解釈するとき |
| S-014, S-016, S-017, S-018 | ネイティブ QUIC での接続と SVCB/SRV/mDNS/A・AAAA の発見順序 | SDK にネイティブ MoQT クライアントが無い。ブラウザは raw QUIC も SVCB 照会もできない | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき |
| S-020, S-030..S-034, S-037, S-038 | moqt 固有の X.509 照合(CN-ID 禁止、dNSName/iPAddress/URI-SAN、SNI、SVCB/SRV 経由時の照合) | サーバ側は照合しない。WebTransport 側は Web PKI(S-035) | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき(S-021/S-023/S-115 の正規形を流用) |
| S-029 | 未決: ワイルドカード証明書 | draft 自体が未決 | draft 次版でワイルドカードの扱いが決まり、かつSDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき |
| S-048 | 未決: raw QUIC の既定ポート 443 の再検討 | draft 自体が未決 | draft 次版で既定ポートが 443 から変わったとき(S-019/S-026 を改訂) |
| S-039..S-043, S-045..S-047, S-049..S-051 | SVCB レコード(owner 名、alpn 必須、port/ech/hints、ALPN 選択) | ネイティブクライアントが無い。ブラウザは HTTPS RR を自分で処理 | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき |
| S-044 | qmux の ALPN とレコード配置 | draft 内 TODO | qmux 仕様が成熟し、draft 次版で qmux の ALPN とレコード配置が定義されたとき |
| S-073 | ALPN 登録 | draft 内 TODO。IANA 作業 | draft 次版で ALPN 登録が記述されたとき(実装作業は無い見込み) |
| S-052..S-057 | SRV レコード | ネイティブクライアントが無い | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき |
| S-058, S-064 | 運用者向け SVCB 推奨 | 運用の話で、SDK が出すコードではない | 無し |
| S-059..S-063 | mDNS/DNS-SD 発見 | ブラウザは mDNS 発見ができない。SDK に発見機能が無い | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき |
| S-066 | ローカル中継の信頼(信頼リスト・許可要求) | mDNS 発見が無いので、ローカル中継を見つける経路が無い | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき(S-059..S-063 と同時) |
| S-067 | SNI による authority 露出と ECH | ECH 非実装。情報提供の記述 | SDK の TLS に ECH を実装するとき |
| S-068 | path/query が中継に見える | 情報提供。chat の relay= は room id 以外の秘密を載せない | 秘密を relay URI の path/query に載せる設計が出たとき |
| S-069 | §10 TODO | 未記述 | draft 次版で §10 が拡充されたとき |
| S-070 | 自己署名証明書 | 本 draft の範囲外。chat の証明書ハッシュ経路は WebTransport API の規定 | 自己署名を扱う別仕様が出たとき |
| S-071, S-072 | IANA 登録(サービス名、URI スキーム) | IANA 作業で、実装ではない | 無し |
| S-093 | well-known はパス先頭だけ | well-known リソースを配る機能がスライスに無い | well-known リソースを提供する機能を作るとき |
| S-099 | ネイティブクライアントの PATH 組み立て | ネイティブクライアントが無い。サーバ側の PATH 判定は既存の accept_path フック(moqraw.h:35-37)のまま | SDK に raw-QUIC クライアント(CLI/TUI 等)を実装するとき、またはサーバ側の PATH 照合を求められたとき |

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

Scope=out の行は形式手法・テストを置かない(対象外節を参照)。

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | | 不使用(TDD+性質テスト) | C test_moquri_vecs, test_moquri_accept; vitest canonMoqt "%s -> %s"; vitest useMoqtChat connect: the relay address "a moqt:// URI connects to its https URL, which the sign-in names" |
| S-002 | out | | |
| S-003 | out | | |
| S-004 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(MOQT://、https://、moqt:///path の行), test_moquri_host_len(7 バイト未満); vitest canonMoqt "%s -> %s", canonMoqt "refuses %s"(empty, a short scheme) |
| S-005 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(moqt:///path、moqt://.:443/ の行), test_moquri_authority(空); vitest canonMoqt "%s -> %s" |
| S-006 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(/.well-known/moqt の行); vitest canonMoqt "%s -> %s" |
| S-007 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(%zz、空白、非 ASCII の行); vitest canonMoqt "%s -> %s", canonMoqt "refuses %s" |
| S-008 | | 不使用(TDD+性質テスト) | C test_moquri_https, test_moquri_vecs(拒否行は to_https も 0); vitest moqtToHttps "elides :443 and keeps any other port" |
| S-009 | out | | |
| S-010 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(#frag:x、#f の行), test_moquri_host_len(#a b), test_chatcfg_public_url_moqt(moqt://hub#x); vitest urlError "rejects a moqt:// fragment like an https one", "rejects a fragment, even an empty one (WebTransport refuses it)"; parseRoomLink "refuses a relay with %s"(a fragment) |
| S-011 | out | | |
| S-012 | out | | |
| S-013 | | 不使用(TDD+性質テスト) | vitest useMoqtChat connect: the relay address "a moqt:// URI connects to its https URL, which the sign-in names"; e2e s36-moqt-relay-link |
| S-014 | out | | |
| S-015 | | 不使用(TDD+性質テスト) | vitest useMoqtChat connect: the relay address "a moqt:// URI connects to its https URL, which the sign-in names"; e2e s36-moqt-relay-link |
| S-016 | out | | |
| S-017 | out | | |
| S-018 | out | | |
| S-019 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(MOQT://example.com → :443); vitest relayLabel "%s is relay %s", JoinScreen "shows the relay host and port" |
| S-020 | out | | |
| S-021 | | 不使用(TDD+性質テスト) | C test_moquri_accept, test_moquri_verdict |
| S-022 | | 不使用(TDD+性質テスト) | 間接: vitest "a moqt:// URI connects to its https URL, which the sign-in names" が WebTransport に写像後の https を渡すことを確かめる。moqt 固有の DNS 照会のコードは無い |
| S-023 | | 不使用(TDD+性質テスト) | C test_moquri_accept, test_moquri_verdict |
| S-024 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(大文字、%XX、ポートの行); vitest canonMoqt "%s -> %s" |
| S-025 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(/a/../b/./c の行); vitest canonMoqt "%s -> %s" |
| S-026 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(:/a、:65535、:65536 の行), test_moquri_authority; vitest canonMoqt "%s -> %s", canonMoqt "refuses %s"(a bad port) |
| S-027 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(example.com./x、example.com../x、moqt://.:443/、h%2E、h%2E%2E の行), test_moquri_host_len(255 バイト + 末尾 .); vitest canonMoqt "%s -> %s", canonMoqt "bounds the host at 255 bytes" |
| S-028 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(ex%C3%A4mple、生の UTF-8 の行), test_moquri_accept; vitest canonMoqt "%s -> %s" |
| S-029 | out | | |
| S-030 | out | | |
| S-031 | out | | |
| S-032 | out | | |
| S-033 | out | | |
| S-034 | out | | |
| S-035 | | 不使用(TDD+性質テスト) | 間接: 検証はブラウザが行う。e2e s36-moqt-relay-link が serverCertificateHashes で写像後の https に接続して PASS |
| S-036 | | 不使用(TDD+性質テスト) | C test_moquri_https; vitest moqtToHttps "elides :443 and keeps any other port"(写像後の host が正規形の host と同じバイト列) |
| S-037 | out | | |
| S-038 | out | | |
| S-039 | out | | |
| S-040 | out | | |
| S-041 | out | | |
| S-042 | out | | |
| S-043 | out | | |
| S-044 | out | | |
| S-045 | out | | |
| S-046 | out | | |
| S-047 | out | | |
| S-048 | out | | |
| S-049 | out | | |
| S-050 | out | | |
| S-051 | out | | |
| S-052 | out | | |
| S-053 | out | | |
| S-054 | out | | |
| S-055 | out | | |
| S-056 | out | | |
| S-057 | out | | |
| S-058 | out | | |
| S-059 | out | | |
| S-060 | out | | |
| S-061 | out | | |
| S-062 | out | | |
| S-063 | out | | |
| S-064 | out | | |
| S-065 | | 不使用(TDD+性質テスト) | vitest JoinScreen "shows the relay host and port", "relay link prefills but does not connect" |
| S-066 | out | | |
| S-067 | out | | |
| S-068 | out | | |
| S-069 | out | | |
| S-070 | out | | |
| S-071 | out | | |
| S-072 | out | | |
| S-073 | out | | |
| S-074 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(h?x、h#f、/app の行); vitest canonMoqt "%s -> %s" |
| S-075 | | 不使用(TDD+性質テスト) | C test_moquri_authority, test_moquri_vecs(user@ の行) |
| S-076 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(user@ の行), test_moquri_authority, test_moquri_accept, test_chatcfg_public_url_moqt; vitest urlError "rejects userinfo in %s", parseRoomLink "refuses a relay with %s"(userinfo), httpsToMoqt "refuses %s" |
| S-077 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(Example.COM、192.0.2.1、[2001:DB8::1] の行); vitest canonMoqt "%s -> %s", canonMoqt "keeps the IPv6 literal %s" |
| S-078 | | 不使用(TDD+性質テスト) | C test_moquri_vecs([v1.x] の行); vitest canonMoqt "%s -> %s" |
| S-079 | | 不使用(TDD+性質テスト) | C test_moquri_vecs([fe80::1%25eth0] の行); vitest canonMoqt "%s -> %s" |
| S-080 | | 不使用(TDD+性質テスト) | C test_moquri_host_len, test_moquri_host_pct; vitest canonMoqt "bounds the host at 255 bytes", "counts the host length after %XX decoding" |
| S-081 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(%C3%A4、%00、%20 の行); vitest canonMoqt "%s -> %s" |
| S-082 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(:0443、:0、:000、:65536 の行), test_moquri_authority; vitest canonMoqt "%s -> %s" |
| S-083 | | 不使用(TDD+性質テスト) | 間接: authority を / か ? で切るので path は必ず / で始まる。境界は vitest canonMoqt "refuses %s"(junk after a literal) |
| S-084 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(?b=1#frag:x、h?x の行), test_moquri_https; vitest canonMoqt "%s -> %s" |
| S-085 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(%2f → %2F、a%3ab の行); vitest canonMoqt "%s -> %s" |
| S-086 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(a%3ab.com、%2f の行); vitest canonMoqt "%s -> %s" |
| S-087 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(MOQT://、Example.COM、h/A%41?B=C の行); vitest canonMoqt "%s -> %s"(同じ行) |
| S-088 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(ex%41mple、%7euser の行), test_moquri_host_pct; vitest canonMoqt "%s -> %s", canonMoqt "counts the host length after %XX decoding" |
| S-089 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(/a/../b/./c の行); vitest canonMoqt "%s -> %s" |
| S-090 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(example.com:/a、MOQT://example.com の行); vitest canonMoqt "%s -> %s" |
| S-091 | | 不使用(TDD+性質テスト) | vitest JoinScreen "shows the relay host and port", relayLabel "%s is relay %s" |
| S-092 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(/.well-known/moqt の行); vitest canonMoqt "%s -> %s" |
| S-093 | out | | |
| S-094 | | 不使用(TDD+性質テスト) | C test_moquri_vecs; vitest canonMoqt "%s -> %s", canonMoqt "refuses %s" |
| S-095 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(MOQT://example.com → :443); vitest relayLabel "%s is relay %s" |
| S-096 | | 不使用(TDD+性質テスト) | C test_moquri_https; vitest moqtToHttps "elides :443 and keeps any other port", useMoqtChat connect: the relay address "a moqt:// URI connects to its https URL, which the sign-in names" |
| S-097 | | 不使用(TDD+性質テスト) | C test_moquri_verdict |
| S-098 | | 不使用(TDD+性質テスト) | C test_moquri_verdict(other.com → INVALID_AUTHORITY), test_moquri_accept(正規化に失敗する値は不一致) |
| S-099 | out | | |
| S-100 | | 不使用(TDD+性質テスト) | vitest handleGoaway: the relay address "maps a moqt:// New Session URI to https"。unwanted は 間接: "hands an unmappable New Session URI to the reconnect as is" と useMoqtChat connect: the relay address "an unmappable URL opens no session and says why" |
| S-101 | | 不使用(TDD+性質テスト) | vitest inviteLink "writes the canonical moqt:// form of a moqt:// field"; e2e s36-moqt-relay-link |
| S-102 | | 不使用(TDD+性質テスト) | vitest JoinScreen "relay link prefills but does not connect", initialUrl "prefers the link relay, then the saved URL, then the fallback", parseRoomLink "refuses a relay with %s", roomPicker "shows an invalid link's error"; e2e s36-moqt-relay-link |
| S-103 | | 不使用(TDD+性質テスト) | vitest urlError "accepts a moqt:// URI (it maps to https)", "rejects a non-https scheme (WebTransport needs https)" |
| S-104 | | 不使用(TDD+性質テスト) | vitest useMoqtChat connect: the relay address "a moqt:// URI connects to its https URL, which the sign-in names" |
| S-105 | | 不使用(TDD+性質テスト) | vitest JoinScreen "shows the relay host and port", "shows no relay while the URL does not map", relayLabel "%s is relay %s"; e2e s36-moqt-relay-link |
| S-106 | | 不使用(TDD+性質テスト) | C test_moquri_fit, test_moquri_cap; vitest canonMoqt "caps the output at 1024 bytes" |
| S-107 | | 不使用(TDD+性質テスト) | C test_moquri_accept, test_moquri_verdict, test_moquri_authority_flag(不正な --authority で起動時に exit 1。examples/moqt_interop/moqiop_authority.c) |
| S-108 | | 不使用(TDD+性質テスト) | C test_moquri_https, test_moquri_fit, test_moquri_cap; vitest moqtToHttps "elides :443 and keeps any other port" |
| S-109 | | 不使用(TDD+性質テスト) | C test_chatcfg_public_url_moqt, test_chatcfg_public_url_flag, test_chatcfg_public_url_moqt_log(正規形のログ行を stderr で捕捉) |
| S-110 | | 不使用(TDD+性質テスト) | C test_chatroom_moqt_public_url_admits |
| S-111 | | 不使用(TDD+性質テスト) | vitest inviteLink "round-trips through parseRoomLink (%j)", httpsToMoqt "round-trips %s" |
| S-112 | | 不使用(TDD+性質テスト) | C test_moquri_verdict(raw=0 の行) |
| S-113 | | 不使用(TDD+性質テスト) | vitest inviteLink "writes no relay for a field the join form refuses (%j)", "falls back to the mapped https URL when it has no moqt:// form", "round-trips through parseRoomLink (%j)" |
| S-114 | | 不使用(TDD+性質テスト) | vitest useMoqtChat connect: the relay address "an unmappable URL opens no session and says why" |
| S-115 | | 不使用(TDD+性質テスト) | C test_moquri_vecs(正規形をもう一度通す冪等性), test_moquri_accept, test_moquri_authority; vitest canonMoqt "%s -> %s"(冪等性) |
| S-116 | | 不使用(TDD+性質テスト) | vitest handleGoaway "reconnects to the current URI when the GOAWAY has none"。間接: connectUrl stores the mapped https URL in sessionArgsRef ("a moqt:// URI connects to its https URL"), so handleGoaway never sees a moqt current URI |
| S-117 | | 不使用(TDD+性質テスト) | vitest useMoqtChat connect: the relay address "a failed connect does not try another host" |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)。リポ直下で実行(2026-12-09):
      ```
      $ grep -cE '^- \[x\] S-[0-9]{3} \[' tasks/loopeng/MoqUri.extract.md
      117
      $ grep -cE '^- \[ \] S-[0-9]{3} ' tasks/loopeng/MoqUri.extract.md
      0
      $ grep -oE '^- \[x\] S-[0-9]{3} \[[A-Za-z]+\]' tasks/loopeng/MoqUri.extract.md | awk '{print $4}' | sort | uniq -c
           18 [both]
           19 [chat]
           54 [out]
           26 [SDK]
      ```
- [x] S-001 から連番に欠番なし:
      ```
      $ grep -oE '^- \[.\] S-[0-9]{3} \[' tasks/loopeng/MoqUri.extract.md | grep -oE '[0-9]{3}' | awk '$1+0!=NR{print "gap/order at",NR,$1; bad=1} END{if(!bad)print "consecutive 1.."NR}'
      consecutive 1..117
      ```
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: 目次 L79-L125 の §1, §2, §3, §3.1, §3.2, §4, §5, §5.1, §5.2, §6, §6.1-§6.5(§6.4.1-§6.4.4 含む), §7, §7.1-§7.3, §8, §8.1-§8.3, §9, §10, §11.1, §11.2(.1), §11.3 をすべて訪問。§12 References と Acknowledgments は振る舞いなし。規範語 grep:
      ```
      $ grep -nE '\b(MUST NOT|SHALL NOT|SHOULD NOT|MUST|SHALL|SHOULD|RECOMMENDED|MAY|OPTIONAL|REQUIRED)\b' tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt | cut -d: -f1 | tr '\n' ' '
      185 186 187 199 215 229 235 261 268 270 299 306 309 311 322 324 346 356 361 366 368 400 412 430 431 455 456 461 490 493 494 498 512 515 537 543
      ```
      36 ヒットの割り当て: L185-187 → S-003、L199 → S-005、L215 → S-010、L229 → S-011、L235 → S-012、L261 → S-016、L268/L270 → S-020/S-021、L299 → S-024、L306 → S-026、L309 → S-027、L311 → S-028、L322 → S-030、L324 → S-031、L346 → S-034、L356 → S-036、L361 → S-037、L366/L368 → S-038、L400 → S-041、L412 → S-043、L430/L431 → S-046、L455/L456 → S-049、L461 → S-050、L490 → S-054、L493/L494 → S-055、L498 → S-056、L512 → S-057、L515 → S-058、L537 → S-061、L543 → S-062
- [x] 信頼境界:
      - B1 招待リンクのクエリ `relay=`(誰でも作れる) → chat フロントエンド
      - B2 参加画面の URL 欄(利用者本人の入力) → chat フロントエンド
      - B3 raw-QUIC クライアントの SETUP AUTHORITY(ネットワーク) → SDK サーバ
      - B4 運用者の `--public-url` / `WIRED_PUBLIC_URL` → chat サーバ
      - B5 サーバの GOAWAY New Session URI → chat フロントエンド
- [x] STRIDE を信頼境界ごとに当てた
      - B1 S なりすまし: S-065, S-091, S-105(偽の中継へ誘導するリンク。接続前に中継を見せ、Join は利用者が押す S-102)
      - B1 T 改ざん: S-102(改ざんされた relay= は urlError で弾き、接続しない), S-076(userinfo で見た目を偽る)
      - B1 R 否認: 該当なし: 招待リンクは匿名の共有物で、誰が作ったかを記録する仕組みも要求も無い
      - B1 I 情報漏洩: S-065(悪意の中継へ接続すると Nostr pubkey・NIP-98 署名が中継に渡る。S-110 で "u" は中継の https URL に束縛されるので他中継へは流用できない)
      - B1 D サービス拒否: S-080, S-106(長大な relay= は長さ上限と出力バッファ上限で失敗する。UI は固まらない)
      - B1 E 権限昇格: 該当なし: relay= は接続先を変えるだけで、ページの権限やログイン状態を変えない
      - B2 S なりすまし: 該当なし: 入力者は利用者本人
      - B2 T 改ざん: 該当なし: 本人入力。不正値は S-103 で弾く
      - B2 R 否認: 該当なし: 本人入力
      - B2 I 情報漏洩: S-010(フラグメントを送らない)
      - B2 D サービス拒否: 該当なし: 本人のタブだけに効く
      - B2 E 権限昇格: 該当なし: 接続先の選択だけ
      - B3 S なりすまし: S-098, S-107, S-112, S-115(他オーソリティを名乗るクライアントを INVALID_AUTHORITY で閉じる)
      - B3 T 改ざん: S-023, S-024, S-088(表記揺れで照合をすり抜けない。正規形同士の bytewise 比較)
      - B3 R 否認: 該当なし: 拒否はセッション終了コードで返るだけで、監査記録の要求は本 draft に無い
      - B3 I 情報漏洩: 該当なし: 比較結果はクローズコードだけで、設定値は返さない
      - B3 D サービス拒否: S-080, S-106(長さ上限と固定バッファ。正規化は入力長に線形)
      - B3 E 権限昇格: S-098 の unwanted(正規化に失敗した値を受理側へ倒さない。確認質問 Q5, Q6)
      - B4 S なりすまし: 該当なし: 運用者は信頼側
      - B4 T 改ざん: S-109(不正値は起動時に終了)
      - B4 R 否認: 該当なし: 起動ログに正規形を出す(S-109)以上の要求は無い
      - B4 I 情報漏洩: S-076(userinfo を拒否するので資格情報をログに出さない)
      - B4 D サービス拒否: S-109(不正値は起動時に落ち、稼働中には落ちない)
      - B4 E 権限昇格: S-110(NIP-98 "u" の不一致で正当な利用者を全員拒否しない)
      - B5 S なりすまし: S-100(GOAWAY は TLS 済みの現サーバからだけ届く。移動先も S-035 で検証される)
      - B5 T 改ざん: S-100 の unwanted
      - B5 R 否認: 該当なし: 移動の記録要求は無い
      - B5 I 情報漏洩: 該当なし: 移動先の Web PKI 検証は S-035。既存の movedOrigin 通知(useMoqtChat.ts:889-890)
      - B5 D サービス拒否: 該当なし: mt22 §9.2 の 8192 バイト上限は既存の GOAWAY 解析の担当で、本台帳の範囲外
      - B5 E 権限昇格: 該当なし: 接続先が変わるだけ
- [x] CWE:
      - CWE-20 入力検証: S-004, S-005, S-007, S-083, S-103
      - CWE-120/787 バッファ溢れ: S-106, S-108(呼び出し側バッファに書く。足りなければ失敗)
      - CWE-125 範囲外読み出し: S-007, S-085(末尾の "%" と "%H" を2文字先読みせず拒否。既存 moqraw.c:55-57 は `i + 2 < s.n` で判定)
      - CWE-190 整数溢れ: S-082(ポートを 65535 で打ち切る。既存 moqraw.c:92-98 は u64_min で 65536 に飽和)
      - CWE-176/CWE-180 Unicode・検証前の正規化: S-028, S-081(非 ASCII は拒否。正規化してから比較し、比較前に検証する順序は S-021/S-023)
      - CWE-158 NUL バイト: S-081(%00 を含む制御バイトを拒否)
      - CWE-22 パストラバーサル: 該当なし: "."/".." を残す(S-025)が、パスをファイルシステムに使わない
      - CWE-601 オープンリダイレクト: S-065, S-102, S-105(relay= で他中継へ送れるが、接続前に見せて利用者が押す)
      - CWE-79 XSS: S-105(中継名は React のテキストとして描画し、HTML として挿入しない)
      - CWE-178 大文字小文字: S-087(host・scheme だけ小文字化。path は保つ)
- [x] 境界と失敗時の意味論:
      - 判定 J1 moqt URI 構文判定(S-004..S-007, S-074..S-084)
        - 空・未設定: S-005(空ホスト拒否)、空パスは有効(S-083)、空クエリ "?" は有効(S-084)
        - 取得失敗・エラー(fail-open / fail-close): fail-close。構文エラーは正規形を出さない(S-004 unwanted)
        - エラーを真偽値に畳んで否定していないか: 該当なし: 「不正」を否定して受理に使う箇所は無い。呼び出し側は成功時だけ出力を使う(S-106)
        - 境界の向き: S-082(ポート <= 65535 を含む), S-080(255 バイトちょうどは可)
        - 値を決めるのは誰か: B1/B3 は攻撃者が決める。照合相手は運用者の設定値(S-107)
        - 境界をまたぐ表現の約束: S-111(https↔moqt の往復)。WHATWG URL はmoqt を非特殊スキームとして扱い host を小文字化しない(設計メモ J1)
        - 死んだ設定・効いていない設定: 該当なし: 判定に設定値が無い
      - 判定 J2 正規化(S-023..S-028, S-085..S-090)
        - 空・未設定: S-026(ポート未設定→443), S-090(空ポート→443、空パスは空のまま)
        - 取得失敗・エラー(fail-open / fail-close): fail-close(S-028, S-078, S-079, S-080, S-081, S-106)
        - エラーを真偽値に畳んで否定していないか: S-098 unwanted(正規化失敗を「不一致」と同じ偽にしても、否定せず拒否に使うので開かない。比較ヘルパーは失敗時 0 = 拒否)
        - 境界の向き: S-027(末尾ドットは1個だけ取る。確認質問 Q3)
        - 値を決めるのは誰か: 入力側。出力形式は SDK が決める
        - 境界をまたぐ表現の約束: S-026 は ":443" を明示する。RFC 3986 §3.2.3 の「既定ポートは省く」とは逆向きで、表示用(S-105)とログ用(S-109)の文字列がどちらかを決める必要がある(設計メモ S-026)。IPv6 の表記揺れ(確認質問 Q12)
        - 死んだ設定・効いていない設定: S-089 と S-025 の衝突は S-025 優先で決着
      - 判定 J3 AUTHORITY 照合(S-098, S-107)
        - 空・未設定: AUTHORITY 欠落は現行コードでは受理(moqraw.h:64-68、moqraw.c:166-170)。サーバ設定値が未設定ならフック自体を入れない(moqtrun_hub.c:56 の既定 0 = 全受理)。確認質問 Q6
        - 取得失敗・エラー(fail-open / fail-close): fail-close(S-098 unwanted, Q5)
        - エラーを真偽値に畳んで否定していないか: フックは「1 = 受理」を返す(moqraw.h:38-39)。正規化失敗を 0 に畳めば INVALID_AUTHORITY になり閉じる側。否定は moqraw.c:164 `(!hook || hook(ctx, v)) ? 0 : r->invalid` だけで、0 は拒否へ向かう
        - 境界の向き: 該当なし: 大小比較が無い(bytewise 等価)
        - 値を決めるのは誰か: 受信値は攻撃者、照合相手は運用者の設定(S-107)
        - 境界をまたぐ表現の約束: S-023, S-115(両辺を同じ正規化にかける。設定値は起動時に正規化し、失敗なら起動失敗 S-107)
        - 死んだ設定・効いていない設定: S-107(設定値は起動時に正規化し、正規化に失敗したら起動を失敗させる。正規形でない設定値がどの入力とも一致しない死に設定にならない)
      - 判定 J4 chat の URL 欄判定 urlError(S-103, S-010)
        - 空・未設定: 既存 joinForm.ts:13(空は "Enter the server URL")
        - 取得失敗・エラー(fail-open / fail-close): fail-close(エラー文字列があれば Join 不可)
        - エラーを真偽値に畳んで否定していないか: urlError は「null = 可」。呼び出し側が `!urlError()` で可否を作るので、例外を null に畳むと開く。URL.canParse 偽を先に返す既存順序(joinForm.ts:14)を保つ
        - 境界の向き: 該当なし
        - 値を決めるのは誰か: B1(relay=)と B2(本人)
        - 境界をまたぐ表現の約束: S-111
        - 死んだ設定・効いていない設定: S-103 で https 限定の判定(joinForm.ts:17-18)を moqt 込みへ置き換える。残すと moqt が常に拒否される
      - 判定 J5 chat サーバの --public-url 判定(S-109, S-110)
        - 空・未設定: 既存 chatcfg.c:79-82(未設定で終了)
        - 取得失敗・エラー(fail-open / fail-close): fail-close(起動時終了)
        - エラーを真偽値に畳んで否定していないか: 既存 chatcfg.c:83 `!chatcfg_public_url_ok(url)` は「不正 → 終了」で、正規化失敗も 0 に畳めば終了側
        - 境界の向き: 該当なし
        - 値を決めるのは誰か: 運用者
        - 境界をまたぐ表現の約束: S-110(NIP-98 "u" はブラウザが署名した https URL と1バイトずつ一致させる)
        - 死んだ設定・効いていない設定: 確認質問 Q9(chat サーバが raw QUIC を受けないなら AUTHORITY 照合を chat に配線しても効かない)
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - SDK 構文判定(既存 moqraw_*_ok): 閉じる(MALFORMED_*)
      - SDK 正規化: 閉じる(失敗、出力なし)
      - SDK AUTHORITY 照合: 閉じる(INVALID_AUTHORITY)。ただし AUTHORITY 欠落時だけ開く(既存挙動)。意図か漏れかを確認質問 Q6 として残す
      - chat urlError: 閉じる(Join 不可)
      - chat 接続入口の写像: 閉じる(S-114、セッションを開かない)
      - chat WebTransport 接続・Web PKI: 閉じる(S-117、既存の接続エラー、別ホストへ再試行しない)
      - chat 招待リンク生成: moqt で表せないときは https の relay= へ倒す(S-113。接続先は変わらないので安全側)
      - chat --public-url: 閉じる(起動しない)
      - chat GOAWAY URI: 閉じる(移動しない、S-100 unwanted)。空 URI は現 URI を写像して再利用(S-116)

## 確認質問

- Q1 (S-010) フラグメント付き URL は chat で拒否のまま(現行 joinForm.ts:16)でよいか。SDK の解析はフラグメントを切り離して正規形・https 写像から外す。仮決定: chat は拒否、SDK は切り離し。
- Q2 (S-076) userinfo を持つ moqt URI は SDK 正規化・chat・--public-url のすべてで拒否してよいか。mt22 §9.1.1 の AUTHORITY は RFC 3986 に従うので userinfo を許し、既存 moqraw_authority_ok(moqraw.c:138-145)も受ける。仮決定: 受信 AUTHORITY の userinfo は正規化失敗 → INVALID_AUTHORITY。
- Q3 (S-027) 末尾ドットを1個取ったあとも "." で終わる reg-name("a..")は失敗でよいか。仮決定: 失敗。
- Q4 (S-090) 空パスを "/" へ書き換えない(draft §4 が列挙するのは 6.2.2.1/6.2.2.2・ポート・末尾ドットだけ)でよいか。
- Q5 (S-098) 構文は正しいが正規化できない AUTHORITY(%E3.. の IDN、IPvFuture、"."だけ)は INVALID_AUTHORITY でよいか(MALFORMED_AUTHORITY ではなく)。
- Q6 (S-098, S-107) サーバに正規オーソリティを設定したとき、AUTHORITY を送らない raw-QUIC クライアントは受理(現行)か拒否か。mt22 §9.1.1 はクライアントに送信を MUST としている。
- Q7 (S-102) relay= と保存済みの参加設定(joinPrefs.ts)が食い違うとき、relay= を優先して欄に入れてよいか。
- Q8 (S-109) moqt の --public-url もパスなし(scheme://host[:port])に限ってよいか。招待リンクの relay= はパスを持てる(スライス(1))。
- Q9 (S-107) chat サーバは raw QUIC を受けるか。受けないなら AUTHORITY 照合ヘルパーは SDK と単体テストだけに置き、chat には配線しない。
- Q10 本 draft §3.2 L288-289 は WebTransport でも「native QUIC と同じ証明書照合」と書き、§5.1 L353-355 は「moqt 固有規則は適用しない」と書く。矛盾。仮決定: より具体的な §5.1 に従う(S-035)。
- Q11 本 draft L131/L247 が引く「[moq-transport], Section 3」は -22 では §3 Publishing and Receiving Tracks で、伝送路の記述は §6.2(mt22 L2448)にある。参照ずれ。実装への影響なし。
- Q12 (S-077) IP-literal は小文字化だけで RFC 5952 の圧縮正規化をしない("[::1]" と "[0::1]" は不一致 → 閉じる側)でよいか。
- Q13 (S-102) relay= は moqt:// だけ受けるか、https:// も受けるか。仮決定: urlError と同じ(両方)。
- Q14 (S-028, S-104) chat でも非 ASCII ホストを拒否するか。ブラウザは https:// の IDN を自動で punycode にするが moqt:// では変換しないため、写像前に拒否しないと SDK と結果が食い違う。仮決定: chat も拒否。
- Q15 (S-028, S-081) draft §4 L311-312 は IDN を IDNA へ変換することを MUST とするが、スライスは非 ASCII ホストと、pct 符号化された非 ASCII ホストを変換せずに拒否する。この逸脱でよいか。

### 決定(2026-12-09、コントローラ判断。ユーザーの「推奨案で進める」方針による)

根拠: 過去セッションからのユーザーの常設指示「Recommended の選択肢は聞かずに採用」。スライス承認はユーザー発言(2026-12-09)「1と2両方入れて。ietfのドラフトをエージェントループにしたがって分解/レビュー/TDD実装/テストの対応を台帳に記載...などで、漏れなく実装してほしいです」(走査アンカー節に全文)。

- Q1: 仮決定どおり。chat は `#` を拒否、SDK は fragment を切り離して正規形・https 写像から外す。
- Q2: 正規化器は userinfo を拒否(RFC 3986 3.2.1 で資格情報入り URI は非推奨)。policy 設定時、受信 AUTHORITY の userinfo は INVALID_AUTHORITY。構文チェック(moqraw_authority_ok)は変えない。
- Q3: 失敗。 Q4: 書き換えない(draft §4 の列挙どおり)。 Q5: INVALID_AUTHORITY。
- Q6: 受理(現行どおり)。AUTHORITY を送らない他実装を相互運用で切らない。MUST 違反を検出する側の義務は mt22 に無い。
- Q7: relay= を優先して欄に入れる。接続は Join を押すまで始めず、接続先 host を画面に出す(S-102 の誘導対策)。
- Q8: はい、パスなし。 Q10: §5.1 に従う。 Q11: 記録のみ。 Q12: RFC 5952 圧縮はしない(閉じる側)。 Q13: 両方受ける。 Q14: chat も拒否。
- Q15: 拒否。根拠はスライス承認(IDN 変換をやらないと明記した提案への返答)。mt22 §9.1.1 は送信前の正規化を求めないので、pct 符号化 UTF-8 の AUTHORITY を送る準拠ピアも INVALID_AUTHORITY で落ちる(閉じる側への倒れ、既知の代償)。A ラベルは ASCII なので通る。libc-free の C SDK に punycode を実装するのはスライス外。再開条件: IDNA(RFC 5891/UTS #46)を SDK に入れるとき(U ラベルを送るピアを観測したらその判断を起こす)。
- レビュー対応(B2/M2/M3/M8): S-101 の unwanted は S-113(moqt で表せない URL は https の relay= のまま。Q13 により relay= は https も受ける)。接続失敗・Web PKI 失敗は S-117(既存の接続エラーを参加画面に出し、別ホストへ再試行しない)。写像失敗は S-114(検証エラーを出し、セッションを開かない)。ポートの先頭ゼロ除去は残す(S-082、S-024 に明記)。設定値は起動時に正規化し、失敗なら起動失敗(S-107)。GOAWAY の空 URI は S-116、WebTransport 上の AUTHORITY は S-112。
- Q9: chat サーバは raw QUIC を受けない(examples/moqt_chat/server は raw_on_session 未設定、raw を開くと NIP-98 入室判定が CONNECT ヘッダ前提のため素通りの恐れ)。AUTHORITY 照合ヘルパーは SDK に置き、raw を受ける examples/moqt_interop/wired_server.c(:71 raw_on_session)に opt-in のオプションで配線する。chat には配線しない。

- 計画レビュー(2026-12-09)M1: https 写像は「正規形の scheme を https に置換し :443 を省く」と定める(S-008/S-096/S-108 の置換のみの文面を上書き)。S-110 の NIP-98 u をブラウザが署名する URL.href と一致させるため。S-111 の往復は URL.href 同士で比べる。
- 計画レビュー M2/M3: host は %XX 以外だけ小文字化し %XX の16進は大文字。host 内の pct 符号化した制御文字と空白(%00-%20, %7F)は拒否。

- Task 5 レビュー I-1: S-113 を改める。招待リンクは URL 欄が urlError を通らないとき relay= を書かない。通るときは正規形 moqt(httpsToMoqt(relayHttps(url)))、moqt 形が無ければ写像後の https。受け手 parseRoomLink が必ず受理できるリンクだけを出す。

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. 既存部品(開いて確認した箇所): RFC 3986 の構文判定は既に `src/app/moqt/qraw/moqraw.c:5-145` にある(文字クラス表、pct 判定 `moqraw_pct` L55-57、ポート上限 L92-98、IP-literal L113-122、`moqraw_path_ok` L131-136、`moqraw_authority_ok` L138-145)。正規化モジュールはこれを作り直さず、判定はこれに任せて書き換え(小文字化・pct 正規化・既定ポート・末尾ドット)だけを足す。ポリシーの型は `moqraw.h:30-43`、判定順は `moqraw.c:177-186`(PATH → AUTHORITY)、hub の既定値は `moqtrun_hub.c:56`、hub のフィールドは `moqtrun.h:663-668`、SETUP の値は `moqctl.h:168-177`。
2. S-004/S-094: 本 draft §3 と mt22 §6.1 は同じ文面。どちらが改版されてもずれを拾えるよう両方を出典に置いた。
3. S-008/S-096: 写像は文字列の置換で、正規化しない。https 側の正規化はブラウザの WHATWG URL がする。
4. S-010: WebTransport コンストラクタはフラグメント付き URL を拒否する(joinForm.ts:15-16 のコメント)。
5. S-019/S-026: 「既定 443」を値として持つ場所は SDK の正規化だけにする。chat の表示(S-105)は SDK と同じ規則を TypeScript で持つ必要があり、二重定義になる。値は S-048 の未決事項で変わりうる。
6. S-021: draft の正規化は証明書照合のためにある。スライスはこれを AUTHORITY 照合(mt22 §9.1.1 の「server does not support the specified authority」)の判定に流用する。draft が正規化の用途をこれに限定していないので逸脱ではない。
7. S-026 と RFC 3986 §3.2.3(L1196 「omit the port ... if its value would be the same as that of the scheme's default」): 正規形(比較用、":443" を付ける)と表示形(省いてよい)は別物。S-109 のログは比較用の正規形を出す。S-101 の relay= は利用者の入力を写すだけで正規化しない(S-111 の往復を保つため)。
8. S-028(Q15 で決定): draft は IDNA 変換を MUST とするが、スライスは非 ASCII を拒否する。拒否は照合を閉じる側にしか倒れない(正当な IDN 利用者が接続できないだけ)。A ラベル("xn--...")は ASCII なので通り、検証もしない。再開条件: IDNA(RFC 5891/UTS #46)を SDK に入れるとき。
9. S-035/S-036: chat は serverCertificateHashes 経路(moqtClient.ts:259-265)も持つ。これは WebTransport API の規定で、本 draft §10 L600-601 が範囲外とする自己署名に当たる(S-070)。
10. S-065/S-105: §10 の「明示的に信頼する」はローカル中継の文脈だが、招待リンクが接続先を運ぶ以上、同じ懸念が chat に生じる。接続前に中継を見せて利用者が Join を押す形で満たす。
11. S-076: RFC 3986 §7.6 L2527 の例(`ftp://cnn.example.com&story=breaking_news@10.0.0.1/...`)がそのまま relay= で起こる。拒否すれば表示上の区別(S-091)が不要になる部分もあるが、path/query との区別は残る。
12. S-081: RFC 3986 L1164-1166 「must not use percent-encoding in host unless it is used to represent a UTF-8 character sequence」。%41 は 'A' に戻して小文字化('a')、%2E は '.' に戻る(ラベル区切りが変わるが 6.2.2.2 どおり)。
13. S-088 の順序: ホストでは pct 復号 → 小文字化。逆順だと "%41" と "a" が一致しない。
14. S-097/S-098: 既存の判定は構文が正しい AUTHORITY をフックに渡す(moqraw.c:166-171)。新しいヘルパーはそのフックとして入るので、構文エラーは従来どおり MALFORMED_AUTHORITY、正規形の不一致だけが INVALID_AUTHORITY になる。
15. S-100: 既存 handleGoaway(useMoqtChat.ts:883-892)は URI をそのまま reconnect に渡す。S-104 の写像を connect の入口に置けば GOAWAY 経路も同時に満たす。chat サーバの --goaway-uri(chatcfg.c:126-130)が moqt を受けるかはスライスに無い。
16. S-101: 招待リンクは現在 `?room=&host=` だけ(roomUi.ts:23-26 → roomLink.ts:49-54)。relay= は URLSearchParams が百分率符号化するので、受け側は get() の復号値を使う。
17. S-103: 現行 urlError(joinForm.ts:12-20)は `https:` 以外を拒否する。プレースホルダの DEFAULT_URL は joinScreen.tsx:26。
18. J1(境界の約束): WHATWG URL は moqt: を非特殊スキームとして解析する。host の小文字化も既定ポートの扱いもしない。よって chat は `new URL("moqt://...")` の host を正規形として使えない。スキームを置換して https として解析するか、S-106 と同じ規則を自前で持つ。
19. S-110: NIP-98 の "u" は `--public-url` + CONNECT の :path を1バイトずつ連結して作る(chatadmit.c:38-42)。--public-url を moqt で与えたとき、そのまま連結するとブラウザが署名した https URL と一致せず、全員が拒否される。
20. 依存文書の取得: RFC 3986 と RFC 8615 はリポに無かったので rfc-editor.org から取得し、`tasks/loopeng/moq-uri/` に置いた(行番号はその txt)。未取得の文書は無い。RFC 5890(IDNA)は S-028 で変換しない方針のため読んでいない。
21. S-115: 冪等性は正規化の性質テスト(受理した x について canon(canon(x)) == canon(x))で確かめる。比較関係を「両辺とも正規化成功かつ bytewise 一致」に固定するので、片側の失敗が一致扱いになる経路は無い(J3)。
22. M4 の行番号: joinForm.ts を開き直して確認した。L12 関数宣言、L13 空判定、L14 URL.canParse、L15 コメント、L16 `#` 判定、L17-18 https 判定。本台帳の参照(:12-20, :13, :14, :16, :17-18)はこの実ファイルに合わせてある。
