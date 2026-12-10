# 抽出台帳: MoqUriRawQuic-delta

元仕様: draft-jennings-moq-uri-01 "MOQT URI and Discovery" / `tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt`(840 行、sha256 c2d1b232…) / https://www.ietf.org/archive/id/draft-jennings-moq-uri-01.txt(2026-12-09 取得)。行番号 `L<n>` は断りが無ければこの txt の行。

依頼のリンクは -00。`tasks/loopeng/moq-uri/draft-jennings-moq-uri-00.txt`(784 行、sha256 5d655a13…)を https://www.ietf.org/archive/id/draft-jennings-moq-uri-00.txt から 2026-12-11 に取得した(TLS 検証あり。datatracker.ietf.org/doc/draft-jennings-moq-uri/00/ も 200 だが HTML なので、IETF の archive の txt を保存した)。-00 と -01 の差分は「設計メモ 1」。-01 を正とする。

依存仕様:

- draft-ietf-moq-transport-22: `tasks/specs/draft-ietf-moq-transport-22.txt`(`mt22 L<n>`)。本 draft が [moq-transport] として引く版。raw QUIC の接続手順と AUTHORITY/PATH はこちらにあり、本 draft には Setup Option の記述が無い。
- draft-ietf-moq-transport-23: `tasks/specs/draft-ietf-moq-transport-23.txt`。§6.1.2、§6.2.2、§9.1.1、§9.1.2 の本文は -22 と同文(節ごとに空行とページ罫を除き、空白を詰めた sha256 が一致。設計メモ 4)。
- 既存台帳 `tasks/loopeng/MoqUri.extract.md`(S-001..S-117、以下「旧 S-NNN」)。この差分台帳は旧台帳を上書きしない。旧台帳で Scope=out とした raw QUIC 関連の ID を範囲に入れ直し、旧台帳に無い要件を足す。

この差分の範囲: moqt:// URI から raw QUIC で接続することに関わる要件のすべて(ALPN、URI から作る AUTHORITY/PATH、既定ポート、サーバー側の判定、エラー、発見)。対象は3つ。

- `SDK`: wired SDK のサーバー側(`src/app/moqt/`、`src/app/http3/server/`、`src/tls/`)
- `chat`: `examples/moqt_chat/server`
- `client`: テスト用クライアント(J-2 で fork する Go 実装。`tasks/moq-uri/client-candidates.md`)
- `info`: 情報提供の行。発行者・運用者・発見を行うクライアントの振る舞いで、SDK もテスト用クライアントもコードを持たない(裁定 Q2)。完了率の分母に入れない。

コーディネーターの裁定(`.superpowers/sdd/moq-uri-rawquic-plan/progress.md`、確定):

- Q1: chat の raw QUIC は open の部屋だけ入れる。auth の部屋は INVALID_PATH。追加の裁定: PATH オプションを送らない raw クライアントは INVALID_PATH。未知の部屋と、モードを読めない部屋は拒否。判定は許可リスト(「部屋が存在し、かつモードが open」)で書き、「auth でない」では書かない。
- Q2: 発見(SVCB / SRV / mDNS / ECH、S-049..S-063)は情報提供の行。テスト用クライアントは A/AAAA だけを引く。
- Q9: moqt:// ではワイルドカード証明書を拒否する(-00 の規則を保つ)。
- Q10: テスト用クライアントは検証を切らず、私設 CA を渡す旗を持つ。

走査アンカー:

- 本 draft の規範語 grep(大文字のみ)の全ヒットのうち native QUIC に関わるもの。§3.2、§4、§5、§5.1、§5.2、§6、§7、§8、§10
- mt22 §6.1.2、§6.2、§6.2.2、§9.1(L3905-3914)、§9.1.1、§9.1.2、§9.2 の全文
- 規範語は無いが振る舞いを決める文(「default port of 443」「falls back to SRV」「Hints are advisory」等)
- 依頼文(fix-plan J-1/J-2)の要求。出典は「J-1」「J-2」と書く
- 本 draft の目次 L79-L125 を全節訪問した。raw QUIC に関わらない節(§3.1 のフラグメント型、§5.1 の WebTransport 側、§11 IANA)は旧台帳の扱いのまま

各 ID は元仕様の最小単位1つ。EARS へ変換し終えたら `[x]`。現状コードとの対照は「現状コードとの対照」節に ID 別で分けた(EARS 行に埋めない)。

## 台帳

### A. 伝送路の選択と ALPN

- [x] S-001 [client] §3.2 L249-250 「Native QUIC, where the client opens a QUIC connection directly to the authority of the moqt URI and negotiates a moqt/moqt-N ALPN.」(旧 S-014)
      → WHEN dereferencing a moqt URI over native QUIC, the client SHALL open a QUIC connection to the URI's authority and offer moqt and/or moqt-N ALPN identifiers. (event)
- [x] S-002 [client] mt22 §6.1.2 L2438-2442 「the client offers any combination of MOQT ALPNs (e.g. moqt-1, moqt-2) and h3 ... in preference order.  If the server selects an MOQT ALPN, the session proceeds as described in Section 6.2.2.」
      → WHEN the server selects a moqt-N ALPN, the client SHALL run the session as native QUIC with the draft version N. (event)
- [x] S-003 [SDK] mt22 §6.2 L2479-2490、本 draft §6.2 L403-408 「The ALPN value ... for the final version ... is moqt」「appending the draft number to "moqt-"」
      → WHEN a ClientHello offers a configured moqt-N identifier, the server SHALL select it and run MoQT draft N on the connection's streams without HTTP/3. (event)
- [x] S-004 [SDK] RFC 7301 §3.2(mt22 L2479 が ALPN を版交渉とする帰結)
      → IF a ClientHello offers no identifier the server supports, THEN the server SHALL fail the handshake with no_application_protocol. (unwanted)
- [x] S-005 [client] S-002 の unwanted
      → WHILE the client offers only moqt-N identifiers (no h3), IF the handshake fails or no moqt-N ALPN is selected, THEN the client SHALL report the failure and SHALL NOT retry against another host or switch to WebTransport. (unwanted)
- [x] S-006 [chat] J-1 「サーバー側は SDK と moqt_chat」
      → WHEN a client offers a moqt-N ALPN to the moqt_chat server, the server SHALL accept it as a raw QUIC MoQT session on the same UDP port as WebTransport. (event)
- [x] S-007 [SDK][client] mt22 §6.2 L2455-2458 「the QUIC DATAGRAM extension ([RFC9221]) MUST be supported and negotiated in the QUIC connection used for MOQT」
      → WHILE a connection runs MoQT over native QUIC, both endpoints SHALL have negotiated the QUIC DATAGRAM extension; IF the peer did not, THEN the connection SHALL be closed. (state/unwanted。閉じる側の文は原文に無く、MUST からの導出)

### B. ポート

- [x] S-008 [client] §3.2 L267-268、mt22 §6.1.2 L2436 「If the port is omitted in the URI, a default port of 443 is used.」(旧 S-019)
      → WHEN the URI has no port, the client SHALL connect to UDP port 443. (event)
- [x] S-009 [SDK][chat] §4 L306-307 「If the port is missing, it MUST be replaced with the default port (443).」(旧 S-026)
      → WHEN comparing a received AUTHORITY with the configured one, the server SHALL treat a missing or empty port on either side as 443. (event)
- [x] S-010 [chat] S-009 の運用上の帰結(J-1)
      → WHERE the server listens on a port other than 443, the configured moqt URI SHALL carry that port explicitly; IF it does not, THEN a client that dials the real port is refused INVALID_AUTHORITY. (optional/unwanted)
- [x] S-011 [client][SDK] §6.4.2 L440-441 「Open Issue: ... reconsider our previous decision to sit on the HTTP port for moq over raw quic.」(旧 S-048)
      → The default port SHALL stay 443 until a later draft revision changes it. (ubiquitous)

### C. クライアントの SETUP(URI から AUTHORITY / PATH を作る)

- [x] S-012 [client] mt22 §6.2.2 L2507-2510 「The client establishes a QUIC connection to the host and port identified by the authority section of the URI. ... the authority, path-abempty and query portions of the URI are transmitted in Setup Options」
      → WHEN using native QUIC, the client SHALL carry the URI's authority, path-abempty and query in Setup Options of its SETUP. (event)
- [x] S-013 [client] mt22 §9.1.1 L3942-3944 「When connecting to a server using a URI with the "moqt" scheme, the client MUST set the AUTHORITY option to the authority portion of the URI.」
      → WHEN connecting with a moqt URI over native QUIC, the client SHALL send AUTHORITY (0x05) whose value is the URI's authority portion. (event)
- [x] S-014 [client] mt22 §9.1.2 L3957-3961 「the client MUST set the PATH option to the path-abempty portion of the URI; if query is present, the client MUST concatenate ?, followed by the query portion」(旧 S-099)
      → WHEN connecting with a moqt URI over native QUIC, the client SHALL send PATH (0x01) = path-abempty, followed by "?" and the query when a query is present. (event)
- [x] S-015 [client] S-014 の境界(mt22 L3957 は空の path-abempty を除外しない)
      → WHEN the URI's path-abempty is empty and there is no query, the client SHALL send PATH with a zero-length value. (event。open-questions Q3)
- [x] S-016 [client] §3.1 L215-217 「The fragment is not transmitted to the server」(旧 S-010)
      → The client SHALL NOT include the fragment or its "#" in AUTHORITY or PATH. (ubiquitous)
- [x] S-017 [client] mt22 §9.1 L3912-3913 「Senders MUST NOT repeat the same Option Type in a message unless the option definition explicitly allows multiple instances.」
      → The client SHALL send AUTHORITY at most once and PATH at most once in a SETUP. (ubiquitous)
- [x] S-018 [client] mt22 §9.1.1 L3933-3934、§9.1.2 L3949-3950 「It MUST NOT be used ... when WebTransport is used.」
      → WHILE the session runs over WebTransport, the client SHALL NOT send AUTHORITY or PATH. (state)
- [x] S-019 [client] mt22 §9.1.1 L3934-3939、§9.1.2 L3950-3955 「When an AUTHORITY option is received from a server ... the session MUST be closed with INVALID_AUTHORITY」
      → IF the server's SETUP carries AUTHORITY or PATH, THEN the client SHALL close the session with INVALID_AUTHORITY or INVALID_PATH respectively. (unwanted)
- [x] S-020 [client] mt22 §9.1.1 L3940、§9.1.2 L3957 「follows the URI formatting rules [RFC3986]」、本 draft §3 L199
      → IF the given URI is not a moqt URI with a non-empty host, THEN the client SHALL refuse it before opening any connection. (unwanted)
- [x] S-021 [client] mt22 §9.1.1 L3942-3944 の文面(正規化を求めていない)
      → The client SHALL send the authority as written in the URI, without filling in a default port. (ubiquitous。open-questions Q4)

### D. サーバーの判定

- [x] S-022 [SDK][chat] mt22 §9.1.1 L3936-3939 「when an AUTHORITY option is received by a server but the server does not support the specified authority, the session MUST be closed with INVALID_AUTHORITY」(旧 S-098)
      → IF a raw QUIC client's AUTHORITY is not an authority the server answers to, THEN the server SHALL close the session with INVALID_AUTHORITY (0x19). (unwanted)
- [x] S-023 [SDK] mt22 §9.1.1 L3944-3945 「If an AUTHORITY option does not conform to these rules, the session MUST be closed with MALFORMED_AUTHORITY.」
      → IF a raw QUIC client's AUTHORITY is not an RFC 3986 authority with a non-empty host, THEN the server SHALL close with MALFORMED_AUTHORITY (0x1A). (unwanted)
- [x] S-024 [SDK][chat] mt22 §9.1.2 L3953-3955 「when a PATH parameter is received by a server but the server does not support the specified path, the session MUST be closed with INVALID_PATH」
      → IF a raw QUIC client's PATH is not a path the server serves, THEN the server SHALL close with INVALID_PATH (0x8). (unwanted)
- [x] S-025 [SDK] mt22 §9.1.2 L3961-3962 「If a PATH does not conform to these rules, the session MUST be closed with MALFORMED_PATH.」
      → IF a raw QUIC client's PATH is not path-abempty ["?" query], THEN the server SHALL close with MALFORMED_PATH (0x9). (unwanted)
- [x] S-026 [SDK] mt22 §9.1.1 L3934-3936、§9.1.2 L3950-3953(WebTransport 上の受信。旧 S-112)
      → IF a WebTransport session's client SETUP carries AUTHORITY or PATH, THEN the server SHALL close with INVALID_AUTHORITY or INVALID_PATH. (unwanted。実装済み、回帰確認のみ)
- [x] S-027 [SDK] mt22 §9.1.1 L3933、§9.1.2 L3949 「It MUST NOT be used by the server」
      → The server SHALL NOT put AUTHORITY or PATH in its own SETUP. (ubiquitous)
- [x] S-028 [SDK][chat] §4 L294-312(正規形での比較。旧 S-107、S-115)
      → WHEN judging AUTHORITY, the server SHALL canonicalize both the received and the configured authority (case, percent-encoding, port 443, trailing dot) and compare them byte for byte. (event)
- [x] S-029 [SDK] S-022 の境界(旧 Q6 の決定)
      → WHEN a raw QUIC client sends no AUTHORITY, the SDK SHALL accept the session regardless of the configured authority. (event。open-questions Q5 は未裁定)
- [x] S-030 [SDK] S-023 の境界(旧 Q2 の決定)
      → IF AUTHORITY carries userinfo and an authority is configured, THEN the server SHALL close with INVALID_AUTHORITY. (unwanted)
- [x] S-031 [SDK] mt22 §9.1 L3912-3914 の受信側(規定なし)
      → WHEN a client SETUP repeats AUTHORITY or PATH, the server SHALL judge the last instance. (event。open-questions Q6 は未裁定)
- [x] S-032 [SDK] mt22 §9.1.1-2 の適用順(規定なし。既存の作り)
      → WHEN both PATH and AUTHORITY are bad, the server SHALL close with the PATH code. (event)
- [x] S-033 [chat] J-1、裁定 Q1(旧 Q9 を覆す)
      → WHEN a raw QUIC client's PATH names a room that exists and whose mode is open, the moqt_chat server SHALL admit the session, deciding before it sends its own SETUP. (event)
- [x] S-034 [chat] J-1、旧 S-109
      → WHERE --public-url is a moqt:// URI, the moqt_chat server SHALL refuse a raw QUIC AUTHORITY that does not canonicalize to that URI's authority. (optional)
- [x] S-035 [chat] S-024 の chat での具体化、裁定 Q1
      → IF a raw QUIC client's PATH names a room whose mode is auth, THEN the moqt_chat server SHALL close with INVALID_PATH (0x8), whether or not the SETUP carries a token. (unwanted)
- [x] S-036 [SDK] mt22 §9.2 L4131-4132 「The new session URI SHOULD use the same scheme as the current URI」(旧 S-100、S-116)
      → WHEN the server sends GOAWAY on a raw QUIC session, the New Session URI SHOULD be empty or a moqt URI. (event)
- [x] S-037 [SDK] §5.1 L360-361 のサーバー側の含意(規定なし)
      → The server SHALL NOT compare the TLS SNI with the AUTHORITY option. (ubiquitous。open-questions Q7)

### E. クライアントの TLS と証明書

- [x] S-038 [client] §5.1 L358-361 「On such connections the TLS SNI extension MUST contain the host from the original moqt URI.」(旧 S-037)
      → WHEN connecting over native QUIC to a URI whose host is a name, the client SHALL send that host as the TLS SNI. (event)
- [x] S-039 [client] §3.2 L268-271 「The server's X.509 certificate MUST be validated against the original moqt URI authority as described in Section 5, and the URI MUST be normalized as specified in Section 4 before certificate comparison.」(旧 S-020、S-021)
      → WHEN the handshake presents a certificate, the client SHALL validate it against the original URI's authority, normalizing the URI before the comparison. (event。不一致の側は S-071)
- [x] S-040 [client] §4 L299-309(正規化の手順。旧 S-024..S-027)
      → Before comparison the client SHALL apply case and percent-encoding normalization, fill port 443, strip one trailing "." of a reg-name and leave "." / ".." segments unchanged. (ubiquitous。束ねた理由は設計メモ 8)
- [x] S-041 [client] §4 L311-312 「Internationalized Domain Names in the reg-name MUST be converted to IDNA format」
      → WHEN the reg-name is an IDN, the client SHALL convert it to A-labels before comparison and SNI. (event。open-questions Q8)
- [x] S-042 [client] §5 L322 「The CN-ID field as defined in [RFC9525] MUST NOT be used.」(旧 S-030)
      → The client SHALL NOT accept a certificate on the strength of its subject Common Name. (ubiquitous)
- [x] S-043 [client] §5 L324-325、L331-332 dNSName(旧 S-031、S-032)
      → WHEN a dNSName SAN equals the canonical URI host, the client SHALL treat the certificate as valid for the URI. (event)
- [x] S-044 [client] §5 L341-343 iPAddress(旧 S-033)
      → WHEN the URI host parses as an IP address and equals an iPAddress SAN, the client SHALL treat the certificate as valid. (event)
- [x] S-045 [client] §5 L345-347 uniformResourceIdentifier(旧 S-034)
      → WHEN a URI SAN's canonical form equals the canonical URI with query and fragment removed, the client SHALL treat the certificate as valid. (event)
- [x] S-046 [client] §4 L314-315 「Open Issue: Decide if wildcard certificates are allowed」、-00 L300-301 「wildcard matching MUST NOT be supported」
      → The client SHALL NOT match a wildcard dNSName. (ubiquitous。裁定 Q9: -00 の規則を保ち、拒否する)
- [x] S-047 [client] -00 L328-330、L364 の SRVName 照合(-01 で削除)
      → The client SHALL NOT implement SRVName matching. (ubiquitous)
- [x] S-048 [client] §10 L600-601 「Use of self-signed certificates is out of scope」
      → WHERE the test needs a private certificate, the client SHALL trust a caller-supplied CA; it SHALL NOT need verification switched off to connect. (optional。裁定 Q10: 私設 CA の旗を足す)
- [x] S-049 [info] §6.4.3 L455-457 「Clients that support ECH SHOULD use it」(旧 S-049)
      → WHERE a client supports ECH and an SVCB record carries ech, that client SHOULD use it. (optional)

### F. 発見(SVCB / SRV / mDNS)。裁定 Q2 により S-049..S-063 は情報提供の行

テスト用クライアントは A/AAAA だけを引く(S-050)。S-051..S-063 は発見を実装するクライアントや運用者の振る舞いで、SDK にもテスト用クライアントにもコードが無い。再開条件は「SVCB か SRV を出す相手との相互運用が要るとき」。

- [x] S-050 [client] §3.2 L260-267 「the client MAY use them ... When those records are not available, the client falls back to SRV records (Section 7) or, on a local link, uses mDNS and DNS-SD (Section 8).  Otherwise the client resolves the host subcomponent ... using DNS A and AAAA records.」(旧 S-016..S-018)
      → The test client SHALL resolve the URI host with A/AAAA records only and SHALL NOT consult SVCB, SRV or DNS-SD. (ubiquitous。原文は SRV と mDNS を「or」で並べ、順序を定めない。設計メモ 7)
- [x] S-051 [info] §6.1 L382-386(旧 S-040)
      → A client that uses SVCB SHALL query _moqt.H when the port is 443 or omitted, and _P._moqt.H otherwise. (ubiquitous)
- [x] S-052 [info] §6.2 L412-414、§6.3 L422-424(旧 S-043、S-045)
      → IF an SVCB record's alpn is absent or lists none of the client's identifiers, THEN a client that uses SVCB SHALL proceed as if no record were present. (unwanted。束ねた理由は設計メモ 8)
- [x] S-053 [info] §6.4.2 L436-438(旧 S-047)
      → WHEN an SVCB record carries port, a client that uses SVCB SHALL connect to that UDP port; otherwise to the URI's port, defaulting to 443. (event)
- [x] S-054 [info] §6.4.4 L461-462(旧 S-050)
      → A client MAY use ipv4hint/ipv6hint but SHALL still resolve A/AAAA. (optional)
- [x] S-055 [info] §6.5 L466-470(旧 S-051)
      → A client that uses SVCB SHALL connect with an ALPN identifier that both the record and the client list. (ubiquitous)
- [x] S-056 [info] §5.2 L365-368(旧 S-038)
      → WHEN redirected to another target by SVCB or SRV, a client SHALL keep the original URI host as the SNI and as the certificate reference identity. (event)
- [x] S-057 [info] §7.2 L490-491(旧 S-054)
      → WHEN SRV records are found, a client that uses SRV SHALL connect to the SRV target and port. (event。照会名は S-072)
- [x] S-058 [info] §7.2 L493-495(旧 S-055)
      → A client SHALL NOT replace the URI host with the SRV target for SNI or certificate validation. (ubiquitous)
- [x] S-059 [info] §7.2 L497-499(旧 S-056)
      → IF an SRV record has port 0 and target ".", THEN a client SHALL treat the name as offering no service. (unwanted)
- [x] S-060 [info] §7.3 L511-513(旧 S-057)
      → WHEN usable SVCB records exist, a client SHOULD prefer them and MAY skip the SRV query. (event)
- [x] S-061 [info] §8.2 L543-544(旧 S-062)
      → IF a DNS-SD instance's TXT record has no alpn value the client recognizes, THEN a client SHALL treat the instance as unusable. (unwanted。TXT の必須キーは S-073)
- [x] S-062 [info] §10 L575-585(旧 S-065、S-066)
      → IF a relay was found by mDNS, THEN a client SHALL NOT use it unless the application explicitly trusts local relays. (unwanted)
- [x] S-063 [info] §8.1 L531-533 「A MOQT relay on the local network announces itself by publishing PTR, SRV, and TXT records」
      → WHERE local discovery is offered, a relay SHALL publish PTR, SRV and TXT records under _moqt._udp in .local. (optional。SDK は mDNS の応答を持たない)

### G. 検証の完了条件

- [x] S-064 [SDK][client] `.claude/rules/rfc-and-verification-layers.md`(ワイヤ形式の完了条件)、J-1
      → The AUTHORITY/PATH judgement SHALL be pinned by a test whose client side is a third-party implementation or its captured bytes; a self-loopback alone SHALL NOT close S-013..S-035. (ubiquitous)
- [x] S-065 [client] J-2 「moqt:// の raw QUIC 接続に必要な最低限だけ足す」
      → The forked client SHALL take one moqt:// URI and derive from it the dial address, SNI, ALPN list, AUTHORITY and PATH, with no second address argument. (ubiquitous)

### H. レビュー対応で足した ID(2026-12-11。既存の番号は動かしていない)

- [x] S-066 [chat][SDK] 裁定 Q1 の追加分(PATH 無し)
      → IF a raw QUIC client's SETUP carries no PATH option, THEN the moqt_chat server SHALL close with INVALID_PATH (0x8). (unwanted)
- [x] S-067 [chat] 裁定 Q1 の追加分(許可リスト)
      → IF the room named by PATH does not exist, or its mode cannot be read as open, THEN the moqt_chat server SHALL close with INVALID_PATH; admission SHALL be decided as "room exists AND mode is open", never as "mode is not auth". (unwanted)
- [x] S-068 [info] §6.2 L400-401 「Every ServiceMode record MUST include an explicit alpn SvcParamKey listing all supported protocols.」(旧 S-041)
      → 情報提供(レコードの発行者)。EARS なし: SDK は DNS レコードを発行しない。受ける側の扱いは S-052。
- [x] S-069 [info] §6.4.1 L430-432 「The alpn SvcParamKey MUST be present in every ServiceMode record ... The no-default-alpn SvcParamKey MUST NOT appear」(旧 S-046)
      → 情報提供(レコードの発行者)。EARS なし: S-068 と同じ理由。
- [x] S-070 [info] §7.3 L515-516 「Operators SHOULD publish SVCB records rather than (or in addition to) SRV records for new deployments.」(旧 S-058)、§9 L567-571
      → 情報提供(運用者)。EARS なし: 運用の推奨で、SDK が出すコードではない。
- [x] S-071 [client] §3.2 L268-271、§5 L327-329(S-039 から分けた不一致の側)
      → IF no subjectAltName identifier matches the normalized URI, or chain validation fails, THEN the client SHALL abort the connection before sending SETUP. (unwanted)
- [x] S-072 [info] §7.1 L482-484(S-057 から分けた照会名。旧 S-053)
      → A client that uses SRV SHALL query _moqt._udp.H for a URI with host H. (ubiquitous)
- [x] S-073 [info] §8.2 L537-541 「The TXT record for a MOQT DNS-SD instance MUST contain the following key-value pair: alpn」(S-061 から分けた発行側。旧 S-061)
      → 情報提供(DNS-SD の発行者)。EARS なし: SDK は DNS-SD を発行しない。
- [x] S-074 [client] mt22 §6.1.2 L2438 「The client MAY use either native QUIC or WebTransport.」
      → The test client's moqt:// route SHALL use native QUIC only; WebTransport stays on its existing https:// route. (ubiquitous。MAY の選択)

### mt22 の規範文のうち、この台帳で ID を立てないものの行き先

mt22 の全規範文は `tasks/loopeng/draft-moq-transport-22.extract.md`(以下 mt22 台帳)が持つ。該当行を開いて確かめた。

| mt22 の行 | 原文 | 行き先 |
|---|---|---|
| L2438 | The client MAY use either native QUIC or WebTransport. | この台帳 S-074 |
| L3911 | Receivers MUST ignore unrecognized Setup Options. | mt22 台帳 S-204 → MQ22-074(実装済み)。raw でも同じデコーダを通る |
| L3912 | Senders MUST NOT repeat the same Option Type | この台帳 S-017(クライアント)。mt22 台帳 S-205 → MQ22-075(`[~]`) |
| L3914 | Receivers MUST allow duplicates of unknown Setup Options. | mt22 台帳 S-206 → MQ22-074。既知のオプションの重複は S-031 |
| L4129 | The client MUST use this URI for the new session if provided. | mt22 台帳 S-234(client-only で範囲外)。テスト用クライアントは GOAWAY 後の再接続を持たないので、ここでも範囲外 |
| L4131 | The new session URI SHOULD use the same scheme | この台帳 S-036。mt22 台帳 S-235 |
| L4137-4138 | If a server receives a GOAWAY with a non-zero New Session URI Length it MUST close | mt22 台帳 S-237 → MQ22-045、MQ22-189(実装済み)。伝送路に依らない |

## 現状コードとの対照

「現状」は 2026-12-11 に開いて確かめた file:line。「仕様として正しいか」はレビュー対象で、コードを正解として写したものではない。`client` 側の現状は `tasks/moq-uri/client-candidates.md` に書いた。

| S-ID | 現状コードの挙動(開いた file:line) | 仕様として正しいか |
|---|---|---|
| S-003 | トークンは moqt-23/22/19/18(`src/app/moqt/ver/moqver.c:29-55`)。`wired_srvboot_id.raw_alpns` に並べた id を TLS が選び(`src/app/http3/server/srvboot/srvboot.c:142`)、`raw_on_session` に ALPN を渡す(`src/app/http3/server/srvrun/srvrun_raw.c:186-187`)。ハブは ALPN から版を決める(`src/app/moqt/run/moqtrun_peer.c:150-162`)。素の `moqt` は表に無い | 正しい。最終版が未発行なので `moqt` を出さないのは妥当。表に無い ALPN が draft-19 に落ちる既定(`src/app/moqt/run/moqtrun.h:746-747`)は、raw_alpns に表外の id を設定したときだけ起きる。要確認(Q11) |
| S-004 | no_application_protocol(alert 120)で失敗させる(`src/tls/handshake/core/sdrv/sdrv_flight_emit.c:32-37`) | 正しい |
| S-006 | chat は `raw_on_session` も `raw_alpns` も設定していない(`examples/moqt_chat/server/srv/chatsrv_hub.c:71-92`、`:97-109`)。io は raw 対応の mux を既に使っている(`chatsrv_hub.c:24`) | 未実装。旧 Q9 の決定(raw を受けない)を J-1 が覆す |
| S-007 | サーバー自身の datagram 設定が無ければ起動を断る(`src/app/http3/server/srvrun/srvrun_pin.c:62-83`)。相手の max_datagram_frame_size が 0 の raw 接続は理由 "no QUIC DATAGRAM" で閉じ、セッションを上げない。1 以上なら上げる(テスト `tests/app/srvrun_raw_test.c:310-324` を開いて確認。閉じる側の実装本体は開いていない) | 正しい |
| S-009 | 正規形は常にポートを書き、無い・空なら 443(`src/app/moqt/uri/moquri.c:17-22`、`:28-35`) | 正しい |
| S-010 | 既定の待ち受けは 4433(`src/app/http3/server/srvdriver/srvdriver.c:180-184`)。`--authority moqt://host` とだけ書くと host:443 が設定値になる | 仕様どおり(閉じる側)。運用で踏みやすいので、ポート不一致を起動時に警告するかは Q12 |
| S-022 | フックが 0 を返すと INVALID_AUTHORITY(`src/app/moqt/qraw/moqraw.c:126-137`)。フック未設定は全受理(`src/app/moqt/qraw/moqraw.h:30-33`)。`moqt_interop` は `--authority` があるときだけフックを入れる(`examples/moqt_interop/moqiop_authority.c:9-21`)。chat は入れていない | SDK は正しい(「support しない」の判断はアプリに委ねる)。chat は未実装 |
| S-023 | 構文検査 `moqraw_authority_ok`(`moqraw.c:101-108`)。不合格は 0x1A(`moqraw.c:119-121`、`:131-137`) | 正しい |
| S-024 | `accept_path` フックはある(`moqraw.h:35-37`)が、設定している呼び出し元が無い(`grep accept_path src examples` で定義と呼び出しのみ) | SDK は正しい。chat は未実装(S-035) |
| S-025 | `moqraw_path_ok`(`moqraw.c:94-99`)。空の PATH は合格 | 正しい。空の値を合格とするのは S-015 と合う |
| S-026 | WebTransport では存在だけで閉じる(`moqraw.c:152-157`、呼び出し `src/app/moqt/run/moqtrun_goaway.c:182-188`) | 正しい |
| S-027 | ハブの SETUP 組み立て(`src/app/moqt/run/moqtrun_ctl.c:160`)は has_path/has_authority を立てない。`src/` で立てるのはデコード側だけ(`src/app/moqt/ctl/moqctl_setup.c:28-35`) | 正しい。ただし固定するテストの有無は未確認 |
| S-028 | 受信値と設定値を同じ正規化に通してバイト比較(`src/app/moqt/uri/moquri.c:102-105`、`:112-130`) | 正しい。IDN と pct 符号化 UTF-8 のホストは変換せず拒否(旧 Q15 の逸脱。閉じる側) |
| S-029 | オプションが無ければ判定しない(`moqraw.c:131-135`) | 要確認(Q5)。mt22 はクライアントに送信を MUST とするが、受信側の扱いは書いていない |
| S-030 | 構文検査は userinfo を通す(`moqraw.c:101-108`)。正規化は userinfo なしの形だけ受ける(`src/app/moqt/uri/moquri.h:26-31`)ので、フック設定時は INVALID_AUTHORITY | 旧 Q2 の決定どおり。フック未設定なら userinfo 付きも受理 |
| S-031 | 後勝ち。重複の検出は無い(`src/app/moqt/ctl/moqctl_setup.c:26-35`、ループ `:166-176`) | 要確認(Q6)。仕様は送信側だけを縛る |
| S-032 | PATH を先に判定(`moqraw.c:140-149`、文書化 `moqraw.h:62-63`) | 仕様に順序の規定なし。現状で可 |
| S-033 | 入室判定は `hub->admit`(`chatsrv_hub.c:46-47`)で、SETUP 受信時に SETUP のトークンを渡して呼ばれる(`src/app/moqt/run/moqtrun_hooks.c:75-84`)。部屋は CONNECT の :path のクエリ `room` / `host` から取り、CONNECT 時に作った保留レコード(chatpend)を引く(`examples/moqt_chat/server/gate/chatadmit.c:109-121`、`:128-130`)。NIP-98 の "u" は `--public-url` + :path(`chatadmit.c:38-48`)。raw には CONNECT が無いので保留レコードが無く、今 raw を開くと全セッションが UNAUTHORIZED で閉じる(`chatadmit.c:128-130`) | 未実装。今の倒れ方は閉じる側だが、open の部屋にも入れず、code も INVALID_PATH でない。PATH から部屋を取る経路が要る |
| S-066 | SDK はオプションが無いときフックを呼ばず 0(受理)を返す(`src/app/moqt/qraw/moqraw.c:131-135` の `if (!has) return 0`)。`accept_path` は「存在して構文に合格した値」にしか呼ばれない(`src/app/moqt/qraw/moqraw.h:32-33`) | mt22 としては正しい(PATH 無しを閉じる規定は無い)。chat の裁定を満たすにはフックか設計の変更が要る。入れる場所(SDK のポリシーに「PATH 必須」を足す、または chat の `admit` で PATH の有無を見る)は計画で決める |
| S-067 | 部屋の採否は `chatroom_decide`(`chatadmit.c:99`。本体は開いていない)。イベントの wired-room タグのモードは「open=0、auth=1、それ以外=-1(拒否)」と読む(`chatadmit.c:58-64`)。これは作成時の申告で、既存の部屋のモードを読む箇所は開いていない | 要確認。raw の判定は「存在し、かつ open」を真として書く。`chatroom_decide` が「auth でなければ通す」形なら、raw 用にそのまま使わない |
| S-034 | `--public-url moqt://…` は https の origin に写して NIP-98 用に持つだけ(`examples/moqt_chat/server/cli/chatcfg.c:83-100`、`:112-115`)。raw_policy へは渡していない | 未実装 |
| S-035 | S-024 と同じ。chat に PATH の判定は無い | 未実装。auth の部屋は、トークンの有無に依らず INVALID_PATH(裁定 Q1) |
| S-036 | raw セッションへの GOAWAY は空の New Session URI(`src/app/moqt/run/moqtrun.h:750-751`、テスト `tests/app/moqtrun_raw_test.c:220`) | 正しい(空 = 現 URI の再利用)。chat の `--goaway-uri` を raw にどう渡すかは S-006 の実装時に決める |
| S-037 | SNI は自分の証明書と照合する(`src/tls/handshake/core/sdrv/sdrv.h:179-185`)。AUTHORITY とは突き合わせない | 仕様に規定なし。現状で可(Q7) |
| S-064 | 単体テストは自前のエンコーダ/バイト列(`tests/app/moqraw_test.c:20-106`、`tests/app/moqtrun_raw_test.c:76-127`)。第三者のバイト列は xquic-moq-interop-client v0.7.0-draft18 の SETUP(`0xAF 0x00 0x00 0x0E 0x01 0x00 04 0A "relay:4443"`)を固定済み(`tests/app/moqtrun_rawpeer_test.c:6-27` を開いて確認) | 受理側は固定済み(draft-18、空の PATH + AUTHORITY)。INVALID/MALFORMED で閉じる側と、draft-22 のクライアントのバイト列は未固定 |

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

要件列は EARS の型。形式手法とテストは計画段階で埋める(現時点の既存テストだけ記入)。

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / SMT の性質名 / Lean P) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | event | - | |
| S-002 | event | - | |
| S-003 | event | - | `test_moqtrun_raw_ver_from_alpn` |
| S-004 | unwanted | - | |
| S-005 | unwanted | - | |
| S-006 | event | - | |
| S-007 | state/unwanted | - | `test_srvrun_raw_peer_without_datagram_closed`(`tests/app/srvrun_raw_test.c:310`) |
| S-008 | event | - | |
| S-009 | event | - | `tests/app/moquri_test.c` |
| S-010 | optional/unwanted | - | |
| S-011 | ubiquitous | - | |
| S-012 | event | - | |
| S-013 | event | - | |
| S-014 | event | - | |
| S-015 | event | - | |
| S-016 | ubiquitous | - | |
| S-017 | ubiquitous | - | |
| S-018 | state | - | |
| S-019 | unwanted | - | |
| S-020 | unwanted | - | |
| S-021 | ubiquitous | - | |
| S-022 | unwanted | - | `test_moqtrun_raw_policy_refuses`、`test_moqraw_hook` |
| S-023 | unwanted | - | `test_moqraw_authority`、`test_moqtrun_raw_malformed_closes` |
| S-024 | unwanted | - | `test_moqraw_hook` |
| S-025 | unwanted | - | `test_moqraw_path` |
| S-026 | unwanted | - | `test_moqraw_wt`、`test_moqtrun_raw_same_setup_on_wt_closes` |
| S-027 | ubiquitous | - | |
| S-028 | event | - | `tests/app/moquri_test.c` |
| S-029 | event | - | |
| S-030 | unwanted | - | `tests/app/moquri_test.c:155`(正規化が userinfo を拒否)、`:168`(フックが拒否) |
| S-031 | event | - | |
| S-032 | event | - | |
| S-033 | event | 判定の合成(SMT 候補。S-035、S-066、S-067 と合わせて) | |
| S-034 | optional | - | |
| S-035 | unwanted | - | |
| S-036 | event | - | `test_moqtrun_raw_goaway_uri_empty` |
| S-037 | ubiquitous | - | |
| S-038 | event | - | |
| S-039 | event | - | |
| S-040 | ubiquitous | - | |
| S-041 | event | - | |
| S-042 | ubiquitous | - | |
| S-043 | event | - | |
| S-044 | event | - | |
| S-045 | event | - | |
| S-046 | ubiquitous | - | |
| S-047 | ubiquitous | - | |
| S-048 | optional | - | |
| S-049 | optional(情報提供) | - | 対象外 |
| S-050 | ubiquitous | - | |
| S-051 | ubiquitous(情報提供) | - | 対象外 |
| S-052 | unwanted(情報提供) | - | 対象外 |
| S-053 | event(情報提供) | - | 対象外 |
| S-054 | optional(情報提供) | - | 対象外 |
| S-055 | ubiquitous(情報提供) | - | 対象外 |
| S-056 | event(情報提供) | - | 対象外 |
| S-057 | event(情報提供) | - | 対象外 |
| S-058 | ubiquitous(情報提供) | - | 対象外 |
| S-059 | unwanted(情報提供) | - | 対象外 |
| S-060 | event(情報提供) | - | 対象外 |
| S-061 | unwanted(情報提供) | - | 対象外 |
| S-062 | unwanted(情報提供) | - | 対象外 |
| S-063 | optional(情報提供) | - | 対象外 |
| S-064 | ubiquitous | - | `tests/app/moqtrun_rawpeer_test.c`(xquic の実バイト列、受理側のみ) |
| S-065 | ubiquitous | - | |
| S-066 | unwanted | S-033 と同じ合成 | |
| S-067 | unwanted | S-033 と同じ合成 | |
| S-068 | EARS なし(情報提供) | - | 対象外 |
| S-069 | EARS なし(情報提供) | - | 対象外 |
| S-070 | EARS なし(情報提供) | - | 対象外 |
| S-071 | unwanted | - | |
| S-072 | ubiquitous(情報提供) | - | 対象外 |
| S-073 | EARS なし(情報提供) | - | 対象外 |
| S-074 | ubiquitous | - | |

実装とテストが要る行(分母)は 55。情報提供は 19(S-049、S-051..S-063、S-068..S-070、S-072、S-073)。

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001..S-074)。「## 台帳」節だけを切り出して数えた(2026-12-11):
      ```
      $ awk '/^## 台帳/{f=1} /^## 現状コードとの対照/{f=0} f' tasks/loopeng/MoqUriRawQuic-delta.extract.md > ledger.txt
      $ grep -cE '^- \[x\] S-[0-9]{3} ' ledger.txt
      74
      $ grep -cE '^- \[ \] ' ledger.txt
      0
      $ grep -oE '^- \[x\] S-[0-9]{3}' ledger.txt | grep -oE '[0-9]{3}' | sort -n | awk '{if($1+0!=NR)print "gap at "NR} END{print "consecutive 1.."NR}'
      consecutive 1..74
      ```
      トレーサビリティ表の行も 74。
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: 本 draft §3.2、§4、§5、§5.1(native の段)、§5.2、§6.1-6.5、§7.1-7.3、§8.1-8.3、§9、§10 と、mt22 §6.1.2、§6.2、§6.2.2、§9.1、§9.1.1、§9.1.2、§9.2 を訪問した。§3.1 のフラグメント型(旧 S-011、S-012)、§5.1 の WebTransport の段、§11 は raw QUIC の接続に関わらないので旧台帳のまま。mt23 は §6.1.2、§6.2.2、§9.1.1、§9.1.2 が -22 と同文(設計メモ 4)
      ```
      $ grep -nE '\b(MUST NOT|SHALL NOT|SHOULD NOT|MUST|SHALL|SHOULD|RECOMMENDED|MAY|OPTIONAL|REQUIRED)\b' tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt | cut -d: -f1 | tr '\n' ' '
      185 186 187 199 215 229 235 261 268 270 299 306 309 311 322 324 346 356 361 366 368 400 412 430 431 455 456 461 490 493 494 498 512 515 537 543
      ```
      36 ヒットの割り当て(「旧」は `tasks/loopeng/MoqUri.extract.md` の ID で、この差分の範囲外):

      | 行 | 割り当て | 行 | 割り当て |
      |---|---|---|---|
      | L185-187 | 旧 S-003(規範語の読み方) | L368 | S-056 |
      | L199 | S-020 | L400 | S-068 |
      | L215 | S-016 | L412 | S-052 |
      | L229 | 旧 S-011(フラグメント型。接続に関わらない) | L430、L431 | S-069 |
      | L235 | 旧 S-012(同上) | L455、L456 | S-049 |
      | L261 | S-050 | L461 | S-054 |
      | L268、L270 | S-039、S-071 | L490 | S-057 |
      | L299、L306、L309 | S-040(L306 は S-008、S-009 も) | L493、L494 | S-058 |
      | L311 | S-041 | L498 | S-059 |
      | L322 | S-042 | L512 | S-060 |
      | L324 | S-043、S-044、S-045 | L515 | S-070 |
      | L346 | S-045 | L537 | S-073 |
      | L356 | 旧 S-036(WebTransport の SNI) | L543 | S-061 |
      | L361 | S-038 | | |
      | L366 | S-056 | | |

      mt22 側の規範語は、範囲に入れた節(§6.1.2、§6.2、§6.2.2、§9.1、§9.1.1、§9.1.2、§9.2 の New Session URI の段)の全ヒットを、台帳の C 節・D 節と「mt22 の規範文のうち、この台帳で ID を立てないものの行き先」の表に割り当てた。
- [x] 信頼境界: (B1) raw QUIC クライアント → SDK サーバー(ClientHello の ALPN/SNI、SETUP の AUTHORITY/PATH)、(B2) raw QUIC クライアント → chat の入室判定、(B3) サーバー → テスト用クライアント(証明書、サーバー SETUP)、(B4) DNS / mDNS の応答 → テスト用クライアント、(B5) URI を渡す人 → テスト用クライアント
- [x] STRIDE を信頼境界ごとに当てた
      - B1 S なりすまし: 該当なし。クライアント認証は MoQT のトークンの仕事で、AUTHORITY は相手の自己申告(S-022 は経路の振り分けで、認証ではない)
      - B1 T 改ざん: 該当なし。SETUP は QUIC の暗号化の内側
      - B1 R 否認: 該当なし。本 draft も mt22 も証跡を求めない。閉じた理由は close code で相手に返る(S-022..S-025)
      - B1 I 情報漏洩: S-022(INVALID と MALFORMED の区別で、サーバーが答える authority の有無が外から分かる。仕様が求める区別なので受け入れる)
      - B1 D サービス拒否: S-023、S-025(長さは SETUP メッセージ長で頭打ち。正規化は固定長バッファで、収まらなければ拒否 = `moquri.h:14-17`、`:41-42`)。S-031(重複は後勝ちで、回数に比例した資源を使わない)
      - B1 E 権限昇格: S-029(AUTHORITY を送らなければ authority の制限を通り抜ける。Q5)
      - B2 S なりすまし: S-035、S-066、S-067(raw は署名を確かめられないので、auth の部屋・PATH 無し・未知の部屋をすべて断る。入れるのは S-033 の open の部屋だけ)
      - B2 T 改ざん: 該当なし(B1 と同じ)
      - B2 R 否認: 該当なし。部屋の入室記録は既存の event ポートの仕事で、伝送路に依らない
      - B2 I 情報漏洩: S-035、S-066、S-067(auth の部屋、未知の部屋、PATH 無しが同じ INVALID_PATH で閉じるので、close code から部屋の有無やモードは分からない)
      - B2 D サービス拒否: S-033(判定の前にハブの SETUP を出さない既存の順序 `moqtrun_ctl.c:142-147` を raw でも保つ)
      - B2 E 権限昇格: S-033、S-034、S-035、S-066、S-067(許可リストで書くので、モードを読めない部屋や新しいモードが増えても raw からは入れない)
      - B3 S なりすまし: S-038、S-039、S-042..S-046、S-071(証明書の照合)、S-048(検証を切らない)
      - B3 T 改ざん: S-019(サーバーが送ってはならないオプション)
      - B3 R 否認: 該当なし: テスト用クライアントは結果を標準出力に出すだけで、サーバーの行為の証跡を残す要求は本 draft にも mt22 にも無い
      - B3 I 情報漏洩: S-049(SNI に authority が出る。ECH は情報提供の行)、旧 S-068(PATH と query は中継に見える。テスト用クライアントは秘密を載せない)
      - B3 D サービス拒否: S-005(失敗時に再試行で回り続けない)
      - B3 E 権限昇格: 該当なし: クライアントはサーバーの応答で権限を得ない。サーバーが送れるのは SETUP と close だけで、クライアント側の設定や接続先を変える手段にならない(GOAWAY の移動先は範囲外)
      - B4 S なりすまし: 該当なし(テスト用クライアント): A/AAAA だけを引き(S-050)、偽の応答で別アドレスへ向いても証明書の照合(S-039、S-071)で止まる。発見を実装するクライアントでは S-056、S-058、S-062(情報提供)
      - B4 T 改ざん: 該当なし(テスト用クライアント): 上と同じ理由。発見を実装するクライアントでは S-052、S-059(情報提供)
      - B4 R 否認: 該当なし: DNS の応答に対する証跡の要求は本 draft に無い(DNSSEC も求めていない)
      - B4 I 情報漏洩: 該当なし(照会名が DNS に出るのは通常の DNS と同じ)
      - B4 D サービス拒否: S-050(引くのは A/AAAA だけで、発見の連鎖が無い)
      - B4 E 権限昇格: 該当なし(テスト用クライアント): mDNS を使わない。使うクライアントでは S-062(情報提供)
      - B5 S なりすまし: 旧 S-076、S-091(userinfo で人を欺く URI)。S-020 で拒否
      - B5 T/R/I/D/E: 該当なし(手元で渡す引数)
- [x] CWE
      - CWE-20 入力検証不備: S-020、S-023、S-025(構文検査を判定の前に必ず通す)
      - CWE-125/787 境界外読み書き: S-028(固定長バッファへの正規化。収まらない入力は拒否)。新しいパーサを書くのは chat の PATH 判定(S-035)とクライアント側だけ
      - CWE-190 整数オーバーフロー: S-023(ポートの数値化は 65536 で頭打ち = `moqraw.c:55-61`)
      - CWE-295 証明書検証不備: S-039、S-042、S-046、S-048
      - CWE-287/863 認証・認可の不備: S-029、S-033
      - CWE-601 意図しない接続先: S-056、S-058
- [x] 境界と失敗時の意味論
      - AUTHORITY の判定(サーバー)
        - 空・未設定: S-029(オプション無し = 受理)、フック未設定 = 全受理(S-022 の対照)。Q5
        - 取得失敗・エラー: 正規化の失敗は拒否(fail-close、S-028、S-030)
        - エラーを真偽値に畳んで否定していないか: `wired_moquri_accept_authority` は「正規化できない」と「一致しない」を同じ 0 に畳む(`moquri.c:124-129`)。どちらも INVALID_AUTHORITY で閉じる側なので可(旧 Q5)
        - 境界の向き: 一致のみ受理。前方一致やワイルドカードは無い
        - 値を決めるのは誰か: 受信値は相手、設定値は運用者(`--authority` / `--public-url`)
        - 境界をまたぐ表現の約束: 両側を同じ正規形にしてから比較(S-028)。クライアントは書かれたまま送る(S-021)
        - 死んだ設定: chat の `--public-url moqt://` は raw の判定に効いていない(S-034)
      - PATH の判定(サーバー)
        - 空・未設定: 空の値は構文合格(S-025)、オプション無しは SDK では判定なし(`moqraw.c:131-135`)。chat は PATH 無しを INVALID_PATH で閉じる(S-066。SDK のフックは値が無いと呼ばれないので、入れる場所は計画で決める)
        - 取得失敗・エラー: 構文不合格は MALFORMED で閉じる(fail-close)
        - エラーを真偽値に畳んで否定していないか: 該当なし(構文とフックは別の code)
        - 境界の向き: フックの戻り 0 = 拒否。フック無し = 受理
        - 値を決めるのは誰か: 相手
        - 境界をまたぐ表現の約束: PATH は正規化せずバイト列のままフックへ渡る。chat が部屋の path と比べるなら、pct 符号化の扱いを CONNECT の :path とそろえる(S-035)
        - 死んだ設定: `accept_path` は設定する呼び出し元が無い(S-024 の対照)
      - chat の入室判定(raw)
        - 空・未設定: PATH 無しは INVALID_PATH(S-066)。PATH に部屋の指定が無い、または空の値も「部屋が存在する」を満たさないので INVALID_PATH(S-067)。トークンの有無は raw の判定に使わない(S-035)
        - 取得失敗・エラー: 部屋の表を引けない、モードを読めない、は拒否(fail-close、S-067)
        - エラーを真偽値に畳んで否定していないか: 畳まない。判定は「部屋が存在する AND モードが open」の許可リストで、真のときだけ入れる(S-033、S-067)。「auth でない」(= 読めない・未知・エラーを否定で通す形)では書かない。既存の読み取り `chatadmit_mode` は open=0、auth=1、それ以外=-1 の三値(`chatadmit.c:58-64`)なので、raw 側は `== 0`(open)だけを通し、`!= 1` や真偽値への変換を使わない
        - 境界の向き: open の部屋だけ受理。auth、未知、読めない、PATH 無しはすべて拒否
        - 値を決めるのは誰か: 部屋の path は相手、部屋のモードは部屋を作った host(WebTransport 経由)、`--public-url` は運用者
        - 境界をまたぐ表現の約束: 部屋の指定は、WebTransport の CONNECT :path と同じ形(クエリ `room` / `host`、`chatadmit.c:115-117`)を PATH に載せる。pct 符号化の扱いも CONNECT 側の読み取りと同じ関数を通す。NIP-98 の "u" は raw では使わない(裁定 Q1)
        - 死んだ設定: 該当なし
      - ALPN の選択(サーバー)
        - 空・未設定: `raw_alpns` 未設定 = raw を受けない(chat の現状)。共通の id 無し = S-004
        - 取得失敗・エラー: ALPN 拡張が壊れている ClientHello は TLS の既存の処理で握手失敗(今回変えない。該当コードは開いていない)
        - エラーを真偽値に畳んで否定していないか: 該当なし: 選ぶのは「設定した一覧にあり、かつ相手が出した id」で、一致したトークンをそのまま返す(`src/tls/handshake/core/sdrv/sdrv_psk.c:46-52`)
        - 境界の向き: 一覧にある id だけ受理。表に無い moqt-N は一覧に載らない限り選ばれない
        - 値を決めるのは誰か: 提示は相手、一覧と優先順は運用者(ハブの版の表から作る)
        - 境界をまたぐ表現の約束: 選んだトークンのバイト列がそのまま版の表の照合に渡る(`srvrun_raw.c:186-187` → `moqtrun_peer.c:161`)
        - 死んだ設定: 一覧に表外の id を書くと draft-19 として動く(S-003 の対照、open-questions Q11)
      - 証明書の照合(クライアント)
        - 空・未設定: SAN が無い証明書は不一致(CN を見ない、S-042)。URI のホストが IP なら SNI を送らず iPAddress で照合(S-044)
        - 取得失敗・エラー: 不一致、チェーン検証の失敗、正規化の失敗はどれも接続中止(fail-close、S-071)
        - エラーを真偽値に畳んで否定していないか: 畳まない。「3種の SAN のどれかが一致した」が真のときだけ進む。照合関数がエラーを返したら不一致として扱い、「不一致でなかった」を成功と読まない(S-071)
        - 境界の向き: 3種の SAN のどれか1つの一致で有効(§5 L327-329)。ワイルドカードは一致に数えない(S-046)
        - 値を決めるのは誰か: 証明書はサーバー、照合先は URI を渡した人、信頼する CA は呼び出し側(S-048)
        - 境界をまたぐ表現の約束: 両側を §4 の正規形にしてから比較(S-040)。IDN は S-041(open-questions Q8)
        - 死んだ設定: 検証を切る旗(TLS_DISABLE_VERIFY)が立つと S-039..S-046、S-071 は全部効かない。受け入れテストでは使わない(S-048、裁定 Q10)
      - 名前解決(テスト用クライアント)。発見レコードの採否は情報提供の行なので、判定は A/AAAA だけ
        - 空・未設定: アドレスが1つも無い名前は接続失敗として報告(S-005)
        - 取得失敗・エラー: 照会の失敗も接続失敗(fail-close)。別の名前や別の手段(SVCB、SRV、mDNS)へ落ちない(S-050)
        - エラーを真偽値に畳んで否定していないか: 該当なし: 解決の結果はアドレスの一覧で、真偽の判定が無い
        - 境界の向き / 値を決めるのは誰か: 名前は URI を渡した人、応答は DNS。応答は接続先のアドレスだけを決め、SNI と照合先は変えない(S-038、S-039)
        - 境界をまたぐ表現の約束: 該当なし
        - 死んだ設定: 該当なし
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか
      - 閉じる側: AUTHORITY/PATH の構文(S-023、S-025)、正規化できない AUTHORITY(S-028)、ALPN 不一致(S-004)、証明書の不一致(S-071)、名前解決の失敗(S-005)、chat の raw 入室(S-035、S-066、S-067)
      - 開く側: SDK の AUTHORITY 無し(S-029)、SDK の PATH 無し(S-066 の対照)、フック未設定(S-022、S-024)、重複の後勝ち(S-031)
      - 混在は意図。SDK の既定は「アプリが方針を入れなければ通す」で、相互運用を優先した旧 Q6 の決定による。chat は S-033..S-035、S-066、S-067 で閉じる側にそろえる。chat で AUTHORITY 無しを通すか(S-029)は open-questions Q5 で未裁定だが、PATH 必須(S-066)があるので、AUTHORITY を省いても部屋の判定は抜けられない

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. **-00 と -01 の差分**(`diff` を空行とページ罫を除いて比較)。接続の手順に関わる変更は 2 点。
   - §4: -00 L300-301 「When comparing hostnames, wildcard matching MUST NOT be supported and the "*" character has no special meaning.」が消え、-01 L314-315 の Open Issue になった(S-046、裁定 Q9)。
   - §5: -00 の SRVName 照合(L328-330 「SRVName: Matched as described in Section 4 of [RFC4985] ... a SRVName restrictions of "_moqt"」と §5.2 の L364 「SRVName matching ... applies regardless of ...」)が消えた。-01 の MUST は dNSName、uniformResourceIdentifier、iPAddress の3種(S-047)。
   - そのほか: §1 にローカル中継の利点の段落を追加、§6.4.2 に既定ポートの Open Issue を追加(S-011)、§9 Operational Considerations を新設(以降の節番号が1つずれる)、§10 に信頼の方針2段落と自己署名の一文を追加(S-048、S-062)、謝辞。
   - §3、§3.2、§5.1、§6、§7、§8 の本文に差分なし。URI 構文、発見の順序、SNI の規則は -00 と -01 で同じ。
2. **本 draft に AUTHORITY/PATH の記述は無い。** 「CLIENT_SETUP の AUTHORITY/PATH」は mt22 §6.2.2 と §9.1.1-2 の要件で、本 draft は URI の構文・正規化・証明書・発見だけを定める。C 節と D 節の出典が mt22 なのはそのため。draft -18/-19 では節番号が違う(`src/app/moqt/qraw/moqraw.h:12-13` に対応表)。
3. **旧台帳との関係。** 旧 S-014、S-016..S-018、S-020、S-030..S-034、S-037、S-038、S-039..S-043、S-045..S-047、S-049..S-057、S-059..S-063、S-066、S-099 の再開条件「raw-QUIC クライアントを実装するとき」が J-2 で満たされた。この台帳の E 節と F 節がその受け皿。旧 Q9(chat は raw を受けない)は J-1 で覆る(S-006、S-033)。
4. **mt23。** chat の既定は draft-23(`examples/moqt_chat/server/main.c:1`)。§6.1.2、§6.2.2、§9.1.1、§9.1.2 は -22 と同文であることを確かめた。節の見出しから次の見出しまでを切り出し、空行とページ罫を除いて空白を詰めた sha256 の先頭 12 桁が両版で一致: §6.1.2 94bb5b373d98、§6.2.2 36d04ce4b5f5、§9.1.1 90eca6b14885、§9.1.2 4795c5668dc8。§6.2、§9.1 の前文、§9.2 は比べていない。
5. **S-015 の根拠。** xquic の実クライアントは空の PATH を値の長さ 0 で送る(`tests/app/moqtrun_rawpeer_test.c:24` の `0x01, 0x00`)。moq-go(https://github.com/floatdrop/moq-go 、ブランチ draft-22、コミット 05582430d69fc353c5199afa5f5f1c0e109272ca)は空の PATH を省く。`internal/dial/dial.go:45-53`:
   ```go
   		u, err := uri.Parse(addr)
   		if err != nil {
   			return nil, err
   		}
   		hostPort = u.HostPort()
   		opts = append(opts, session.WithAuthority(u.Authority))
   		if pq := u.PathAndQuery(); pq != "" {
   			opts = append(opts, session.WithPath(pq))
   		}
   ```
   wired の SDK はどちらも受ける(S-025 の対照)。chat は PATH 無しを閉じる(S-066)ので、moq-go をそのまま使うと空の path の URI は chat に入れない。部屋を指す URI は path か query を持つので、実害は無い見込み。
6. **S-007 の対照。** テスト `tests/app/srvrun_raw_test.c:310-324` を開いて、相手の max_datagram_frame_size が 0 の raw 接続が閉じることを確かめた。閉じる実装の本体は開いていない。
7. **F 節(発見)は裁定 Q2 で情報提供の行に決まった。** ID は消さず、Scope を `info` にした。§3.2 L263-265 は SRV と mDNS を「or」で並べるだけで、両者の順序を定めない。当初の S-050 は「SVCB、SRV、DNS-SD、A/AAAA の順」と書いていて、原文に無い順序を足していた。テスト用クライアントの要件(A/AAAA だけ)に書き直した。
8. **束ねたままにした ID の理由。** S-040(§4 の4手順): 1つの正規化関数の出力を決める手順で、1手順ずつのテストは旧 S-024..S-027 の共有ベクタ表(`tests/app/moquri_test.c`)が既に持つ。クライアント側はその表を流用するので、ID を割っても対応するテストが増えない。S-052(§6.2 L412-414 と §6.3 L422-424): §6.3 自身が「alpn の省略は、対応プロトコルの無いレコードと同じ」と書き、観測できる結果が1つ(レコードを無いものとして進む)。分けたもの: S-039 → S-071(不一致の側)、S-057 → S-072(照会名)、S-061 → S-073(TXT の必須キー)、S-052 の L430-432 → S-069。
9. **chat の部屋と raw。** 部屋を作るのは wired-room タグ付きの NIP-98 イベント(`examples/moqt_chat/server/gate/chatadmit.c:68-77`)で、raw はトークンを判定に使わない(S-035)。raw のクライアントは部屋を作れず、WebTransport で作られた open の部屋へ入るだけになる。受け入れテストは、先に WebTransport で open の部屋を作る手順が要る。
