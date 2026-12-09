# 抽出台帳: Udp9868 (RFC 768 を更新した RFC 9868 のうち、UDP Options を実装しない受信側・送信側に効く部分)

元仕様: RFC 9868 "Transport Options for UDP" / `tasks/specs/rfc9868.txt`(行番号はこのファイル)。取得元 https://www.rfc-editor.org/rfc/rfc9868.txt、2026-12-09 取得(UA wired-spec-freshness、TLS 検証あり)。旧: `tasks/specs/rfc768.txt`、features 台帳 `docs/features/rfc768.md`。fix-plan I-6。
走査アンカー: `>>` 付きの規範文と規範語 grep(全件)のうち、オプションを解釈しない実装(SDK はオプションを1つも実装しない)の受信と送信に効くもの。§7(余剰領域の定義)、§9(チェックサムの範囲)、§14(受信手順)、§18、§19、§21。オプション個別の形式(§8, §10〜§13, §15〜§17, §20)は、オプションを実装しない限り要件にならないので採らない(設計メモ 1)。§14 のうち L1658-1659(must-support の処理)、L1661-1662(must-support 以外は無視してよい)、L1664-1665(出現順に処理)は UDP Options を解釈する受信側への規則なので範囲外(設計メモ 1)。

各行の「現状」は src/ を grep した結果。

## 台帳

- [x] S-001 §7 L349-351 「The UDP Option area is created when the UDP Length indicates a smaller transport payload than implied by the IP header.」/ §18 L1885-1886 「It has always been permissible for the UDP Length to be inconsistent with the IP transport payload length」
      → WHEN a received datagram's UDP Length is at least 8 and smaller than the IP transport payload, the system SHALL accept it as a valid UDP datagram with a surplus area. (event)
      現状: 満たさない。`src/transport/io/xdp/xdpframe/xdpframe.c:81` xdpf_udp(UDP Length == Total Length − IHL*4 を要求)、`src/transport/io/xdp/xdpframe/xdpframe_v6.c:44` xdpf_udp6(UDP Length == Payload Length を要求)。カーネルのソケット経路はカーネルが処理するので対象外。
- [x] S-002 §7 L361-363, L397-399 「UDP_Length <= IPv4_Total_Length - IPv4_IHL * 4」「UDP_Length <= IPv6_Payload_Length - sum(extension header lengths)」
      → IF a received datagram's UDP Length is below 8 or exceeds the IP transport payload, THEN the system SHALL drop it. (unwanted)
      現状: 満たす(等値判定なので超過も 8 未満も落ちる。xdpframe.c:58 xdpf_ip_len_ok が total ≥ hlen+8 を保証)。S-001 で緩めるときにこの 2 つの拒否を残すこと。IPv6 は拡張ヘッダを受けない(`xdpframe_v6.c:9` Next Header == UDP)ので上限は Payload Length。
- [x] S-003 §18 L1894-1897 「These systems successfully delivered only the user data indicated by the UDP Length field and silently discarded the surplus area.」
      → WHEN a datagram with a surplus area is accepted, the system SHALL deliver exactly UDP Length − 8 bytes of user data and silently discard the surplus area. (event)
      現状: 満たさない(S-001 と同じ箇所で落としている)。payload_len を UDP Length から取る式は既にある(xdpframe.c:89、xdpframe_v6.c:51 は plen から取るので要変更)。
- [x] S-004 §18 L1899-1904 「One reported embedded device passes the entire IP datagram to the UDP application layer ... inconsistent with the UDP application interface」
      → The system SHALL NOT pass any surplus-area byte to the application or to the QUIC layer. (ubiquitous)
      現状: 満たす(余剰のあるデータグラムは今は落ちるので渡らない)。S-003 の修正後も payload_len に余剰を含めないこと。
- [x] S-005 §18 L1913-1915 「There are known uses of UDP exchanges of zero-length UDP user data packets ... The need to support such packets」
      → WHEN a datagram's UDP Length is exactly 8, the system SHALL accept it as zero-length user data (with or without a surplus area). (event)
      現状: 余剰なしは満たす(xdpf_ip_len_ok が total ≥ hlen+8 を許し payload_len 0)。余剰ありは S-001 と同じく満たさない。
- [x] S-006 §19 L1935-1936 「All UDP Options other than UNSAFE ones MUST be ignored if not supported or upon failure」
      → WHEN a datagram carries a surplus area, the system SHALL ignore its content without parsing it (no option is supported). (event)
      現状: 満たさない(データグラムごと落とす。S-001 と同じ根)。
- [x] S-007 §19 L1938-1940 「All UDP Options that fail MUST result in the UDP data still being sent to the application layer by default」/ §14 L1667-1670
      → WHEN the surplus area is malformed or cannot be processed, the system SHALL still deliver the UDP user data. (event)
      現状: 満たさない(S-001 と同じ根)。
- [x] S-008 §9 L564-567 「UDP user data that is validated by a correct UDP checksum MUST by default be delivered to the application layer, even if the OCS fails」
      → WHEN the UDP checksum over the UDP Length verifies, the system SHALL deliver the user data whatever the surplus area holds. (event)
      現状: 満たさない(S-001 と同じ根)。
- [x] S-009 §9 L515-518 「errant middleboxes that incorrectly compute the UDP checksum over the entire IP payload, rather than only the UDP header and UDP payload (as indicated by the UDP header length)」/ §14 L1682-1684
      → The system SHALL verify the UDP checksum over the UDP header and user data as given by UDP Length, with UDP Length as the pseudo-header length, and SHALL drop the datagram when it fails. (ubiquitous)
      現状: 満たさない。`xdpframe.c:74` xdpf_udp_csum_ok と `xdpframe_v6.c:29` xdpf_udp6_csum_ok が IP のペイロード長で span を切る。`src/transport/io/socket/net/udp4.c:78` udp4_check / `udp6.c:27` udp6_check は span 長を擬似ヘッダ長に使うので、呼び出し側が UDP Length で切れば足りる。
- [x] S-010 §14 L1684 「if the UDP checksum passes or is zero then ... deliver the UDP user data」
      → WHEN an IPv4 datagram's UDP checksum field is zero, the system SHALL accept it without verification; an IPv6 zero checksum SHALL stay invalid (RFC 8200 8.1). (event)
      現状: 満たす。`udp4.c` udp_cksum_absent、`udp6.c` udp6_zero_sum。
- [x] S-011 §14 L1725-1727 「Any options whose length exceeds that of the UDP packet ... SHOULD be silently ignored」/ §14 L1696-1699 UNSAFE options leave a zero-length datagram for legacy receivers
      → The system SHALL NOT read beyond the IP transport payload while handling a surplus area. (ubiquitous)
      現状: 満たす(余剰を読まない)。S-006 の「解析しない」で引き続き満たす。
- [x] S-012 §14 L1656 「Senders MAY add any option」/ §7 L443-444 「In most cases, the IP transport payload and UDP Length point to the same location」
      → WHEN the system builds a UDP datagram, it SHALL set UDP Length equal to the IP transport payload (no surplus area). (event)
      現状: 満たす。`xdpframe.c:149` udp4_build、`xdpframe_v6.c:74` udp6_build(`udp4.c:45` udp4_build_pseudo)。
- [x] S-013 §21 L1966-1969 「This document defines the meaning of the IP payload area beyond the UDP Length but within the IP Length as the surplus area」
      → The features ledger SHALL describe UDP Length < IP payload as valid input, not as a rejection case. (ubiquitous)
      現状: 満たさない。`docs/features/rfc768.md:40` 768-009 が「IP ヘッダーが示す長さと食い違う場合は拒否」と書いている。テスト `tests/transport/xdpframe_test.c` test_xdpframe_rx_rejects も食い違いを拒否する前提(設計メモ 2)。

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
| S-013 | S-013 の EARS | 該当なし: TDD 経路 | |

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001〜S-013)
- [x] ゲートの機械確認(下の「ゲートの機械確認」に実行したコマンドと出力)
- [x] 仕様の目次/章立てと突き合わせ、拾い残した単位がないこと: §1〜§27 を見た。§7, §9, §14, §18, §19, §21 を採った。§8, §10〜§13, §15〜§17, §20, §23, §24, §26 はオプションを実装する場合の規則か運用・登録の話で、SDK は実装しない(設計メモ 1)。§22 は他 RFC との関係で、L2011-2014 の「IPv6 で UDP Length==0(ジャンボグラム、RFC 2675)のときは UDP Length が独立しない」は S-002(UDP Length < 8 は落とす)が扱う。SDK はジャンボグラムを受けない。Teredo と ROHC の段落は要件を足さない。§25 Security Considerations の規範文はオプション実装者向け(`>>` を grep で確認)。
- [x] 信頼境界: AF_XDP で受け取る生の L2/L3 フレーム(ネットワーク上の任意の送信者)
- [x] STRIDE を信頼境界ごとに当てた(境界: AF_XDP 受信フレーム)
      - S なりすまし: 該当なし: UDP は送信元を認証しない。QUIC 層が担う(差分外)
      - T 改ざん: S-009(チェックサムの範囲を UDP Length に合わせる。余剰領域はチェックサムで守られない前提で読まない S-006)
      - R 否認: 該当なし: 差分は証跡を扱わない
      - I 情報漏洩: S-004(余剰領域を上位へ渡さない)
      - D サービス拒否: S-002, S-011(長さの矛盾で範囲外を読まない、計算量は長さに比例のまま)
      - E 権限昇格: 該当なし: 余剰領域を解釈しないので、余剰に載せた内容で振る舞いを変えられない(S-006)
- [x] CWE: 長さ・オフセットの算術あり
      - CWE-125 境界外読み取り: S-002, S-011(UDP Length ≤ IP ペイロード ≤ フレーム残り)
      - CWE-191 整数アンダーフロー: S-002(UDP Length − 8 は UDP Length ≥ 8 の確認後に限る。`be_get_be16(ip + 2) - hlen` は xdpf_ip_len_ok の後)
      - CWE-20 入力検証不備: S-001, S-009
      - CWE-130 長さフィールドの不整合: S-001, S-003(どちらの長さを信じるかを UDP Length に固定)
- [x] 境界と失敗時の意味論(判定: 「UDP Length の妥当性」S-001, S-002, S-005)
      - 空・未設定: UDP Length = 8 はユーザーデータ 0 バイトで有効(S-005)。0〜7 は拒否(S-002)
      - 取得失敗・エラー(fail-open / fail-close): 範囲外は落とす(fail-close、S-002)
      - エラーを真偽値に畳んで否定していないか: 該当する。`xdpframe.c:81-82` は長さの `!=` とチェックサムの `!xdpf_udp_csum_ok(...)` の否定で拒否を決める。長さの判定には失敗を畳む経路が無い。チェックサム側は下の判定で扱う
      - 境界の向き: UDP Length ≤ IP ペイロード(等号を含む)、≥ 8(等号を含む)(S-002)
      - 値を決めるのは誰か: 送信者(信頼できない)。2 つの長さのうちユーザーデータの範囲は UDP Length、読める上限は IP 長とフレーム残り(S-003)
      - 境界をまたぐ表現の約束: IPv4 は Total Length − IHL*4、IPv6 は Payload Length(拡張ヘッダは受けない)(S-002)
      - 死んだ設定・効いていない設定: XDPFRAME_SKIP_UDP_CSUM の経路でも長さ判定は残ること(S-009 の修正で長さ判定とチェックサムを分ける)
- [x] 境界と失敗時の意味論(判定: 「UDP チェックサム」S-009, S-010)
      - 空・未設定: IPv4 のゼロは未計算として受理、IPv6 のゼロは拒否(S-010)
      - 取得失敗・エラー(fail-open / fail-close): 不一致は落とす(fail-close)
      - エラーを真偽値に畳んで否定していないか: 該当する。`xdpframe.c:82` の `!xdpf_udp_csum_ok(...)` は否定で拒否を決め、`udp4.c:78` udp4_check は「span が 8 バイト未満」というエラーも 0 に畳む。否定すると拒否になるので、エラーは閉じる側に倒れる(正しい)。逆に XDPFRAME_SKIP_UDP_CSUM は OR で 1 になり検証を飛ばす。S-009 で span を UDP Length に変えるときは、UDP Length の範囲検査(S-002)をチェックサムより前に置くこと。v6 も同じ形(`xdpframe_v6.c:44`)
      - 境界の向き: 該当なし
      - 値を決めるのは誰か: 送信者。範囲は UDP Length で切る(S-009)
      - 境界をまたぐ表現の約束: 擬似ヘッダの長さ = UDP Length(S-009)
      - 死んだ設定・効いていない設定: 該当なし
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - 長さ判定: 閉じる(落とす)
      - チェックサム: 閉じる(落とす)
      - 余剰領域: 開く(中身に関係なく配送、S-006〜S-008)。余剰はチェックサムの外にあり内容を使わないので、開いても上位に影響しない。意図どおり

### ゲートの機械確認

2026-12-09 に tasks/loopeng/ で実行(ids はスクラッチの一時ファイル)。

```text
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Udp9868-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | sort -u | wc -l
13
$ sed -n '/^## 台帳/,/^## トレーサビリティ/p' Udp9868-delta.extract.md | grep -oE '^- \[x\] S-[0-9]{3}' | grep -oE '[0-9]{3}' > ids; seq -f '%03g' 1 $(wc -l < ids) | diff - ids && echo 'seq: no gaps'
seq: no gaps
$ grep -c '\[ \]' Udp9868-delta.extract.md
0
$ grep -cE '^\| S-[0-9]{3} \| S-[0-9]{3} の EARS.*\| 該当なし: TDD 経路 \|' Udp9868-delta.extract.md
13
```

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. 範囲: SDK は UDP Options を生成も解釈もしない。§14 の受信手順は「チェックサムが通れば、オプションの成否に関係なくユーザーデータを配送」に集約され、オプションを解釈しない実装にとっては S-006〜S-008 になる。オプションを実装するときは別の抽出台帳を立てる。
2. S-013: features 台帳の 768-009 は RFC 768 の読み方として「食い違いは拒否」を採っていたが、RFC 9868 §18 は食い違いを最初から許されていたものとする。768-009 を書き換え、既存テストの拒否ケースのうち「UDP Length < IP ペイロード」だけを受理へ、「UDP Length > IP ペイロード」と「< 8」は拒否のまま残す。
3. S-001 と S-003/S-006/S-007/S-008 は同じ判定(等値要求)を緩めれば揃って満たされる。数は多いが修正点は xdpf_udp / xdpf_udp6 とチェックサムの span の 2 か所。
