"""One-shot: derive docs/features/draft-webtrans-http3-17.md from the -16 ledger."""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
src = (root / "docs/features/draft-webtrans-http3.md").read_text()
t = src.replace("WTH3-", "WT17-")
T = "tests/app/"


def sub1(old, new):
    global t
    assert t.count(old) == 1, (t.count(old), old)
    t = t.replace(old, new)


def block(rid):
    m = re.search(rf"^- \[[x~ ]\] {rid} .*\n(?:  .*\n)*", t, re.M)
    assert m, rid
    return m


def set_row(rid, new):
    global t
    m = block(rid)
    t = t[: m.start()] + new + t[m.end() :]


def after_row(rid, new):
    global t
    m = block(rid)
    t = t[: m.end()] + new + t[m.end() :]


def tests(*pairs):
    return "".join(f"  - test: `{T}{f}` —\n    `{fn}`\n" for f, fn in pairs)


# --- header -----------------------------------------------------------------
sub1("› draft-ietf-webtrans-http3-16\n", "› draft-ietf-webtrans-http3-17\n")
sub1("# draft-ietf-webtrans-http3-16:", "# draft-ietf-webtrans-http3-17:")
sub1(
    "仕様の本文(`tasks/specs/draft-ietf-webtrans-http3-16.txt`。git には含まない)から抽出した、サーバー側の EARS 形式の要件台帳です。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。\n",
    "仕様の本文(`tasks/specs/draft-ietf-webtrans-http3-17.txt`。git には含まない)から抽出した、サーバー側の EARS 形式の要件台帳です。サーバーは -16 と -17 の両方を広告し、クライアントの SETTINGS から接続ごとに版を 1 つ選びます(WT17-084〜WT17-087)。\n"
    "\n"
    "[-16 の台帳](draft-webtrans-http3.md)と変わらない要件は、その文言とテストの参照を同じ番号で流用しています(WT17-084 以降が -17 で加わった項目です)。-17 で変わった要件は、-17 の振る舞いに書き直しています。WT17-019 は、-17 がその規定を削ったので欠番です。選んだ版で振る舞いが変わるのは WT17-035 のエラーコードだけなので、流用したテストは -16 を選んだ接続のものもそのまま挙げています。各要件には、それを確かめるテストを付けています。チェックがなくテスト行もない項目は、未解決のギャップです。\n",
)

# --- §3.1 -------------------------------------------------------------------
set_row(
    "WT17-001",
    "- [~] WT17-001 (§3.1, §9.2) サーバーは、コードポイント 0x20b8933b で値 1 の SETTINGS_WT_ENABLED 設定を送ることで、WebTransport over HTTP/3 のサポートを示さなければならない。\n"
    + tests(
        ("h3settings_control_settings_test.c", "test_h3settings_control_settings_advertises_wt"),
        ("h3settings_build_test.c", "test_h3settings_build_h3_datagram_and_wt_enabled"),
    )
    + "  - evidence: webtransport-go のクライアントの qlog は、このサーバーの SETTINGS を 0x20b8933b=1 と 0x2c7cf000=1 を含むものとして記録しました。-17 を話す ngtcp2 のクライアントは、この SETTINGS を受け取ってセッションを確立しました([相互接続性の検証](../verification/interop.md))。\n"
    "  - gap: 第三者のクライアントが受け取ったバイト列を固定するテストはありません。\n",
)
set_row(
    "WT17-008",
    "- [~] WT17-008 (§3.1, §7.1) WebTransport のドラフト版では、サーバーはサポートする版の SETTINGS_WT_ENABLED を、異なるコードポイントごとに 1 回ずつ送らなければならない。\n"
    + tests(
        ("h3settings_build_test.c", "test_h3settings_build_h3_datagram_and_wt_enabled"),
        ("h3settings_control_settings_test.c", "test_h3settings_control_settings_advertises_wt"),
    )
    + "  - evidence: 組み立てた SETTINGS は、-17 (0x20b8933b) と -15/-16 (0x2c7cf000) の SETTINGS_WT_ENABLED を同じフレームに 1 回ずつ載せます。-15 と -16 はコードポイントが同じなので、載せるのは 1 回です。draft-02 の設定 (0x2b603742) と draft-07 の設定 (0xc671706a) も同じフレームに載せます。\n"
    "  - gap: 第三者での確認は WT17-001 の evidence にある観測だけです。\n",
)
after_row(
    "WT17-009",
    "- [x] WT17-088 (§3.1) サーバーは、クライアントが送った SETTINGS_WT_ENABLED の値を無視しなければならず、版の選択(WT17-084)にはコードポイントだけを使う。\n"
    + tests(("srvloop_test.c", "test_srvloop_h3ctrl_wt_draft_select"))
    + "  - evidence: テストの表は値が 2、0、0x3fffffff の行を含みます。どの行でも接続は閉じず、版はコードポイントで決まります。\n",
)

# --- §3.2: the 0-RTT MUST is gone in -17 ------------------------------------
m = block("WT17-019")
assert "0-RTT" in m.group(0)
t = t[: m.start()] + t[m.end() :]

# --- §4.3 -------------------------------------------------------------------
sub1(
    "(§4.3) サーバーは、サーバーが開始する各 WebTransport 双方向ストリームの先頭のバイトとして、可変長整数でエンコードしたシグナル値 0x41 を送り、",
    "(§4.3) サーバーは、自身が開始する各 WebTransport 双方向ストリームで、開始者が送る先頭のバイトとして、可変長整数でエンコードしたシグナル値 0x41 を送り、",
)
set_row(
    "WT17-035",
    "- [~] WT17-035 (§4.3) WT_STREAM のシグナル値 (0x41) を、双方向ストリームの開始者が送るまさに先頭のバイト以外の場所で、HTTP/3 ストリームのフレーム型として受け取った場合、サーバーはそれを H3_FRAME_UNEXPECTED 型の接続エラーとして扱わなければならない。\n"
    "  - note: デコードしたリクエストストリームのフレーム型(バッファー付きのパーサーと、ストリーミングされるボディのウィンドウ)と制御ストリームのフレーム型で検査し、DATA のペイロードのバイトは検査しません(issue #212)。\n"
    "  - note: エラーコードはクライアントの SETTINGS から選んだ版で決まり、-17 と SETTINGS の受信前は H3_FRAME_UNEXPECTED、-16 以前は H3_FRAME_ERROR です(`wtver_signal_error`)。\n"
    + tests(
        ("wtver_test.c", "test_wtver_signal_error_by_draft"),
        ("srvloop_test.c", "test_srvloop_h3ctrl_wt_draft_select"),
        ("srvrun_test.c", "test_srvrun_wt_signal_frame_after_headers_closes_d17"),
        ("srvrun_test.c", "test_srvrun_on_body_wt_signal_frame_error_d17"),
        ("srvrun_test.c", "test_srvrun_connect_stream_wt_signal_closes_d17"),
        ("srvrun_wth3_test.c", "test_srvrun_wth3_signal_before_settings_unexpected"),
        ("h3reqdrive_test.c", "test_reqdrive_wt_signal_frame_after_headers"),
        ("body_window_test.c", "test_bodywin_wt_signal_frame_error"),
        ("srvrun_test.c", "test_srvrun_body_bytes_like_wt_signal_served"),
        ("srvloop_test.c", "test_srvloop_wt_signal_offset_zero_opens_wt"),
    )
    + "  - gap: 第三者のクライアントがこのエラーコードを受け取ったことは観測していません。\n",
)

# --- §4.4 -------------------------------------------------------------------
after_row(
    "WT17-036",
    "",
)
m = block("WT17-036")
t = t[: m.end()] + "  - evidence: テストのフレームの出どころは WT17-039 の evidence に書いています。\n" + t[m.end() :]

sub1(
    "Reliable Size を少なくとも WebTransport ヘッダーのサイズにした RESET_STREAM_AT フレームを使わなければならない。",
    "Reliable Size を WebTransport ヘッダーのサイズにアプリケーションが渡したオフセットを足した値にした RESET_STREAM_AT フレームを使わなければならない。",
)
sub1(
    "  - evidence: reset_stream_at トランスポートパラメーターを広告した相手にだけ送り",
    "  - evidence: リセットの API(`wired_server_wt_stream_reset`)はオフセットを受け取らないので、Reliable Size は常に WebTransport ヘッダーの長さです。RESET_STREAM_AT は reset_stream_at トランスポートパラメーターを広告した相手にだけ送り",
)
sub1("このページの §4.4 はヘッダーを届けることを MUST とするためです。\n", "この仕様の §4.4 はヘッダーを届けることを MUST とするためです。\n  - gap: WebTransport ストリームのリセットに reliable offset を渡す API はありません。\n")

sub1(
    "(§4.4) サーバーは、既知のセッションに結びついたストリームのリセットのエラーコードを、そのセッションを持つアプリケーションへそのまま渡さなければならない。",
    "(§4.4) WT_APPLICATION_ERROR の範囲のエラーコードを持つ RESET_STREAM、RESET_STREAM_AT または STOP_SENDING フレームを受け取ったとき、サーバーはそのエラーコードをアプリケーションへ変えずに渡さなければならない。",
)
sub1(
    "    RESET_STREAM_AT もリセットとして扱う。フレームは aiomoqt から取り込んだもの)\n",
    "    RESET_STREAM_AT もリセットとして扱う。フレームは aiomoqt から取り込んだもの)\n"
    + tests(("srvrun_wtsess_test.c", "test_srvrun_wt_stop_sending_mapped_delivers_app_error_code"))
    + "  - evidence: STOP_SENDING のテストと、範囲外のコードを持つ RESET_STREAM_AT のテスト(WT17-040)のフレームは、§4.4 の対応付けの式から手で組み立てたものです。相手の実装から取り込んだものではありません。\n",
)
sub1(
    "(§4.4) WT_APPLICATION_ERROR の範囲外のエラーコードを持つ RESET_STREAM または STOP_SENDING フレームを受け取った場合、",
    "(§4.4) WT_APPLICATION_ERROR の範囲外のエラーコードを持つ RESET_STREAM、RESET_STREAM_AT または STOP_SENDING フレームを受け取った場合、",
)
m = block("WT17-040")
t = t[: m.end()] + "  - evidence: テストのフレームの出どころは WT17-039 の evidence に書いています。\n" + t[m.end() :]

# --- §4.6 -------------------------------------------------------------------
m = block("WT17-045")
t = (
    t[: m.end()]
    + "  - evidence: 断るときはそのストリームをリセットするだけで、ストリームが指していたセッションは閉じません(§4.6 の「バッファーに保持したストリームを断っても、宛先のセッションには影響しない」)。断ったあとのセッションの状態を確かめるアサーションは、挙げたテストにはありません。\n"
    + t[m.end() :]
)

# --- §5.6.2 / §5.6.4 --------------------------------------------------------
sub1(
    "(§5.6.2) 受け取った WT_MAX_STREAMS の値が、その方向のセッションの現在のストリーム数の上限を増やさない(同じ値か減少)か、2^60 を超える場合、",
    "(§5.6.2) 受け取った WT_MAX_STREAMS の値が、その型で前に受け取った Maximum Streams の値(まだ受け取っていなければクライアントの SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI または SETTINGS_WT_INITIAL_MAX_STREAMS_UNI の値)を増やさない(同じ値か減少)か、2^60 を超える場合、",
)
m = block("WT17-069")
t = (
    t[: m.end()]
    + "  - evidence: 比べる基準は相手が最後に示した値で、サーバーがストリームを開けるかを決める送信側の上限とは別に持ちます。SETTINGS_WT_INITIAL_MAX_DATA だけを送る相手では送信側の上限を 2^60 にしますが、基準は 0 のままなので、最初の WT_MAX_STREAMS は 1 以上なら受け入れます。\n"
    + t[m.end() :]
)
sub1(
    "(§5.6.4) 受け取った WT_MAX_DATA の値が、セッションの現在のデータ量の上限を増やさない(同じ値か減少)場合、",
    "(§5.6.4) 受け取った WT_MAX_DATA の値が、前に受け取った Maximum Data の値(まだ受け取っていなければクライアントの SETTINGS_WT_INITIAL_MAX_DATA の値)を増やさない(同じ値か減少)場合、",
)

# --- §7.1 (new) -------------------------------------------------------------
SEL = (("wtver_test.c", "test_wtver_select_table"), ("srvloop_test.c", "test_srvloop_h3ctrl_wt_draft_select"))
sec71 = (
    "## §7.1 ドラフト版のネゴシエーション\n"
    "\n"
    "- [~] WT17-084 (§7.1) クライアントの SETTINGS を受け取ったとき、サーバーはクライアントが送った SETTINGS_WT_ENABLED のコードポイントから、その接続で使う WebTransport の版を 1 つ選ばなければならない。\n"
    + tests(*SEL, ("srvrun_wth3_test.c", "test_srvrun_wth3_connect_before_settings_takes_draft"))
    + "  - evidence: 版は接続ごとに 1 回だけ決まり、その接続のすべてのセッションが共有します。SETTINGS より先に届いた CONNECT は保留し(WT17-009)、SETTINGS が届いてから処理します。\n"
    "  - gap: 第三者のクライアントのバイト列で確かめたのは、-17 を選ぶ場合(WT17-085)だけです。\n"
    "- [x] WT17-085 (§7.1) クライアントの SETTINGS がコードポイント 0x20b8933b の SETTINGS_WT_ENABLED を含む場合、サーバーは -17 を選ばなければならない。\n"
    + tests(("srvrun_wth3_test.c", "test_srvrun_wth3_peer_settings_select_d17"))
    + "  - test: `tests/app/wt17_peer_golden.h` — `wt17_ngtcp2_ctrl`\n"
    + tests(*SEL)
    + "  - evidence: `wt17_ngtcp2_ctrl` は、ngtcp2 のクライアントが interop テストケース `handshake` で送った制御ストリームのバイト列です。0x20b8933b と 0x2c7cf000 の両方を含みます。0x2c7cf000 や draft-07 までの設定が一緒にあっても -17 を選びます。\n"
    "- [~] WT17-086 (§7.1) クライアントの SETTINGS が 0x20b8933b を含まず、サーバーがサポートするドラフト版のコードポイントを含む場合、サーバーはそのうち最も新しい版を選ばなければならない。\n"
    + tests(
        *SEL,
        ("srvrun_wth3_test.c", "test_srvrun_wth3_signal_after_d16_settings_frame_error"),
        ("srvrun_wth3_test.c", "test_srvrun_wth3_connect_before_settings_takes_draft"),
    )
    + "  - evidence: 当てはまるコードポイントは 0x2c7cf000 だけです。-15 と -16 はこのコードポイントを共有していてワイヤ上で区別できないので、-16 として扱います。draft-07 までの設定(0x2b603742、0xc671706a)が一緒にあっても -16 を選びます。\n"
    "  - gap: 選んだ版がワイヤ上に表れるのは 0x41 の位置違反のエラーコード(WT17-035)だけで、第三者のクライアントでは観測していません。\n"
    "- [~] WT17-087 (§7.1) クライアントの SETTINGS が SETTINGS_WT_ENABLED のコードポイントを 1 つも含まない場合、サーバーは -17 を選ばなければならない。\n"
    + tests(*SEL, ("srvrun_wth3_test.c", "test_srvrun_wth3_signal_after_d07_settings_frame_error"))
    + "  - evidence: SETTINGS_WT_ENABLED を送らずに draft-07 までの設定(0x2b603742 か 0xc671706a)を送った接続は、-17 ではなく draft-07 の振る舞いのままにします。§7.1 の手順は SETTINGS_WT_ENABLED を持つ版の間で選ぶもので、これらの設定はその候補に入らないためです。\n"
    "  - gap: 選んだ版がワイヤ上に表れるのは 0x41 の位置違反のエラーコード(WT17-035)だけで、第三者のクライアントでは観測していません。\n"
    "\n"
)
sub1("## §8 セキュリティに関する考慮事項\n", sec71 + "## §8 セキュリティに関する考慮事項\n")

# --- 対象外 -----------------------------------------------------------------
sub1(
    "サーバーの設定より前にセッションを試みないこと、ドラフトのコードポイントを送ること、",
    "サーバーの設定より前にセッションを試みないこと、サポートする各ドラフト版とこの文書の版の SETTINGS_WT_ENABLED を送ること、",
)
sub1(
    "3xx のリダイレクトに自動で従わないこと、再開時の SETTINGS がフロー制御の値を下げたときに H3_SETTINGS_ERROR で閉じること。クライアントの動作です。\n",
    "3xx のリダイレクトに自動で従わないこと、前の接続から保持したこの文書の設定の値を捨てること。クライアントの動作です。\n"
    "- (§3.2) サーバーが、前に送った設定の値と比べずに 0-RTT を受け入れること。任意(MAY)の緩和です。-16 のクライアントにも同じ規則を当てるため、使いません。\n",
)
sub1(
    "- (§4.4) 中継者が RESET_STREAM/STOP_SENDING を同じフレーム型とエラーコードで転送すること。中継者の動作です。\n",
    "- (§4.4) 中継者が RESET_STREAM、RESET_STREAM_AT、STOP_SENDING を同じフレーム型とエラーコードで転送することと、RESET_STREAM_AT を転送するときに WebTransport ヘッダーより後ろの Reliable Size を保つこと。中継者の動作です。\n",
)
t = t.rstrip("\n") + "\n- (§8) フロー制御が有効でない接続では、HTTP のレスポンスを待つアプリケーションがデッドロックしうるという注意。助言であり、サーバーへの要件ではありません。\n"

assert "WTH3" not in t and "-16.txt" not in t
(root / "docs/features/draft-webtrans-http3-17.md").write_text(t)
print("ok", len(t.splitlines()))
