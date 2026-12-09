# 検証容易性台帳: Tls9846-delta

検証の手段: TDD(全行。TLA+・SMT・Lean は当てない。理由は要件の台帳のトレーサビリティ・マトリクスの注記)
要件の台帳: tasks/loopeng/Tls9846-delta.extract.md

## 対象

対象コード無し until implementation: 差分の判定はまだ実装していない。下は判定を入れる予定の既存の関数で、実装前の今の形を測った。実装したら新しい判定の関数に書き直し、測り直す。

- src/tls/handshake/core/tls/serverhello.c::sh_ext
- src/tls/handshake/roles/tcpclient/tlsc_cert.c::tlsc_cert_list
- src/tls/handshake/roles/tcpclient/tlsc_record.c::tlsc_on_alert
- src/tls/record/tlsrec.c::tlsrec_seal
- src/tls/handshake/core/sdrv/sdrv_hrr.c::sdrv_ch_run_gates
- src/tls/handshake/core/sdrv/sdrv_p256.c::sdrv_ch_any_keyshare
- src/app/http3/server/srvrun/srvrun_own.c::srvrun_own_chain

## 例外

- src/tls/handshake/core/tls/serverhello.c::sh_ext 副作用: C は測れない。sh_fields への書き込みだけで I/O・時刻・乱数はない。モデルには写さず TDD で入力(型、長さ)→ sh_fields の値を表で確かめる
- src/tls/handshake/core/tls/serverhello.c::sh_ext エラーを真偽値に畳む: C は測れない。今は void で結果を返さない。S-009 の実装で「提示した型の表に無い」を 0 で返す形にし、解析失敗と同じ 0 に倒す(拒否側に畳む)ことを TDD で確かめる
- src/tls/handshake/roles/tcpclient/tlsc_cert.c::tlsc_cert_list 副作用: C は測れない。出力引数への書き込みだけ。TDD でエントリ拡張あり/なしの Certificate を入力にする
- src/tls/handshake/roles/tcpclient/tlsc_cert.c::tlsc_cert_list エラーを真偽値に畳む: C は測れない。0 は解析失敗とエントリ拡張の拒否(S-009)のどちらも拒否で、許可に化ける否定はない
- src/tls/handshake/roles/tcpclient/tlsc_record.c::tlsc_on_alert 副作用: C は測れない。tlsc の state を書き換える状態遷移そのもの。モデルには写さず、S-021 の結果表 6 行を TDD のテストリストにする
- src/tls/handshake/roles/tcpclient/tlsc_record.c::tlsc_on_alert エラーを真偽値に畳む: C は測れない。void で、結果は state(TLSC_ERR/TLSC_CLOSED)に分かれて残る
- src/tls/record/tlsrec.c::tlsrec_seal 副作用: C は測れない。通番の更新と出力バッファへの書き込み。S-025 の上限は通番の比較だけで、TDD で上限の手前・ちょうど・超過を確かめる
- src/tls/record/tlsrec.c::tlsrec_seal エラーを真偽値に畳む: C は測れない。0 バイトを失敗に使い、呼び出し元は 0 を失敗として止まる(許可に化けない)
- src/tls/handshake/core/sdrv/sdrv_hrr.c::sdrv_ch_run_gates 副作用: C は測れない。各ゲートが s->last_error にアラートを書く。ゲートの表(`sdrv_ch_require.c:233` SDRV_CH_GATES)を TDD でゲートごとに確かめる
- src/tls/handshake/core/sdrv/sdrv_hrr.c::sdrv_ch_run_gates エラーを真偽値に畳む: C は測れない。0 の理由は last_error に残るので「不一致」と「取れなかった」は区別できる
- src/tls/handshake/core/sdrv/sdrv_p256.c::sdrv_ch_any_keyshare 副作用: C は測れない。s->group と s->client_pub を書く。S-014 の実装で選択を純粋な関数(並び → グループ番号)に切り出し、TDD で並びの表を確かめる
- src/tls/handshake/core/sdrv/sdrv_p256.c::sdrv_ch_any_keyshare エラーを真偽値に畳む: C は測れない。0 は HRR か handshake_failure に進み、許可には化けない
- src/app/http3/server/srvrun/srvrun_own.c::srvrun_own_chain 副作用: C は測れない。運用者のチェーンを自分のバッファへ写す。S-027/S-029 の読み込み時の拒否はここから呼ぶ判定関数として切り出し、TDD で許可リスト外・解析失敗・keyUsage 不適合を確かめる
- src/app/http3/server/srvrun/srvrun_own.c::srvrun_own_chain エラーを真偽値に畳む: C は測れない。0 は起動の失敗で、解析失敗も未知 OID も 0(fail closed)に倒す

## 判定の在り処

| 判定(要件の ID) | 担う関数 | 備考 |
|------------------|----------|------|
| S-001/S-011 CH のゲート | src/tls/handshake/core/sdrv/sdrv_hrr.c::sdrv_ch_run_gates(表は sdrv_ch_require.c:233 SDRV_CH_GATES) | 表に行を足す |
| S-009 未提示の拡張(SH) | src/tls/handshake/core/tls/serverhello.c::sh_ext | 実装後に記入 |
| S-009 未提示の拡張(Certificate のエントリ) | src/tls/handshake/roles/tcpclient/tlsc_cert.c::tlsc_cert_list | 実装後に記入 |
| S-014 グループの選択 | src/tls/handshake/core/sdrv/sdrv_p256.c::sdrv_ch_any_keyshare | 実装後に記入 |
| S-021 user_canceled | src/tls/handshake/roles/tcpclient/tlsc_record.c::tlsc_on_alert | テストリストは要件の台帳の S-021 の表 |
| S-025 AEAD の上限(wr 側) | src/tls/record/tlsrec.c::tlsrec_seal | 実装後に記入 |
| S-027/S-029 keyUsage と SHA-1・未知 OID の読み込み時の拒否 | src/app/http3/server/srvrun/srvrun_own.c::srvrun_own_chain | keyUsage は castore_leaf_ku_signs を使い回す |

## 振る舞いの保全

対象コード無し(実装前)のため切り出しはしていない。該当なし。

## 指標の記録

`python3 -I ~/.claude/plugins/cache/hymme/hymme/0.10.1/loopeng/bin/verifiability.py tasks/verifiability/Tls9846-delta.md` の出力(2026-12-10、exit 0)。副作用とエラーの畳み込みは .c では測れず、全対象で「## 例外」の理由に倒した:

```
合格 src/tls/handshake/core/tls/serverhello.c::sh_ext  [CCN 3, NLOC 7, 引数 3]
合格 src/tls/handshake/roles/tcpclient/tlsc_cert.c::tlsc_cert_list  [CCN 3, NLOC 10, 引数 3]
合格 src/tls/handshake/roles/tcpclient/tlsc_record.c::tlsc_on_alert  [CCN 2, NLOC 8, 引数 3]
合格 src/tls/record/tlsrec.c::tlsrec_seal  [CCN 3, NLOC 19, 引数 4]
合格 src/tls/handshake/core/sdrv/sdrv_hrr.c::sdrv_ch_run_gates  [CCN 3, NLOC 8, 引数 3]
合格 src/tls/handshake/core/sdrv/sdrv_p256.c::sdrv_ch_any_keyshare  [CCN 3, NLOC 6, 引数 3]
合格 src/app/http3/server/srvrun/srvrun_own.c::srvrun_own_chain  [CCN 3, NLOC 14, 引数 2]
```

## レビュー

- [ ] レビュー合格: (実装後に取り直す)
