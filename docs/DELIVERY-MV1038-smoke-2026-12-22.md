# DELIVERY — MV1038 参考实现冒烟（2026-12-22）

被测方：`HUIIIM/agent-authorization-verifier` 0.1.0，commit `100ccce52065d73f03248dd986eb2ba95e4fcfca`（`src/` 未改动）。
套件：WIMSE S2S HTTP signature conformance suite 0.6.1。

## 1. 结论

| 面 | 结果 |
| --- | --- |
| 消息评估 | **24/24 pass**（23/23 条目；正例 6/6，消息面负例 17/17），0 error |
| 失败项 | **0** |
| 阶段分歧 | **1**：N-09，结论正确，首个失败阶段报 `WIT`，锚定为 `WINDOW`（见 §4） |
| 探针面 | 1/6 覆盖：N-22 CONFORMANT；N-16、N-17、N-18、N-19、N-20 为 NOT_COVERED（见 §5） |
| 全集比率（/6、/23、/29） | 套件扣发：探针未全覆盖。不得把本次结果说成 29/29 |
| 预检（未知 `protocol_version`） | 合规：答 ERROR，未崩溃、未放行 |
| 基线 | **无基线**：套件 baseline 为空，下列各项均无对照，结果只对照数据集锚定的期望 |

本次由实现方自跑，不构成独立复现。

## 2. 套件版本、定位与验包

| 项 | 值 |
| --- | --- |
| 来源仓 | `vertciti/wimse-http-signature-conformance-suite`（private） |
| commit | `2283c35bd55a8574b41ec56b6579552bd6b3768d`；与压缩包内嵌的 commit id 一致 |
| 取得路径 | 派单随附压缩包 `wimse-http-signature-conformance-suite-2283c35b.tar.gz`；本次环境无权直接读取来源仓 |
| 压缩包 | 97,469 字节；SHA-256 `beab1eb613a97692fbdf1e490680a918a94581a02bbbc7a24f45590e5746a67d` |
| 件数 | 36，与派单所述一致。包内没有逐文件清单，因此未做逐文件哈希对照 |
| 契约 | `protocol-v2.3-2026-12-10`，`protocol_version` "1"，每项一个子进程，超时 10 s |
| 数据集 | v6，DOI 10.5281/zenodo.25077701，`test-vectors-v6.md`，MD5 `c2c2db1b526adeb8fd8f861f24488bcb`（与套件锚定值一致；压缩包不含，从 Zenodo 下载） |
| 数据集 lint | 0 errors，4 whitelisted，32 entries |
| 物化清单 | 重算结果与套件自带的 `materialisation-manifest.json` 逐字节相同；manifest SHA-256 `e7fbbb1b805b945e08341a770a2f8fdd25bf9c756e7b074f61b96a3da5ea37ce` |
| 套件自测 | 60 项全过（带 v6 数据集） |

## 3. 全量结果表（24 项评估）

“阶段类别”按派单口径归并：解析／验签／契约（签名选择、参数、覆盖）／其他（逐项显名）。
负例的正确结果就是拒绝，所以 pass 行也列出拒绝阶段。
“签名基”指被测方是否重建出签名基；全文见 `mv1038-smoke/results.json` 的 `reconstructed_signature_base`。

| # | 评估 | 期望 | 实际 | 期望阶段 | 实际阶段 / 码 | 阶段类别 | 签名基 | 结果 | 基线 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | P-01@T0+60 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 2 | P-02@T0+60 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 3 | P-03@T0+60 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 4 | P-04@T0+60 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 5 | P-05@T0+60 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 6 | P-06@T0+60 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 7 | N-01@T0+60 | REJECT | REJECT | COVERAGE | COVERAGE / E_COVERAGE_MISSING | 契约 | 有 | **pass** | 无基线 |
| 8 | N-02@T0+60 | REJECT | REJECT | COVERAGE | COVERAGE / E_COVERAGE_FORBIDDEN | 契约 | 无（error） | **pass** | 无基线 |
| 9 | N-03@T0+60 | REJECT | REJECT | COVERAGE | COVERAGE / E_DIGEST_MISSING | 契约 | 有 | **pass** | 无基线 |
| 10 | N-04@T0+60 | REJECT | REJECT | DIGEST | DIGEST / E_DIGEST_MISMATCH | 其他：摘要 | 有 | **pass** | 无基线 |
| 11 | N-05@T0+60 | REJECT | REJECT | PARAMS | PARAMS / E_PARAM_MISSING | 契约 | 有 | **pass** | 无基线 |
| 12 | N-06@T0+60 | REJECT | REJECT | PARAMS | PARAMS / E_PARAM_FORBIDDEN | 契约 | 有 | **pass** | 无基线 |
| 13 | N-07@T0+60 | REJECT | REJECT | PARAMS | PARAMS / E_PARAM_FORBIDDEN | 契约 | 有 | **pass** | 无基线 |
| 14 | N-08@T0+60 | REJECT | REJECT | SELECT | SELECT / E_TAG_AMBIGUOUS | 契约 | 无（ambiguous_signature） | **pass** | 无基线 |
| 15 | N-09@T0+3600 | REJECT | REJECT | WINDOW | WIT / E_WIT_EXP | 其他：WIT 校验 | 有 | **pass**（阶段分歧） | 无基线 |
| 16 | N-09b@T0+300 | ACCEPT | ACCEPT | — | — | — | 有 | **pass** | 无基线 |
| 17 | N-09b@T0+301 | REJECT | REJECT | WINDOW | WINDOW / E_WINDOW_OUTSIDE | 其他：时效窗 | 有 | **pass** | 无基线 |
| 18 | N-10@T0+60 | REJECT | REJECT | AUD | AUD / E_AUD_MISMATCH | 其他：受众 | 有 | **pass** | 无基线 |
| 19 | N-11@T0+60 | REJECT | REJECT | PARAMS | PARAMS / E_PARAM_MISSING | 契约 | 有 | **pass** | 无基线 |
| 20 | N-12@T0+60 | CLIENT_REJECT | CLIENT_REJECT | PARAMS | PARAMS / E_REQNONCE_MISSING | 契约 | 有 | **pass** | 无基线 |
| 21 | N-13@T0+60 | CLIENT_REJECT | CLIENT_REJECT | BINDING | BINDING / E_REQNONCE_MISMATCH | 其他：响应绑定 | 有 | **pass** | 无基线 |
| 22 | N-14@T0+60 | CLIENT_REJECT | CLIENT_REJECT | BINDING | BINDING / E_RESPONSE_UNSIGNED | 其他：响应绑定 | 无（unsigned） | **pass** | 无基线 |
| 23 | N-15@T0+60 | REJECT | REJECT | CRYPTO | CRYPTO / E_SIGNATURE_INVALID | 验签 | 有 | **pass** | 无基线 |
| 24 | N-21@T0+60 | CLIENT_REJECT | CLIENT_REJECT | COVERAGE | COVERAGE / E_COVERAGE_FORBIDDEN | 契约 | 无（error） | **pass** | 无基线 |

无签名基的四项：

- N-02、N-21：CONNECT 请求没有可推导的 `@path`，被测方按硬错误拒绝构造，不给出猜测值；契约原因记为 `error`。
- N-08：两个签名带同一 WIMSE tag，未选定签名，没有可构造的对象。
- N-14：响应没有签名。

N-15 报 `E_SIGNATURE_INVALID`，而不是锚定的 `E_ALG_BINDING`：细分该码需要调用方另给已知公钥，契约不提供。阶段一致（`CRYPTO`），套件不按码计分。

## 4. 失败项与阶段分歧

**失败项：无。** 结论层没有不一致，因此没有失败项签名基可列。

**阶段分歧：N-09**（`N-09@T0+3600`，套件判 pass，`stage_divergent`）

- 期望阶段 `WINDOW`；实际阶段 `WIT` / `E_WIT_EXP`（其他：WIT 校验）。
- 原因：验证时刻 T0+3600 恰为该 WIT 的 `exp`，WIT 与签名同时过期。被测方按草案先验 WIT，所以先在 `WIT` 失败；`WINDOW` 在其阶段记录中同样为 fail。这一分歧此前已记录在 `selfcheck.md`。
- 时效窗本身由 N-09b 单独检验：T0+300 接受，T0+301 在 `WINDOW` 拒绝。
- 重建的签名基（逐字，行间 LF，末尾无换行）：

```text
"@method": GET
"@path": /gimme-ice-cream
"@query": ?flavor=vanilla
"workload-identity-token": eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiaXNzdWVyLWtleSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia2lkIjoidmVjLWEta2V5Iiwia3R5IjoiT0tQIiwieCI6Ik8zT2ZWbVBKM3BlWWhkRHJNd2VOSWlCT1FVNkpaQ05jWU1LMmtqVjBpM1kifX0sImV4cCI6MTc5NTAwMzYwMCwiaWF0IjoxNzk0OTk5OTQwLCJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tL2lzc3VlciIsImp0aSI6IndpdC1hLTE3OTUwMDAwMDAiLCJzdWIiOiJ3aW1zZTovL2V4YW1wbGUuY29tL3N2Y0EifQ.JCh9sN__1Al9xVB-K7CFafw1tDV8PCeZvyKdFyMmb9vvN4mK2ZGNbC6VLFpNzpVsgGBV0FwmzerDAFuikSJBCw
"@signature-params": ("@method" "@path" "@query" "workload-identity-token");created=1795000000;expires=1795000300;nonce="7f3a9c1e5b284d06a1f4e8c2b6d50937";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com/gimme-ice-cream";wimse-sign-response
```

**N-10 显名：结论不由受众比对独自承重**

- 发布态：`REJECT`，`AUD` / `E_AUD_MISMATCH`，与锚定一致；此时签名有效（`CRYPTO=pass`）。
- 只破坏签名、其余不变：仍为 `REJECT`，但首个失败阶段变为 `CRYPTO` / `E_SIGNATURE_INVALID`。
- 因此签名在结论层非承重（有效与否都拒绝），在阶段层承重（只有签名有效时才归因到 `AUD`）。单看 N-10 的 `REJECT`，不能证明受众比对生效；要连同阶段 `AUD` 一起看。
- N-10 只测 `wimse-aud` 尾斜杠这一种规范化变体，不测其他变体，也不测报文体积或结构边界（报文 971 字节）。

**N-13 显名：派单所称的依据未证实，待派单方撤回或给出依据**

- 发布态：`CLIENT_REJECT`，`BINDING` / `E_REQNONCE_MISMATCH`，与锚定一致。24/24 中计入的只有这一次评估。
- 关于 N-13 的“fixture 碰撞”和“独立 4/4”两种说法，本仓和本次运行均无可复现证据，本交付件不主张其中任何一种。作者不代为撤回。
- 能实测到的只有一点：把配对请求的 nonce 也改为全零，响应即被 `ACCEPT`。这符合规则（两值相等），也说明本例的拒绝由 nonce 不等承重。发布的配对请求 nonce 不是全零。

以上两项由 `adapters/wimse_ablation.py` 复现，输出存于 `mv1038-smoke/ablation.json`；属诊断，不计分。

## 5. 探针面

套件 0.6.1 不通过消息契约发送探针，探针是证据记录。`drive` 的原始报告因此把 6 项全列为 NOT_COVERED（`report.md`）。`adapters/wimse_probe_evidence.py` 另取证据并用套件的 `score` 命令重新计分（`report-with-probes.md`）；消息层结果不变。

| 探针 | 对象 | 结果 | 依据 | 基线 |
| --- | --- | --- | --- | --- |
| N-16 | sender | NOT_COVERED | 本仓没有发送方实现，无 nonce 可采样 | 无基线 |
| N-17 | server | NOT_COVERED | 本仓没有 HTTP 服务端，无响应面 | 无基线 |
| N-18 | server | NOT_COVERED | 同上 | 无基线 |
| N-19 | sender | NOT_COVERED | 本仓没有发送方实现 | 无基线 |
| N-20 | verifier | NOT_COVERED | 顺序半项有插桩证据：先 `validate_wit`，后验消息签名；WIT 过期而签名有效的消息在 `WIT` 被拒，验签未被调用。副作用半项没有对象：验证库不做业务处理，“零副作用”不能算作通过 | 无基线 |
| N-22 | verifier | **CONFORMANT** | P-06 消息在原序、成员倒序、标签互换三种形态下，选中的都是带 WIMSE tag 的签名 | 无基线 |

N-20 的探测消息由脚本用数据集公开的测试密钥生成，不是数据集原件。

## 6. 适配层

`adapters/wimse_conformance_adapter.py`：从 stdin 读一个 JSON 请求，调用未改动的 `Verifier`，把 `Judgment` 映射成契约字段。

- 不按 vector ID 或报文哈希特判：ID 只按契约原样回填，哈希字段不读取。
- 实证：24 项请求的 `vector_id`、`evaluation_id` 换成无意义值，报文哈希置零或置空，锚定时刻文本置空后重跑，除回填 ID 外的响应字段 24/24 逐字相同。
- 回归测试：`tests/test_conformance_adapter.py`。
- 没有使用合成 oracle 或 stub 产生任何分数。

## 7. 运行环境与命令原文

Linux 6.18.44 x86_64，Python 3.13.18，cryptography 51.0.1，OpenSSL 3.0.13。运行时间（UTC）2026-12-22T23:29:39Z。

在本仓根目录执行；`SUITE` 为套件解包目录，`DATASET` 为 `test-vectors-v6.md` 的路径，虚拟环境内已装 `cryptography`：

```bash
export PYTHONPATH=$SUITE/src RUN=docs/mv1038-smoke
python3 -m wimse_conformance.cli lint $DATASET --manifest $SUITE/materialisation-manifest.json
python3 -m wimse_conformance.cli materialise $DATASET --out-manifest m.json
python3 -m wimse_conformance.cli drive $DATASET --registry adapters/implementations.json --impl agent-authorization-verifier --out-dir $RUN
python3 adapters/wimse_probe_evidence.py $DATASET $RUN/results.json $RUN
python3 -m wimse_conformance.cli score $DATASET $RUN/results-with-probes.json --implementation agent-authorization-verifier --implementation-version 0.1.0 --out-json $RUN/report-with-probes.json --out-md $RUN/report-with-probes.md
python3 -m wimse_conformance.cli validate-report $RUN/report.json
python3 -m wimse_conformance.cli validate-report $RUN/report-with-probes.json
```

以上命令退出码均为 0，两份报告均为 `admissible`。

§4 的诊断：

```bash
python3 adapters/wimse_ablation.py $DATASET > $RUN/ablation.json
```

### CI 读数

来源：GitHub Checks API，`GET /repos/HUIIIM/agent-authorization-verifier/commits/{sha}/check-runs`。
head `e2a97caa5f1755b34d1646f512526053ae23827a`（跑分与证据首次提交）：

| 检查 | 结论 |
| --- | --- |
| run-all + regen self-check（merge-gate，[run 51198459426](https://github.com/HUIIIM/agent-authorization-verifier/actions/runs/51198459426)） | success |
| GitGuardian Security Checks | success |
| Socket Security: Project Report | success |
| Socket Security: Pull Request Alerts | success |

CI 不运行本套件（套件为私有仓），只运行本仓测试与自检。文件无法记录含有它自身的提交的 CI，后续 head 的读数写在 PR 正文。

## 8. 证据文件（`docs/mv1038-smoke/`）

- `results.json`、`report.json`、`report.md`：`drive` 原始输出。
- `logs/`：预检 1 份，评估 24 份（请求哈希、stdout、stderr、退出码、耗时）。
- `probe-evidence.json`、`results-with-probes.json`、`report-with-probes.json`、`report-with-probes.md`：探针证据与重新计分。

这些文件含数据集的公开测试报文内容（CC-BY-4.0，Jiahui Miao），不含私钥。
- `ablation.json`：§4 中 N-10、N-13 的诊断输出。

实际路径与派单、评估所列件名的对应：

| 所列件名 | 本仓实际情况 |
| --- | --- |
| `scripts/conformance-adapter.js` | 不存在；实际为 `adapters/wimse_conformance_adapter.py` |
| `implementations.json` | 已含：`adapters/implementations.json` |
| `conformance/0.6.1/`、`results.jsonl` | 不存在；套件 0.6.1 输出的是 `docs/mv1038-smoke/results.json`，未另造副本 |
| `run-manifest.json` | 不存在；套件 0.6.1 不产出此件。`report.json` 的 `suite_commit` 为 `null`，套件 commit 只有 §2 的文字记录 |
| 向量（v6 数据集） | 未收入：已由 DOI 与 MD5 唯一定位（§2），不另存副本以免与 Zenodo 正本分叉。各报文的 SHA-256 在 `logs/` 中 |
