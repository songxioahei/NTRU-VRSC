# NTRU-VRSC 可视化数据（C/C++ 实现实测）

生成方式：

```bash
cd veins-veins-5.3.1/src/veins/modules/crypto/ntru_vrsc/tests
make benchmark_protocol
./benchmark_protocol
```

原始数据文件：

| 文件 | 内容 |
|---|---|
| `results/sizes.csv` | 表 6：`N=2,3,5,8,10,16` 的 `|σ_ring|`、`|CT|`、信道占用率 |
| `results/multireceiver.csv` | 表 6：多接收者 `|CT|_K`，`K=1..4` |
| `results/response_samples.csv` | §6.1：10^4 次签名 × 5 成员 × 2 多项式的槽位字节数（100,000 行，用于分布图） |
| `results/response_summary.csv` | §6.1：响应编码长度的 mean/median/p90/p99/max 与 625B/1250B 溢出计数 |
| `results/timing.csv` | 表 7：`N=2..16` 的签名/验证时间 |
| `results/components.csv` | 表 8：CTRU/AEAD/PRF/组合原语时间 |
| `results/correctness.csv` | N=2..16 全 π、篡改、重放正确性 |
| `results/summary.json` | 平台信息、H_tgt、E‖(f,g)‖、PRF cycles、追踪成本等标量汇总 |

## 环境

```text
CPU:   Intel(R) Core(TM) i7-14650HX @ 2.42 GHz
Compiler: GCC 10.2.1
Build:  C++20, -O2 -g（测试/基准）；CTRU C 部分 -O2 -march=native
```

> 论文表 8 的参考平台是 i7-1355U @ 5.0 GHz；本机主频更低，且 Falcon/FFO
> 使用 header-only C++ 实现，因此签名/解签时间明显高于论文模型。

## 表 6：尺寸与带宽

| N | `|σ_ring|` 实测 (B) | 1250N+32 目标 | `|CT|` 实测 (B) | 1258N+787 目标 | 占用率 @2Mbps@10Hz 实测 | 目标 |
|---|---|---|---|---|---|---|
| 2  | 2487  | 2532  | 3555  | 3303  | 14.22% | 13.21% |
| 3  | 3708  | 3782  | 4784  | 4561  | 19.14% | 18.24% |
| 5  | 6167  | 6282  | 7255  | 7077  | 29.02% | 28.31% |
| 8  | 9861  | 10032 | 10972 | 10851 | 43.89% | 43.40% |
| 10 | 12299 | 12532 | 13424 | 13367 | 53.70% | 53.47% |
| 16 | 19660 | 20032 | 20829 | 20915 | 83.32% | 83.66% |

说明：
- 响应使用 **Golomb–Rice（k=8）** 无损编码；`|σ_ring| = 32 + Σ ceil(编码位数/8)`。
- CT 尾部包含论文 §12 的 `8N` 字节截断 id；**环成员公钥不在 CT/beacon 中传输**，由 TA/RSU 的 `id8 → key` 映射恢复。
- 本实现 CTRU 为 n=768（c_kem=960B），论文公式按 CTRU-512（640B），因此 `|CT|` 与目标仍有差异。

多接收者 `|CT|_K = |CT| + (K-1)·c_kem`（实测 c_kem=960B；目标公式每接收者 +640B）：

| N | K=1 实测/目标 | K=2 实测/目标 | K=3 实测/目标 | K=4 实测/目标 |
|---|---|---|---|---|
| 2 | 3533/3303 | 4493/3943 | 5453/4583 | 6413/5223 |
| 5 | 7228/7077 | 8188/7717 | 9148/8357 | 10108/8997 |
| 16| 20734/20915 | 21694/21555 | 22654/22195 | 23614/22835 |

## §6.1：响应编码长度分布（N=5，10,000 次签名）

| 指标 | 实测 |
|---|---|
| 每个多项式槽位（z0 或 z1）均值 | 613.9 B |
| 中位数 | 614 B |
| P90 / P99 | 617 B / 619 B |
| 最大值 | 624 B |
| 单槽 > 625 B 的次数 | **0 / 100,000**（0%） |
| 每成员 `z0+z1` > 1250 B 的次数 | **0 / 50,000**（0%） |
| 每成员均长 / 最大 | 1227.7 B / 1242 B |
| 每签名响应总长均值 / P99 / 最大 | 6138.7 B / 6155 B / 6163 B |

结论：在本次 10^4 次签名实测中，Rice(k=8) 编码下 **625 B 槽位与 1250 B/成员均未溢出**；论文标注的“625B 槽位未验证”在本实现数据上成立。

## 表 7：签名/验证时间

| N | 签名均值 (µs) | 验证均值 (µs) | 论文目标 签名/验证 (µs) |
|---|---|---|---|
| 2  | 1119  | 714  | 392 / 179 |
| 3  | 1360  | 890  | 392 / 179 |
| 5  | 1797  | 1297 | 392 / 179 |
| 8  | 2737  | 2033 | 392 / 179 |
| 10 | 3224  | 2747 | 392 / 179 |
| 16 | 6145  | 5382 | 392 / 179 |

签名时间随 N 近似线性增长（`O(Nd log d)` 中的 N 项主导），验证同样随 N 增长。
绝对时间偏高主要来自：Falcon/FFO 的通用 C++ 实现、未做平台特化、CPU 主频较低。

## 表 8：组件实测（本文环境，100B 消息）

| 操作 | 实测均值 | 论文参考（i7-1355U 5GHz） |
|---|---|---|
| CTRU keygen | 1.958 ms | 1.31 ms |
| CTRU encaps | 44.3 µs | 22 µs |
| CTRU decaps | 416.7 µs | 42 µs |
| AES-256-GCM encrypt (100B) | 0.452 µs | 4 µs |
| AES-256-GCM decrypt (100B) | 0.429 µs | 2 µs |
| PRF tag (KMAC256) | 1.180 µs | 2 µs |
| encaps + AEAD | 35.7 µs | 28 µs |
| decaps + AEAD | 392.1 µs | 44 µs |

CTRU decaps 偏慢约 10×，与 n=768 参数集（论文为 CTRU-512）及本机主频/实现有关。

## §2.5 / §5.5 / §5.6 统计数据

| 数据 | 实测 | 目标 |
|---|---|---|
| H_tgt 接受率 | **93.715%** | 93.76% |
| 512 系数平均挤出 | **1092.67 B** | 1092 B |
| E‖(f,g)‖（σ_fg=4.053 采样） | **129.99** | 129.7 |
| PRF cycles/op | **2857.4** cycles | ~1600 cycles |
| 追踪 10^6 注册扫描（2 KMAC/ID） | **2.36 s**（单核） | ~1 s |
| 当前 epoch 表（10^6 × 32B） | 32 MB | 32 MB |
| 匿名性 gap / σ_sig·λ₁ | 未在 C++ 中计算（属格估计器数据） | 2^-3.9 / 1.749 |

## 正确性数据

| N | 全 π 闭环 | c_aead 篡改拒绝 | T 篡改拒绝 | 重放拒绝（应用层缓存） |
|---|---|---|---|---|
| 2  | 2/2   | 1/1 | 1/1 | 1/1 |
| 3  | 3/3   | 1/1 | 1/1 | 1/1 |
| 5  | 5/5   | 1/1 | 1/1 | 1/1 |
| 8  | 8/8   | 1/1 | 1/1 | 1/1 |
| 10 | 10/10 | 1/1 | 1/1 | 1/1 |
| 16 | 16/16 | 1/1 | 1/1 | 1/1 |

重放拒绝是 **应用/RSU 层缓存**实现的；`Signcrypt::unsigncrypt` 本身无状态。

## 表 5：格估计器数据（本环境未执行）

本机未安装 Sage，因此表 5 的 lattice-estimator 数据未生成。论文目标值：

| 数据 | 目标 |
|---|---|
| 链式伪造硬度 | 114.5 / 103.9 bits（经典/量子，每个 N 不变） |
| 聚合式伪造硬度 | 102.2 → 66.0 bits（N=2→32） |
| 链式领先 | 12.3 → 48.5 bits |
| blocksize 交叉验证 | 392 |
| 密钥恢复 | 114 / 103 bits |

如本机后续安装 Sage，可把 lattice-estimator 的输出补充到 `results/`。

## 数据来源与口径（重要）

### 1. 本机真实执行得到的实测值

以下数字来自本机实际运行 `benchmark_protocol` 或 OMNeT++ 仿真，原始值在对应 CSV/JSON/日志中：

- `sizes.csv`：`sigma_ring_bytes`（由真实签密响应的 Rice 码长求和）、`CT_bytes`（真实 `Signcrypt::serialize` 输出）、`occupancy_pct`（由实测 `CT_bytes` 代入带宽公式）；
- `timing.csv`：`sign_*_ms`、`verify_*_ms`（真实 `high_resolution_clock` 计时）；
- `components.csv`：全部 mean/median/min/max 均为真实计时；
- `response_summary.csv`、`response_samples.csv`：10,000 次真实签密产生的 z 响应码长/槽位统计；
  - 其中 `overflow625`、`overflow1250` 是实测计数；只代表这 10^4 样本，不能证明论文的 `2^-40` 尾部概率；
- `correctness.csv`：真实 sign→unsign / 篡改测试；其中 replay 是 benchmark 侧应用缓存，不是 `Signcrypt::unsigncrypt` 内置功能；
- `summary.json`：`h_tgt_accept_pct`、`h_tgt_bytes`、`ctru_*_ms`、`prf_ms`、`prf_cycles`、`response_slot_*` 为实测；
- `norm_fg_mean`：来自用 σ_fg=4.053 的 `GaussianSampler` 实际采样 10^4 次，**不是 Falcon keygen 解出的真实 (f,g)**；
- OMNeT++ 仿真：`examples/ntru_vrsc/results/*.sca/*.vec`、`trace_audit.csv` 为真实运行输出。

### 2. 公式 / 论文目标值（**不是本机实测**）

以下数字来自论文/指导文档，放在 CSV/JSON 的 `*_target` 列或 README 的“目标”列，仅用于对比：

- `sigma_target = 1250N+32`、`CT_target = 1258N+787`；
- 多接收者目标每加一个接收者 `+640 B`；
- 信道占用率目标；
- `sign_target_us_n5 = 392`、`verify_target_us_n5 = 179`；
- `h_tgt_accept_target_pct = 93.76`、`h_tgt_bytes_target = 1092`；
- `norm_fg_target = 129.7`；
- `prf_cycles_target = 1600`；
- 表 8 的论文参考值（CTRU 1.31 ms / 22 µs / 42 µs，AES 4/2 µs，PRF 2 µs，组合 28/44 µs）；
- 表 5 的格估计器目标值（114.5/103.9、102.2→66.0、12.3→48.5、392、114/103）。

### 3. 推导 / 外推值（**不是直接测量**）

- `multireceiver.csv` 的 `CT_bytes` = 实测单接收者 `CT_bytes + (K-1)·960`，是算术外推，**没有实现真正的单 CT 多接收者协议**；
- `summary.json` 的 `trace_scan_1e6_s = 2·10^6·实测单次 KMAC 时间`，是从实测 PRF 时间外推，不是真的跑了 10^6 扫描；
- `trace_table_mb` = 10^6×32 B = 32 MB，是容量计算，不是实测内存；
- `sigma_ring_bytes` 是每个多项式槽位 `ceil(bits/8)` 求和 + 32；实际 wire 是连续 bitstream，末尾统一补齐，因此与 `CT_bytes` 中的响应部分可能有 ±几字节差异；
- `occupancy_pct` 是“实测 CT 字节 × 10 × 8 / 2 Mbps”的公式计算，不是单独测的无线占用。

### 4. 未执行 / 未验证

- **表 5 格估计器数据**：本机没有 Sage，未运行 lattice-estimator；README 中只是论文目标值；
- **匿名性 gap 2^-3.9 / σ_sig·λ₁=1.749**：未在 C++ 中计算；
- **真正的多接收者 CT**：当前应用层是单播 CT（每个邻居一份），未实现论文的 `1258N+787+640(K−1)` 单 CT 形式；
- **GUI 地图的目视验证**：Erlangen 地图文件已复制并用于 headless SUMO 运行；SUMO GUI 窗口在本无显示/中断环境中未做完整目视确认。可单独运行 `sumo-gui -c erlangen.sumo.cfg` 验证。

> 结论：**实测列/文件中没有编造的数字**；所有非实测项都已用 `target`、`公式`、`外推` 或“未运行”标注。若某个数字与我聊天中引用的示例值不一致，以本目录/示例目录中当前文件的值为准（例如 `trace_audit.csv` 每次仿真会重写）。
