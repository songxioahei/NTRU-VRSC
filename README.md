# NTRU-VRSC

面向车联网（V2X）的**可追溯环签密**实验工程：Falcon 链式环签名 + CTRU-KEM + AES-256-GCM + KMAC 追溯标签，并在 Veins/OMNeT++ + SUMO 中做真实签密仿真。

当前仿真使用 **Erlangen 地图**（`examples/veins` 的地图数据）和单播 CT + TA/RSU `id8 → key` 映射方案。

---

## 目录结构

| 目录 | 内容 |
|---|---|
| `CTRU-main/` | CTRU-KEM 参考实现（C）、安全性/失败率分析、门数估计、其他方案对比 |
| `veins-veins-5.3.1/` | Veins 5.3.1 + NTRU-VRSC 密码库、应用层、TA、示例、测试/基准 |
| `XKCP/` | Keccak/SHA3 参考代码 |
| `falcon/`、`sha3/` | 上游源码目录（已作为普通文件加入本仓库；构建实际使用 vendored 的 `third_party/ntru_vrsc/`） |
| `veins-veins-5.3.1/third_party/ntru_vrsc/` | CTRU、Falcon、SHA3、GMP 头文件（**构建实际使用的代码**） |

主要代码路径：

- 密码库：`veins-veins-5.3.1/src/veins/modules/crypto/ntru_vrsc/`
- 应用层/TA：`veins-veins-5.3.1/src/veins/modules/application/ntru_vrsc/`
- 仿真示例：`veins-veins-5.3.1/examples/ntru_vrsc/`
- 测试/基准：`veins-veins-5.3.1/src/veins/modules/crypto/ntru_vrsc/tests/`

---

## 环境要求

本机已配置好的路径（换机器请对应修改）：

- OMNeT++ 5.7：`/home/veins/src/omnetpp`
- SUMO 1.11：`/home/veins/src/sumo`
- 编译器：GCC 10.2 / Clang 11（C++20）
- 运行库：OpenSSL 1.1.1（`libcrypto`）、GMP 运行时（`libgmp.so.10`）
- Python 3（`configure` 是 Python 脚本）

GMP **头文件已 vendored** 在 `third_party/ntru_vrsc/gmp/`；运行时链接系统的 `libgmp.so.10`。

---

## 1. 构建 Veins

```bash
source /home/veins/src/omnetpp/setenv

cd /home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1

# configure 没有可执行位，用 python3 调用
python3 configure

# 只构建 release
make MODE=release -j$(nproc)
```

产物：

- `out/clang-release/src/libveins.so`
- `src/libveins.so`
- `bin/veins_run`

如果 `make` 输出 `Nothing to be done for 'all'`，说明已经是最新构建。

强制全量重建：

```bash
make clean
make MODE=release -j$(nproc)
```

---

## 2. 运行仿真（headless，推荐）

`TraCIScenarioManagerLaunchd` 需要先启动 `veins_launchd` 守护进程，且**必须在示例目录下启动**（launchd 配置里的 `basedir` 是 `.`）。

```bash
cd /home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1/examples/ntru_vrsc

export PATH=/home/veins/src/sumo/bin:$PATH
export SUMO_HOME=/home/veins/src/sumo
export LD_LIBRARY_PATH=/home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1/out/clang-release/src:$LD_LIBRARY_PATH

# 本机 9999 已被另一套 Veins 安装占用；本项目配置使用 10000
python3 ../../bin/veins_launchd -p 10000 -v -L /tmp/veins_launchd_10000.log &

# 运行 60 s headless 仿真
../../bin/veins_run -u Cmdenv -c SimpleHeadless --debug-on-errors=false
```

停止 launcher：

```bash
pkill -f "veins_launchd -p 10000"
```

### 手动 `opp_run` 方式（不使用 `veins_run`）

```bash
cd /home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1/examples/ntru_vrsc

opp_run \
  -n ../../src/veins:../veins:. \
  -l ../../out/clang-release/src/libveins.so \
  -u Cmdenv \
  -c SimpleHeadless \
  --debug-on-errors=false
```

---

## 3. 运行仿真（GUI）

`run-gui` 会：

1. 在示例目录启动 `veins_launchd -p 10000 -c sumo-gui`；
2. 打开 **SUMO GUI** 地图窗口；
3. 启动 **Qtenv**（OMNeT++ 窗口）。

```bash
cd /home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1/examples/ntru_vrsc
./run-gui
```

指定仿真时长：

```bash
./run-gui --sim-time-limit=60s
```

无物理显示（服务器）时可用 Xvfb 验证程序是否运行（但看不到界面）：

```bash
xvfb-run -a ./run-gui --sim-time-limit=10s
```

### 地图在哪里看

- **SUMO GUI** 是单独的窗口：显示 Erlangen 道路网络、建筑多边形和车辆。
- **Qtenv** 只显示 OMNeT++ 模块（车辆、RSU、TA、manager），并用 `RoadsCanvasVisualizer` 画路线线框。

先单独确认地图数据：

```bash
cd /home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1/examples/ntru_vrsc
export PATH=/home/veins/src/sumo/bin:$PATH
sumo-gui -c erlangen.sumo.cfg
```

如果这个窗口正常，说明 `erlangen.net.xml` / `erlangen.rou.xml` / `erlangen.poly.xml` 没问题；Veins GUI 里看不到地图通常是 SUMO GUI 窗口被 Qtenv 挡住，或 Qtenv 提前退出导致 launcher 把 SUMO 一起杀掉。

---

## 4. 结果与数据位置

仿真（Qtenv / Cmdenv）结果：

```text
veins-veins-5.3.1/examples/ntru_vrsc/results/
```

- `SimpleHeadless-0.sca` / `.vec` / `.vci`：headless 运行
- `Simple-0.sca` / `.vec` / `.vci`：GUI 运行

`.sca` 中的关键标量：

- `beaconsSent`, `beaconsReceived`, `beaconsVerified`, `beaconsFailed`, `verificationRate`
- `avgSigncryptTime`, `avgUnsigncryptTime`
- `seedFromTA`
- `seen`, `addressed`
- `gate_addressing`, `gate_ntru`, `gate_ring_array`, `gate_cert`, `gate_payload`,
  `gate_signer_index`, `gate_exception_fresh`, `gate_exception_chain`,
  `gate_exception_beta`, `gate_exception_chain_close`, `gate_exception_gcm`,
  `gate_exception_invalid`, `gate_exception_other`
- `dt_p50_ms`, `dt_p95_ms`, `dt_max_ms`, `dt_gt150_count`
- `ring_p50`, `ring_max`, `wire_p50_bytes`, `wire_p95_bytes`, `wire_max_bytes`

TA 审计日志：

```text
veins-veins-5.3.1/examples/ntru_vrsc/trace_audit.csv
```

按 epoch（300 s）最多一条；60 s 仿真通常只有 epoch 0 一条。

密码库测试/可视化基准数据：

```text
veins-veins-5.3.1/src/veins/modules/crypto/ntru_vrsc/tests/results/
```

包括 `sizes.csv`、`response_samples.csv`、`response_summary.csv`、`timing.csv`、
`components.csv`、`correctness.csv`、`summary.json`、`README.md`。

launcher / SUMO 日志：

- `/tmp/veins_launchd_10000.log`（headless）
- `/tmp/veins_launchd_gui.log`（`run-gui`）

---

## 5. 运行密码库测试与基准

不依赖 OMNeT++/SUMO：

```bash
cd /home/veins/workspace.omnetpp/NTRU-VRSC/veins-veins-5.3.1/src/veins/modules/crypto/ntru_vrsc/tests

make clean
make -j$(nproc)

# 单元/集成/链式签密测试
make run-tests

# 重新生成可视化数据（写入 tests/results/）
make benchmark_protocol
./benchmark_protocol
```

测试包括：

- `test_kmac256`
- `test_aead`
- `test_hash_functions`
- `test_ctru_wrapper`
- `test_integration`
- `test_chain_signcrypt`（N=2 全链路 sign → unsign → serialize → deserialize → trace）

---

## 6. 当前实现要点

- **真实签密**：`NTRUVRSCApp` 每个 beacon 调用真实 `Signcrypt::signcrypt/unsigncrypt`，不是固定模拟延迟。
- **单播 CT**：每个接收者一份 CT；`MAX_RECIPIENTS=5`，按 `beaconSeq` 轮转接收者窗口，保证 60 s 内所有车辆都能被覆盖。
- **修复 A**：CT 尾部只带 `ids[8·N]`（8 字节截断 id），**beacon/CT 不再上传 Falcon 公钥或 CTRU 公钥**；环公钥和接收者公钥由 TA/RSU 的 `id8 → key` 映射恢复。
- **TA**：`NtruVrscScenario` 中实例化 `TrustedAuthority`；vehicle 注册 `(id8, signPub, encPub)` 并从 TA 获取 `seed_k`、环公钥、接收者公钥；按 epoch 最多追溯一次并写 `trace_audit.csv`。
- **150 ms 新鲜度窗口**：保持论文原值。
- **Erlangen 60 s 实测**（本机一次运行）：
  - `beaconsFailed=0`，20/20 辆车 verificationRate=100%
  - beacon ≈ **7379 B = 7.20 KiB**
  - 折算信道占用 ≈ **2.954 Mbps**
  - 排队 `dt` p50/p95/max = **32 / 82 / 130 ms**
  - `gate_cert=0`、`gate_payload=0`、`gate_chain=0`、`gate_beta=0`、`gate_gcm=0`

### 已知偏差

- **CTRU**：vendored 参考实现是 n=768（`c_kem=960 B`），论文 Level I 公式按 CTRU-512（640 B）；因此 `1258N+787` 的尺寸目标仍不能逐字节对齐。
- **id8**：仿真里用 32-bit MAC 零扩展为 8 B；论文可用哈希/证书体系的截断 id，映射机制不变。
- **格估计器（表 5）**：本机未安装 Sage，未运行 lattice-estimator，`results/README.md` 中保留的是论文目标值。
- GUI 地图目视验证依赖显示环境；代码/配置已通过 headless SUMO 运行。

---

## 7. 常见问题

### `configure: Permission denied`

`configure` 没有可执行位：

```bash
python3 configure
```

### `make` 显示 Nothing to be done

构建已是最新。需要强制重建：

```bash
make clean && make MODE=release -j$(nproc)
```

### `Connection refused` / `Connection reset by peer`

- 确认 `veins_launchd -p 10000` 正在运行；
- 确认 launcher 是在 `examples/ntru_vrsc` 目录下启动的（`basedir="."`）；
- 查看 `/tmp/veins_launchd_10000.log` 或 `/tmp/veins_launchd_gui.log`。

### 端口 9999 被占用

本机另一套 Veins 安装常驻 9999。本项目 `Simple` / `SimpleHeadless` 都使用 10000；launcher 也必须加 `-p 10000`。若换端口，同时修改 `examples/ntru_vrsc/omnetpp.ini` 的 `*.manager.port`。

### 运行时报错后进入 debugger

`omnetpp.ini` 有 `debug-on-errors=true`。headless 运行加：

```bash
--debug-on-errors=false
```

### 找不到 NED / 网络 `NtruVrscScenario`

`veins_run` 的 NED 路径来自 `out/config.py`（`configure` 写入 `src/veins` 和 `examples/veins`）。修改后重新执行：

```bash
python3 configure
make bin/veins_run
```

手动 `opp_run` 时显式加：

```bash
-n ../../src/veins:../veins:.
```

### GUI 没有地图

地图在 **SUMO GUI** 窗口，不在 Qtenv。先单独运行：

```bash
sumo-gui -c erlangen.sumo.cfg
```

`run-gui` 退出时会杀掉 launcher 和 SUMO GUI；运行期间请保持 Qtenv 打开。
