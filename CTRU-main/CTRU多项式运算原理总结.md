# CTRU多项式运算底层原理总结

## 一、数据结构

### 多项式表示
```
多项式结构：
  poly = {
    coeffs[768]  // 系数数组，每个系数是16位整数
  }
  
参数：
  n = 768        // 多项式次数
  q = 3457       // 模数
  q2 = 1024      // 密文模数
  alpha = 3      // 矩阵维度参数
```

## 二、核心运算原理

### 1. 有限域运算（模q运算）

#### 1.1 Montgomery约简
**原理**：使用Montgomery约简避免除法运算，提高模运算效率。

**伪代码**：
```
Montgomery_Reduce(a):
  // 输入：32位整数a
  // 输出：16位整数，约简到模q
  u = a * QINV mod 2^16
  t = (a - u * q) / 2^16
  return t
```

**数学原理**：
- Montgomery约简将模运算转换为移位和乘法
- QINV是q的模2^16逆元
- 结果在[0, 2q)范围内，需要进一步约简

#### 1.2 Barrett约简
**原理**：使用预计算的常数v进行快速模约简。

**伪代码**：
```
Barrett_Reduce(a):
  // 输入：16位整数a
  // 输出：约简到模q
  t = (v * a) >> 26
  return a - t * q
```

**数学原理**：
- v = floor(2^26 / q)，预计算常数
- 通过移位和乘法近似计算a/q
- 比直接除法快得多

#### 1.3 有限域乘法
**伪代码**：
```
fqmul(a, b):
  // 在模q的有限域中计算a * b
  return Montgomery_Reduce(a * b)
```

### 2. 数论变换（NTT）

#### 2.1 NTT原理
**数学基础**：
- NTT是FFT在有限域上的推广
- 使用原根zeta代替单位根
- 在模q的有限域中，zeta是2n次原根（n=256）

**变换公式**：
```
NTT: A[k] = Σ(i=0 to n-1) a[i] * zeta^(2ik) mod q
INVNTT: a[i] = (1/n) * Σ(k=0 to n-1) A[k] * zeta^(-2ik) mod q
```

#### 2.2 NTT实现（256点）
**伪代码**：
```
NTT_256(b, a):
  // 输入：a[256]（普通域）
  // 输出：b[256]（NTT域）
  
  // 第一层：处理128对系数
  for j = 0 to 127:
    t = fqmul(zetas[1], a[j+128])
    b[j] = a[j] + t
    b[j+128] = a[j] + a[j+128] - t
  
  k = 2
  // 递归层：从64到2
  for len = 64 down to 2 (len /= 2):
    for start = 0 to 255 step (j+len):
      zeta = zetas[k++]
      for j = start to start+len-1:
        t = fqmul(zeta, b[j+len])
        b[j] = b[j] + t
        b[j+len] = b[j] - t
```

**逆NTT伪代码**：
```
INVNTT_256(b, a):
  // 输入：a[256]（NTT域）
  // 输出：b[256]（普通域）
  
  b = a  // 复制
  
  k = 0
  // 递归层：从2到64
  for len = 2 to 64 (len *= 2):
    for start = 0 to 255 step (j+len):
      zeta_inv = zetas_inv[k++]
      for j = start to start+len-1:
        t = b[j]
        b[j] = t + b[j+len]
        b[j+len] = fqmul(zeta_inv, t - b[j+len])
  
  // 最后一步：合并128对系数
  n1 = 2^25 mod q
  n2 = 2^26 mod q
  for j = 0 to 127:
    t = fqmul(zetas_inv[126], b[j] - b[j+128])
    b[j] = fqmul(n1, b[j] + b[j+128] - t)
    b[j+128] = fqmul(n2, t)
```

#### 2.3 多项式NTT（768次）
**伪代码**：
```
poly_ntt(b, a):
  // 将768次多项式分成3个256次多项式
  NTT_256(b[0:255], a[0:255])
  NTT_256(b[256:511], a[256:511])
  NTT_256(b[512:767], a[512:767])
```

### 3. 多项式分割与合并

#### 3.1 分割原理
**目的**：将768次多项式（alpha=3）分割成3个256次多项式，便于NTT处理。

**伪代码**：
```
poly_split(b, a):
  // 输入：a（768次多项式，系数按alpha间隔排列）
  // 输出：b（3个256次多项式连续排列）
  
  // 提取3个部分
  for i = 0 to 255:
    b0[i] = a[3*i]
    b1[i] = a[3*i+1]
    b2[i] = a[3*i+2]
  
  // 重新排列
  for i = 0 to 255:
    b[i] = b0[i]
    b[256+i] = b1[i]
    b[512+i] = b2[i]
```

**示例**：
```
输入：a = [a0, a1, a2, a3, a4, a5, ...]
分割后：
  b0 = [a0, a3, a6, ...]  (256个)
  b1 = [a1, a4, a7, ...]  (256个)
  b2 = [a2, a5, a8, ...]  (256个)
```

#### 3.2 合并原理
**伪代码**：
```
poly_combine(b, a):
  // 输入：a（3个256次多项式连续排列）
  // 输出：b（768次多项式，系数按alpha间隔排列）
  
  // 提取3个部分
  for i = 0 to 255:
    b0[i] = a[i]
    b1[i] = a[256+i]
    b2[i] = a[512+i]
  
  // 重新排列
  for i = 0 to 255:
    b[3*i] = b0[i]
    b[3*i+1] = b1[i]
    b[3*i+2] = b2[i]
```

### 4. 基乘法（Base Multiplication）

#### 4.1 原理
**目的**：在NTT域中进行多项式乘法，利用NTT的卷积性质。

**数学原理**：
- 在NTT域中，多项式乘法变为逐点乘法
- 但由于使用了负循环卷积，需要特殊处理
- 基乘法处理6个系数的块（alpha=3，每个块2*alpha=6个系数）

#### 4.2 基乘法实现
**伪代码**：
```
basemul(c, a, b, zeta):
  // 输入：a[6], b[6]（NTT域的6个系数）
  // 输出：c[6]（乘积结果）
  
  // 计算逐点乘积
  for i = 0 to 5:
    d[i] = fqmul(a[i], b[i])
  
  // 使用负循环卷积公式计算结果
  // 这里使用了Karatsuba-like优化
  CALC_D(x, y) = fqmul(a[x]+a[y], b[x]+b[y]) - d[x] - d[y]
  
  c[0] = d[0] + fqmul(CALC_D(1,5) + CALC_D(2,4) + d[3], zeta)
  c[1] = CALC_D(0,1) + fqmul(CALC_D(2,5) + CALC_D(3,4), zeta)
  c[2] = Barrett_Reduce(CALC_D(0,2) + d[1] + fqmul(CALC_D(3,5) + d[4], zeta))
  c[3] = Barrett_Reduce(CALC_D(0,3) + CALC_D(1,2) + fqmul(CALC_D(4,5), zeta))
  c[4] = Barrett_Reduce(CALC_D(0,4) + CALC_D(1,3) + d[2] + fqmul(d[5], zeta))
  c[5] = Barrett_Reduce(CALC_D(0,5) + CALC_D(1,4)) + CALC_D(2,3)
```

#### 4.3 多项式基乘法
**伪代码**：
```
poly_basemul(c, a, b):
  // 在NTT域中计算c = a * b
  // 768次多项式分成64个基块（每个块12个系数，分成2个6系数子块）
  
  for i = 0 to 63:  // 64个基块
    // 第一个子块
    basemul(c[12*i:12*i+5], a[12*i:12*i+5], b[12*i:12*i+5], zetas[64+i])
    // 第二个子块
    basemul(c[12*i+6:12*i+11], a[12*i+6:12*i+11], b[12*i+6:12*i+11], -zetas[64+i])
```

### 5. 基求逆（Base Inversion）

#### 5.1 原理
**目的**：在NTT域中计算多项式的逆。

**数学原理**：
- 使用Cramer法则计算矩阵的逆
- 对于6x6矩阵，使用递归行列式计算
- 最终结果需要归一化（乘以行列式的逆）

#### 5.2 实现伪代码
```
baseinv(b, a, zeta):
  // 输入：a[6]（NTT域的6个系数）
  // 输出：b[6]（逆多项式的6个系数）
  
  // 生成循环矩阵
  matrix = gen_coeff_matrix(a, zeta)  // 6x6矩阵
  
  // 使用Cramer法则计算逆
  for i = 0 to 5:
    replace_column(replace_matrix, matrix, i)  // 替换第i列为单位向量
    b[i] = (-1)^i * det(replace_matrix去掉第i列)  // 计算代数余子式
  
  // 计算行列式
  det = Σ(i=0 to 5) a[i] * b[i] * zeta^(适当幂次)
  
  // 归一化
  det_inv = fqinv(det)
  for i = 0 to 5:
    b[i] = fqmul(b[i], det_inv)
  
  return (det == 0) ? -1 : 0  // 返回是否成功
```

### 6. 完整多项式乘法流程

#### 6.1 使用NTT的快速乘法
**伪代码**：
```
poly_multiply_fast(c, a, b):
  // 使用NTT进行快速多项式乘法
  
  // 1. 分割多项式
  poly_split(a_split, a)
  poly_split(b_split, b)
  
  // 2. 转换到NTT域
  poly_ntt(a_ntt, a_split)
  poly_ntt(b_ntt, b_split)
  
  // 3. 在NTT域中逐点相乘
  poly_basemul(c_ntt, a_ntt, b_ntt)
  
  // 4. 转换回普通域
  poly_invntt(c_split, c_ntt)
  
  // 5. 合并结果
  poly_combine(c, c_split)
  
  // 6. 约简
  poly_reduce(c)
```

#### 6.2 朴素乘法（用于不同模数）
**伪代码**：
```
poly_naivemul_q2(c, a, b, Q):
  // 朴素多项式乘法，用于模q2的运算
  
  // 1. 计算所有项的乘积
  r[0..2n-1] = 0
  for i = 0 to n-1:
    for j = 0 to n-1:
      r[i+j] += a[i] * b[j]
  
  // 2. 负循环卷积约简
  // 使用关系：x^n ≡ -1 mod (x^n + 1)
  for i = 3n/2 to 2n-2:
    r[i-n/2] += r[i]
    r[i-n] -= r[i]
  
  for i = n to 3n/2-1:
    r[i-n/2] += r[i]
    r[i-n] -= r[i]
  
  // 3. 模约简
  for i = 0 to n-1:
    c[i] = r[i] mod Q
```

### 7. 编码与解码

#### 7.1 编码压缩
**伪代码**：
```
poly_encode_compress(c, sigma, msg):
  // 将消息编码并压缩到多项式中
  
  // 1. 消息编码（E8编码）
  for i = 0 to MSGBYTES-1:
    mh[2*i] = encode_e8(msg[i] & 0xF)      // 低4位
    mh[2*i+1] = encode_e8((msg[i] >> 4))   // 高4位
  
  // 2. 压缩到多项式
  for i = 0 to n/8-1:
    for j = 0 to 7:
      mask = -(mh[i] >> j & 1)  // 根据消息位生成掩码
      // 添加偏移并量化
      t = ((sigma[8*i+j] + (mask & (q+1)/2)) * q2 + q/2) / q
      c[8*i+j] = t mod q2
```

#### 7.2 解码
**伪代码**：
```
poly_decode(msg, c, f):
  // 从多项式中解码消息
  
  // 1. 计算mp = c * f (mod q2)
  poly_naivemul_q2(mp, c, f, q2)
  
  // 2. 解码
  for i = 0 to n/8-1:
    for j = 0 to 7:
      tmp_mp[j] = mp[8*i+j]
    // E8解码
    decoded = decode_e8(tmp_mp)
    msg[i/2] |= decoded << ((i mod 2) * 4)
```

## 三、关键优化技术

### 1. Montgomery约简
- **目的**：避免昂贵的除法运算
- **方法**：使用预计算的QINV进行快速约简
- **复杂度**：O(1)次乘法和移位

### 2. Barrett约简
- **目的**：快速模约简
- **方法**：使用预计算常数v
- **复杂度**：O(1)次乘法和移位

### 3. NTT加速
- **目的**：将O(n²)的多项式乘法降为O(n log n)
- **方法**：分治递归，利用原根性质
- **复杂度**：O(n log n)

### 4. 基乘法优化
- **目的**：减少NTT域中的乘法次数
- **方法**：使用Karatsuba-like公式
- **效果**：减少约30%的乘法运算

### 5. 分割合并策略
- **目的**：处理高次多项式（768次）
- **方法**：分成3个256次多项式，分别进行NTT
- **优势**：可以重用256点NTT的优化实现

## 四、完整运算流程示例

### 密钥生成中的多项式运算
```
1. 采样多项式f, g（使用CBD2）
2. f = 2*f + 1
3. 分割：f_split = split(f), g_split = split(g)
4. NTT：f_hat = NTT(f_split), g_hat = NTT(g_split)
5. 合并：f_hat = combine(f_hat), g_hat = combine(g_hat)
6. 求逆：tmp = baseinv(f_hat)
7. 乘法：h_hat = basemul(g_hat, tmp)
8. 冻结：h_hat = freeze(h_hat)
```

### 加密中的多项式运算
```
1. 采样多项式r, e
2. 分割并NTT：r_ntt = NTT(split(r))
3. 合并并约简：r_ntt = reduce(combine(r_ntt))
4. 基乘法：sigma_ntt = basemul(h_hat, r_ntt)
5. 从Montgomery：sigma = frommont(sigma_ntt)
6. 分割并逆NTT：sigma = combine(invntt(split(sigma_ntt)))
7. 加法：sigma = sigma + e
8. 编码压缩：c = encode_compress(sigma, msg)
```

### 解密中的多项式运算
```
1. 解包密文：c = unpack_ct(ct)
2. 朴素乘法：mp = naivemul_q2(c, f, q2)
3. 解码：msg = decode(mp)
```

## 五、复杂度分析

| 运算 | 时间复杂度 | 说明 |
|------|-----------|------|
| 多项式加法 | O(n) | 逐系数相加 |
| 多项式乘法（朴素） | O(n²) | 双重循环 |
| 多项式乘法（NTT） | O(n log n) | NTT加速 |
| NTT变换 | O(n log n) | 分治递归 |
| 基乘法 | O(1) | 固定6个系数 |
| 基求逆 | O(1) | 固定6x6矩阵 |
| Montgomery约简 | O(1) | 常数时间 |
| Barrett约简 | O(1) | 常数时间 |

## 六、关键参数

```
n = 768          // 多项式次数
q = 3457         // 模数（12位）
q2 = 1024        // 密文模数（10位）
alpha = 3        // 矩阵维度
NTT_N = 256      // NTT块大小
zeta: 预计算的128个原根值
zeta_inv: 预计算的128个原根逆值
```

## 七、数学背景

### 7.1 负循环卷积
CTRU使用多项式环 R_q = Z_q[x] / (x^n + 1)，其中：
- x^n ≡ -1 mod (x^n + 1)
- 这导致高次项的系数需要减去（而不是加上）

### 7.2 NTT的数学基础
- 在模q的有限域中，需要2n次原根zeta
- zeta满足：zeta^(2n) ≡ 1 mod q，且zeta^k ≠ 1 (k < 2n)
- NTT将多项式从系数表示转换为点值表示

### 7.3 Montgomery约简的数学
- 选择R = 2^16（对于16位系数）
- QINV满足：q * QINV ≡ -1 mod R
- 约简公式：MontReduce(a) = (a - (a*QINV mod R)*q) / R

