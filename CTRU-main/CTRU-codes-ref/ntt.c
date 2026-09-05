#include <stdint.h>  // 包含标准整数类型定义
#include <stdio.h>  // 包含标准输入输出定义
#include "params.h"  // 包含参数定义
#include "reduce.h"  // 包含约简函数
#include "ntt.h"  // 包含NTT函数声明
#include "matrix.h"  // 包含矩阵函数

// NTT使用的zeta值数组（长度为128）：用于数论变换的旋转因子
int16_t zetas[CTRU_NTT_N / 2] = {
    2286, 2424, 1886, 1937, 1715, 2644, 2833, 2753, 16, 2500, 200, 137, 2946, 2260, 2255, 594,
    1024, 978, 2429, 1854, 3166, 2065, 1548, 3342, 729, 2418, 470, 2569, 3395, 2412, 2682, 2494,
    1278, 910, 2147, 1004, 1129, 2692, 2013, 2537, 3349, 410, 2107, 1668, 2826, 795, 755, 1295,
    2, 2041, 25, 3042, 1100, 2482, 3379, 3369, 3116, 2895, 923, 3346, 2585, 2030, 2928, 1176,
    2286, 2845, 919, 2721, 2409, 2186, 728, 3126, 878, 636, 604, 1036, 2377, 643, 328, 2852,
    126, 674, 1575, 1511, 160, 801, 2000, 1370, 2716, 2621, 2837, 3378, 376, 3438, 1243, 1491,
    1008, 1935, 2229, 1717, 1280, 2951, 2172, 589, 986, 226, 1954, 2825, 3008, 3305, 3030, 1557,
    110, 1631, 1375, 1374, 1731, 1687, 2624, 2074, 1987, 203, 2367, 809, 438, 1026, 2018, 2454};

// NTT使用的zeta逆值数组（长度为128）：用于逆数论变换的旋转因子
int16_t zetas_inv[CTRU_NTT_N / 2] = {
    1003, 1439, 2431, 3019, 2648, 1090, 3254, 1470, 1383, 833, 1770, 1726, 2083, 2082, 1826, 3347,
    1900, 427, 152, 449, 632, 1503, 3231, 2471, 2868, 1285, 506, 2177, 1740, 1228, 1522, 2449,
    1966, 2214, 19, 3081, 79, 620, 836, 741, 2087, 1457, 2656, 3297, 1946, 1882, 2783, 3331,
    605, 3129, 2814, 1080, 2421, 2853, 2821, 2579, 331, 2729, 1271, 1048, 736, 2538, 612, 1171,
    2281, 529, 1427, 872, 111, 2534, 562, 341, 88, 78, 975, 2357, 415, 3432, 1416, 3455,
    2162, 2702, 2662, 631, 1789, 1350, 3047, 108, 920, 1444, 765, 2328, 2453, 1310, 2547, 2179,
    963, 775, 1045, 62, 888, 2987, 1039, 2728, 115, 1909, 1392, 291, 1603, 1028, 2479, 2433,
    2863, 1202, 1197, 511, 3320, 3257, 957, 3441, 704, 624, 813, 1742, 1520, 1571, 1792, 0};

// 256点NTT变换：对长度为256的多项式进行数论变换
// b: 输出的NTT域多项式数组
// a: 输入的普通域多项式数组
void ntt_256(int16_t b[CTRU_NTT_N], const int16_t a[CTRU_NTT_N])
{
  unsigned int len, start, j, k;  // 循环变量
  int16_t t, zeta;  // 临时变量

  for (j = 0; j < 128; ++j)  // 第一层：处理128对系数
  {
    t = fqmul(zetas[1], a[j + 128]);  // 计算zeta[1] * a[j+128]
    b[j + 128] = a[j] + a[j + 128] - t;  // 计算b[j+128] = a[j] + a[j+128] - t
    b[j] = a[j] + t;  // 计算b[j] = a[j] + t
  }

  k = 2;  // 初始化zeta索引
  for (len = 64; len >= 2; len >>= 1)  // 从64开始，每次减半，直到2
  {
    for (start = 0; start < 256; start = j + len)  // 处理每个块
    {
      zeta = zetas[k++];  // 获取zeta值并递增索引
      for (j = start; j < start + len; ++j)  // 处理块内的每个系数
      {
        t = fqmul(zeta, b[j + len]);  // 计算zeta * b[j+len]
        b[j + len] = (b[j] - t);  // 计算b[j+len] = b[j] - t
        b[j] = (b[j] + t);  // 计算b[j] = b[j] + t
      }
    }
  }
}

// 256点逆NTT变换：将NTT域的多项式转换回普通域
// b: 输出的普通域多项式数组
// a: 输入的NTT域多项式数组
void invntt_256(int16_t b[CTRU_NTT_N], const int16_t a[CTRU_NTT_N])
{
  unsigned int start, len, j, k;  // 循环变量
  int16_t t, zeta;  // 临时变量
  const int16_t n1 = (1U << 25) % CTRU_Q, n2 = (1U << 26) % CTRU_Q;  // 归一化常数

  for (j = 0; j < 256; ++j)  // 复制输入到输出
    b[j] = a[j];  // 复制系数

  k = 0;  // 初始化zeta逆索引

  len = 2;  // 从长度为2的块开始
  for (start = 0; start < 256; start = j + len)  // 处理每个块
  {
    zeta = zetas_inv[k++];  // 获取zeta逆值并递增索引
    for (j = start; j < start + len; ++j)  // 处理块内的每个系数
    {
      t = b[j];  // 保存b[j]
      b[j] = (t + b[j + len]);  // 计算b[j] = t + b[j+len]
      b[j + len] = t - b[j + len];  // 计算b[j+len] = t - b[j+len]
      b[j + len] = fqmul(zeta, b[j + len]);  // 乘以zeta逆值
    }
  }

  len = 4;  // 处理长度为4的块
  for (start = 0; start < 256; start = j + len)  // 处理每个块
  {
    zeta = zetas_inv[k++];  // 获取zeta逆值并递增索引
    for (j = start; j < start + len; ++j)  // 处理块内的每个系数
    {
      t = b[j];  // 保存b[j]
      b[j] = (t + b[j + len]);  // 计算b[j] = t + b[j+len]
      b[j + len] = t - b[j + len];  // 计算b[j+len] = t - b[j+len]
      b[j + len] = fqmul(zeta, b[j + len]);  // 乘以zeta逆值
    }
  }

  len = 8;  // 处理长度为8的块
  for (start = 0; start < 256; start = j + len)  // 处理每个块
  {
    zeta = zetas_inv[k++];  // 获取zeta逆值并递增索引
    for (j = start; j < start + len; ++j)  // 处理块内的每个系数
    {
      t = b[j];  // 保存b[j]
      b[j] = barrett_reduce(t + b[j + len]);  // 计算b[j] = t + b[j+len]并约简
      b[j + len] = t - b[j + len];  // 计算b[j+len] = t - b[j+len]
      b[j + len] = fqmul(zeta, b[j + len]);  // 乘以zeta逆值
    }
  }

  len = 16;  // 处理长度为16的块
  for (start = 0; start < 256; start = j + len)  // 处理每个块
  {
    zeta = zetas_inv[k++];  // 获取zeta逆值并递增索引
    for (j = start; j < start + len; ++j)  // 处理块内的每个系数
    {
      t = b[j];  // 保存b[j]
      b[j] = (t + b[j + len]);  // 计算b[j] = t + b[j+len]
      b[j + len] = t - b[j + len];  // 计算b[j+len] = t - b[j+len]
      b[j + len] = fqmul(zeta, b[j + len]);  // 乘以zeta逆值
    }
  }

  len = 32;  // 处理长度为32的块
  for (start = 0; start < 256; start = j + len)  // 处理每个块
  {
    zeta = zetas_inv[k++];  // 获取zeta逆值并递增索引
    for (j = start; j < start + len; ++j)  // 处理块内的每个系数
    {
      t = b[j];  // 保存b[j]
      b[j] = (t + b[j + len]);  // 计算b[j] = t + b[j+len]
      b[j + len] = t - b[j + len];  // 计算b[j+len] = t - b[j+len]
      b[j + len] = fqmul(zeta, b[j + len]);  // 乘以zeta逆值
    }
  }

  len = 64;  // 处理长度为64的块
  for (start = 0; start < 256; start = j + len)  // 处理每个块
  {
    zeta = zetas_inv[k++];  // 获取zeta逆值并递增索引
    for (j = start; j < start + len; ++j)  // 处理块内的每个系数
    {
      t = b[j];  // 保存b[j]
      b[j] = barrett_reduce(t + b[j + len]);  // 计算b[j] = t + b[j+len]并约简
      b[j + len] = t - b[j + len];  // 计算b[j+len] = t - b[j+len]
      b[j + len] = fqmul(zeta, b[j + len]);  // 乘以zeta逆值
    }
  }

  for (j = 0; j < 128; ++j)  // 最后一步：合并128对系数
  {
    t = b[j] - b[j + 128];  // 计算差值
    t = fqmul(zetas_inv[126], t);  // 乘以zeta逆值
    b[j] = b[j] + b[j + 128];  // 计算和
    b[j] = b[j] - t;  // 减去t
    b[j] = fqmul(n1, b[j]);  // 乘以归一化常数n1
    b[j + 128] = fqmul(n2, t);  // 乘以归一化常数n2
  }
}

// 计算D值的宏：用于基乘法
#define CALC_D(a, b, x, y, d) (fqmul((a[x] + a[y]), (b[x] + b[y])) - d[x] - d[y])

// 基乘法：在NTT域中进行基乘法运算，c = a * b
// c: 输出的结果数组（长度为6）
// a: 输入的第一个多项式数组（长度为6）
// b: 输入的第二个多项式数组（长度为6）
// zeta: 输入的zeta参数
void basemul(int16_t c[6], const int16_t a[6], const int16_t b[6], int16_t zeta)
{
  int i;  // 循环计数器
  int16_t d[2 * CTRU_ALPHA];  // 临时数组（长度为6）

  for (i = 0; i < 2 * CTRU_ALPHA; i++)  // 计算d[i] = a[i] * b[i]
    d[i] = fqmul(a[i], b[i]);  // 逐元素相乘

  c[0] = d[0] + fqmul((CALC_D(a, b, 1, 5, d) + CALC_D(a, b, 2, 4, d) + d[3]), zeta);  // 计算c[0]
  c[1] = CALC_D(a, b, 0, 1, d) + fqmul((CALC_D(a, b, 2, 5, d) + CALC_D(a, b, 3, 4, d)), zeta);  // 计算c[1]
  c[2] = barrett_reduce(CALC_D(a, b, 0, 2, d) + d[1] + fqmul((CALC_D(a, b, 3, 5, d) + d[4]), zeta));  // 计算c[2]并约简
  c[3] = barrett_reduce(CALC_D(a, b, 0, 3, d) + CALC_D(a, b, 1, 2, d) + fqmul(CALC_D(a, b, 4, 5, d), zeta));  // 计算c[3]并约简
  c[4] = barrett_reduce(CALC_D(a, b, 0, 4, d) + CALC_D(a, b, 1, 3, d) + d[2] + fqmul(d[5], zeta));  // 计算c[4]并约简
  c[5] = barrett_reduce(CALC_D(a, b, 0, 5, d) + CALC_D(a, b, 1, 4, d)) + CALC_D(a, b, 2, 3, d);  // 计算c[5]并约简
}

// 基求逆：在NTT域中计算多项式的基逆，b = a^(-1)
// b: 输出的逆多项式数组
// a: 输入的多项式数组
// zeta: 输入的zeta参数
// 返回值：成功返回0，失败返回非0值
int baseinv(int16_t b[CTRU_MATRIX_N], const int16_t a[CTRU_MATRIX_N], int16_t zeta)
{
  return compute_baseinv(b, a, zeta);  // 调用矩阵求逆函数
}
