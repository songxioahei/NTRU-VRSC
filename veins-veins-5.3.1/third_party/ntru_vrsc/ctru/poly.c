#include <stdint.h>  // 包含标准整数类型定义
#include "cpucycles.h"  // 包含CPU周期计数函数
#include "params.h"  // 包含参数定义
#include "reduce.h"  // 包含约简函数
#include "ntt.h"  // 包含NTT函数
#include "poly.h"  // 包含多项式函数声明
#include "coding.h"  // 包含编码函数
#include "cbd.h"  // 包含CBD采样函数

// 多项式模约简：将多项式系数约简到模q范围内
// a: 输入/输出的多项式指针
void poly_reduce(poly *a)
{
  for (int i = 0; i < CTRU_N; ++i)  // 遍历所有系数
    a->coeffs[i] = barrett_reduce(a->coeffs[i]);  // 使用Barrett约简每个系数
}

// 多项式冻结：将多项式系数约简到标准表示范围[-q/2, q/2)
// a: 输入/输出的多项式指针
void poly_freeze(poly *a)
{
  poly_reduce(a);  // 先进行模约简
  for (int i = 0; i < CTRU_N; ++i)  // 遍历所有系数
    a->coeffs[i] = fqcsubq(a->coeffs[i]);  // 使用条件减法将系数约简到标准范围
}

// 多项式加法：c = a + b
// c: 输出的多项式指针
// a: 输入的第一个多项式指针
// b: 输入的第二个多项式指针
void poly_add(poly *c, const poly *a, const poly *b)
{
  for (int i = 0; i < CTRU_N; ++i)  // 遍历所有系数
    c->coeffs[i] = a->coeffs[i] + b->coeffs[i];  // 逐系数相加
}

// 多项式加倍：b = 2 * a
// b: 输出的多项式指针
// a: 输入的多项式指针
void poly_double(poly *b, const poly *a)
{
  for (int i = 0; i < CTRU_N; ++i)  // 遍历所有系数
    b->coeffs[i] = 2 * a->coeffs[i];  // 每个系数乘以2
}

// 多项式转换为Montgomery表示
// a: 输入/输出的多项式指针
void poly_tomont(poly *a)
{
  const int16_t t = (MONT * MONT) % CTRU_Q;  // 计算Montgomery常数
  for (int i = 0; i < CTRU_N; ++i)  // 遍历所有系数
    a->coeffs[i] = fqmul(a->coeffs[i], t);  // 将每个系数转换为Montgomery表示
}

// 多项式从Montgomery表示转换回普通表示
// a: 输入/输出的多项式指针
void poly_frommont(poly *a)
{
  for (int i = 0; i < CTRU_N; ++i)  // 遍历所有系数
    a->coeffs[i] = fqmul(a->coeffs[i], 1);  // 将每个系数从Montgomery表示转换回普通表示
}

// 多项式数论变换（NTT）：将多项式转换到NTT域
// b: 输出的NTT域多项式指针
// a: 输入的普通域多项式指针
void poly_ntt(poly *b, const poly *a)
{
  ntt_256(b->coeffs, a->coeffs);  // 对前256个系数进行NTT变换
  ntt_256(b->coeffs + 256, a->coeffs + 256);  // 对中间256个系数进行NTT变换
  ntt_256(b->coeffs + 512, a->coeffs + 512);  // 对后256个系数进行NTT变换
}

// 多项式逆数论变换（INVNTT）：将多项式从NTT域转换回普通域
// b: 输出的普通域多项式指针
// a: 输入的NTT域多项式指针
void poly_invntt(poly *b, const poly *a)
{
  invntt_256(b->coeffs, a->coeffs);  // 对前256个系数进行逆NTT变换
  invntt_256(b->coeffs + 256, a->coeffs + 256);  // 对中间256个系数进行逆NTT变换
  invntt_256(b->coeffs + 512, a->coeffs + 512);  // 对后256个系数进行逆NTT变换
}

// 多项式基乘法：在NTT域中进行多项式乘法，c = a * b
// c: 输出的结果多项式指针
// a: 输入的第一个多项式指针
// b: 输入的第二个多项式指针
void poly_basemul(poly *c, const poly *a, const poly *b)
{
  int i;  // 循环计数器

  for (i = 0; i < CTRU_NTT_N / 4; ++i)  // 循环处理每个基块
  {
    basemul(c->coeffs + 4 * CTRU_ALPHA * i,  // 第一个基块的输出位置
            a->coeffs + 4 * CTRU_ALPHA * i,  // 第一个基块的第一个输入位置
            b->coeffs + 4 * CTRU_ALPHA * i,  // 第一个基块的第二个输入位置
            zetas[64 + i]);  // 使用zeta值
    basemul(c->coeffs + 4 * CTRU_ALPHA * i + 2 * CTRU_ALPHA,  // 第二个基块的输出位置
            a->coeffs + 4 * CTRU_ALPHA * i + 2 * CTRU_ALPHA,  // 第二个基块的第一个输入位置
            b->coeffs + 4 * CTRU_ALPHA * i + 2 * CTRU_ALPHA,  // 第二个基块的第二个输入位置
            -zetas[64 + i]);  // 使用负zeta值
  }
}

// 多项式基求逆：在NTT域中计算多项式的基逆，b = a^(-1)
// b: 输出的逆多项式指针
// a: 输入的多项式指针
// 返回值：成功返回0，失败返回非0值
int poly_baseinv(poly *b, const poly *a)
{
  int i;  // 循环计数器
  int r = 0;  // 返回值累加器

  for (i = 0; i < CTRU_NTT_N / 4; ++i)  // 循环处理每个基块
  {
    r += baseinv(b->coeffs + 4 * CTRU_ALPHA * i,  // 第一个基块的输出位置
                 a->coeffs + 4 * CTRU_ALPHA * i,  // 第一个基块的输入位置
                 zetas[64 + i]);  // 使用zeta值
    r += baseinv(b->coeffs + 4 * CTRU_ALPHA * i + 2 * CTRU_ALPHA,  // 第二个基块的输出位置
                 a->coeffs + 4 * CTRU_ALPHA * i + 2 * CTRU_ALPHA,  // 第二个基块的输入位置
                 -zetas[64 + i]);  // 使用负zeta值
  }
  return r;  // 返回累加结果
}

// 多项式采样：从字节缓冲区生成多项式
// a: 输出的多项式指针
// buf: 输入的字节缓冲区（长度为CTRU_N/2）
void poly_sample(poly *a, const unsigned char buf[CTRU_N / 2])
{
  cbd2(a, buf);  // 使用CBD2采样生成多项式
}

// 多项式分割：将多项式分割成多个部分（用于NTT处理）
// b: 输出的分割后多项式指针
// a: 输入的多项式指针
void poly_split(poly *b, const poly *a)
{
  int i;  // 循环计数器
  int16_t b0[CTRU_NTT_N], b1[CTRU_NTT_N];  // 临时数组
  int16_t b2[CTRU_NTT_N];  // 临时数组

  for (i = 0; i < CTRU_NTT_N; i++)  // 提取每个部分的系数
  {
    b0[i] = a->coeffs[CTRU_ALPHA * i];  // 提取第一个部分的系数
    b1[i] = a->coeffs[CTRU_ALPHA * i + 1];  // 提取第二个部分的系数
    b2[i] = a->coeffs[CTRU_ALPHA * i + 2];  // 提取第三个部分的系数
  }

  for (i = 0; i < CTRU_NTT_N; i++)  // 重新排列系数
  {
    b->coeffs[i] = b0[i];  // 第一部分放在前面
    b->coeffs[CTRU_NTT_N + i] = b1[i];  // 第二部分放在中间
    b->coeffs[2 * CTRU_NTT_N + i] = b2[i];  // 第三部分放在后面
  }
}

// 多项式合并：将多个部分合并成多项式（用于NTT处理）
// b: 输出的合并后多项式指针
// a: 输入的分割后多项式指针
void poly_combine(poly *b, const poly *a)
{
  unsigned int i;  // 循环计数器
  int16_t b0[CTRU_NTT_N], b1[CTRU_NTT_N];  // 临时数组
  int16_t b2[CTRU_NTT_N];  // 临时数组

  for (i = 0; i < CTRU_NTT_N; i++)  // 提取每个部分
  {
    b0[i] = a->coeffs[i];  // 提取第一部分
    b1[i] = a->coeffs[CTRU_NTT_N + i];  // 提取第二部分
    b2[i] = a->coeffs[2 * CTRU_NTT_N + i];  // 提取第三部分
  }

  for (i = 0; i < CTRU_NTT_N; i++)  // 重新排列系数
  {
    b->coeffs[CTRU_ALPHA * i] = b0[i];  // 第一个部分的系数
    b->coeffs[CTRU_ALPHA * i + 1] = b1[i];  // 第二个部分的系数
    b->coeffs[CTRU_ALPHA * i + 2] = b2[i];  // 第三个部分的系数
  }
}

#if (CTRU_Q2 != CTRU_Q)  // 如果密文模数不等于明文模数
#define N CTRU_N  // 定义N为CTRU_N

// 朴素多项式乘法（模q2）：在模Q的有限域中计算c = a * b
// c: 输出的结果多项式指针
// a: 输入的第一个多项式指针
// b: 输入的第二个多项式指针
// Q: 模数
static void poly_naivemul_q2(poly *c, const poly *a, const poly *b, const int Q)
{
  unsigned int i, j;  // 循环计数器
  int16_t r[2 * N] = {0};  // 临时结果数组（初始化为0）

  for (i = 0; i < N; i++)  // 计算多项式乘法的所有项
    for (j = 0; j < N; j++)  // 遍历所有系数对
    {
      r[i + j] += (int16_t)(a->coeffs[i] * b->coeffs[j]);  // 累加乘积
    }

  for (i = 3 * N / 2; i < 2 * N - 1; i++)  // 处理高次项（使用负循环卷积）
  {
    r[i - N / 2] = (r[i - N / 2] + r[i]);  // 累加到对应位置
    r[i - N] = (r[i - N] - r[i]);  // 减去对应位置
  }
  for (i = N; i < 3 * N / 2; i++)  // 处理中间项
  {
    r[i - N / 2] = (r[i - N / 2] + r[i]);  // 累加到对应位置
    r[i - N] = (r[i - N] - r[i]);  // 减去对应位置
  }

  for (i = 0; i < N; i++)  // 将结果约简到模Q范围内
    c->coeffs[i] = r[i] & (Q - 1);  // 使用位掩码进行模运算
}
#endif  // 结束条件编译

// 多项式编码压缩：将消息编码并压缩到多项式中
// c: 输出的编码多项式指针
// sigma: 输入的sigma多项式指针
// msg: 输入的消息数组
void poly_encode_compress(poly *c,
                          const poly *sigma,
                          const unsigned char *msg)
{
  unsigned int i, j;  // 循环计数器
  int16_t mask;  // 掩码变量
  uint8_t mh[CTRU_N / 8];  // 编码后的消息数组
  uint8_t tmp;  // 临时变量
  int16_t t;  // 临时变量

  for (i = 0; i < CTRU_MSGBYTES; i++)  // 对每个消息字节进行编码
  {
    tmp = msg[i] & 0xF;  // 提取低4位
    mh[2 * i] = encode_e8(tmp);  // 编码低4位

    tmp = (msg[i] >> 4) & 0xF;  // 提取高4位
    mh[2 * i + 1] = encode_e8(tmp);  // 编码高4位
  }

  for (i = 0; i < CTRU_N / 8; i++)  // 对每个8系数块进行压缩
  {
    for (j = 0; j < 8; j++)  // 对每个系数进行处理
    {
      mask = -(int16_t)((mh[i] >> j) & 1);  // 根据消息位生成掩码
      t = ((((int32_t)sigma->coeffs[8 * i + j] + (mask & ((CTRU_Q + 1) >> 1))) << CTRU_LOGQ2) + (CTRU_Q >> 1)) / CTRU_Q;  // 计算压缩后的系数
      c->coeffs[8 * i + j] = t & (CTRU_Q2 - 1);  // 约简到模q2范围内
    }
  }
}

// 多项式解码：从多项式中解码出消息
// msg: 输出的消息数组
// c: 输入的编码多项式指针
// f: 输入的f多项式指针（私钥的一部分）
void poly_decode(unsigned char *msg,
                 const poly *c,
                 const poly *f)
{
  unsigned int i, j;  // 循环计数器
  poly mp;  // 临时多项式
  uint32_t tmp_mp[8];  // 临时数组

  poly_naivemul_q2(&mp, c, f, CTRU_Q2);  // 计算mp = c * f（模q2）

  for (i = 0; i < CTRU_MSGBYTES; i++)  // 初始化消息数组
  {
    msg[i] = 0;  // 清零
  }

  for (i = 0; i < CTRU_N / 8; i++)  // 对每个8系数块进行解码
  {
    for (j = 0; j < 8; j++)  // 提取每个系数
    {
      tmp_mp[j] = (uint32_t)mp.coeffs[8 * i + j];  // 转换为32位整数
    }
    msg[i >> 1] |= decode_e8(tmp_mp) << ((i & 1) << 2);  // 解码并写入消息数组
  }
}
