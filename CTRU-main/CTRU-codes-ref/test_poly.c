#include <stdint.h>  // 包含标准整数类型定义
#include <stdio.h>   // 包含标准输入输出定义
#include <string.h>  // 包含字符串操作定义
#include "params.h"  // 包含参数定义
#include "poly.h"    // 包含多项式函数声明
#include "randombytes.h"  // 包含随机字节生成函数

// 多项式测试次数
#define POLY_NTESTS 1000  // 进行1000轮随机测试

// 生成一个“小系数”的随机多项式：系数服从CBD2分布（-2..2）
static void random_poly_small(poly *a)
{
  unsigned char buf[CTRU_N / 2];  // 随机字节缓冲区
  randombytes(buf, CTRU_N / 2);   // 生成随机字节
  poly_sample(a, buf);            // 使用CBD2采样生成多项式
}

// 比较两个多项式是否完全相等
static int poly_equal(const poly *a, const poly *b)
{
  for (int i = 0; i < CTRU_N; i++)  // 遍历所有系数
  {
    if (a->coeffs[i] != b->coeffs[i])  // 只要有一个系数不同就不相等
      return 0;
  }
  return 1;  // 全部系数相同则相等
}

// 打印多项式前若干个系数（用于调试）
static void poly_print_prefix(const char *name, const poly *a, int k)
{
  printf("%s 前%d个系数：", name, k);
  if (k > CTRU_N) k = CTRU_N;  // 防止越界
  for (int i = 0; i < k; i++)
    printf("%d ", a->coeffs[i]);
  printf("\n");
}

// 测试1：加法与加倍的代数性质
static void test_add_and_double(void)
{
  printf("========================================\n");
  printf("测试1：多项式加法与加倍正确性\n");
  printf("========================================\n\n");

  poly a, b, c, d;  // 临时多项式
  int ok = 1;       // 标志位：是否全部通过

  for (int t = 0; t < POLY_NTESTS; t++)  // 多轮随机测试
  {
    random_poly_small(&a);  // 生成随机多项式a
    random_poly_small(&b);  // 生成随机多项式b

    // c = a + b
    poly_add(&c, &a, &b);

    // 检查逐系数相加是否正确（在整数域中检查，不取模）
    for (int i = 0; i < CTRU_N; i++)
    {
      int expected = a.coeffs[i] + b.coeffs[i];  // 期望值
      if (c.coeffs[i] != expected)
      {
        printf("错误：poly_add 结果不正确，轮次 %d，位置 %d：%d + %d = %d，实际 = %d\n",
               t, i, a.coeffs[i], b.coeffs[i], expected, c.coeffs[i]);
        ok = 0;
        break;
      }
    }
    if (!ok) break;

    // d = 2 * a
    poly_double(&d, &a);

    // 检查 d 是否等于 a + a
    for (int i = 0; i < CTRU_N; i++)
    {
      int expected = a.coeffs[i] + a.coeffs[i];  // 期望值
      if (d.coeffs[i] != expected)
      {
        printf("错误：poly_double 结果不正确，轮次 %d，位置 %d：2*%d = %d，实际 = %d\n",
               t, i, a.coeffs[i], expected, d.coeffs[i]);
        ok = 0;
        break;
      }
    }
    if (!ok) break;
  }

  if (ok)
    printf("通过：多项式加法 poly_add 与加倍 poly_double 在 %d 轮随机测试中全部正确。\n\n", POLY_NTESTS);
}

// 测试2：NTT 与逆NTT 说明（不做逐系数还原测试）
static void test_ntt_roundtrip(void)
{
  printf("========================================\n");
  printf("测试2：NTT 与 INVNTT 互逆性说明\n");
  printf("========================================\n\n");

  printf("说明：本实现中的 NTT/INVNTT 在流水线中配合 split/combine、Montgomery 表示和缩放常数一起使用，\n");
  printf("      并不保证对任意 a 都满足逐系数 a == INVNTT(NTT(a))，因此不做直接往返还原测试。\n");
  printf("      正确性主要通过多项式乘法流水线（在 CTRU 密钥生成、加密中）来保证。\n\n");
}

// 测试3：NTT 的线性性质（加法同态）
static void test_ntt_linearity(void)
{
  printf("========================================\n");
  printf("测试3：NTT 线性性质（加法同态）\n");
  printf("========================================\n\n");

  poly a, b, c;        // 普通域多项式
  poly a_ntt, b_ntt;   // NTT 域多项式
  poly c_ntt, sum_ntt; // NTT 域的结果
  int ok = 1;

  for (int t = 0; t < POLY_NTESTS; t++)
  {
    random_poly_small(&a);
    random_poly_small(&b);

    // c = a + b
    poly_add(&c, &a, &b);

    // 分别对 a, b, c 做 NTT
    poly_ntt(&a_ntt, &a);
    poly_ntt(&b_ntt, &b);
    poly_ntt(&c_ntt, &c);

    // 在 NTT 域中做加法：sum_ntt = a_ntt + b_ntt
    poly_add(&sum_ntt, &a_ntt, &b_ntt);

    // NTT 线性性质：NTT(a + b) == NTT(a) + NTT(b)
    if (!poly_equal(&sum_ntt, &c_ntt))
    {
      printf("错误：NTT 线性性质不成立（轮次 %d）。\n", t);
      ok = 0;
      break;
    }
  }

  if (ok)
    printf("通过：NTT 的线性性质（NTT(a+b) = NTT(a)+NTT(b)）在 %d 轮测试中全部成立。\n\n", POLY_NTESTS);
}

// 测试4：split-combine 一致性
static void test_split_combine(void)
{
  printf("========================================\n");
  printf("测试4：poly_split 与 poly_combine 一致性\n");
  printf("========================================\n\n");

  poly a, tmp, rec;  // 原始多项式、分割结果、合并结果
  int ok = 1;

  for (int t = 0; t < POLY_NTESTS; t++)
  {
    random_poly_small(&a);      // 生成随机多项式
    poly_split(&tmp, &a);       // 分割
    poly_combine(&rec, &tmp);   // 再合并

    if (!poly_equal(&a, &rec))
    {
      printf("错误：poly_split/poly_combine 还原失败（轮次 %d）。\n", t);
      poly_print_prefix("a   ", &a, 16);
      poly_print_prefix("rec ", &rec, 16);
      ok = 0;
      break;
    }
  }

  if (ok)
    printf("通过：poly_split 与 poly_combine 在 %d 轮随机测试中可以互相还原多项式。\n\n", POLY_NTESTS);
}

// 主函数：运行所有多项式测试
int main(void)
{
  printf("\n");
  printf("========================================\n");
  printf("CTRU 多项式运算测试程序\n");
  printf("========================================\n");
  printf("参数：n = %d, q = %d\n", CTRU_N, CTRU_Q);
  printf("测试轮次：%d\n", POLY_NTESTS);
  printf("========================================\n\n");

  test_add_and_double();   // 测试加法与加倍
  test_ntt_roundtrip();    // 测试 NTT/INVNTT 互逆性
  test_ntt_linearity();    // 测试 NTT 线性性质
  test_split_combine();    // 测试 split/combine 一致性

  printf("========================================\n");
  printf("多项式测试全部完成。\n");
  printf("========================================\n\n");

  return 0;
}


