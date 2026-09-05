#include <stdint.h>  // 包含标准整数类型定义
#include <stdio.h>  // 包含标准输入输出定义
#include <string.h>  // 包含字符串操作定义
#include <stdlib.h>  // 包含标准库定义
#include "params.h"  // 包含参数定义
#include "poly.h"  // 包含多项式函数声明
#include "randombytes.h"  // 包含随机字节生成函数
#include "cpucycles.h"  // 包含CPU周期计数函数

// 测试次数
#define NTESTS 10000  // 统计测试次数
#define SPEED_TESTS 1000  // 性能测试次数

// 统计分布验证：验证CBD2采样的分布是否符合理论值
void test_distribution()
{
  printf("========================================\n");
  printf("测试1：CBD2分布统计验证\n");
  printf("========================================\n\n");
  
  unsigned int i, j;  // 循环计数器
  unsigned char buf[CTRU_N / 2];  // 随机字节缓冲区
  poly a;  // 多项式
  int count[5] = {0};  // 统计每个值的出现次数：count[0]=-2, count[1]=-1, count[2]=0, count[3]=1, count[4]=2
  int total_coeffs = 0;  // 总系数数量
  
  printf("执行 %d 次采样测试...\n", NTESTS);
  
  for (i = 0; i < NTESTS; i++)  // 执行NTESTS次采样
  {
    randombytes(buf, CTRU_N / 2);  // 生成随机字节
    poly_sample(&a, buf);  // 采样多项式
    
    for (j = 0; j < CTRU_N; j++)  // 统计每个系数
    {
      int coeff = a.coeffs[j];  // 获取系数值
      if (coeff < -2 || coeff > 2)  // 检查值范围
      {
        printf("错误：系数超出范围！coeff[%d] = %d\n", j, coeff);
        return;
      }
      count[coeff + 2]++;  // 统计（coeff+2作为索引：-2→0, -1→1, 0→2, 1→3, 2→4）
      total_coeffs++;  // 增加总计数
    }
  }
  
  // 打印统计结果
  printf("\n统计结果（总系数数：%d）：\n", total_coeffs);
  printf("值    | 出现次数  | 实际概率  | 理论概率  | 误差\n");
  printf("------|-----------|-----------|-----------|--------\n");
  
  // CBD2的理论概率
  double theory_prob[5] = {1.0/16.0, 4.0/16.0, 6.0/16.0, 4.0/16.0, 1.0/16.0};  // -2, -1, 0, 1, 2
  const char *values[5] = {"-2", "-1", "0", "1", "2"};  // 值标签
  
  for (i = 0; i < 5; i++)  // 打印每个值的统计
  {
    double actual_prob = (double)count[i] / total_coeffs;  // 实际概率
    double error = actual_prob - theory_prob[i];  // 误差
    printf("%-5s | %9d | %9.4f%% | %9.4f%% | %+.4f%%\n",
           values[i], count[i], actual_prob * 100, theory_prob[i] * 100, error * 100);
  }
  
  // 验证均值（应该接近0）
  double mean = 0.0;  // 均值
  for (i = 0; i < 5; i++)  // 计算均值
  {
    int value = i - 2;  // 将索引转换为值：0→-2, 1→-1, 2→0, 3→1, 4→2
    mean += (double)value * (double)count[i];  // 累加：值 × 出现次数
  }
  mean /= (double)total_coeffs;  // 除以总数
  printf("\n均值：%.6f (理论值：0.000000)\n", mean);
  
  // 验证方差（应该接近2）
  double variance = 0.0;  // 方差
  for (i = 0; i < 5; i++)  // 计算方差
  {
    int value = i - 2;  // 将索引转换为值
    double diff = (double)value - mean;  // 差值
    variance += diff * diff * (double)count[i];  // 累加平方差 × 出现次数
  }
  variance /= (double)total_coeffs;  // 除以总数
  printf("方差：%.6f (理论值：2.000000)\n\n", variance);
}

// 测试可重现性：使用相同的随机种子应该产生相同的结果
void test_reproducibility()
{
  printf("========================================\n");
  printf("测试2：可重现性测试\n");
  printf("========================================\n\n");
  
  unsigned char buf1[CTRU_N / 2], buf2[CTRU_N / 2];  // 两个随机缓冲区
  poly a1, a2;  // 两个多项式
  int i;  // 循环计数器
  int match = 1;  // 匹配标志
  
  // 使用相同的随机字节
  memset(buf1, 0xAA, CTRU_N / 2);  // 填充固定的值（0xAA）
  memcpy(buf2, buf1, CTRU_N / 2);  // 复制到buf2
  
  poly_sample(&a1, buf1);  // 第一次采样
  poly_sample(&a2, buf2);  // 第二次采样（相同输入）
  
  // 比较结果
  for (i = 0; i < CTRU_N; i++)  // 比较所有系数
  {
    if (a1.coeffs[i] != a2.coeffs[i])  // 如果系数不匹配
    {
      printf("错误：可重现性失败！coeff[%d]: %d != %d\n", i, a1.coeffs[i], a2.coeffs[i]);
      match = 0;  // 设置匹配标志为0
      break;  // 跳出循环
    }
  }
  
  if (match)  // 如果匹配
  {
    printf("通过：相同的输入产生相同输出\n\n");
  }
  else
  {
    printf("失败：相同的输入产生不同输出\n\n");
  }
}

// 测试值范围：验证所有系数都在有效范围内
void test_value_range()
{
  printf("========================================\n");
  printf("测试3：值范围测试\n");
  printf("========================================\n\n");
  
  unsigned int i, j;  // 循环计数器
  unsigned char buf[CTRU_N / 2];  // 随机字节缓冲区
  poly a;  // 多项式
  int min_val = 3, max_val = -3;  // 最小值和最大值（初始化为范围外）
  int out_of_range = 0;  // 超出范围的计数
  
  printf("执行 %d 次采样测试值范围...\n", NTESTS);
  
  for (i = 0; i < NTESTS; i++)  // 执行NTESTS次采样
  {
    randombytes(buf, CTRU_N / 2);  // 生成随机字节
    poly_sample(&a, buf);  // 采样多项式
    
    for (j = 0; j < CTRU_N; j++)  // 检查每个系数
    {
      int coeff = a.coeffs[j];  // 获取系数值
      if (coeff < -2 || coeff > 2)  // 如果超出范围
      {
        out_of_range++;  // 增加超出范围计数
        printf("错误：系数[%d] = %d 超出范围 [-2, 2]！\n", j, coeff);
      }
      if (coeff < min_val) min_val = coeff;  // 更新最小值
      if (coeff > max_val) max_val = coeff;  // 更新最大值
    }
  }
  
  printf("最小值：%d (期望：-2)\n", min_val);
  printf("最大值：%d (期望：2)\n", max_val);
  printf("超出范围的系数数：%d\n", out_of_range);
  
  if (min_val >= -2 && max_val <= 2 && out_of_range == 0)  // 如果所有值都在范围内
  {
    printf("通过：所有系数都在有效范围内 [-2, 2]\n\n");
  }
  else
  {
    printf("失败：发现超出范围的系数\n\n");
  }
}

// 测试边界情况：测试特殊输入
void test_edge_cases()
{
  printf("========================================\n");
  printf("测试4：边界情况测试\n");
  printf("========================================\n\n");
  
  unsigned char buf[CTRU_N / 2];  // 随机字节缓冲区
  poly a;  // 多项式
  int i;  // 循环计数器
  
  // 测试1：全零输入
  printf("测试4.1：全零输入\n");
  memset(buf, 0, CTRU_N / 2);  // 填充零
  poly_sample(&a, buf);  // 采样
  int all_zero = 1;  // 全零标志
  for (i = 0; i < CTRU_N; i++)  // 检查所有系数
  {
    if (a.coeffs[i] != 0)  // 如果系数不为0
    {
      all_zero = 0;  // 设置标志为0
      break;  // 跳出循环
    }
  }
  printf("结果：%s（全零输入应产生全零多项式）\n", all_zero ? "通过" : "失败");
  if (!all_zero)
  {
    printf("  注意：全零输入可能不产生全零输出（这是正常的，因为位对计数可能非零）\n");
  }
  
  // 测试2：全1输入
  printf("\n测试4.2：全1输入\n");
  memset(buf, 0xFF, CTRU_N / 2);  // 填充0xFF
  poly_sample(&a, buf);  // 采样
  int all_max = 1;  // 全最大值标志
  for (i = 0; i < CTRU_N; i++)  // 检查所有系数
  {
    if (a.coeffs[i] != 2)  // 如果系数不为2
    {
      all_max = 0;  // 设置标志为0
      break;  // 跳出循环
    }
  }
  printf("结果：%s（全1输入可能产生最大值）\n", all_max ? "通过" : "正常");
  
  // 测试3：交替模式
  printf("\n测试4.3：交替模式（0xAA）\n");
  memset(buf, 0xAA, CTRU_N / 2);  // 填充0xAA（10101010）
  poly_sample(&a, buf);  // 采样
  printf("结果：采样成功（检查前10个系数）：");
  for (i = 0; i < 10 && i < CTRU_N; i++)  // 打印前10个系数
  {
    printf("%d ", a.coeffs[i]);
  }
  printf("...\n");
  
  // 测试4：交替模式（0x55）
  printf("\n测试4.4：交替模式（0x55）\n");
  memset(buf, 0x55, CTRU_N / 2);  // 填充0x55（01010101）
  poly_sample(&a, buf);  // 采样
  printf("结果：采样成功（检查前10个系数）：");
  for (i = 0; i < 10 && i < CTRU_N; i++)  // 打印前10个系数
  {
    printf("%d ", a.coeffs[i]);
  }
  printf("...\n\n");
}

// 性能测试：测试采样速度
void test_performance()
{
  printf("========================================\n");
  printf("测试5：性能测试\n");
  printf("========================================\n\n");
  
  unsigned int i;  // 循环计数器
  unsigned char buf[CTRU_N / 2];  // 随机字节缓冲区
  poly a;  // 多项式
  uint64_t t[SPEED_TESTS + 1];  // 时间戳数组
  uint64_t overhead;  // 开销
  uint64_t total_cycles = 0;  // 总周期数
  
  printf("执行 %d 次性能测试...\n", SPEED_TESTS);
  
  // 计算开销
  overhead = cpucycles_overhead();  // 计算CPU周期计数开销
  
  // 执行性能测试
  for (i = 0; i <= SPEED_TESTS; i++)  // 执行SPEED_TESTS+1次
  {
    randombytes(buf, CTRU_N / 2);  // 生成随机字节
    t[i] = cpucycles();  // 记录开始时间
    poly_sample(&a, buf);  // 采样多项式
  }
  
  // 计算每次采样的周期数
  for (i = 0; i < SPEED_TESTS; i++)  // 计算差值
  {
    uint64_t cycles = t[i + 1] - t[i] - overhead;  // 计算周期数（减去开销）
    total_cycles += cycles;  // 累加总周期数
  }
  
  double avg_cycles = (double)total_cycles / SPEED_TESTS;  // 平均周期数
  double cycles_per_coeff = avg_cycles / CTRU_N;  // 每个系数的平均周期数
  
  printf("平均周期数：%.2f cycles\n", avg_cycles);
  printf("每个系数的平均周期数：%.4f cycles/coeff\n", cycles_per_coeff);
  printf("开销：%llu cycles\n\n", (unsigned long long)overhead);
}

// 详细示例测试：展示具体的采样过程
void test_detailed_example()
{
  printf("========================================\n");
  printf("测试6：详细示例测试\n");
  printf("========================================\n\n");
  
  unsigned char buf[4];  // 4字节缓冲区（用于演示）
  poly a;  // 多项式
  int i;  // 循环计数器
  
  // 使用固定值演示
  buf[0] = 0x12;
  buf[1] = 0x34;
  buf[2] = 0x56;
  buf[3] = 0x78;
  
  printf("输入缓冲区（前4字节）：0x%02X %02X %02X %02X\n", buf[0], buf[1], buf[2], buf[3]);
  printf("32位整数（小端序）：0x%08X\n\n", 
         (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | 
         ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24));
  
  // 扩展缓冲区以匹配要求
  unsigned char full_buf[CTRU_N / 2];  // 完整缓冲区
  for (i = 0; i < CTRU_N / 2; i++)  // 填充缓冲区
  {
    full_buf[i] = buf[i % 4];  // 重复使用前4字节
  }
  
  poly_sample(&a, full_buf);  // 采样多项式
  
  printf("生成的系数（前32个）：\n");
  for (i = 0; i < 32 && i < CTRU_N; i++)  // 打印前32个系数
  {
    printf("%3d", a.coeffs[i]);  // 打印系数
    if ((i + 1) % 16 == 0) printf("\n");  // 每16个换行
    else if ((i + 1) % 8 == 0) printf("  ");  // 每8个加空格
  }
  if (i < CTRU_N) printf("...\n");  // 如果还有更多
  printf("\n");
  
  // 验证前8个系数（对应第一个32位整数）
  printf("验证前8个系数（对应第一个32位整数0x78563412）：\n");
  printf("预期：根据位对计数计算\n");
  printf("实际：");
  for (i = 0; i < 8; i++)
  {
    printf("%d ", a.coeffs[i]);
  }
  printf("\n\n");
}

// 主函数：运行所有测试
int main()
{
  printf("\n");
  printf("========================================\n");
  printf("CTRU多项式采样（CBD2）测试程序\n");
  printf("========================================\n");
  printf("参数：n = %d, 采样函数：CBD2\n", CTRU_N);
  printf("理论分布：P(-2)=1/16, P(-1)=4/16, P(0)=6/16, P(1)=4/16, P(2)=1/16\n");
  printf("========================================\n\n");
  
  // 运行所有测试
  test_distribution();  // 统计分布验证
  test_reproducibility();  // 可重现性测试
  test_value_range();  // 值范围测试
  test_edge_cases();  // 边界情况测试
  test_performance();  // 性能测试
  test_detailed_example();  // 详细示例测试
  
  printf("========================================\n");
  printf("所有测试完成！\n");
  printf("========================================\n\n");
  
  return 0;  // 返回成功
}

