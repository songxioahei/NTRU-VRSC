#include <stddef.h>  // 包含标准定义（size_t等）
#include <stdint.h>  // 包含标准整数类型定义
#include <stdlib.h>  // 包含标准库定义
#include <stdio.h>  // 包含标准输入输出定义
#include "kem.h"  // 包含KEM函数声明
#include "params.h"  // 包含参数定义
#include "ctru.h"  // 包含CTRU函数声明
#include "poly.h"  // 包含多项式函数声明
#include "cpucycles.h"  // 包含CPU周期计数函数
#include "speed.h"  // 包含速度测试函数
#include "randombytes.h"  // 包含随机字节生成函数

#define NTESTS 10000  // 定义测试次数为10000

uint64_t t[NTESTS];  // 存储每次测试的CPU周期数

// 测试KEM速度：测试密钥生成、封装和解封装的性能
void test_speed_kem()
{
  printf("\n");  // 打印空行

  printf("CTRU-%d-%d-KEM\n\n", CTRU_N, CTRU_Q);  // 打印标题

  unsigned int i;  // 循环计数器
  unsigned char pk[CTRU_KEM_PUBLICKEYBYTES], sk[CTRU_KEM_SECRETKEYBYTES], ct[CTRU_KEM_CIPHERTEXTBYTES];  // 密钥和密文数组
  unsigned char k1[CTRU_SHAREDKEYBYTES], k2[CTRU_SHAREDKEYBYTES];  // 共享密钥数组

  for (i = 0; i < NTESTS; i++)  // 测试密钥生成性能
  {
    t[i] = cpucycles();  // 记录开始时间
    crypto_kem_keygen(pk, sk);  // 生成密钥对
  }
  print_results("ctru_kem_keygen: ", t, NTESTS);  // 打印密钥生成性能结果

  for (i = 0; i < NTESTS; i++)  // 测试封装性能
  {
    t[i] = cpucycles();  // 记录开始时间
    crypto_kem_encaps(ct, k1, pk);  // 封装共享密钥
  }
  print_results("ctru_kem_encaps: ", t, NTESTS);  // 打印封装性能结果

  for (i = 0; i < NTESTS; i++)  // 测试解封装性能
  {
    t[i] = cpucycles();  // 记录开始时间
    crypto_kem_decaps(k2, ct, sk);  // 解封装共享密钥
  }
  print_results("ctru_kem_decaps: ", t, NTESTS);  // 打印解封装性能结果
}

// 主函数：程序入口
int main()
{
  test_speed_kem();  // 调用速度测试函数
  return 0;  // 返回0表示成功
}
