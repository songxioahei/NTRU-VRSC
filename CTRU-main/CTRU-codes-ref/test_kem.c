#include <stdint.h>  // 包含标准整数类型定义
#include <stdio.h>  // 包含标准输入输出定义
#include <string.h>  // 包含字符串操作定义
#include "params.h"  // 包含参数定义
#include "kem.h"  // 包含KEM函数声明

#define NTESTS 10000  // 定义测试次数为10000

// 测试KEM功能：测试密钥生成、封装和解封装的正确性
void test_kem()
{
  unsigned int i, j;  // 循环计数器
  unsigned char k1[CTRU_SHAREDKEYBYTES], k2[CTRU_SHAREDKEYBYTES];  // 两个共享密钥数组
  unsigned char pk[CTRU_KEM_PUBLICKEYBYTES], sk[CTRU_KEM_SECRETKEYBYTES];  // 公钥和私钥数组
  unsigned char ct[CTRU_KEM_CIPHERTEXTBYTES];  // 密文数组

  for (i = 0; i < NTESTS; i++)  // 循环NTESTS次
  {
    crypto_kem_keygen(pk, sk);  // 生成密钥对
    crypto_kem_encaps(ct, k1, pk);  // 使用公钥封装共享密钥k1
    crypto_kem_decaps(k2, ct, sk);  // 使用私钥解封装得到共享密钥k2

    for (j = 0; j < CTRU_SHAREDKEYBYTES; j++)  // 比较两个共享密钥
      if (k1[j] != k2[j])  // 如果密钥不匹配
      {
        printf("Round %d. Failure: Keys dont match: %hhx != %hhx!\n", i, k1[j], k2[j]);  // 打印错误信息
        return;  // 返回
      }
  }

  printf("CTRU-%d-KEM is correct!\n", CTRU_N);  // 打印成功信息

  printf("Test %d times.\n\n", NTESTS);  // 打印测试次数
  printf("CTRU_N = %d, CTRU_Q = %d, CTRU_Q2 = %d\n", CTRU_N, CTRU_Q, CTRU_Q2);  // 打印参数
  printf("KEM size: pk = %d bytes, ct = %d bytes\n\n",
         CTRU_KEM_PUBLICKEYBYTES, CTRU_KEM_CIPHERTEXTBYTES);  // 打印密钥和密文大小
}

// 主函数：程序入口
int main()
{
  test_kem();  // 调用测试函数
  return 0;  // 返回0表示成功
}
