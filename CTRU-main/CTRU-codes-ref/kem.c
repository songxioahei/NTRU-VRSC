#include <stddef.h>  // 包含标准定义（size_t等）
#include "randombytes.h"  // 包含随机字节生成函数
#include "crypto_stream.h"  // 包含加密流生成函数
#include "params.h"  // 包含参数定义
#include "ctru.h"  // 包含CTRU加密原语
#include "poly.h"  // 包含多项式操作
#include "sha2.h"  // 包含SHA-2哈希函数
#include "pack.h"  // 包含打包/解包操作

static const unsigned char nonce[16] = {0};  // 静态常量：16字节的零随机数（一次性数字）
#define hash_h(OUT, IN, INBYTES) sha512(OUT, IN, INBYTES);  // 定义哈希宏：使用SHA-512进行哈希

// KEM密钥生成函数：生成KEM公钥和私钥对
// pk: 输出的公钥指针
// sk: 输出的私钥指针
// 返回值：成功返回0，失败返回非0值
int crypto_kem_keygen(unsigned char *pk,
                      unsigned char *sk)
{
  unsigned int i;  // 循环计数器
  unsigned char coins[CTRU_N];  // 随机数数组，长度为CTRU_N

  do  // 循环直到密钥生成成功
  {
    randombytes(coins, CTRU_SEEDBYTES);  // 生成CTRU_SEEDBYTES字节的随机种子
    crypto_stream(coins, CTRU_N, nonce, coins);  // 使用种子生成CTRU_N字节的加密流作为随机数
  } while (ctru_keygen(pk, sk, coins));  // 如果密钥生成失败（返回非0），则重试

  for (i = 0; i < CTRU_PKE_PUBLICKEYBYTES; ++i)  // 将公钥复制到私钥中
    sk[i + CTRU_PKE_SECRETKEYBYTES] = pk[i];  // 在私钥的PKE私钥部分之后存储公钥

  randombytes(sk + CTRU_PKE_SECRETKEYBYTES + CTRU_PKE_PUBLICKEYBYTES, CTRU_SEEDBYTES);  // 在私钥末尾生成并存储随机种子

  return 0;  // 返回成功
}

// KEM封装函数：使用公钥封装共享密钥
// ct: 输出的密文指针
// k: 输出的共享密钥指针
// pk: 输入的公钥指针
// 返回值：成功返回0，失败返回非0值
int crypto_kem_encaps(unsigned char *ct,
                      unsigned char *k,
                      const unsigned char *pk)
{
  unsigned int i;  // 循环计数器
  unsigned char buf[CTRU_SHAREDKEYBYTES + CTRU_N], m[CTRU_PREFIXHASHBYTES + CTRU_MSGBYTES];  // 缓冲区数组

  randombytes(buf, CTRU_SEEDBYTES);  // 生成CTRU_SEEDBYTES字节的随机种子
  crypto_stream(m + CTRU_PREFIXHASHBYTES, CTRU_MSGBYTES, nonce, buf);  // 使用种子生成消息

  for (i = 0; i < CTRU_PREFIXHASHBYTES; ++i)  // 将公钥的前CTRU_PREFIXHASHBYTES字节复制到消息前缀
    m[i] = pk[i];  // 复制公钥字节

  hash_h(buf, m, CTRU_PREFIXHASHBYTES + CTRU_MSGBYTES);  // 对消息进行哈希，结果存储在buf中
  crypto_stream(buf + CTRU_SHAREDKEYBYTES, CTRU_N, nonce, buf + CTRU_SHAREDKEYBYTES);  // 使用哈希值生成加密流作为随机数

  ctru_enc(ct, pk, m + CTRU_PREFIXHASHBYTES, buf + CTRU_SHAREDKEYBYTES);  // 使用公钥加密消息

  for (i = 0; i < CTRU_SHAREDKEYBYTES; ++i)  // 将共享密钥复制到输出
    k[i] = buf[i];  // 复制共享密钥字节

  return 0;  // 返回成功
}

// KEM解封装函数：使用私钥从密文中提取共享密钥
// k: 输出的共享密钥指针
// ct: 输入的密文指针
// sk: 输入的私钥指针
// 返回值：成功返回0，失败返回非0值
int crypto_kem_decaps(unsigned char *k,
                      const unsigned char *ct,
                      const unsigned char *sk)
{
  unsigned int i;  // 循环计数器
  unsigned char buf[CTRU_SHAREDKEYBYTES + CTRU_N], buf2[CTRU_SHAREDKEYBYTES * 2], m[CTRU_PREFIXHASHBYTES + CTRU_MSGBYTES];  // 缓冲区数组
  unsigned char ct2[CTRU_PKE_CIPHERTEXTBYTES + CTRU_SEEDBYTES + CTRU_PREFIXHASHBYTES];  // 临时密文缓冲区
  int16_t t;  // 临时变量，用于比较
  int32_t fail;  // 失败标志

  ctru_dec(m + CTRU_PREFIXHASHBYTES, ct, sk);  // 使用私钥解密密文，得到消息

  for (i = 0; i < CTRU_PREFIXHASHBYTES; ++i)  // 从私钥中复制公钥前缀到消息前缀
    m[i] = sk[i + CTRU_PKE_SECRETKEYBYTES];  // 复制公钥字节

  hash_h(buf, m, CTRU_PREFIXHASHBYTES + CTRU_MSGBYTES);  // 对消息进行哈希
  crypto_stream(buf + CTRU_SHAREDKEYBYTES, CTRU_N, nonce, buf + CTRU_SHAREDKEYBYTES);  // 使用哈希值生成加密流

  ctru_enc(ct2, sk + CTRU_PKE_SECRETKEYBYTES, m + CTRU_PREFIXHASHBYTES, buf + CTRU_SHAREDKEYBYTES);  // 重新加密消息以验证

  t = 0;  // 初始化比较变量
  for (i = 0; i < CTRU_PKE_CIPHERTEXTBYTES; ++i)  // 比较原始密文和重新加密的密文
    t |= ct[i] ^ ct2[i];  // 逐字节异或并累积结果

  fail = (uint16_t)t;  // 将结果转换为16位无符号整数
  fail = (-fail) >> 31;  // 如果t非零，fail为1；否则为0

  for (i = 0; i < CTRU_PREFIXHASHBYTES; ++i)  // 构建用于哈希的缓冲区
    ct2[i] = sk[i + CTRU_PKE_SECRETKEYBYTES];  // 复制公钥前缀
  for (i = 0; i < CTRU_SEEDBYTES; ++i)  // 复制种子
    ct2[i + CTRU_PREFIXHASHBYTES] = sk[i + CTRU_PKE_SECRETKEYBYTES + CTRU_PKE_PUBLICKEYBYTES];  // 复制种子字节
  for (i = 0; i < CTRU_PKE_CIPHERTEXTBYTES; ++i)  // 复制密文
    ct2[i + CTRU_PREFIXHASHBYTES + CTRU_SEEDBYTES] = ct[i];  // 复制密文字节
  hash_h(buf2, ct2, CTRU_PKE_CIPHERTEXTBYTES + CTRU_SEEDBYTES + CTRU_PREFIXHASHBYTES);  // 对缓冲区进行哈希

  for (i = 0; i < CTRU_SHAREDKEYBYTES; ++i)  // 根据失败标志选择共享密钥
    k[i] = buf[i] ^ ((-fail) & (buf[i] ^ buf2[i]));  // 如果失败，使用buf2；否则使用buf

  return fail;  // 返回失败标志
}
