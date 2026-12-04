#ifndef NTRU_H  // 防止头文件重复包含的保护宏
#define NTRU_H  // 定义CTRU/NTRU头文件宏

#include "poly.h"  // 包含多项式相关定义

// CTRU密钥生成函数：生成公钥和私钥
// pk: 输出的公钥数组
// sk: 输出的私钥数组
// coins: 输入的随机数数组（长度为CTRU_N）
// 返回值：成功返回0，失败返回非0值
int ctru_keygen(unsigned char pk[CTRU_PKE_PUBLICKEYBYTES],
                unsigned char sk[CTRU_PKE_SECRETKEYBYTES],
                const unsigned char coins[CTRU_N]);
                
// CTRU加密函数：使用公钥加密消息
// ct: 输出的密文数组
// pk: 输入的公钥数组
// m: 输入的消息数组
// coins: 输入的随机数数组（长度为CTRU_N）
void ctru_enc(unsigned char ct[CTRU_PKE_CIPHERTEXTBYTES],
              const unsigned char pk[CTRU_PKE_PUBLICKEYBYTES],
              const unsigned char m[CTRU_MSGBYTES],
              const unsigned char coins[CTRU_N]);

// CTRU解密函数：使用私钥解密密文
// m: 输出的消息数组
// ct: 输入的密文数组
// sk: 输入的私钥数组
void ctru_dec(unsigned char m[CTRU_MSGBYTES],
              const unsigned char ct[CTRU_PKE_CIPHERTEXTBYTES],
              const unsigned char sk[CTRU_PKE_SECRETKEYBYTES]);

#endif  // 结束头文件保护宏
