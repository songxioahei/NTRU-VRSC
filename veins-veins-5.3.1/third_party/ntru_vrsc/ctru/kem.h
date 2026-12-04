#ifndef KEM_H  // 防止头文件重复包含的保护宏
#define KEM_H  // 定义KEM（密钥封装机制）头文件宏

#include "params.h"  // 包含参数定义

// KEM密钥生成函数：生成KEM公钥和私钥
// pk: 输出的公钥指针
// sk: 输出的私钥指针
// 返回值：成功返回0，失败返回非0值
int crypto_kem_keygen(unsigned char *pk, unsigned char *sk);

// KEM封装函数：使用公钥封装共享密钥
// ct: 输出的密文指针
// k: 输出的共享密钥指针
// pk: 输入的公钥指针
// 返回值：成功返回0，失败返回非0值
int crypto_kem_encaps(unsigned char *ct,
                      unsigned char *k,
                      const unsigned char *pk);

// KEM解封装函数：使用私钥从密文中提取共享密钥
// k: 输出的共享密钥指针
// ct: 输入的密文指针
// sk: 输入的私钥指针
// 返回值：成功返回0，失败返回非0值
int crypto_kem_decaps(unsigned char *k,
                      const unsigned char *ct,
                      const unsigned char *sk);

#endif  // 结束头文件保护宏
