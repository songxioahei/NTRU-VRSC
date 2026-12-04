#ifndef CRYPTO_STREAM_H  // 防止头文件重复包含的保护宏
#define CRYPTO_STREAM_H  // 定义加密流头文件宏

// 加密流生成函数：使用密钥和随机数生成加密流
// out: 输出的加密流字节数组指针
// len: 需要生成的加密流长度
// nonce: 输入的16字节随机数（一次性数字）
// key: 输入的32字节密钥
// 返回值：成功返回0，失败返回非0值
int crypto_stream(unsigned char *out,
                  unsigned long long len,
                  const unsigned char nonce[16],
                  const unsigned char key[32]);

#endif  // 结束头文件保护宏
