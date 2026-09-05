#ifndef SHA_2_H  // 防止头文件重复包含的保护宏
#define SHA_2_H  // 定义SHA-2哈希函数头文件宏

#include <stddef.h>  // 包含标准定义（size_t等）
#include <stdint.h>  // 包含标准整数类型定义

// SHA-256哈希函数：计算输入数据的SHA-256哈希值
// out: 输出的32字节哈希值数组指针
// in: 输入的字节数组指针
// inlen: 输入的字节数组长度
void sha256(uint8_t *out, const uint8_t *in, size_t inlen);

// SHA-512哈希函数：计算输入数据的SHA-512哈希值
// out: 输出的64字节哈希值数组指针
// in: 输入的字节数组指针
// inlen: 输入的字节数组长度
void sha512(uint8_t *out, const uint8_t *in, size_t inlen);

#endif  // 结束头文件保护宏
