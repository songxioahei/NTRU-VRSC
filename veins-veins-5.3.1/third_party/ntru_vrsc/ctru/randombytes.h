#ifndef RANDOMBYTES_H  // 防止头文件重复包含的保护宏
#define RANDOMBYTES_H  // 定义随机字节生成头文件宏

#define _GNU_SOURCE  // 定义GNU源宏，启用GNU扩展功能

#include <unistd.h>  // 包含Unix标准定义

// 生成随机字节：生成指定长度的随机字节序列
// x: 输出的随机字节数组指针
// xlen: 需要生成的字节长度
void randombytes(unsigned char *x, unsigned long long xlen);

#endif  // 结束头文件保护宏
