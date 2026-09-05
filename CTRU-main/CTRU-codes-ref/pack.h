#ifndef PACK_H  // 防止头文件重复包含的保护宏
#define PACK_H  // 定义打包/解包头文件宏

#include <stdint.h>  // 包含标准整数类型定义
#include "poly.h"  // 包含多项式定义
#include "params.h"  // 包含参数定义

// 打包公钥：将多项式打包成字节数组
// r: 输出的字节数组
// a: 输入的多项式指针
void pack_pk(unsigned char *r, const poly *a);

// 解包公钥：从字节数组中解包出多项式
// r: 输出的多项式指针
// a: 输入的字节数组
void unpack_pk(poly *r, const unsigned char *a);

// 打包私钥：将多项式打包成字节数组
// r: 输出的字节数组
// a: 输入的多项式指针
void pack_sk(unsigned char *r, const poly *a);

// 解包私钥：从字节数组中解包出多项式
// r: 输出的多项式指针
// a: 输入的字节数组
void unpack_sk(poly *r, const unsigned char *a);

// 打包密文：将多项式打包成字节数组
// r: 输出的字节数组
// a: 输入的多项式指针
void pack_ct(unsigned char *r, const poly *a);

// 解包密文：从字节数组中解包出多项式
// r: 输出的多项式指针
// a: 输入的字节数组
void unpack_ct(poly *r, const unsigned char *a);

#endif  // 结束头文件保护宏