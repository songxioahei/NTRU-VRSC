#ifndef CBD_H  // 防止头文件重复包含的保护宏
#define CBD_H  // 定义CBD（中心二项分布）头文件宏

#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义
#include "poly.h"  // 包含多项式定义

// CBD2采样函数：从字节缓冲区生成中心二项分布的多项式
// r: 输出的多项式指针
// buf: 输入的字节缓冲区（长度为CTRU_N/2=384）
void cbd2(poly *r, const uint8_t buf[CTRU_N / 2]);

#endif  // 结束头文件保护宏
