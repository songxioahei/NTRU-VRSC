#ifndef CODING_H  // 防止头文件重复包含的保护宏
#define CODING_H  // 定义编码头文件宏

#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义

// E8编码函数：将消息编码为E8格式
// m: 输入的消息字节
// 返回值：编码后的字节
uint8_t encode_e8(uint8_t m);

// E8解码函数：从E8向量中解码出消息
// vec: 输入的8个32位整数向量
// 返回值：解码后的消息字节
uint8_t decode_e8(uint32_t vec[8]);

#endif  // 结束头文件保护宏