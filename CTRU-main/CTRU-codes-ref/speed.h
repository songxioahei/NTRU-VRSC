#ifndef PRINT_SPEED_H  // 防止头文件重复包含的保护宏
#define PRINT_SPEED_H  // 定义速度打印头文件宏

#include <stddef.h>  // 包含标准定义（size_t等）
#include <stdint.h>  // 包含标准整数类型定义

// 打印性能测试结果：打印测试名称和计时结果数组的统计信息
// s: 输入的测试名称字符串
// t: 输入的计时结果数组指针
// tlen: 输入的数组长度
void print_results(const char *s, uint64_t *t, size_t tlen);

#endif  // 结束头文件保护宏
