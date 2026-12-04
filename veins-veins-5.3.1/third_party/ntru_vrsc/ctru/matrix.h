#ifndef MATRIX_H  // 防止头文件重复包含的保护宏
#define MATRIX_H  // 定义矩阵头文件宏

#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义

#define CTRU_MATRIX_N (2 * CTRU_ALPHA)  // 定义矩阵维度为2*ALPHA=6

// 计算基逆矩阵：计算矩阵a的逆矩阵，结果存储在b中
// b: 输出的逆矩阵数组
// a: 输入的矩阵数组
// zeta: 输入的zeta参数
// 返回值：成功返回0，失败返回非0值
int compute_baseinv(int16_t b[CTRU_MATRIX_N], const int16_t a[CTRU_MATRIX_N], int16_t zeta);

#endif  // 结束头文件保护宏