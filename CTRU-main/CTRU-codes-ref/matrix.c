#include <stdio.h>  // 包含标准输入输出定义
#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义
#include "matrix.h"  // 包含矩阵函数声明
#include "reduce.h"  // 包含约简函数

// 生成系数矩阵：根据系数数组和zeta值生成循环矩阵
// matrix: 输出的矩阵数组（CTRU_MATRIX_N x CTRU_MATRIX_N）
// coeffs: 输入的系数数组（长度为CTRU_MATRIX_N）
// zeta: 输入的zeta参数
static void gen_coeff_matrix(int16_t matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], const int16_t coeffs[CTRU_MATRIX_N], const int16_t zeta)
{
    int16_t i, j, k;  // 循环计数器
    for (k = 0; k < CTRU_MATRIX_N; k++)  // 遍历每一行
    {
        for (j = 0; j < CTRU_MATRIX_N; j++)  // 遍历每一列
        {
            for (i = 0; i < CTRU_MATRIX_N; i++)  // 查找满足条件的系数
            {
                if ((i + j) % CTRU_MATRIX_N == k)  // 如果(i+j) mod N = k
                {
                    matrix[k * CTRU_MATRIX_N + j] = coeffs[i];  // 设置矩阵元素
                    if ((i + j) >= CTRU_MATRIX_N)  // 如果需要循环
                    {
                        matrix[k * CTRU_MATRIX_N + j] = fqmul(matrix[k * CTRU_MATRIX_N + j], zeta);  // 乘以zeta
                    }
                    continue;  // 继续下一列
                }
            }
        }
    }
}

// 替换列：将矩阵的第i列替换为单位向量
// output_matrix: 输出的矩阵数组
// input_matrix: 输入的矩阵数组
// i: 要替换的列索引
static void replace_column(int16_t output_matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], int16_t input_matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], int16_t i)
{
    int16_t j, k = 0;  // 循环计数器和输出索引
    for (j = 0; j < CTRU_MATRIX_N; j++)  // 处理第一行
    {
        if (j == i)  // 如果是第i列
        {
            output_matrix[k] = 1;  // 设置为1（单位向量）
            k++;  // 递增输出索引
            continue;  // 继续下一列
        }
        output_matrix[k] = input_matrix[j];  // 复制原值
        k++;  // 递增输出索引
    }
    for (j = CTRU_MATRIX_N; j < CTRU_MATRIX_N * CTRU_MATRIX_N; j++)  // 处理剩余行
    {
        if ((j % CTRU_MATRIX_N) == i)  // 如果是第i列
        {
            output_matrix[k] = 0;  // 设置为0
            k++;  // 递增输出索引
            continue;  // 继续下一列
        }
        output_matrix[k] = input_matrix[j];  // 复制原值
        k++;  // 递增输出索引
    }
}

// 生成子矩阵：从输入矩阵中生成去掉第i列的子矩阵
// output_matrix: 输出的子矩阵数组
// input_matrix: 输入的矩阵数组
// m: 矩阵维度
// i: 要删除的列索引
static void gen_child_matrix(int16_t output_matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], int16_t input_matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], int16_t m, int16_t i)
{
    int16_t j, k = 0;  // 循环计数器和输出索引
    for (j = m; j < m * m; j++)  // 遍历矩阵元素
    {
        if ((j % m) == i)  // 如果是第i列
            continue;  // 跳过
        output_matrix[k] = input_matrix[j];  // 复制元素
        k++;  // 递增输出索引
    }
}

// 计算行列式：递归计算矩阵的行列式
// matrix: 输入的矩阵数组
// m: 矩阵维度
// 返回值：行列式值
static int16_t compute_det(int16_t matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], int16_t m)
{
    int16_t det = 0, sign = 1;  // 行列式值和符号
    int16_t child[CTRU_MATRIX_N * CTRU_MATRIX_N];  // 子矩阵

    for (int16_t i = 0; i < m; i++)  // 按第一行展开
    {
        gen_child_matrix(child, matrix, m, i);  // 生成子矩阵
        if ((((int16_t)sign) >> 15) & 1)  // 如果符号为负
            det -= fqmul(matrix[i], compute_det(child, m - 1));  // 减去
        else  // 如果符号为正
            det += fqmul(matrix[i], compute_det(child, m - 1));  // 加上
        sign = -sign;  // 改变符号
    }
    if (m == 0)  // 如果矩阵为空
        det = 1;  // 返回1
    return det;  // 返回行列式值
}

// 计算替换矩阵的行列式：计算去掉第i列后的矩阵的行列式
// replace_matrix: 输入的替换矩阵数组
// i: 列索引
// 返回值：行列式值
static int16_t compute_det_of_replace_matrix(int16_t replace_matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], int16_t i)
{
    int16_t child[CTRU_MATRIX_N * CTRU_MATRIX_N];  // 子矩阵
    gen_child_matrix(child, replace_matrix, CTRU_MATRIX_N, i);  // 生成子矩阵
    return compute_det(child, CTRU_MATRIX_N - 1);  // 计算子矩阵的行列式
}

// 计算基逆矩阵：计算矩阵a的逆矩阵，结果存储在b中（使用Cramer法则）
// b: 输出的逆矩阵数组
// a: 输入的矩阵数组
// zeta: 输入的zeta参数
// 返回值：成功返回0，失败返回非0值
int compute_baseinv(int16_t b[CTRU_MATRIX_N], const int16_t a[CTRU_MATRIX_N], int16_t zeta)
{
    int16_t matrix[CTRU_MATRIX_N * CTRU_MATRIX_N], replace_matrix[CTRU_MATRIX_N * CTRU_MATRIX_N];  // 矩阵数组
    int16_t i, det = 0, sign = 1;  // 循环计数器、行列式和符号
    int r;  // 返回值

    gen_coeff_matrix(matrix, a, zeta);  // 生成系数矩阵

    for (i = 0; i < CTRU_MATRIX_N; i++)  // 计算每个逆矩阵元素
    {
        replace_column(replace_matrix, matrix, i);  // 替换第i列
        if ((((int16_t)sign) >> 15) & 1)  // 如果符号为负
            b[i] = -compute_det_of_replace_matrix(replace_matrix, i);  // 计算负值
        else  // 如果符号为正
            b[i] = compute_det_of_replace_matrix(replace_matrix, i);  // 计算正值
        sign = -sign;  // 改变符号
    }
    for (i = 1; i < CTRU_MATRIX_N; i++)  // 计算行列式
        det += fqmul(a[CTRU_MATRIX_N - i], b[i]);  // 累加
    det = fqmul(det, zeta);  // 乘以zeta
    det += fqmul(a[0], b[0]);  // 加上第一项

    det = fqinv(det);  // 计算行列式的逆

    for (i = 0; i < CTRU_MATRIX_N; i++)  // 归一化
        b[i] = fqmul(b[i], det);  // 乘以行列式的逆

    r = (uint16_t)det;  // 转换为无符号整数
    r = (uint32_t)(-r) >> 31;  // 检查是否为零
    return r - 1;  // 返回结果（0表示成功，-1表示失败）
}
