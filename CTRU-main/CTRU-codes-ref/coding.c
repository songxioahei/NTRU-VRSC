#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义
#include "reduce.h"  // 包含约简函数
#include "coding.h"  // 包含编码函数声明

// 平方函数：计算x的平方
// x: 输入的32位整数
// 返回值：x的平方
static int32_t sqr(int32_t x)
{
    return x * x;  // 返回x的平方
}

// 模q2的绝对值：计算x在模q2意义下的绝对值
// x: 输入的32位无符号整数
// 返回值：模q2的绝对值
static uint32_t abs_q2(uint32_t x)
{
    uint32_t mask = -(((CTRU_Q2 - (x << 1)) >> 31) & 1);  // 生成掩码
    return (mask & (CTRU_Q2 - x)) | ((~mask) & x);  // 返回绝对值
}

// 常量时间绝对值：计算x的绝对值（常量时间实现）
// x: 输入的32位有符号整数
// 返回值：x的绝对值
static uint32_t const_abs(int32_t x)
{
    uint32_t mask = x >> 31;  // 提取符号位
    return (x ^ mask) - mask;  // 计算绝对值
}

// 解码d8_00：使用模式00解码8个向量
// cost: 输出的代价指针
// tmp_cost: 输入的临时代价数组（8x2）
// 返回值：解码后的消息
static uint8_t decode_d8_00(uint32_t *cost, uint32_t tmp_cost[8][2])
{
    uint8_t m[2] = {0, 0}, xor_sum = 0, res;  // 消息数组、异或和、结果
    uint32_t min_diff = ~0U >> 2, r;  // 最小差值和临时变量
    uint32_t min_i = 0;  // 最小差值索引
    int i;  // 循环计数器

    *cost = 0;  // 初始化代价
    for (i = 0; i < 4; i++)  // 处理4对向量
    {
        uint32_t c[2];  // 代价数组
        c[0] = tmp_cost[i << 1][0] + tmp_cost[i << 1 | 1][0];  // 计算第一个代价
        c[1] = tmp_cost[i << 1][1] + tmp_cost[i << 1 | 1][1];  // 计算第二个代价
        r = ((c[1] - c[0]) >> 31) & 1;  // 选择较小的代价
        m[0] |= r << i;  // 设置消息位
        xor_sum ^= r;  // 更新异或和
        *cost += c[r];  // 累加代价

        uint32_t diff = c[r ^ 1] - c[r];  // 计算代价差
        r = ((diff - min_diff) >> 31) & 1;  // 检查是否更小
        min_diff = ((-r) & diff) | ((-(r ^ 1)) & min_diff);  // 更新最小差值
        min_i = ((-r) & i) | ((-(r ^ 1)) & min_i);  // 更新最小差值索引
    }
    m[1] = m[0] ^ (1 << min_i);  // 生成第二个消息
    res = m[xor_sum];  // 根据异或和选择消息
    *cost += (-xor_sum) & min_diff;  // 更新代价
    return res;  // 返回结果
}

// 解码d8_10：使用模式10解码8个向量
// cost: 输出的代价指针
// tmp_cost: 输入的临时代价数组（8x2）
// 返回值：解码后的消息
static uint8_t decode_d8_10(uint32_t *cost, uint32_t tmp_cost[8][2])
{
    uint8_t m[2] = {0, 0}, xor_sum = 0, res;  // 消息数组、异或和、结果
    uint32_t min_diff = ~0U >> 2, r;  // 最小差值和临时变量
    uint32_t min_i = 0;  // 最小差值索引
    int i;  // 循环计数器

    *cost = 0;  // 初始化代价
    for (i = 0; i < 4; i++)  // 处理4对向量
    {
        uint32_t c[2];  // 代价数组
        c[0] = tmp_cost[i << 1][1] + tmp_cost[i << 1 | 1][0];  // 计算第一个代价（交换模式）
        c[1] = tmp_cost[i << 1][0] + tmp_cost[i << 1 | 1][1];  // 计算第二个代价（交换模式）
        r = ((c[1] - c[0]) >> 31) & 1;  // 选择较小的代价
        m[0] |= r << i;  // 设置消息位
        xor_sum ^= r;  // 更新异或和
        *cost += c[r];  // 累加代价

        uint32_t diff = c[r ^ 1] - c[r];  // 计算代价差
        r = ((diff - min_diff) >> 31) & 1;  // 检查是否更小
        min_diff = ((-r) & diff) | ((-(r ^ 1)) & min_diff);  // 更新最小差值
        min_i = ((-r) & i) | ((-(r ^ 1)) & min_i);  // 更新最小差值索引
    }
    m[1] = m[0] ^ (1 << min_i);  // 生成第二个消息
    res = m[xor_sum];  // 根据异或和选择消息
    *cost += (-xor_sum) & min_diff;  // 更新代价
    return res;  // 返回结果
}

// E8解码函数：从E8向量中解码出消息
// vec: 输入的8个32位整数向量
// 返回值：解码后的消息字节
uint8_t decode_e8(uint32_t vec[8])
{
    uint32_t cost[2], r;  // 代价数组和临时变量
    uint8_t m[2], res;  // 消息数组和结果
    uint32_t tmp_cost[8][2];  // 临时代价数组
    int i;  // 循环计数器

    for (i = 0; i < 8; i++)  // 计算每个向量的代价
    {
        tmp_cost[i][0] = sqr(abs_q2(vec[i]));  // 计算第一个代价（模q2的绝对值平方）
        tmp_cost[i][1] = sqr(const_abs(vec[i] - (CTRU_Q2 >> 1)));  // 计算第二个代价（到q2/2的距离平方）
    }

    m[0] = decode_d8_00(cost + 0, tmp_cost);  // 使用模式00解码
    m[1] = decode_d8_10(cost + 1, tmp_cost);  // 使用模式10解码
    r = ((cost[1] - cost[0]) >> 31) & 1;  // 选择代价较小的模式

    res = m[r];  // 选择对应的消息
    res = ((((res ^ (res << 1)) & 0x3) | ((res >> 1) & 4)) << 1) | r;  // 重新编码

    return res;  // 返回结果
}

// E8编码函数：将消息编码为E8格式
// m: 输入的消息字节
// 返回值：编码后的字节
uint8_t encode_e8(uint8_t m)
{
    uint8_t a0 = m & 1;  // 提取第0位
    uint8_t a1 = (m >> 1) & 1;  // 提取第1位
    uint8_t a2 = (m >> 2) & 1;  // 提取第2位
    uint8_t a3 = (m >> 3) & 1;  // 提取第3位
    return ((-a1) & 0x0F) ^ ((-a2) & 0x3c) ^ ((-a3) & 0xF0) ^ ((-a0) & 0x55);  // E8编码
}