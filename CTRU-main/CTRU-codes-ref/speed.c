#include <stddef.h>  // 包含标准定义（size_t等）
#include <stdint.h>  // 包含标准整数类型定义
#include <stdlib.h>  // 包含标准库定义（qsort等）
#include <stdio.h>  // 包含标准输入输出定义
#include "cpucycles.h"  // 包含CPU周期计数函数
#include "speed.h"  // 包含速度测试函数声明

// 比较两个64位无符号整数：用于qsort排序
// a: 第一个整数的指针
// b: 第二个整数的指针
// 返回值：如果a<b返回-1，如果a>b返回1，如果a==b返回0
static int cmp_uint64(const void *a, const void *b) {
  if(*(uint64_t *)a < *(uint64_t *)b) return -1;  // a小于b
  if(*(uint64_t *)a > *(uint64_t *)b) return 1;  // a大于b
  return 0;  // a等于b
}

// 计算中位数：计算数组的中位数
// l: 输入的数组指针
// llen: 数组长度
// 返回值：中位数
static uint64_t median(uint64_t *l, size_t llen) {
  qsort(l,llen,sizeof(uint64_t),cmp_uint64);  // 对数组进行排序

  if(llen%2) return l[llen/2];  // 如果长度为奇数，返回中间值
  else return (l[llen/2-1]+l[llen/2])/2;  // 如果长度为偶数，返回两个中间值的平均值
}

// 计算平均值：计算数组的平均值
// t: 输入的数组指针
// tlen: 数组长度
// 返回值：平均值
static uint64_t average(uint64_t *t, size_t tlen) {
  size_t i;  // 循环计数器
  uint64_t acc=0;  // 累加器

  for(i=0;i<tlen;i++)  // 累加所有值
    acc += t[i];  // 累加

  return acc/tlen;  // 返回平均值
}

// 打印性能测试结果：打印测试名称和计时结果数组的统计信息
// s: 输入的测试名称字符串
// t: 输入的计时结果数组指针
// tlen: 输入的数组长度
void print_results(const char *s, uint64_t *t, size_t tlen) {
  size_t i;  // 循环计数器
  static uint64_t overhead = -1;  // 静态变量：CPU周期计数开销（只计算一次）

  if(tlen < 2) {  // 如果数组长度小于2
    fprintf(stderr, "ERROR: Need a least two cycle counts!\n");  // 打印错误信息
    return;  // 返回
  }

  if(overhead  == (uint64_t)-1)  // 如果开销还未计算
    overhead = cpucycles_overhead();  // 计算开销

  tlen--;  // 减少长度（因为要计算差值）
  for(i=0;i<tlen;++i)  // 计算每次操作的周期数
    t[i] = t[i+1] - t[i] - overhead;  // 计算差值并减去开销

  printf("%s\n", s);  // 打印测试名称
  printf("median: %llu cycles/ticks\n", (unsigned long long)median(t, tlen));  // 打印中位数
  printf("average: %llu cycles/ticks\n", (unsigned long long)average(t, tlen));  // 打印平均值
  printf("\n");  // 打印空行
}
