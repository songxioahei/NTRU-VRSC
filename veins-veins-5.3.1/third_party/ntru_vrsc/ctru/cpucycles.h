#ifndef CPUCYCLES_H  // 防止头文件重复包含的保护宏
#define CPUCYCLES_H  // 定义CPU周期计数头文件宏

#include <stdint.h>  // 包含标准整数类型定义

#ifdef USE_RDPMC  /* 如果定义了USE_RDPMC（需要执行 echo 2 > /sys/devices/cpu/rdpmc） */

// 使用RDPMC指令读取CPU周期数（性能计数器方法）
static inline uint64_t cpucycles(void) {
  const uint32_t ecx = (1U << 30) + 1;  // 设置ECX寄存器为(1<<30)+1
  uint64_t result;  // 存储结果的64位整数

  // 内联汇编：使用rdpmc指令读取性能计数器，并将结果组合成64位
  __asm__ volatile ("rdpmc; shlq $32,%%rdx; orq %%rdx,%%rax"
    : "=a" (result) : "c" (ecx) : "rdx");

  return result;  // 返回CPU周期数
}

#else  // 否则使用RDTSC指令

// 使用RDTSC指令读取CPU时间戳计数器（默认方法）
static inline uint64_t cpucycles(void) {
  uint64_t result;  // 存储结果的64位整数

  // 内联汇编：使用rdtsc指令读取时间戳计数器，并将结果组合成64位
  __asm__ volatile ("rdtsc; shlq $32,%%rdx; orq %%rdx,%%rax"
    : "=a" (result) : : "%rdx");

  return result;  // 返回CPU周期数
}

#endif  // 结束条件编译

// 计算CPU周期计数的开销：测量调用cpucycles()函数本身的开销
// 返回值：开销的周期数
uint64_t cpucycles_overhead(void);

#endif  // 结束头文件保护宏
