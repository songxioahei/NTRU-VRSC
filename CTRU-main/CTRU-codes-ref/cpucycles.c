#include <stdint.h>  // 包含标准整数类型定义
#include "cpucycles.h"  // 包含CPU周期计数函数声明

// 计算CPU周期计数的开销：测量调用cpucycles()函数本身的开销
// 返回值：开销的周期数
uint64_t cpucycles_overhead(void) {
  uint64_t t0, t1, overhead = -1LL;  // 时间戳变量和开销变量（初始化为最大值）
  unsigned int i;  // 循环计数器

  for(i=0;i<100000;i++) {  // 循环100000次以找到最小开销
    t0 = cpucycles();  // 记录开始时间
    __asm__ volatile ("");  // 空汇编指令（防止编译器优化）
    t1 = cpucycles();  // 记录结束时间
    if(t1 - t0 < overhead)  // 如果当前开销更小
      overhead = t1 - t0;  // 更新最小开销
  }

  return overhead;  // 返回最小开销
}
