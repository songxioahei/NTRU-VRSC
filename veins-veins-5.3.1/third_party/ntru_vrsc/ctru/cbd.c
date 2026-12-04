#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义
#include "cbd.h"  // 包含CBD函数声明

// 从4字节小端序数组加载32位整数
// x: 输入的4字节数组
// 返回值：加载的32位整数
static uint32_t load32_littleendian(const uint8_t x[4])
{
  uint32_t r;  // 结果变量
  r = (uint32_t)x[0];  // 加载最低字节
  r |= (uint32_t)x[1] << 8;  // 加载第二个字节并左移8位
  r |= (uint32_t)x[2] << 16;  // 加载第三个字节并左移16位
  r |= (uint32_t)x[3] << 24;  // 加载最高字节并左移24位
  return r;  // 返回32位整数
}

// CBD2采样函数：从字节缓冲区生成中心二项分布的多项式
// r: 输出的多项式指针
// buf: 输入的字节缓冲区（长度为CTRU_N/2=384）
void cbd2(poly *r, const uint8_t buf[CTRU_N / 2])
{
  unsigned int i, j;  // 循环计数器
  uint32_t t, d;  // 临时变量
  int16_t a, b;  // 临时变量

  for (i = 0; i < CTRU_N / 8; i++)  // 循环处理每8个系数
  {
    t = load32_littleendian(buf + 4 * i);  // 从缓冲区加载32位整数
    d = t & 0x55555555;  // 提取奇数位（掩码0x55555555）
    d += (t >> 1) & 0x55555555;  // 提取偶数位并累加

    for (j = 0; j < 8; j++)  // 处理每个系数
    {
      a = (d >> (4 * j + 0)) & 0x3;  // 提取第一个2位
      b = (d >> (4 * j + 2)) & 0x3;  // 提取第二个2位
      r->coeffs[8 * i + j] = a - b;  // 计算系数为a-b（中心二项分布）
    }
  }
}
