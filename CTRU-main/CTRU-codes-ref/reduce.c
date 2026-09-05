#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义
#include "randombytes.h"  // 包含随机字节生成函数
#include "reduce.h"  // 包含约简函数声明

// Montgomery约简：使用Montgomery方法将32位整数约简到模q范围内
// a: 输入的32位整数
// 返回值：约简后的16位整数
int16_t montgomery_reduce(int32_t a)
{
  int32_t t;  // 临时变量
  int16_t u;  // 临时变量

  u = a * QINV;  // 计算u = a * QINV（模逆）
  t = (int32_t)u * CTRU_Q;  // 计算t = u * q
  t = a - t;  // 计算t = a - t
  t >>= 16;  // 右移16位，相当于除以2^16
  return t;  // 返回约简结果
}

// Barrett约简：使用Barrett方法将16位整数约简到模q范围内
// a: 输入的16位整数
// 返回值：约简后的16位整数
int16_t barrett_reduce(int16_t a)
{
  int32_t t;  // 临时变量

  t = v * a;  // 计算t = v * a
  t >>= 26;  // 右移26位
  t *= CTRU_Q;  // 乘以q
  return a - t;  // 返回a - t
}

// 有限域条件减法：如果a >= q，则减去q；如果a < 0，则加上q
// a: 输入的16位整数
// 返回值：约简后的16位整数（在[-q/2, q/2)范围内）
int16_t fqcsubq(int16_t a)
{
  a += (a >> 15) & CTRU_Q;  // 如果a是负数（最高位为1），则加上q
  a -= CTRU_Q;  // 减去q
  a += (a >> 15) & CTRU_Q;  // 如果结果仍为负数，则再加上q
  return a;  // 返回结果
}

// 有限域乘法：在模q的有限域中计算a * b
// a: 输入的第一个16位整数
// b: 输入的第二个16位整数
// 返回值：乘法结果的16位整数
int16_t fqmul(int16_t a, int16_t b)
{
  return montgomery_reduce((int32_t)a * b);  // 使用Montgomery约简计算a * b
}

// 有限域求逆：在模q的有限域中计算a的逆元（使用费马小定理：a^(q-2) = a^(-1)）
// a: 输入的16位整数
// 返回值：逆元的16位整数
int16_t fqinv(int16_t a)
{
  unsigned int i;  // 循环计数器
  int16_t t;  // 临时变量，存储结果

  t = a;  // 初始化t为a
  for (i = 1; i <= 11; ++i)  // 循环11次（q-2 = 3455的二进制表示有11位）
  {
    a = fqmul(a, a);  // 计算a = a^2
    if ((i != 7) && (i != 9))  // 如果当前位是1（除了第7位和第9位）
      t = fqmul(t, a);  // 将a乘到结果中
  }
  return t;  // 返回逆元
}

// 有限域均匀采样：生成模q范围内的均匀随机整数
// 返回值：均匀采样的16位整数
int16_t fquniform()
{
  int16_t r;  // 随机数变量
  do  // 循环直到生成有效的随机数
  {
    randombytes((unsigned char *)&r, 2);  // 生成2字节的随机数
    r &= 0xFFF;  // 只保留低12位（因为q=3457需要12位表示）
  } while (r >= CTRU_Q);  // 如果r >= q，则重新生成

  return r;  // 返回有效的随机数
}
