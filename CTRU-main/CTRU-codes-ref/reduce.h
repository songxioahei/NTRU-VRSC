#ifndef REDUCE_H  // 防止头文件重复包含的保护宏
#define REDUCE_H  // 定义约简运算头文件宏

#include <stdint.h>  // 包含标准整数类型定义

#define MONT 3310  // 定义Montgomery约简的常数
#define QINV 12929  // 定义q的模逆常数
#define v 19412  // 定义Barrett约简的常数

// Montgomery约简：使用Montgomery方法将32位整数约简到16位
// a: 输入的32位整数
// 返回值：约简后的16位整数
int16_t montgomery_reduce(int32_t a);

// Barrett约简：使用Barrett方法将16位整数约简到模q范围内
// a: 输入的16位整数
// 返回值：约简后的16位整数
int16_t barrett_reduce(int16_t a);

// 有限域条件减法：如果a >= q，则减去q
// a: 输入的16位整数
// 返回值：约简后的16位整数
int16_t fqcsubq(int16_t a);

// 有限域乘法：在模q的有限域中计算a * b
// a: 输入的第一个16位整数
// b: 输入的第二个16位整数
// 返回值：乘法结果的16位整数
int16_t fqmul(int16_t a, int16_t b);

// 有限域求逆：在模q的有限域中计算a的逆元
// a: 输入的16位整数
// 返回值：逆元的16位整数
int16_t fqinv(int16_t a);

// 有限域均匀采样：生成模q范围内的均匀随机整数
// 返回值：均匀采样的16位整数
int16_t fquniform();

#endif  // 结束头文件保护宏
