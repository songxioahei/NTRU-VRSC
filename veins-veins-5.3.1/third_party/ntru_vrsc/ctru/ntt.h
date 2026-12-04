#ifndef NTT_H  // 防止头文件重复包含的保护宏
#define NTT_H  // 定义NTT（数论变换）头文件宏

#include <stdint.h>  // 包含标准整数类型定义

extern int16_t zetas[CTRU_NTT_N / 2];  // 外部声明：NTT使用的zeta值数组（长度为128）
extern int16_t zetas_inv[CTRU_NTT_N / 2];  // 外部声明：NTT使用的zeta逆值数组（长度为128）

// 256点NTT变换：对长度为256的多项式进行数论变换
// b: 输出的NTT域多项式数组
// a: 输入的普通域多项式数组
void ntt_256(int16_t b[], const int16_t a[]);

// 256点逆NTT变换：将NTT域的多项式转换回普通域
// b: 输出的普通域多项式数组
// a: 输入的NTT域多项式数组
void invntt_256(int16_t b[], const int16_t a[]);

// 基乘法：在NTT域中进行基乘法运算，c = a * b
// c: 输出的结果数组
// a: 输入的第一个多项式数组
// b: 输入的第二个多项式数组
// zeta: 输入的zeta参数
void basemul(int16_t c[], const int16_t a[], const int16_t b[], int16_t zeta);

// 基求逆：在NTT域中计算多项式的基逆，b = a^(-1)
// b: 输出的逆多项式数组
// a: 输入的多项式数组
// zeta: 输入的zeta参数
// 返回值：成功返回0，失败返回非0值
int baseinv(int16_t b[], const int16_t a[], int16_t zeta);

#endif  // 结束头文件保护宏
