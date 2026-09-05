#ifndef POLY_H  // 防止头文件重复包含的保护宏
#define POLY_H  // 定义多项式头文件宏

#include <stdint.h>  // 包含标准整数类型定义
#include "params.h"  // 包含参数定义

// 多项式结构体：存储多项式的系数
typedef struct
{
  int16_t coeffs[CTRU_N];  // 系数数组，长度为CTRU_N（768）
} poly;

// 多项式模约简：将多项式系数约简到[-q/2, q/2)范围内
void poly_reduce(poly *a);

// 多项式冻结：将多项式系数约简到标准表示范围
void poly_freeze(poly *a);

// 多项式加法：c = a + b
void poly_add(poly *c, const poly *a, const poly *b);

// 多项式加倍：b = 2 * a
void poly_double(poly *b, const poly *a);

// 多项式转换为Montgomery表示
void poly_tomont(poly *a);

// 多项式从Montgomery表示转换回普通表示
void poly_frommont(poly *a);

// 多项式数论变换（NTT）：将多项式转换到NTT域
void poly_ntt(poly *b, const poly *a);

// 多项式逆数论变换（INVNTT）：将多项式从NTT域转换回普通域
void poly_invntt(poly *b, const poly *a);

// 多项式基乘法：在NTT域中进行多项式乘法，c = a * b
void poly_basemul(poly *c, const poly *a, const poly *b);

// 多项式基求逆：在NTT域中计算多项式的逆，b = a^(-1)
// 返回值：成功返回0，失败返回非0值
int poly_baseinv(poly *b, const poly *a);

// 多项式采样：从字节缓冲区生成多项式
void poly_sample(poly *a, const unsigned char *buf);

// 多项式分割：将多项式分割成多个部分
void poly_split(poly *b, const poly *a);

// 多项式合并：将多个部分合并成多项式
void poly_combine(poly *b, const poly *a);

// 多项式编码压缩：将消息编码并压缩到多项式中
// c: 输出的编码多项式
// sigma: 输入的sigma多项式
// m: 输入的消息
void poly_encode_compress(poly *c, const poly *sigma, const unsigned char *m);

// 多项式解码：从多项式中解码出消息
// m: 输出的消息
// c: 输入的编码多项式
// fhat: 输入的fhat多项式
void poly_decode(unsigned char *m, const poly *c, const poly *fhat);
#endif  // 结束头文件保护宏
