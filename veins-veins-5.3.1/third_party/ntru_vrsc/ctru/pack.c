#include "pack.h"  // 包含打包/解包函数声明

// 打包公钥：将多项式打包成字节数组（每个系数12位，打包成3字节）
// r: 输出的字节数组
// a: 输入的多项式指针
void pack_pk(unsigned char *r, const poly *a)
{
    unsigned int i;  // 循环计数器
    for (i = 0; i < CTRU_N / 2; i++)  // 每次处理2个系数
    {
        r[3 * i + 0] = (a->coeffs[2 * i] >> 0);  // 第一个系数的低8位
        r[3 * i + 1] = (a->coeffs[2 * i] >> 8) | (a->coeffs[2 * i + 1] << 4);  // 第一个系数的高4位和第二个系数的低4位
        r[3 * i + 2] = (a->coeffs[2 * i + 1] >> 4);  // 第二个系数的高8位
    }
}

// 解包公钥：从字节数组中解包出多项式
// r: 输出的多项式指针
// a: 输入的字节数组
void unpack_pk(poly *r, const unsigned char *a)
{
    unsigned int i;  // 循环计数器
    for (i = 0; i < CTRU_N / 2; i++)  // 每次处理2个系数
    {
        r->coeffs[2 * i] = ((a[3 * i + 0] >> 0) | ((uint16_t)a[3 * i + 1] << 8)) & 0xFFF;  // 解包第一个系数（12位）
        r->coeffs[2 * i + 1] = ((a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4)) & 0xFFF;  // 解包第二个系数（12位）
    }
}

// 打包私钥：将多项式打包成字节数组（每个系数4位，打包成半字节）
// r: 输出的字节数组
// a: 输入的多项式指针
void pack_sk(unsigned char *r, const poly *a)
{
    unsigned int i;  // 循环计数器
    uint8_t t[8];  // 临时数组

    for (i = 0; i < CTRU_N / 8; i++)  // 每次处理8个系数
    {
        t[0] = CTRU_BOUND - a->coeffs[8 * i + 0];  // 转换第一个系数
        t[1] = CTRU_BOUND - a->coeffs[8 * i + 1];  // 转换第二个系数
        t[2] = CTRU_BOUND - a->coeffs[8 * i + 2];  // 转换第三个系数
        t[3] = CTRU_BOUND - a->coeffs[8 * i + 3];  // 转换第四个系数
        t[4] = CTRU_BOUND - a->coeffs[8 * i + 4];  // 转换第五个系数
        t[5] = CTRU_BOUND - a->coeffs[8 * i + 5];  // 转换第六个系数
        t[6] = CTRU_BOUND - a->coeffs[8 * i + 6];  // 转换第七个系数
        t[7] = CTRU_BOUND - a->coeffs[8 * i + 7];  // 转换第八个系数

        r[4 * i + 0] = (t[0] >> 0) | (t[1] << 4);  // 打包前两个系数到一个字节
        r[4 * i + 1] = (t[2] >> 0) | (t[3] << 4);  // 打包第三、四个系数到一个字节
        r[4 * i + 2] = (t[4] >> 0) | (t[5] << 4);  // 打包第五、六个系数到一个字节
        r[4 * i + 3] = (t[6] << 0) | (t[7] << 4);  // 打包第七、八个系数到一个字节
    }
}

// 解包私钥：从字节数组中解包出多项式
// r: 输出的多项式指针
// a: 输入的字节数组
void unpack_sk(poly *r, const unsigned char *a)
{
    unsigned int i;  // 循环计数器

    for (i = 0; i < CTRU_N / 8; ++i)  // 每次处理8个系数
    {
        r->coeffs[8 * i + 0] = (a[4 * i + 0] >> 0) & 15;  // 解包第一个系数（低4位）
        r->coeffs[8 * i + 1] = (a[4 * i + 0] >> 4) & 15;  // 解包第二个系数（高4位）
        r->coeffs[8 * i + 2] = (a[4 * i + 1] >> 0) & 15;  // 解包第三个系数（低4位）
        r->coeffs[8 * i + 3] = (a[4 * i + 1] >> 4) & 15;  // 解包第四个系数（高4位）
        r->coeffs[8 * i + 4] = (a[4 * i + 2] >> 0) & 15;  // 解包第五个系数（低4位）
        r->coeffs[8 * i + 5] = (a[4 * i + 2] >> 4) & 15;  // 解包第六个系数（高4位）
        r->coeffs[8 * i + 6] = (a[4 * i + 3] >> 0) & 15;  // 解包第七个系数（低4位）
        r->coeffs[8 * i + 7] = (a[4 * i + 3] >> 4) & 15;  // 解包第八个系数（高4位）

        r->coeffs[8 * i + 0] = CTRU_BOUND - r->coeffs[8 * i + 0];  // 转换回原始值
        r->coeffs[8 * i + 1] = CTRU_BOUND - r->coeffs[8 * i + 1];  // 转换回原始值
        r->coeffs[8 * i + 2] = CTRU_BOUND - r->coeffs[8 * i + 2];  // 转换回原始值
        r->coeffs[8 * i + 3] = CTRU_BOUND - r->coeffs[8 * i + 3];  // 转换回原始值
        r->coeffs[8 * i + 4] = CTRU_BOUND - r->coeffs[8 * i + 4];  // 转换回原始值
        r->coeffs[8 * i + 5] = CTRU_BOUND - r->coeffs[8 * i + 5];  // 转换回原始值
        r->coeffs[8 * i + 6] = CTRU_BOUND - r->coeffs[8 * i + 6];  // 转换回原始值
        r->coeffs[8 * i + 7] = CTRU_BOUND - r->coeffs[8 * i + 7];  // 转换回原始值
    }
}

// 打包密文：将多项式打包成字节数组（根据不同的q2值使用不同的打包方式）
// r: 输出的字节数组
// a: 输入的多项式指针
void pack_ct(unsigned char *r, const poly *a)
{
    unsigned int i;  // 循环计数器
#if (CTRU_Q2 == 512)  // 如果q2=512（9位）
    for (i = 0; i < CTRU_N / 8; ++i)
    {
        r[9 * i + 0] = a->coeffs[8 * i + 0] >> 0;
        r[9 * i + 1] = a->coeffs[8 * i + 0] >> 8 | ((int16_t)a->coeffs[8 * i + 1] << 1);
        r[9 * i + 2] = a->coeffs[8 * i + 1] >> 7 | ((int16_t)a->coeffs[8 * i + 2] << 2);
        r[9 * i + 3] = a->coeffs[8 * i + 2] >> 6 | ((int16_t)a->coeffs[8 * i + 3] << 3);
        r[9 * i + 4] = a->coeffs[8 * i + 3] >> 5 | ((int16_t)a->coeffs[8 * i + 4] << 4);
        r[9 * i + 5] = a->coeffs[8 * i + 4] >> 4 | ((int16_t)a->coeffs[8 * i + 5] << 5);
        r[9 * i + 6] = a->coeffs[8 * i + 5] >> 3 | ((int16_t)a->coeffs[8 * i + 6] << 6);
        r[9 * i + 7] = a->coeffs[8 * i + 6] >> 2 | ((int16_t)a->coeffs[8 * i + 7] << 7);
        r[9 * i + 8] = a->coeffs[8 * i + 7] >> 1;
    }
#elif (CTRU_Q2 == 1024)
    for (i = 0; i < CTRU_N / 4; ++i)
    {
        r[5 * i + 0] = (a->coeffs[4 * i + 0] >> 0);
        r[5 * i + 1] = (a->coeffs[4 * i + 0] >> 8) | ((int16_t)a->coeffs[4 * i + 1] << 2);
        r[5 * i + 2] = (a->coeffs[4 * i + 1] >> 6) | ((int16_t)a->coeffs[4 * i + 2] << 4);
        r[5 * i + 3] = (a->coeffs[4 * i + 2] >> 4) | ((int16_t)a->coeffs[4 * i + 3] << 6);
        r[5 * i + 4] = (a->coeffs[4 * i + 3] >> 2);
    }
#elif (CTRU_Q2 == 2048)
    for (i = 0; i < CTRU_N / 8; ++i)
    {
        r[11 * i + 0] = a->coeffs[8 * i + 0] >> 0;
        r[11 * i + 1] = a->coeffs[8 * i + 0] >> 8 | ((int16_t)a->coeffs[8 * i + 1] << 3);
        r[11 * i + 2] = a->coeffs[8 * i + 1] >> 5 | ((int16_t)a->coeffs[8 * i + 2] << 6);
        r[11 * i + 3] = a->coeffs[8 * i + 2] >> 2;
        r[11 * i + 4] = a->coeffs[8 * i + 2] >> 10 | ((int16_t)a->coeffs[8 * i + 3] << 1);
        r[11 * i + 5] = a->coeffs[8 * i + 3] >> 7 | ((int16_t)a->coeffs[8 * i + 4] << 4);
        r[11 * i + 6] = a->coeffs[8 * i + 4] >> 4 | ((int16_t)a->coeffs[8 * i + 5] << 7);
        r[11 * i + 7] = a->coeffs[8 * i + 5] >> 1;
        r[11 * i + 8] = a->coeffs[8 * i + 5] >> 9 | ((int16_t)a->coeffs[8 * i + 6] << 2);
        r[11 * i + 9] = a->coeffs[8 * i + 6] >> 6 | ((int16_t)a->coeffs[8 * i + 7] << 5);
        r[11 * i + 10] = a->coeffs[8 * i + 7] >> 3;
    }
#elif (CTRU_Q2 == 3457)
    for (i = 0; i < CTRU_N / 2; i++)
    {
        r[3 * i + 0] = (a->coeffs[2 * i] >> 0);
        r[3 * i + 1] = (a->coeffs[2 * i] >> 8) | (a->coeffs[2 * i + 1] << 4);
        r[3 * i + 2] = (a->coeffs[2 * i + 1] >> 4);
    }
#endif
}

// 解包密文：从字节数组中解包出多项式（根据不同的q2值使用不同的解包方式）
// r: 输出的多项式指针
// a: 输入的字节数组
void unpack_ct(poly *r, const unsigned char *a)
{
    unsigned int i;  // 循环计数器
#if (CTRU_Q2 == 512)  // 如果q2=512（9位）
    for (i = 0; i < CTRU_N / 8; ++i)
    {
        r->coeffs[8 * i + 0] = ((a[9 * i + 0] >> 0) | ((uint16_t)a[9 * i + 1] << 8)) & 0x1FF;
        r->coeffs[8 * i + 1] = ((a[9 * i + 1] >> 1) | ((uint16_t)a[9 * i + 2] << 7)) & 0x1FF;
        r->coeffs[8 * i + 2] = ((a[9 * i + 2] >> 2) | ((uint16_t)a[9 * i + 3] << 6)) & 0x1FF;
        r->coeffs[8 * i + 3] = ((a[9 * i + 3] >> 3) | ((uint16_t)a[9 * i + 4] << 5)) & 0x1FF;
        r->coeffs[8 * i + 4] = ((a[9 * i + 4] >> 4) | ((uint16_t)a[9 * i + 5] << 4)) & 0x1FF;
        r->coeffs[8 * i + 5] = ((a[9 * i + 5] >> 5) | ((uint16_t)a[9 * i + 6] << 3)) & 0x1FF;
        r->coeffs[8 * i + 6] = ((a[9 * i + 6] >> 6) | ((uint16_t)a[9 * i + 7] << 2)) & 0x1FF;
        r->coeffs[8 * i + 7] = ((a[9 * i + 7] >> 7) | ((uint16_t)a[9 * i + 8] << 1)) & 0x1FF;
    }
#elif (CTRU_Q2 == 1024)
    for (i = 0; i < CTRU_N / 4; ++i)
    {
        r->coeffs[4 * i + 0] = ((a[5 * i + 0] >> 0) | ((uint16_t)a[5 * i + 1] << 8)) & 0x3FF;
        r->coeffs[4 * i + 1] = ((a[5 * i + 1] >> 2) | ((uint16_t)a[5 * i + 2] << 6)) & 0x3FF;
        r->coeffs[4 * i + 2] = ((a[5 * i + 2] >> 4) | ((uint16_t)a[5 * i + 3] << 4)) & 0x3FF;
        r->coeffs[4 * i + 3] = ((a[5 * i + 3] >> 6) | ((uint16_t)a[5 * i + 4] << 2)) & 0x3FF;
    }
#elif (CTRU_Q2 == 2048)
    for (i = 0; i < CTRU_N / 8; ++i)
    {
        r->coeffs[8 * i + 0] = ((a[11 * i + 0] >> 0) | ((uint16_t)a[11 * i + 1] << 8)) & 0x7FF;
        r->coeffs[8 * i + 1] = ((a[11 * i + 1] >> 3) | ((uint16_t)a[11 * i + 2] << 5)) & 0x7FF;
        r->coeffs[8 * i + 2] = ((a[11 * i + 2] >> 6) | ((uint16_t)a[11 * i + 3] << 2) | ((uint16_t)a[11 * i + 4] << 10)) & 0x7FF;
        r->coeffs[8 * i + 3] = ((a[11 * i + 4] >> 1) | ((uint16_t)a[11 * i + 5] << 7)) & 0x7FF;
        r->coeffs[8 * i + 4] = ((a[11 * i + 5] >> 4) | ((uint16_t)a[11 * i + 6] << 4)) & 0x7FF;
        r->coeffs[8 * i + 5] = ((a[11 * i + 6] >> 7) | ((uint16_t)a[11 * i + 7] << 1) | ((uint16_t)a[11 * i + 8] << 9)) & 0x7FF;
        r->coeffs[8 * i + 6] = ((a[11 * i + 8] >> 2) | ((uint16_t)a[11 * i + 9] << 6)) & 0x7FF;
        r->coeffs[8 * i + 7] = ((a[11 * i + 9] >> 5) | ((uint16_t)a[11 * i + 10] << 3)) & 0x7FF;
    }
#elif (CTRU_Q2 == 3457)
    for (i = 0; i < CTRU_N / 2; i++)
    {
        r->coeffs[2 * i] = ((a[3 * i + 0] >> 0) | ((uint16_t)a[3 * i + 1] << 8)) & 0xFFF;
        r->coeffs[2 * i + 1] = ((a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4)) & 0xFFF;
    }
#endif
}