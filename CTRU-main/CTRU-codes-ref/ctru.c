#include "params.h"  // 包含参数定义
#include "poly.h"  // 包含多项式操作定义
#include "pack.h"  // 包含打包/解包操作定义

// CTRU密钥生成函数：生成公钥和私钥对
// pk: 输出的公钥数组
// sk: 输出的私钥数组
// coins: 输入的随机数数组（长度为CTRU_N）
// 返回值：成功返回0，失败返回非0值
int ctru_keygen(unsigned char pk[CTRU_PKE_PUBLICKEYBYTES],
                unsigned char sk[CTRU_PKE_SECRETKEYBYTES],
                const unsigned char coins[CTRU_N])
{
  int r;  // 存储返回值
  poly f, fhat, g, hhat, tmp;  // 定义多个多项式变量

  poly_sample(&f, coins);  // 从随机数数组的前半部分采样多项式f
  poly_sample(&g, coins + CTRU_N / 2);  // 从随机数数组的后半部分采样多项式g

  poly_double(&f, &f);  // 将f乘以2：f = 2*f
  f.coeffs[0] += 1;  // f的常数项加1：f = 2*f + 1

  poly_split(&tmp, &f);  // 将f分割成多个部分，结果存储在tmp中
  poly_split(&g, &g);  // 将g分割成多个部分

  poly_ntt(&fhat, &tmp);  // 对tmp进行NTT变换，结果存储在fhat中
  poly_ntt(&g, &g);  // 对g进行NTT变换

  poly_combine(&fhat, &fhat);  // 合并fhat的多个部分
  poly_combine(&g, &g);  // 合并g的多个部分

  poly_freeze(&fhat);  // 冻结fhat，将其系数约简到标准范围
  poly_reduce(&g);  // 约简g的系数
  r = poly_baseinv(&tmp, &fhat);  // 计算fhat的基逆，结果存储在tmp中
  poly_basemul(&hhat, &g, &tmp);  // 在NTT域中计算hhat = g * tmp
  poly_freeze(&hhat);  // 冻结hhat

  pack_pk(pk, &hhat);  // 将hhat打包成公钥字节数组
  pack_sk(sk, &f);  // 将f打包成私钥字节数组

  return r;  // 返回结果（0表示成功，非0表示失败）
}

// CTRU加密函数：使用公钥加密消息
// ct: 输出的密文数组
// pk: 输入的公钥数组
// m: 输入的消息数组
// coins: 输入的随机数数组（长度为CTRU_N）
void ctru_enc(unsigned char ct[CTRU_PKE_SECRETKEYBYTES],
              const unsigned char pk[CTRU_PKE_PUBLICKEYBYTES],
              const unsigned char m[CTRU_MSGBYTES],
              const unsigned char coins[CTRU_N])
{

  poly r, e, sigma, c, hhat;  // 定义多个多项式变量

  unpack_pk(&hhat, pk);  // 从公钥字节数组中解包出hhat多项式

  poly_sample(&r, coins);  // 从随机数数组的前半部分采样多项式r
  poly_sample(&e, coins + CTRU_N / 2);  // 从随机数数组的后半部分采样误差多项式e

  poly_split(&r, &r);  // 将r分割成多个部分
  poly_ntt(&r, &r);  // 对r进行NTT变换
  poly_combine(&r, &r);  // 合并r的多个部分
  poly_reduce(&r);  // 约简r的系数

  poly_basemul(&sigma, &hhat, &r);  // 在NTT域中计算sigma = hhat * r
  poly_frommont(&sigma);  // 将sigma从Montgomery表示转换回普通表示

  poly_split(&sigma, &sigma);  // 将sigma分割成多个部分
  poly_invntt(&sigma, &sigma);  // 对sigma进行逆NTT变换
  poly_combine(&sigma, &sigma);  // 合并sigma的多个部分

  poly_add(&sigma, &sigma, &e);  // 添加误差：sigma = sigma + e
  poly_freeze(&sigma);  // 冻结sigma

  poly_encode_compress(&c, &sigma, m);  // 将消息编码并压缩到多项式c中

  pack_ct(ct, &c);  // 将c打包成密文字节数组
}

// CTRU解密函数：使用私钥解密密文
// m: 输出的消息数组
// ct: 输入的密文数组
// sk: 输入的私钥数组
void ctru_dec(unsigned char m[CTRU_MSGBYTES],
              const unsigned char ct[CTRU_PKE_CIPHERTEXTBYTES],
              const unsigned char sk[CTRU_PKE_SECRETKEYBYTES])
{
  poly c, f;  // 定义两个多项式变量

  unpack_ct(&c, ct);  // 从密文字节数组中解包出多项式c
  unpack_sk(&f, sk);  // 从私钥字节数组中解包出多项式f

  poly_decode(m, &c, &f);  // 使用f从c中解码出消息m
}
