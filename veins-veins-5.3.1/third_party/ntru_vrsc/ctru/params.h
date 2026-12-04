#ifndef PARAMS_H  // 防止头文件重复包含的保护宏
#define PARAMS_H  // 定义参数头文件宏

#ifndef CTRU_ALPHA  // 如果未定义CTRU_ALPHA
#define CTRU_ALPHA 3  // 定义CTRU_ALPHA为3（矩阵维度参数）
#endif  // 结束条件编译

#define CTRU_Q 3457 // 定义模数q为4621 (方案要求)
#define CTRU_LOGQ 12  // 定义q的二进制对数（log2(4621)≈12.17，向上取13）
#define CTRU_Q2 1024  // 定义密文模数q2为1024（可修改此值来改变密文模数）
#define CTRU_LOGQ2 10  // 定义q2的二进制对数（log2(1024)=10，可修改此值来改变密文模数）

#define CTRU_N 768  // 定义多项式次数n为768
#define CTRU_NTT_N 256  // 定义NTT（数论变换）的块大小为256
#define CTRU_BOUND 5  // 定义误差边界为5

#define CTRU_SEEDBYTES 32  // 定义种子字节数为32
#define CTRU_SHAREDKEYBYTES 32  // 定义共享密钥字节数为32
#define CTRU_MSGBYTES (CTRU_N / 16)  // 定义消息字节数为n/16=48

#define CTRU_PKE_PUBLICKEYBYTES (CTRU_LOGQ * CTRU_N / 8)  // 定义PKE公钥字节数：log2(q)*n/8=1152
#define CTRU_PKE_CIPHERTEXTBYTES (CTRU_LOGQ2 * CTRU_N / 8)  // 定义PKE密文字节数：log2(q2)*n/8=960
#define CTRU_PKE_SECRETKEYBYTES (4 * CTRU_N / 8)  // 定义PKE私钥字节数：4*n/8=384

#define CTRU_KEM_PUBLICKEYBYTES CTRU_PKE_PUBLICKEYBYTES  // KEM公钥字节数等于PKE公钥字节数
#define CTRU_KEM_SECRETKEYBYTES (CTRU_PKE_SECRETKEYBYTES + CTRU_PKE_PUBLICKEYBYTES + CTRU_SEEDBYTES)  // KEM私钥字节数：PKE私钥+PKE公钥+种子=1536
#define CTRU_KEM_CIPHERTEXTBYTES CTRU_PKE_CIPHERTEXTBYTES  // KEM密文字节数等于PKE密文字节数
#define CTRU_PREFIXHASHBYTES 33  // 定义前缀哈希字节数为33

#endif  // 结束头文件保护宏
