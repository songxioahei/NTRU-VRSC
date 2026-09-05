#include <sys/types.h>  // 包含系统类型定义
#include <errno.h>  // 包含错误号定义
#include <sys/stat.h>  // 包含文件状态定义
#include <fcntl.h>  // 包含文件控制定义
#include <unistd.h>  // 包含Unix标准定义
#include <sys/syscall.h>  // 包含系统调用定义
#include "randombytes.h"  // 包含随机字节生成函数声明

#define _GNU_SOURCE  // 定义GNU源宏，启用GNU扩展功能

// 内核随机字节生成函数声明
void kernelrandombytes(unsigned char *buf, unsigned long long len);

// 随机字节生成函数：生成指定长度的随机字节序列
// buf: 输出的随机字节数组指针
// len: 需要生成的字节长度
void randombytes(unsigned char *buf, unsigned long long len) {
  kernelrandombytes(buf, len);  // 调用内核随机字节生成函数
}

static int fd = -1;  // 静态变量：文件描述符（初始化为-1表示未打开）

// 内核随机字节生成的回退函数：使用/dev/urandom作为随机源
// buf: 输出的随机字节数组指针
// len: 需要生成的字节长度
static void kernelrandombytes_fallback(unsigned char *buf,
                                       unsigned long long  len)
{
  int i;  // 循环计数器

  if(fd == -1) {  // 如果文件描述符未打开
    while(1) {  // 循环直到成功打开
      fd = open("/dev/urandom", O_RDONLY);  // 打开/dev/urandom设备（只读模式）
      if(fd != -1) break;  // 如果成功打开，退出循环
      sleep(1);  // 等待1秒后重试
    }
  }

  while(len > 0) {  // 循环直到生成所有字节
    if(len < 1048576) i = len; else i = 1048576;  // 每次最多读取1MB

    i = read(fd, buf, i);  // 从设备读取随机字节
    if(i < 1) {  // 如果读取失败
      sleep(1);  // 等待1秒
      continue;  // 继续下一次循环
    }

    buf += i;  // 移动缓冲区指针
    len -= i;  // 减少剩余长度
  }
}

#ifdef SYS_getrandom  // 如果系统支持getrandom系统调用

// 内核随机字节生成函数：使用getrandom系统调用
// buf: 输出的随机字节数组指针
// len: 需要生成的字节长度
void kernelrandombytes(unsigned char *buf, unsigned long long len) {
  unsigned long long d = 0;  // 已生成的字节数
  int r;  // 返回值

  while(d < len) {  // 循环直到生成所有字节
    errno = 0;  // 清除错误号
    r = syscall(SYS_getrandom, buf, len - d, 0);  // 调用getrandom系统调用
    if(r < 0) {  // 如果调用失败
      if(errno == EINTR) continue;  // 如果被中断，继续重试
      kernelrandombytes_fallback(buf, len);  // 否则使用回退函数
      return;  // 返回
    }
    buf += r;  // 移动缓冲区指针
    d += r;  // 增加已生成字节数
  }
}

#else  // 如果系统不支持getrandom系统调用

// 内核随机字节生成函数：使用回退函数
// buf: 输出的随机字节数组指针
// len: 需要生成的字节长度
void kernelrandombytes(unsigned char *buf, unsigned long long len) {
  kernelrandombytes_fallback(buf, len);  // 直接使用回退函数
}

#endif  // 结束条件编译
