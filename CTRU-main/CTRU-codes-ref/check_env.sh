#!/bin/bash

# 环境检查脚本：检查编译和运行CTRU测试程序所需的环境

echo "========================================"
echo "CTRU测试程序环境检查"
echo "========================================"
echo ""

# 错误计数
error_count=0

# 检查GCC
echo -n "检查GCC编译器... "
if command -v gcc &> /dev/null; then
    gcc_version=$(gcc --version | head -n1)
    echo "✓ 已安装"
    echo "  版本: $gcc_version"
else
    echo "✗ 未安装"
    echo "  请安装: sudo apt-get install build-essential"
    error_count=$((error_count + 1))
fi
echo ""

# 检查Clang（备选）
echo -n "检查Clang编译器... "
if command -v clang &> /dev/null; then
    clang_version=$(clang --version | head -n1)
    echo "✓ 已安装"
    echo "  版本: $clang_version"
else
    echo "✗ 未安装（可选）"
fi
echo ""

# 检查Make
echo -n "检查Make工具... "
if command -v make &> /dev/null; then
    make_version=$(make --version | head -n1)
    echo "✓ 已安装"
    echo "  版本: $make_version"
else
    echo "✗ 未安装"
    echo "  请安装: sudo apt-get install build-essential"
    error_count=$((error_count + 1))
fi
echo ""

# 检查OpenSSL命令行工具
echo -n "检查OpenSSL命令行工具... "
if command -v openssl &> /dev/null; then
    openssl_version=$(openssl version)
    echo "✓ 已安装"
    echo "  版本: $openssl_version"
else
    echo "✗ 未安装"
    echo "  请安装: sudo apt-get install openssl"
    error_count=$((error_count + 1))
fi
echo ""

# 检查OpenSSL开发库（pkg-config方法）
echo -n "检查OpenSSL开发库（pkg-config）... "
if pkg-config --exists openssl 2>/dev/null; then
    openssl_dev_version=$(pkg-config --modversion openssl)
    openssl_dev_libs=$(pkg-config --libs openssl)
    echo "✓ 已安装"
    echo "  版本: $openssl_dev_version"
    echo "  库路径: $openssl_dev_libs"
else
    echo "✗ 未安装或pkg-config未配置"
    echo "  请安装: sudo apt-get install libssl-dev"
    error_count=$((error_count + 1))
fi
echo ""

# 检查OpenSSL头文件（直接检查文件）
echo -n "检查OpenSSL头文件... "
if [ -f /usr/include/openssl/ssl.h ] || [ -f /usr/local/include/openssl/ssl.h ]; then
    echo "✓ 已找到"
    if [ -f /usr/include/openssl/ssl.h ]; then
        echo "  路径: /usr/include/openssl/"
    else
        echo "  路径: /usr/local/include/openssl/"
    fi
else
    echo "✗ 未找到"
    echo "  请安装: sudo apt-get install libssl-dev"
    error_count=$((error_count + 1))
fi
echo ""

# 检查OpenSSL库文件
echo -n "检查OpenSSL库文件... "
if [ -f /usr/lib/x86_64-linux-gnu/libcrypto.so ] || \
   [ -f /usr/lib/libcrypto.so ] || \
   [ -f /usr/local/lib/libcrypto.so ]; then
    echo "✓ 已找到"
else
    echo "✗ 未找到"
    echo "  请安装: sudo apt-get install libssl-dev"
    error_count=$((error_count + 1))
fi
echo ""

# 检查系统类型
echo -n "检查系统类型... "
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    echo "✓ Linux"
    if [ -f /proc/version ]; then
        echo "  内核: $(cat /proc/version | cut -d' ' -f1-3)"
    fi
elif [[ "$OSTYPE" == "darwin"* ]]; then
    echo "✓ macOS"
    echo "  版本: $(sw_vers -productVersion)"
elif [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "cygwin" ]]; then
    echo "⚠ Windows (MSYS/Cygwin)"
    echo "  注意: 可能需要修改代码以支持Windows API"
else
    echo "? 未知: $OSTYPE"
fi
echo ""

# 检查WSL（如果在Windows上）
if [ -f /proc/version ] && grep -q Microsoft /proc/version 2>/dev/null; then
    echo "✓ 检测到WSL (Windows Subsystem for Linux)"
    echo ""
fi

# 检查/dev/urandom（随机数源）
echo -n "检查随机数源(/dev/urandom)... "
if [ -e /dev/urandom ]; then
    echo "✓ 可用"
else
    echo "✗ 不可用"
    echo "  警告: 随机数生成可能需要替代方案"
    error_count=$((error_count + 1))
fi
echo ""

# 检查CPU架构
echo -n "检查CPU架构... "
arch=$(uname -m)
echo "$arch"
if [[ "$arch" == "x86_64" ]]; then
    echo "  ✓ 支持x86-64优化"
elif [[ "$arch" == "aarch64" ]] || [[ "$arch" == "arm64" ]]; then
    echo "  ✓ 支持ARM64"
else
    echo "  ⚠ 未知架构，可能无法使用-march=native优化"
fi
echo ""

# 检查可用内存
if command -v free &> /dev/null; then
    echo -n "检查可用内存... "
    mem_mb=$(free -m | awk '/^Mem:/{print $7}')
    echo "${mem_mb}MB 可用"
    if [ "$mem_mb" -lt 256 ]; then
        echo "  ⚠ 可用内存较少，可能影响编译"
    else
        echo "  ✓ 内存充足"
    fi
    echo ""
fi

# 检查磁盘空间
echo -n "检查磁盘空间... "
if command -v df &> /dev/null; then
    disk_avail=$(df -h . | awk 'NR==2 {print $4}')
    echo "$disk_avail 可用"
    echo "  ✓ 磁盘空间充足"
else
    echo "无法检查"
fi
echo ""

# 总结
echo "========================================"
if [ $error_count -eq 0 ]; then
    echo "✓ 环境检查通过！可以编译和运行测试程序。"
    echo ""
    echo "下一步:"
    echo "  make test_poly_sample768"
    echo "  ./test_poly_sample768"
    exit 0
else
    echo "✗ 发现 $error_count 个问题，请先解决这些问题。"
    echo ""
    echo "常见解决方案:"
    echo "  Ubuntu/Debian: sudo apt-get update && sudo apt-get install build-essential libssl-dev"
    echo "  CentOS/RHEL:   sudo yum groupinstall 'Development Tools' && sudo yum install openssl-devel"
    echo "  Fedora:        sudo dnf groupinstall 'Development Tools' && sudo dnf install openssl-devel"
    exit 1
fi

