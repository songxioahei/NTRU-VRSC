from scipy.stats import chi2  # 导入卡方分布统计函数
from math import sqrt, log, ceil, erf  # 导入数学函数
from math import factorial as fac  # 导入阶乘函数
from proba_util import *  # 导入概率工具函数


# 构建消息舍入律：构建消息编码时的舍入误差分布
# ps: CTRU参数集
# 返回值：舍入误差分布字典
def build_rounding_law_message(ps):
    D = {}  # 初始化分布字典
    for k1 in range(0, ps.p):  # 遍历所有可能的编码值
        temp = ps.q1/ps.p*k1  # 计算编码值
        epsilon = round( temp ) - temp  # 计算舍入误差
        D[epsilon] = D.get(epsilon,0)+1./ps.p  # 累加概率
    return D  # 返回分布字典
        

# 构建密文舍入律：构建密文编码时的舍入误差分布
# ps: CTRU参数集
# 返回值：舍入误差分布字典
def build_rounding_law_ciphertext(ps):
    D = {}  # 初始化分布字典
    for sigma1 in range(0, ps.q1):  # 遍历所有可能的sigma值
        for k1 in range(0, ps.p):  # 遍历所有可能的编码值
            temp = 1.*ps.q2/ps.q1*( sigma1 + round(ps.q1/ps.p*k1))  # 计算编码值
            if temp >= ps.q2:  # 如果超出上限
                temp -= ps.q2  # 模约简
            if temp <= -ps.q2:  # 如果超出下限
                temp += ps.q2  # 模约简
            epsilon = round( temp ) - temp  # 计算舍入误差
            if epsilon >= ps.q2/2:  # 如果误差过大
                epsilon -= ps.q2  # 调整到负半区间
            if epsilon <= -ps.q2/2:  # 如果误差过小
                epsilon += ps.q2  # 调整到正半区间
            D[epsilon] = D.get(epsilon,0)+1./ps.q1 * 1./ps.p  # 累加概率
    return D  # 返回分布字典


# 错误率计算：计算CTRU解密失败的概率
# ps: CTRU参数集
def ErrorRate(ps):
    sigma_epsilon1 = sqrt( var_of_law( build_rounding_law_message(ps) ) )  # 消息舍入误差的标准差
    sigma_epsilon2 = sqrt( var_of_law( build_rounding_law_ciphertext(ps) ) )  # 密文舍入误差的标准差
    s1 = ps.n/2*(ps.sigma1**2 * ps.sigma2**2 + ps.sigma2**2 * (ps.sigma1**2+ps.sigma1**2) )  # 计算第一项方差
    temp = ps.sigma2**2+sigma_epsilon1**2+(ps.q1/ps.q2*sigma_epsilon2)**2  # 计算临时值
    s2 = ps.n/2*(ps.p**2)*(temp * ps.sigma1**2 + temp * (ps.sigma1**2+ps.sigma1**2) )  # 计算第二项方差
    s3 = ps.sigma2**2+sigma_epsilon1**2+(ps.q1/ps.q2*sigma_epsilon2)**2  # 计算第三项方差
    s = sqrt(s1 + s2 + s3)  # 计算总标准差
    pr = chi2.logsf( (ps.threshold/s)**2, 8 ) / log(2)  # 使用卡方分布计算失败概率（对数形式）
    print("err:")  # 打印错误率标签
    print("    = 2^%.2f"% pr)  # 打印错误率（以2的幂形式）


# 带宽计算：计算公钥和密文的大小
# ps: CTRU参数集
def Bandwidth(ps):
    pk = int(ps.n*ceil(log(ps.q1,2))/8)  # 计算公钥大小（字节）
    ct = int(ps.n*ceil(log(ps.q2,2))/8)  # 计算密文大小（字节）
    print('|pk| = %d, |ct| = %d, bandwidth = %d\n'%(pk, ct, (pk+ct)))  # 打印大小信息
    