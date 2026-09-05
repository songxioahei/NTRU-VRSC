from math import log  # 导入对数函数
import operator as op  # 导入运算符模块
from math import factorial as fac  # 导入阶乘函数
from math import sqrt, log, ceil  # 导入平方根、对数和向上取整函数
import sys  # 导入系统模块
from proba_util import *  # 导入概率工具函数
from CTRU_failure import *  # 导入CTRU失败率计算函数
from NTRU_security import NTRU_summarize_attacks, NTRUParameterSet  # 导入NTRU安全分析函数和参数集
from MLWE_security import MLWE_summarize_attacks, MLWEParameterSet  # 导入MLWE安全分析函数和参数集


# CTRU参数集类：定义CTRU密码系统的参数
class CTRU_ParameterSet:
    # 初始化函数：创建CTRU参数集
    # n: 多项式次数
    # q1: 明文模数
    # q2: 密文模数
    # p: 编码参数
    # probability_distribution1: 第一个概率分布函数
    # probability_distribution2: 第二个概率分布函数（可选，默认为第一个）
    def __init__(self, n, q1, q2, p, probability_distribution1, probability_distribution2=None):
        if probability_distribution2 is None:  # 如果第二个概率分布未指定
            probability_distribution2 = probability_distribution1  # 使用第一个概率分布
        self.n = n  # 多项式次数
        self.q1 = q1  # 明文模数
        self.q2 = q2  # 密文模数
        self.q = q1  # 模数（别名）
        self.p = p  # 编码参数
        self.probability_distribution1 = probability_distribution1  # 第一个概率分布
        self.probability_distribution2 = probability_distribution2  # 第二个概率分布
        self.sigma1 = sqrt (var_of_law(probability_distribution1()))  # 第一个概率分布的标准差
        self.sigma2 = sqrt (var_of_law(probability_distribution2()))  # 第二个概率分布的标准差
        self.threshold = 1.0*q1/p  # 阈值

# CTRU转NTRU：将CTRU参数集转换为NTRU参数集
# ps: CTRU参数集
# 返回值：NTRU参数集
def CTRU_to_NTRU(ps):
    return NTRUParameterSet(ps.n, ps.q1, ps.sigma1)  # 创建NTRU参数集

# CTRU转MLWE：将CTRU参数集转换为MLWE参数集
# ps: CTRU参数集
# 返回值：MLWE参数集
def CTRU_to_MLWE(ps):
    return MLWEParameterSet(ps.n, ps.q1, ps.sigma2)  # 创建MLWE参数集

# 总结安全分析：总结NTRU、MLWE攻击和错误率
# ps: CTRU参数集
def summarize(ps):
    NTRU_summarize_attacks(CTRU_to_NTRU(ps))  # 分析NTRU攻击
    MLWE_summarize_attacks(CTRU_to_MLWE(ps))  # 分析MLWE攻击
    ErrorRate(ps)  # 计算错误率
    

if __name__ == "__main__":

    # ParameterSet(n, q1, q2, p, probability_distribution1, probability_distribution2)

    ps_ctru512_cbd2 = CTRU_ParameterSet(512, 3457, 2**9, 2, build_cbd2_law)
    ps_ctru512_cbd3 = CTRU_ParameterSet(512, 3457, 2**10, 2, build_cbd3_law)      

    ps_ctru768_1024_cbd2 = CTRU_ParameterSet(768, 3457, 2**10, 2, build_cbd2_law)
    ps_ctru768_3457_cbd3 = CTRU_ParameterSet(768, 3457, 3457, 2, build_cbd3_law)      
    ps_ctru768_2048_cbd3 = CTRU_ParameterSet(768, 3457, 2**11, 2, build_cbd3_law)      

    ps_ctru1024_2048_cbd2 = CTRU_ParameterSet(1024, 3457, 2**11, 2, build_cbd2_law)
    ps_ctru1024_1024_cbd2 = CTRU_ParameterSet(1024, 3457, 2**10, 2, build_cbd2_law)      
    ps_ctru1024_3457_cbd3 = CTRU_ParameterSet(1024, 3457, 3457, 2, build_cbd3_law)      


    # ps_ctru512_cbd2  
    ps_temp = ps_ctru512_cbd2
    print("**************************************")
    print("ps_ctru512_cbd2:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
    
    # ps_ctru512_cbd3  
    ps_temp = ps_ctru512_cbd3
    print("**************************************")
    print("ps_ctru512_cbd3:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
     
    # ps_ctru768_1024_cbd2  
    ps_temp = ps_ctru768_1024_cbd2
    print("**************************************")
    print("ps_ctru768_1024_cbd2:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
    
    # ps_ctru768_3457_cbd3  
    ps_temp = ps_ctru768_3457_cbd3
    print("**************************************")
    print("ps_ctru768_3457_cbd3:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
    
    # ps_ctru768_2048_cbd3  
    ps_temp = ps_ctru768_2048_cbd3
    print("**************************************")
    print("ps_ctru768_2048_cbd3:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
    
    # ps_ctru1024_2048_cbd2  
    ps_temp = ps_ctru1024_2048_cbd2
    print("**************************************")
    print("ps_ctru1024_2048_cbd2:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
    
    # ps_ctru1024_1024_cbd2  
    ps_temp = ps_ctru1024_1024_cbd2
    print("**************************************")
    print("ps_ctru1024_1024_cbd2:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
    
    # ps_ctru1024_3457_cbd3  
    ps_temp = ps_ctru1024_3457_cbd3
    print("**************************************")
    print("ps_ctru1024_3457_cbd3:")
    print("CTRU: n = %d, q = %d, q2 = %d, p = %d\n"%(ps_temp.n, ps_temp.q1, ps_temp.q2, ps_temp.p))  
    Bandwidth(ps_temp)                               
    summarize(ps_temp)
    print()
                           