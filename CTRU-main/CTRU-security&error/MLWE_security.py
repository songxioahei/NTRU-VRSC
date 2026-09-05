from math import *  # 导入所有数学函数
from model_BKZ import *  # 导入BKZ模型函数

log_infinity = 9999  # 定义无穷大的对数（表示攻击失败）

STEPS_m = 1  # 警告：步长大于1可能找不到最优的b或m

# MLWE参数集类：定义MLWE密码系统的参数
class MLWEParameterSet:
    # 初始化函数：创建MLWE参数集
    # n: 环维度
    # q: 模数
    # s: 标准差
    def __init__(self, n, q, s):
        self.n = n  # 环维度
        self.q = q  # 模数
        self.s = s  # 标准差
        
# LWE原语攻击成本：计算使用m个样本和块大小b的原语攻击成本（无穷大表示失败）
# q: 模数
# n: 维度
# m: 样本数
# s: 标准差
# b: BKZ块大小
# cost_svp: SVP成本函数（默认为经典SVP）
# verbose: 是否打印详细信息
# 返回值：攻击成本（对数形式）
def LWE_primal_cost(q, n, m, s, b, cost_svp=svp_classical, verbose=False):
    """ Return the cost of the primal attack using m samples and blocksize b (infinity = fail)
    """
    d = n + m + 1  # 攻击维度
    delta = delta_BKZ(b)  # BKZ的根Hermite因子
    '''
    if verbose:
        print("Primal attacks uses block-size %d and %d samples; dim d=%d"%(b, m, d))
    '''
    if s * sqrt(b) < BKZ_last_block_length(q, m, n + 1, b):  # 如果攻击成功
        return cost_svp(b)  # 返回SVP成本
    else:  # 如果攻击失败
        return log_infinity  # 返回无穷大


# LWE对偶攻击成本：计算使用m个样本和块大小b的对偶攻击成本（无穷大表示失败）
# q: 模数
# n: 维度
# m: 样本数
# s: 标准差
# b: BKZ块大小
# cost_svp: SVP成本函数（默认为经典SVP）
# verbose: 是否打印详细信息
# 返回值：攻击成本（对数形式）
def LWE_dual_cost(q, n, m, s, b, cost_svp=svp_classical, verbose=False):
    """ Return the cost of the dual attack using m samples and blocksize b (infinity = fail)
    """
    d = n + m  # 攻击维度
    l = BKZ_first_length(q, n, m, b)  # BKZ第一个向量的长度
    tau = l * s / q  # 归一化参数
    log2_eps = - 2 * pi * pi * tau**2 / log(2)  # 误差的对数（以2为底）
    log2_R = max(0, - 2 * log2_eps - nvec_sieve(b))  # 重复次数的对数
    '''
    if verbose:
        print ("Dual attacks uses block-size %d and %d samples; dim d=%d"%(b, m, d))
        print ("shortest vector used has length l=%.2f, q=%d, `l<q'= %d"%(l, q, l<q))
        print ("log2(epsilon) = %.2f, log2 nvector per run %.2f"%(log2_eps, nvec_sieve(b)))
    '''
    return cost_svp(b) + log2_R  # 返回总成本


# MLWE优化攻击：找到给定攻击的最优参数
# q: 模数
# n: 维度
# max_m: 最大样本数
# s: 标准差
# cost_attack: 攻击成本函数（默认为原语攻击）
# cost_svp: SVP成本函数（默认为经典SVP）
# verbose: 是否打印详细信息
# 返回值：最优的(m, b, cost)元组
def MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_primal_cost, cost_svp=svp_classical, verbose=True):
    """ Find optimal parameters for a given attack
    """
    best_cost = log_infinity  # 最佳成本（初始化为无穷大）
    best_b = None  # 最佳块大小
    b_min, b_max = 50, n+max_m  # 块大小的搜索范围
    b_step = max(1, (b_max - b_min)//4)  # 初始步长
    while b_step > 0:  # 当步长大于0时
        for b in range(b_min, b_max+1, b_step):  # 遍历块大小
            if cost_svp(b) > best_cost:  # 如果SVP成本已经超过最佳成本
                # cost_svp随b单调递增，所以可以截断搜索空间
                b_max = b-1  # 更新最大块大小
                break  # 跳出循环
            for m in range(max_m, max(0, b-n), -STEPS_m):  # 遍历样本数（从大到小）
                cost = cost_attack(q, n, m, s, b, cost_svp)  # 计算攻击成本
                if cost == log_infinity:  # 如果攻击失败
                    break  # 减小m不会改善成本，跳出循环
                if cost <= best_cost:  # 如果成本更好或相等（使用"<="因为更小的m更好）
                    (best_cost, best_m, best_b) = (cost, m, b)  # 更新最佳参数
                    # 最优的b不小于b-b_step+1
                    b_min = max(b_min, b - b_step + 1)  # 更新最小块大小
        # 最终步长为1，因为x//2 >= 2对于x > 3，且3//2 == 2//2 == 1
        b_step = b_step//2  # 减半步长

    cost_attack(q, n, best_m, s, best_b, cost_svp=svp_classical, verbose=verbose)  # 打印最优攻击的详细信息
    return (best_m, best_b, best_cost)  # 返回最优参数


# 检查相等性：检查三个模型中的m和b是否相等
# m_pc: 经典模型的m
# m_pq: 量子模型的m
# m_pp: 合理模型的m
def check_eq(m_pc, m_pq, m_pp):
    if (m_pc != m_pq):  # 如果经典模型和量子模型的m不相等
        print("m and b not equals among the three models")  # 打印警告
    if (m_pq != m_pp):  # 如果量子模型和合理模型的m不相等
        print("m and b not equals among the three models")  # 打印警告


# MLWE攻击总结：创建MLWE实例上最佳原语和对偶BKZ攻击的报告
# ps: MLWE参数集
# 返回值：攻击参数元组(b, c_classical, c_quantum, c_plausible)
def MLWE_summarize_attacks(ps):
    """ Create a report on the best primal and dual BKZ attacks on an MLWE instance
    """
    q = ps.q  # 模数
    n = ps.n  # 维度
    max_m = ps.n  # 最大样本数
    s = ps.s  # 标准差

    (m_pc, b_pc, c_pc) = MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_primal_cost, cost_svp=svp_classical, verbose=True)  # 经典原语攻击
    (m_pq, b_pq, c_pq) = MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_primal_cost, cost_svp=svp_quantum, verbose=False)  # 量子原语攻击
    (m_pp, b_pp, c_pp) = MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_primal_cost, cost_svp=svp_plausible, verbose=False)  # 合理原语攻击

    check_eq(m_pc, m_pq, m_pp)  # 检查m是否相等
    check_eq(b_pc, b_pq, b_pp)  # 检查b是否相等
    
    print("LWE attacks: ")  # 打印标题
    print("           &  m  &  b  & pc  & pq  & pp")  # 打印表头
    print("    Primal & %d & %d & %d & %d & %d"%(m_pq, b_pq, int(floor(c_pc)), int(floor(c_pq)), int(floor(c_pp))))  # 打印原语攻击结果

    (m_pc, b_pc, c_pc) = MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_dual_cost, cost_svp=svp_classical, verbose=True)  # 经典对偶攻击
    (m_pq, b_pq, c_pq) = MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_dual_cost, cost_svp=svp_quantum, verbose=False)  # 量子对偶攻击
    (m_pp, b_pp, c_pp) = MLWE_optimize_attack(q, n, max_m, s, cost_attack=LWE_dual_cost, cost_svp=svp_plausible, verbose=False)  # 合理对偶攻击

    check_eq(m_pc, m_pq, m_pp)  # 检查m是否相等
    check_eq(b_pc, b_pq, b_pp)  # 检查b是否相等

    print("    Dual   & %d & %d & %d & %d & %d "%(m_pq, b_pq, int(floor(c_pc)), int(floor(c_pq)), int(floor(c_pp))))  # 打印对偶攻击结果
    return (b_pq, int(floor(c_pc)), int(floor(c_pq)), int(floor(c_pp)))  # 返回攻击参数
