from math import factorial as fac  # 导入阶乘函数
from math import log, ceil, erf, sqrt  # 导入数学函数


''' 中心二项分布，参数eta = 2 '''
# 构建CBD2分布：构建参数为2的中心二项分布
# 返回值：分布字典
def build_cbd2_law():
    D = build_centered_binomial_law(2)  # 构建参数为2的中心二项分布
    return D  # 返回分布字典


''' 中心二项分布，参数eta = 3 '''
# 构建CBD3分布：构建参数为3的中心二项分布
# 返回值：分布字典
def build_cbd3_law():
    D = build_centered_binomial_law(3)  # 构建参数为3的中心二项分布
    return D  # 返回分布字典


''' 计算分布D的方差 '''
# 计算分布的方差：计算概率分布的方差
# D: 输入的分布字典
# 返回值：方差值
def var_of_law(D):
    div_t = 0  # 方差累加器
    avg_t = 0.  # 平均值累加器
    for d in D:  # 遍历分布的所有值
        avg_t += d  # 累加值
    avg_t /= len(D)  # 计算平均值
    for d in D:  # 遍历分布的所有值
        div_t += D[d]*(d - avg_t)**2  # 累加方差项
    return div_t  # 返回方差
 

# 高斯中心权重：计算标准差为sigma的高斯分布在区间[-t, t]上的权重
# sigma: 标准差
# t: 区间边界
# 返回值：erf(t / (sigma*sqrt(2)))
def gaussian_center_weight(sigma, t):
    """ Weight of the gaussian of std deviation s, on the interval [-t, t]
    :param x: (float)
    :param y: (float)
    :returns: erf( t / (sigma*\sqrt 2) )
    """
    return erf(t / (sigma * sqrt(2.)))  # 返回误差函数值


# 二项式系数：计算组合数C(x,y)
# x: 上标
# y: 下标
# 返回值：y选x的组合数
def binomial(x, y):
    """ Binomial coefficient
    :param x: (integer)
    :param y: (integer)
    :returns: y choose x
    """
    try:
        binom = fac(x) // fac(y) // fac(x - y)  # 计算组合数
    except ValueError:
        binom = 0  # 如果出错，返回0
    return binom  # 返回组合数


# 中心二项分布概率密度函数：计算参数为k的中心二项分布在x处的概率
# k: 分布参数
# x: 取值
# 返回值：概率值p_k(x)
def centered_binomial_pdf(k, x):
    """ Probability density function of the centered binomial law of param k at x
    :param k: (integer)
    :param x: (integer)
    :returns: p_k(x)
    """
    return binomial(2*k, x+k) / 2.**(2*k)  # 返回概率值


# 构建中心二项分布：构建参数为k的中心二项分布字典
# k: 分布参数
# 返回值：分布字典{x:p_k(x) for x in {-k..k}}
def build_centered_binomial_law(k):
    """ Construct the binomial law as a dictionnary
    :param k: (integer)
    :param x: (integer)
    :returns: A dictionnary {x:p_k(x) for x in {-k..k}}
    """
    D = {}  # 初始化分布字典
    for i in range(-k, k+1):  # 遍历所有可能的值
        D[i] = centered_binomial_pdf(k, i)  # 计算概率值
    return D  # 返回分布字典


# 模切换：将模q的值切换到模rq（四舍五入到不同的离散化）
# x: 要四舍五入的值（整数）
# q: 输入模数（整数）
# rq: 输出模数（整数）
# 返回值：模rq的值
def mod_switch(x, q, rq):
    """ Modulus switching (rounding to a different discretization of the Torus)
    :param x: value to round (integer)
    :param q: input modulus (integer)
    :param rq: output modulus (integer)
    """
    return int(round(1.* rq * x / q) % rq)  # 计算模切换后的值


# 中心模约简：将值约简到模q，结果在[-q/2, q/2)范围内
# x: 要约简的值（整数）
# q: 模数（整数）
# 返回值：约简后的值
def mod_centered(x, q):
    """ reduction mod q, centered (ie represented in -q/2 .. q/2)
    :param x: value to round (integer)
    :param q: input modulus (integer)
    """
    a = x % q  # 计算模q的值
    if a < q/2:  # 如果在正半区间
        return a  # 返回原值
    return a - q  # 否则返回负半区间的值


# 构建模切换误差分布：构建从模q切换到模rq再切换回来时引入的误差分布
# q: 原始模数（整数）
# rq: 中间模数（整数）
# 返回值：误差分布字典
def build_mod_switching_error_law(q, rq):
    """ Construct Error law: law of the difference introduced by switching from and back a uniform value mod q
    :param q: original modulus (integer)
    :param rq: intermediate modulus (integer)
    """
    D = {}  # 误差分布字典
    V = {}  # 中间值分布字典
    for x in range(q):  # 遍历所有模q的值
        y = mod_switch(x, q, rq)  # 切换到模rq
        z = mod_switch(y, rq, q)  # 切换回模q
        d = mod_centered(x - z, q)  # 计算误差
        D[d] = D.get(d, 0) + 1./q  # 累加误差概率
        V[y] = V.get(y, 0) + 1  # 记录中间值

    return D  # 返回误差分布


# 分布卷积：构建两个分布的卷积（两个独立随机变量之和的分布）
# A: 第一个输入分布（字典）
# B: 第二个输入分布（字典）
# 返回值：卷积分布字典
def law_convolution(A, B):
    """ Construct the convolution of two laws (sum of independent variables from two input laws)
    :param A: first input law (dictionnary)
    :param B: second input law (dictionnary)
    """

    C = {}  # 卷积分布字典
    for a in A:  # 遍历第一个分布的所有值
        for b in B:  # 遍历第二个分布的所有值
            c = a+b  # 计算和
            C[c] = C.get(c, 0) + A[a] * B[b]  # 累加概率
    return C  # 返回卷积分布


# 分布乘积：构建两个独立随机变量乘积的分布
# A: 第一个输入分布（字典）
# B: 第二个输入分布（字典）
# 返回值：乘积分布字典
def law_product(A, B):
    """ Construct the law of the product of independent variables from two input laws
    :param A: first input law (dictionnary)
    :param B: second input law (dictionnary)
    """
    C = {}  # 乘积分布字典
    for a in A:  # 遍历第一个分布的所有值
        for b in B:  # 遍历第二个分布的所有值
            c = a*b  # 计算乘积
            C[c] = C.get(c, 0) + A[a] * B[b]  # 累加概率
    return C  # 返回乘积分布
 
# 非2的幂次分布乘积：构建两个独立随机变量的非2的幂次乘积分布
# A: 第一个输入分布（字典）
# B: 第二个输入分布（字典）
# 返回值：乘积分布字典
def law_product_over_non_power_of_2(A, B):
    """ Construct the law of the non-power-of-2 product of independent variables from two input laws
    :param A: first input law (dictionnary)
    :param B: second input law (dictionnary)
    """
    C = {}  # 乘积分布字典
    for a in A:  # 遍历第一个分布的所有值
        for a_prime in A:  # 遍历第一个分布的所有值（第二个变量）
            for b in B:  # 遍历第二个分布的所有值
                for b_prime in B:  # 遍历第二个分布的所有值（第二个变量）
                    c = a * b + b_prime * (a + a_prime)  # 计算非2的幂次乘积
                    C[c] = C.get(c, 0) + A[a] * B[b] * A[a_prime] * B[b_prime]  # 累加概率
    return C  # 返回乘积分布


# 清理分布：清理分布以加速后续计算（删除概率小于2^-300的元素）
# A: 输入分布（字典）
# 返回值：清理后的分布字典
def clean_dist(A):
    """ Clean a distribution to accelerate further computation (drop element of the support with proba less than 2^-300)
    :param A: input law (dictionnary)
    """
    B = {}  # 清理后的分布字典
    for (x, y) in A.items():  # 遍历分布的所有项
        if y>2**(-400):  # 如果概率大于2^-400
            B[x] = y  # 保留该项
    return B  # 返回清理后的分布


# 迭代分布卷积：计算分布的i次卷积（使用双倍加算法）
# A: 输入分布（字典）
# i: 卷积次数（整数）
# 返回值：i次卷积后的分布字典
def iter_law_convolution(A, i):
    """ compute the -ith forld convolution of a distribution (using double-and-add)
    :param A: first input law (dictionnary)
    :param i: (integer)
    """
    D = {0: 1.0}  # 初始化为单位分布
    i_bin = bin(i)[2:]  # i的二进制表示
    for ch in i_bin:  # 遍历二进制位
        D = law_convolution(D, D)  # 双倍
        D = clean_dist(D)  # 清理分布
        if ch == '1':  # 如果当前位为1
            D = law_convolution(D, A)  # 加上A
            D = clean_dist(D)  # 清理分布
    return D  # 返回结果分布


# 尾部概率：计算从分布D中抽取的值严格大于t（绝对值）的概率
# D: 分布（字典）
# t: 尾部参数（整数）
# 返回值：尾部概率
def tail_probability(D, t):
    '''
    Probability that an drawn from D is strictly greater than t in absolute value
    :param D: Law (Dictionnary)
    :param t: tail parameter (integer)
    '''
    s = 0  # 概率累加器
    ma = max(D.keys())  # 分布的最大值
    if t >= ma:  # 如果t大于等于最大值
        return 0  # 返回0
    for i in reversed(range(int(ceil(t)), ma)):  # 反向求和以提高数值精度（假设尾部递减）
        s += D.get(i, 0) + D.get(-i, 0)  # 累加正负两端的概率
    return s  # 返回尾部概率
