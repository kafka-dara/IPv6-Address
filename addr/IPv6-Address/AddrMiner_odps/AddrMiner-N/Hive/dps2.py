# chars[pos].lower() 能直接获得地址对应的字符
import numpy as np
import networkx as nx

# the max free dimensions you can tolerate 
threshold = 12
# 算汉明距离，np是否支持，不支持手写一个
def seed_distance(a, b):
    return len(np.argwhere(a != b))

def density(arrs):
    if len(arrs) == 1:
        return 0

    Tarrs = arrs.T

    xi = np.count_nonzero([
        np.count_nonzero(np.bincount(Tarrs[i], minlength=16)) - 1
        for i in range(32)
    ])
    if xi == 0:
        return 0

    return len(arrs) / xi

def ipv6_pattern(ip_hex_list):
    """
    给定若干 IPv6 的 32 位十六进制字符串，生成模式字符串。
    每一位若所有地址都相同，则保留该字符；否则替换为 '*'
    """
    if isinstance(ip_hex_list, str):
        # 如果只传入单个字符串，直接返回
        return ip_hex_list.lower()
    
    # 统一转小写
    ip_hex_list = [s.lower() for s in ip_hex_list]

    # 逐位比较
    pattern_chars = []
    for chars in zip(*ip_hex_list):
        # 若该位置所有字符相同，则保留，否则为 '*'
        pattern_chars.append(chars[0] if len(set(chars)) == 1 else '*')

    pattern = ''.join(pattern_chars)
    pattern_freeDim = pattern.count('*')
    hash_value = hash(pattern)
    return pattern


def OutlierDetect(ip_hex, xi:int):
    # ndarray(此区域的种子数量，32)
    # group 内的种子数量小于等于xi，直接返回
    
    # group 内的种子数量 ≤ 1：无图可建
    if len(ip_hex) <= 1:
        # 按你原注释的意图：返回空簇 + 全部作为“原样”
        return [], ip_hex
    
    # group 内的种子数量 ≤ xi：整体作为一个簇，不再细分（和原逻辑对应）
    if len(ip_hex) <= xi: return [ip_hex], []

    arrs = np.array([[ord(c) for c in ip] for ip in ip_hex], dtype=np.int16)

    # init the egde weight
    dis = []
    for i in range(len(arrs)):
        for j in range(i + 1, len(arrs)):
            w = seed_distance(arrs[i], arrs[j])
            if w > threshold:
                continue
            dis.append((i, j, w))

    dis = sorted(dis, key=lambda x: x[2])

    # Kruskal alg build the mst

    G = nx.Graph()
    G.add_nodes_from(range(len(arrs)))
    for i, j, w in dis:
        # 返回 i j 所有可达节点
        idescendants = nx.algorithms.descendants(G, i)
        jdescendants = nx.algorithms.descendants(G, j)
        idescendants.add(i)
        jdescendants.add(j)
        if (i in jdescendants):
            # 同一个联通分量 不加
            continue
        if density(arrs[list(idescendants | jdescendants)]) > density(
                arrs[list(idescendants)]) and density(
                    arrs[list(idescendants | jdescendants)]) > density(
                        arrs[list(jdescendants)]):
            # 计算两个联通分量的密度
            G.add_edge(i, j, len=w)
    patterns = []
    outliers = []
    for l in list(nx.connected_components(G)):
        l = list(l)
        if len(l) > 1:
            patterns.append([ip_hex[i] for i in l])
        else:
            outliers.append(ip_hex[l[0]])

    # showPatternAndOutliers(patterns, outliers)
    pattern_nodes = []
    for pattern in patterns:
        pattern_nodes.append(pattern)
    outliers_lis = []
    for outlier in outliers:
        outliers_lis.append((outlier))
    return pattern_nodes, outliers_lis