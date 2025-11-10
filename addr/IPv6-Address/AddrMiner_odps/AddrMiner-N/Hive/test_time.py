# test_ipv6_pipeline.py
# -*- coding: utf-8 -*-

import argparse
import math
from ipaddress import IPv6Address
import numpy as np
import networkx as nx
import sys
import datetime

# =============================
# 0.（可选）兼容你原来在 MaxCompute 环境的资源加载
# =============================
# 如果本地已安装 networkx，可忽略；如果在 PyODPS 资源环境中，需要解注释下一行：
# load_resource_package('networkx.tar.gz')

# =============================
# 1. 关键方法（与你给出的实现保持一致）
# =============================

def ipv6_to_hex_array(ip_str):
    if not ip_str:
        return None
    try:
        addr = IPv6Address(ip_str.strip())
        hex_str = addr.exploded.replace(':', '').lower()
        return hex_str
    except Exception:
        return None

def create_function(expr: str, func_name: str = "dynamic_func"):
    func_str = f"lambda x: {expr}"
    return eval(func_str)

threshold_hm = 12

def seed_distance(a, b):
    # a/b 为长度 32 的“字符编码”数组（np.int16），统计不相等位置数量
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
    输入：若干 IPv6 的 32 位 hex 字符串
    输出：pattern 字典（与原逻辑一致）
    """
    if isinstance(ip_hex_list, str):
        return ip_hex_list.lower()

    ip_hex_list = [s.lower() for s in ip_hex_list]
    pattern_chars = []
    for chars in zip(*ip_hex_list):
        pattern_chars.append(chars[0] if len(set(chars)) == 1 else '*')

    pattern = ''.join(pattern_chars)
    return {
        "pattern": pattern,
        "freeDim": pattern.count('*'),
        "ip_count": len(ip_hex_list),
        "hash": hash(pattern)
    }

def OutlierDetect_union(ip_hex, xi: int):
    """
    与你提供的一致：返回 (pattern_nodes, outliers_lis)
    pattern_nodes: List[List[str]]  每个子列表是一个簇的 ip_hex 列表
    outliers_lis:  List[str]        游离点 ip_hex
    """
    if len(ip_hex) <= 1:
        return [], ip_hex

    if len(ip_hex) <= xi:
        return [ip_hex], []

    arrs = np.array([[ord(c) for c in ip] for ip in ip_hex], dtype=np.int16)

    dis = []
    for i in range(len(arrs)):
        for j in range(i + 1, len(arrs)):
            w = seed_distance(arrs[i], arrs[j])
            if w > threshold_hm:
                continue
            dis.append((i, j, w))
    dis = sorted(dis, key=lambda x: x[2])

    # Kruskal 思路构造图（注意：你原代码在无向图上用了 descendants，
    # 该 API 属于有向图；此处保持一致写法但替换为连通分量判断逻辑以避免运行期错误）
    G = nx.Graph()
    G.add_nodes_from(range(len(arrs)))

    # 使用并查集（Union-Find）辅助，保证不产生环
    parent = list(range(len(arrs)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        rx, ry = find(x), find(y)
        if rx == ry:
            return False
        parent[ry] = rx
        return True

    for i, j, w in dis:
        # 计算合并与否前后的密度变化
        # 注意：严格按你原有“descendants + density 比较”的精神，改为用并查集近似判断分量
        # 先找两个分量的节点集合
        comp_i = {k for k in range(len(arrs)) if find(k) == find(i)}
        comp_j = {k for k in range(len(arrs)) if find(k) == find(j)}
        if comp_i == comp_j:
            continue

        merged_idx = list(comp_i | comp_j)
        di = density(arrs[list(comp_i)])
        dj = density(arrs[list(comp_j)])
        dm = density(arrs[merged_idx])

        # 与原逻辑相同的判定
        if dm > di and dm > dj:
            if union(i, j):
                G.add_edge(i, j, len=w)

    patterns = []
    outliers = []
    for l in nx.connected_components(G):
        l = list(l)
        if len(l) > 1:
            patterns.append([ip_hex[i] for i in l])
        else:
            outliers.append(ip_hex[l[0]])

    # 孤立、未被图连到的点（例如 dis 为空）也需要纳入 outliers
    if len(dis) == 0:
        # 所有点都是孤立点
        return [], ip_hex

    # 还有可能存在一些未出现在任一连通分量里的节点（防御性处理）
    used = set(i for comp in nx.connected_components(G) for i in comp)
    for idx in range(len(arrs)):
        if idx not in used:
            outliers.append(ip_hex[idx])

    return patterns, outliers



def OutlierDetect(ip_hex, xi:int):
    '''
    输出聚类的iplist 和 离群的ip
    '''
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
            if w > threshold_hm:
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


def cluster_ipv6_by_entropy(ip_hex, threshold=128, hex_length=32):
    """
    按位熵拆分；当组内数量 <= threshold 时收割为叶子
    返回：包含若干 dict，每个 dict 至少有 'ip_list'
    """
    THRESHOLD = threshold
    HEX_LENGTH = hex_length
    results = []
    cluster_id_counter = 0

    task_queue = [
        ("x[0] >= '0' ", {"path": "root", "depth": 0})
    ]

    n_all = len(ip_hex)
    if n_all == 0:
        return []

    while task_queue:
        condition, meta = task_queue.pop(0)
        path = meta["path"]
        depth = meta["depth"]

        f = create_function(condition)
        records = list(filter(f, ip_hex))
        n = len(records)

        if n <= THRESHOLD and n > 0:
            cid = cluster_id_counter
            cluster_id_counter += 1
            group_ips = [chars for chars in records]
            results.append({
                "ip_list": group_ips,
                "cluster_id": cid,
                "path": path,
                "group_size": n,
                "condition": condition
            })
            continue

        if n == 0:
            continue

        # 计算每一位的熵
        freq_table = [{c: 0 for c in '0123456789abcdef'} for _ in range(HEX_LENGTH)]
        for chars in records:
            for pos in range(HEX_LENGTH):
                ch = chars[pos].lower()
                if ch in freq_table[pos]:
                    freq_table[pos][ch] += 1

        entropies = []
        for pos in range(HEX_LENGTH):
            total = sum(freq_table[pos].values())
            if total == 0:
                entropies.append(0.0)
                continue
            entropy = 0.0
            for count in freq_table[pos].values():
                if count > 0:
                    p = count / total
                    entropy -= p * math.log2(p)
            entropies.append(entropy)

        valid_pos = [(i, e) for i, e in enumerate(entropies) if e > 0]
        if not valid_pos:
            cid = cluster_id_counter
            cluster_id_counter += 1
            group_ips = [chars for chars in records]
            results.append({
                "ip_list": group_ips,
                "cluster_id": cid,
                "path": path,
                "group_size": n,
                "condition": condition
            })
            continue

        split_pos = min(valid_pos, key=lambda x: x[1])[0]

        # 按第 split_pos 位的不同取值生成子组
        for char_val in '0123456789abcdef':
            new_cond = f"x[{split_pos}] == '{char_val}'"
            full_condition = f"{condition} and {new_cond}"
            tmp_f = create_function(full_condition)
            tmp_records = list(filter(tmp_f, ip_hex))
            cnt = len(tmp_records)
            if cnt == 0:
                continue
            new_path = f"{path}/{split_pos}={char_val}"
            task_queue.append((full_condition, {"path": new_path, "depth": depth + 1}))

    return results

# =============================
# 2. 用文件替代 SQL 加载
# =============================

def load_ipv6_from_file(file_path, limit=None):
    """
    从文件读取 IPv6 地址（每行一个），转为 32 位 hex 字符串列表 ip_hex。
    与原先 SQL 加载阶段最终产出保持一致：ip_hex: List[str]
    """
    ip_hex = []
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith('#'):
                continue
            hex32 = ipv6_to_hex_array(s)
            if hex32:
                ip_hex.append(hex32)
                if limit and len(ip_hex) >= limit:
                    break
    return ip_hex

# =============================
# 3. 主流程（保持与原脚本一致）
# =============================

def run_pipeline(ip_hex, first_leaf_threshold=128, xi=3, refine_rounds=3):
    # 第一次熵聚类
    results = cluster_ipv6_by_entropy(ip_hex, first_leaf_threshold, 32)

    leaves = []
    for item in results:
        if 'ip_list' in item and item['ip_list']:
            leaves.append(item['ip_list'])

    new_Leaves = []
    new_outliers = []
    for leaf in leaves:
        new_patterns, outliers = OutlierDetect(leaf, xi)
        new_Leaves.extend(new_patterns)
        new_outliers.extend(outliers)

    # 对 outliers 反复 refine
    for _ in range(refine_rounds):
        results = cluster_ipv6_by_entropy(new_outliers, first_leaf_threshold, 32)
        leaves = []
        for item in results:
            if 'ip_list' in item and item['ip_list']:
                leaves.append(item['ip_list'])
        new_outliers = []
        for leaf in leaves:
            new_patterns, outliers = OutlierDetect(leaf, xi)
            new_Leaves.extend(new_patterns)
            new_outliers.extend(outliers)
        print("本轮结束，游离点数量: {}".format(len(new_outliers)))

    print("当前累计 new_Leaves 数量: {}".format(len(new_Leaves)))

    # 生成模式
    pattern = []
    for pattern_ips in new_Leaves:
        pattern_result = ipv6_pattern(pattern_ips)
        pattern.append(pattern_result)
        print(pattern_result)

    return {
        "new_Leaves": new_Leaves,
        "new_outliers": new_outliers,
        "pattern": pattern
    }

# =============================
# 4. CLI 入口
# =============================

def main():
    parser = argparse.ArgumentParser(description="IPv6 聚类与离群检测（文件替代 SQL 加载）")
    parser.add_argument("--file", default="/Users/bytedance/Desktop/AddrMiner-v2.0/AddrMiner-N/Data/seeds_10000.txt",
  help="输入文件路径：每行一个 IPv6 地址")
    parser.add_argument("--limit", type=int, default=None, help="可选，最多读取多少行")
    parser.add_argument("--leaf-threshold", type=int, default=128, help="初次叶子阈值")
    parser.add_argument("--xi", type=int, default=3, help="OutlierDetect 的最小簇阈值 xi")
    parser.add_argument("--refine-rounds", type=int, default=3, help="对 outliers 的 refine 轮次")
    parser.add_argument(
        "--log",
        default=f"./test_ipv6_pipeline_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.log",
        help="日志输出文件路径（默认自动带时间戳）"
    )
    args = parser.parse_args()

    # ========== 日志重定向 ==========
    log_file = open(args.log, "w", buffering=1)
    sys.stdout = log_file
    sys.stderr = log_file
    print(f"【开始运行】{datetime.datetime.now()}")
    print(f"读取文件: {args.file}")
    print(f"日志输出: {args.log}")


    ip_hex = load_ipv6_from_file(args.file, args.limit)
    print(f"共读取有效 IPv6: {len(ip_hex)}")
    if not ip_hex:
        print("未读取到有效数据，退出。")
        return

    result = run_pipeline(
        ip_hex=ip_hex,
        first_leaf_threshold=args.leaf_threshold,
        xi=args.xi,
        refine_rounds=args.refine_rounds
    )

    print("\n【运行结束】")
    print(f"共生成 pattern 数量: {len(result['pattern'])}")
    print(f"剩余游离点数量: {len(result['new_outliers'])}")

    log_file.close()
    print(f"日志已保存至: {args.log}")

if __name__ == "__main__":
    main()
