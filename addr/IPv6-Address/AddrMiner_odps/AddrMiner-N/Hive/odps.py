'''PyODPS 3
请确保不要使用从 MaxCompute下载数据来处理。下载数据操作常包括Table/Instance的open_reader以及 DataFrame的to_pandas方法。
推荐使用 MaxFrame DataFrame（从 MaxCompute 表创建）来处理数据，MaxFrame DataFrame数据计算发生在MaxCompute集群，无需拉数据至本地。
MaxFrame相关介绍及使用可参考：https://help.aliyun.com/zh/maxcompute/user-guide/maxframe
'''
from odps import ODPS
from ipaddress import IPv6Address
import math
import numpy as np
import networkx as nx


load_resource_package('networkx.tar.gz')
# =============================
# 1. 关键方法
# =============================
# ip地址转为16进制字符串
def ipv6_to_hex_array(ip_str):
    if not ip_str:
        return None
    try:
        addr = IPv6Address(ip_str.strip())
        hex_str = addr.exploded.replace(':', '').lower()
        return hex_str
    except Exception:
        return None

# 根据字符串构建方法
def create_function(expr: str, func_name: str = "dynamic_func"):
    # 直接通过字符串拼接生成 lambda 函数
    func_str = f"lambda x: {expr}"
    return eval(func_str)  # 空全局命名空间

threshold_hm = 12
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
    ip_count = len(ip_hex_list)
    hash_value = hash(pattern)
    return {
        "pattern": pattern,
        "freeDim": pattern_freeDim,
        "ip_count": ip_count,
        "hash": hash_value
    }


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
    核心入口：
    参数:
      - ip_hex: 32位十六进制字符串列表
      - threshold: 叶子组的最大规模（<= threshold 即收割为一个簇）
      - hex_length: 固定为 32
      - max_depth: 可选，最大分裂深度（None 表示不限）

    返回:
      - results: 列表，元素为 dict:
          { "ip_hex": <原字符串小写>,
            "cluster_id": <整型>,
            "path": "root/.../split[pos]=<hex>",
            "group_size": <该叶子簇大小> }
    """
    THRESHOLD = threshold
    HEX_LENGTH = hex_length
    results = [] 
    cluster_id_counter = 0
    task_queue = [
    # (SQL 条件, 元数据)
    ("x[0] >= '0' ", {"path": "root", "depth": 0})
    ]

    n_all = len(ip_hex)
    if n_all == 0:
        return []

    while task_queue:
        condition, meta = task_queue.pop(0)
        path = meta["path"]
        depth = meta["depth"]
        print(f"\n Processing group '{path}' with condition: {condition}")

        # --- Step 1: 查询当前组的所有 IP，并展开为 hex 数组 ---
        f = create_function(condition)
        records = list(filter(f, ip_hex))
        n = len(records)
        print(f"\n Found {n} valid IPs")

        # --- Step 2: 如果小于阈值，保存为叶子组 ---
        if n <= THRESHOLD and n > 0:
            cid = cluster_id_counter
            cluster_id_counter += 1
            # 拼接当前组所有 IP
            group_ips = ["".join(chars) for chars in records]
            # 写入一条记录，而不是多条
            results.append({
                "ip_list": group_ips,
                "cluster_id": cid,
                "path": path,
                "group_size": n,
                "condition": condition
            })
            print(f"\n Leaf group created: cluster_id={cid}, size={n}")
            continue
        
        if n == 0:
            print("\n Empty group, skip.")
            continue
        
        # --- Step 3: 计算每一位的熵）---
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
        print(f"\n Entropies : {entropies}")

        # --- Step 4: 找最小非零熵位 ---
        valid_pos = [(i, e) for i, e in enumerate(entropies) if e > 0]
        if not valid_pos:
            cid = cluster_id_counter
            cluster_id_counter += 1
            # 拼接当前组所有 IP
            group_ips = ["".join(chars) for chars in records]
            # 写入一条记录，而不是多条
            results.append({
                "ip_list": group_ips,
                "cluster_id": cid,
                "path": path,
                "group_size": n,
                "condition": condition
            })
            print(f"\n All bits identical → Leaf group: cluster_id={cid}")
            continue
        
        split_pos = min(valid_pos, key=lambda x: x[1])[0]
        print(f"\n Splitting on position {split_pos}, entropy={entropies[split_pos]:.4f}")

        # --- Step 5: 按第 split_pos 位的不同取值生成子组 ---
        for char_val in '0123456789abcdef':
            # 构造新条件：当前条件 AND 第 split_pos 位等于 char_val
            new_cond = f"x[{split_pos}] == '{char_val}'"
            full_condition = f"{condition} and {new_cond}"
            # 快速检查数量（避免空组）
            tmp_f = create_function(full_condition)
            tmp_records = list(filter(tmp_f, ip_hex))
            cnt = len(tmp_records)
            if cnt == 0:
                continue
            
            new_path = f"{path}/{split_pos}={char_val}"
            task_queue.append((full_condition, {"path": new_path, "depth": depth + 1}))
            print(f"\n New subgroup: '{new_path}' ({cnt} IPs)")

    print(results)
    return results


    

# 存储总共的数据
ip_hex = [] 
# partition = args['ds']  # 假设调度时传入 ds=20251027
cluster_id_counter = 0

# condition = "x[0] >= '0' "
# f = create_function(condition)

# =============================
# 3. 加载IPv6地址数据
# =============================
partition = '20251027'
data = o.execute_sql(f'select ip_address from network_automation.oversea_public_ipv6_addr_dataset where ds={partition} limit 10000;')
with data.open_reader(tunnel=True, limit=False) as reader:
    for record in reader:
        ip_hex.append(ipv6_to_hex_array(record[0]))
print("数据加载完毕...")

results = cluster_ipv6_by_entropy(ip_hex, 128, 32)

leaves = []
for item in results:
    if 'ip_list' in item and item['ip_list']:
        # 每个item的ip_list就是一个完整的leaf组
        leaves.append(item['ip_list'])

new_Leaves = []
new_outliers = []
for leaf in leaves:
    new_patterns, outliers = OutlierDetect(leaf, 3)
    new_Leaves.extend(new_patterns)
    new_outliers.extend(outliers)

for _ in range(3):
    results = cluster_ipv6_by_entropy(new_outliers, 128, 32)
    leaves = []
    for item in results:
        if 'ip_list' in item and item['ip_list']:
            # 每个item的ip_list就是一个完整的leaf组
            leaves.append(item['ip_list'])
    new_outliers = []
    for leaf in leaves:
        new_patterns, outliers = OutlierDetect(leaf, 3)
        new_Leaves.extend(new_patterns)
        new_outliers.extend(outliers)
        print("总共检测出游离点数量: {}".format(len(new_outliers)))

print("当前累计 new_Leaves 数量: {}".format(len(new_Leaves)))


pattern = []

for pattern_ips in new_Leaves:
    pattern_result = ipv6_pattern(pattern_ips)
    pattern.append(pattern_result)
    print(pattern_result)


