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


# =============================
# 2. 变量初始化
# =============================
THRESHOLD = 128
HEX_LENGTH = 32

task_queue = [
    # (SQL 条件, 元数据)
    ("x[0] >= '0' ", {"path": "root", "depth": 0})
]
# 存储总共的数据
ip_hex = [] 
results = [] 
# partition = args['ds']  # 假设调度时传入 ds=20251027
partition = '20251027'
cluster_id_counter = 0

# condition = "x[0] >= '0' "
# f = create_function(condition)

# =============================
# 3. 加载IPv6地址数据
# =============================
data = o.execute_sql(f'select ip_address from network_automation.oversea_public_ipv6_addr_dataset where ds={partition} limit 10000;')
with data.open_reader(tunnel=True, limit=False) as reader:
    for record in reader:
        ip_hex.append(ipv6_to_hex_array(record[0]))
print("数据加载完毕...")


# =============================
# 4. 主循环：迭代分组
# =============================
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
        for chars in records:
            results.append({"ip_hex": "".join(chars), "cluster_id": cid, "path": path, "group_size": n})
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
        for chars in records:
            results.append({ "ip_hex": "".join(chars), "cluster_id": cid, "path": path, "group_size": n })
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



# 接下来对result进行进一步的聚类
    