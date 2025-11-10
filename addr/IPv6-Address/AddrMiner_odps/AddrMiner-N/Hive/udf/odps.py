'''PyODPS 3
请确保不要使用从 MaxCompute下载数据来处理。下载数据操作常包括Table/Instance的open_reader以及 DataFrame的to_pandas方法。
推荐使用 MaxFrame DataFrame（从 MaxCompute 表创建）来处理数据，MaxFrame DataFrame数据计算发生在MaxCompute集群，无需拉数据至本地。
MaxFrame相关介绍及使用可参考：https://help.aliyun.com/zh/maxcompute/user-guide/maxframe
'''
from odps import ODPS
from ipaddress import IPv6Address
import math
from odps.models import Resource
from odps.distcache import get_cache_file
import pyasn


patterns = []
# =============================
# 1. 加载模式数据和ipv6数据数据
# =============================
partition = '20251027'
data = o.execute_sql(f'select ip_address from network_automation.oversea_public_ipv6_addr_dataset where ds={partition} limit 10000;')
with data.open_reader(tunnel=True, limit=False) as reader:
    for record in reader:
        # record[0] = pattern, record[1] = free_dim
        patterns.append((record[0], record[1]))
print("数据加载完毕...")

path = get_cache_file('ipasn_20251109.dat')
# 现在可以安全加载 pyasn 数据库
asndb = pyasn.pyasn(path)

bgp_with_patterns = {}
# =============================
# 2. 构建bgp与模式的映射
# =============================
for pattern, free_dim in patterns:
        if free_dim<=5:
            addr = list(genAddrByPattern(pattern,0,1))[0]
            bgp = asndb.lookup(addr)[1]
            if bgp not in bgp_with_patterns:bgp_with_patterns[bgp] = []
            bgp_with_patterns[bgp].append(pattern)

print(bgp_with_patterns)