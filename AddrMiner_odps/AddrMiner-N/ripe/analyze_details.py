#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
从 asn_prefix_details.json 读取：
{
  "AS13335": {
    "ipv4_prefixes": ["1.1.1.0/24", ...],
    "ipv6_prefixes": ["2606:4700::/32", ...]
  },
  ...
}

输出：
1) asn_prefix_analysis.json   # 逐 ASN 统计
2) asn_prefix_global_summary.json  # 全局统计
"""

import json
import math
import argparse
from collections import Counter, defaultdict
from ipaddress import ip_network, collapse_addresses

def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def safe_write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    import os
    os.replace(tmp, path)

def prefixlen_dist(prefix_list, is_v6=False):
    """
    统计前缀长度分布，返回: {"/24": count, "/22": count, ...} （v6 则如 "/32", "/48"）
    自动过滤非法前缀字符串。
    """
    c = Counter()
    for p in prefix_list:
        try:
            net = ip_network(p, strict=False)
            if (net.version == 6) != is_v6:
                # 版本不匹配就跳过
                continue
            c[f"/{net.prefixlen}"] += 1
        except Exception:
            # 非法前缀直接丢弃
            continue
    # 排序后输出
    return {k: c[k] for k in sorted(c.keys(), key=lambda s: int(s[1:]))}

def total_address_space(prefix_list, is_v6=False):
    """
    计算总地址数量（sum of 2^(width - prefixlen)），
    对于 IPv6，返回字符串形式的整数，另给出 log2。
    """
    total = 0
    for p in prefix_list:
        try:
            net = ip_network(p, strict=False)
            if (net.version == 6) != is_v6:
                continue
            width = 128 if is_v6 else 32
            total += 1 << (width - net.prefixlen)
        except Exception:
            continue

    if not is_v6:
        return {"count": total}  # int OK
    else:
        # IPv6 数字非常大，JSON 可存，但有的下游工具吃不下，所以提供字符串及 log2
        log2v = float(math.log2(total)) if total > 0 else 0.0
        return {"count_str": str(total), "log2": round(log2v, 3)}

def aggregate_ratio(prefix_list, is_v6=False):
    """
    聚合比 = 聚合后的前缀数 / 原前缀数
    使用 ipaddress.collapse_addresses 折叠可合并的相邻前缀。
    仅统计与指定版本匹配的项。
    """
    nets = []
    for p in prefix_list:
        try:
            net = ip_network(p, strict=False)
            if (net.version == 6) != is_v6:
                continue
            nets.append(net)
        except Exception:
            continue

    original_n = len(nets)
    if original_n == 0:
        return {"original": 0, "collapsed": 0, "ratio": None}

    collapsed = list(collapse_addresses(nets))
    collapsed_n = len(collapsed)
    ratio = collapsed_n / original_n
    return {"original": original_n, "collapsed": collapsed_n, "ratio": round(ratio, 6)}

def analyze_asn(details: dict):
    """
    对每个 ASN 计算：
      - 前缀长度分布（v4/v6）
      - 计数（v4/v6/总）
      - 聚合比（v4/v6）
      - 地址空间规模（v4总地址数；v6总地址数字符串 + log2）
    """
    result = {}
    for asn, item in details.items():
        v4_list = item.get("ipv4_prefixes", []) or []
        v6_list = item.get("ipv6_prefixes", []) or []

        v4_dist = prefixlen_dist(v4_list, is_v6=False)
        v6_dist = prefixlen_dist(v6_list, is_v6=True)

        v4_n = sum(v4_dist.values())
        v6_n = sum(v6_dist.values())
        total_n = v4_n + v6_n

        agg_v4 = aggregate_ratio(v4_list, is_v6=False)
        agg_v6 = aggregate_ratio(v6_list, is_v6=True)

        space_v4 = total_address_space(v4_list, is_v6=False)     # {"count": int}
        space_v6 = total_address_space(v6_list, is_v6=True)      # {"count_str": "...", "log2": ...}

        result[asn] = {
            "ipv4_prefixlen_dist": v4_dist,
            "ipv6_prefixlen_dist": v6_dist,
            "ipv4_total_prefixes": v4_n,
            "ipv6_total_prefixes": v6_n,
            "total_prefixes": total_n,
            "aggregate_v4": agg_v4,
            "aggregate_v6": agg_v6,
            "ipv4_space_size": space_v4,
            "ipv6_space_size": space_v6,
        }
    return result

def global_summary(details: dict):
    """
    全局层面（跨 ASN）统计：
      - v4/v6 前缀长度分布
      - v4/v6/总 前缀数量
      - v4/v6 地址空间总规模（同上格式）
      - v4/v6 聚合比（把所有前缀放在一起做一次 collapse）
    """
    all_v4, all_v6 = [], []

    for item in details.values():
        all_v4.extend(item.get("ipv4_prefixes", []) or [])
        all_v6.extend(item.get("ipv6_prefixes", []) or [])

    v4_dist = prefixlen_dist(all_v4, is_v6=False)
    v6_dist = prefixlen_dist(all_v6, is_v6=True)

    v4_n = sum(v4_dist.values())
    v6_n = sum(v6_dist.values())
    total_n = v4_n + v6_n

    agg_v4 = aggregate_ratio(all_v4, is_v6=False)
    agg_v6 = aggregate_ratio(all_v6, is_v6=True)

    space_v4 = total_address_space(all_v4, is_v6=False)
    space_v6 = total_address_space(all_v6, is_v6=True)

    return {
        "ipv4_prefixlen_dist": v4_dist,
        "ipv6_prefixlen_dist": v6_dist,
        "ipv4_total_prefixes": v4_n,
        "ipv6_total_prefixes": v6_n,
        "total_prefixes": total_n,
        "aggregate_v4": agg_v4,
        "aggregate_v6": agg_v6,
        "ipv4_space_size": space_v4,
        "ipv6_space_size": space_v6,
    }

def main():
    parser = argparse.ArgumentParser(description="Analyze ASN prefix details into distributions and stats.")
    parser.add_argument("--input", default="asn_prefix_details.json", help="输入明细 JSON 文件路径")
    parser.add_argument("--output", default="asn_prefix_analysis.json", help="逐 ASN 统计输出 JSON")
    parser.add_argument("--global-out", default="asn_prefix_global_summary.json", help="全局统计输出 JSON")
    args = parser.parse_args()

    details = load_json(args.input)

    # 逐 ASN 分析
    per_asn = analyze_asn(details)
    safe_write_json(args.output, per_asn)

    # 全局汇总
    global_sum = global_summary(details)
    safe_write_json(args.global_out, global_sum)

    print("✅ 分析完成")
    print(f"- 逐 ASN 统计：{args.output}")
    print(f"- 全局统计：{args.global_out}")

if __name__ == "__main__":
    main()
