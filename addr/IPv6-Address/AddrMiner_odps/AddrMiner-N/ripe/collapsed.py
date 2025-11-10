#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
按 ASN 内部进行前缀聚合（collapse），输出：
1) per_asn_collapse_summary.json
   {
     "AS13335": {
       "v6": {"original": 420, "collapsed": 120, "ratio": 0.285714},
       "v4": {"original": 50, "collapsed": 40, "ratio": 0.8}
     },
     ...
   }

2) per_asn_v6_collapsed.json（或 v4）
   { "AS13335": ["2400:cb00::/32", "2606:4700::/32", ...], ... }

3) per_asn_v6_mapping.json（或 v4）（可选，较大）
   {
     "AS13335": {
       "2400:cb00::/32": ["2400:cb00::/48", "2400:cb00:1::/48", ...],
       ...
     },
     ...
   }

用法示例：
  python3 collapse_per_asn.py \
    --input asn_prefix_details.json \
    --family v6 \
    --out-prefix per_asn \
    #（默认带 mapping，如不需要可加 --no-mapping）
"""

import json
import argparse
from typing import List, Dict, Tuple, Union
from ipaddress import ip_network, collapse_addresses, IPv4Network, IPv6Network

def load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def safe_write_json(path: str, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    import os
    os.replace(tmp, path)

def parse_nets(prefixes: List[str], want_v6: bool):
    """过滤非法，按版本筛选并去重，返回排序后的 IPvXNetwork 列表。"""
    nets = set()
    for p in prefixes or []:
        try:
            n = ip_network(p, strict=False)
            if (n.version == 6) == want_v6:
                nets.add(n)
        except Exception:
            continue
    # 排序：先网络地址，再前缀长度
    return sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen))

def collapse_with_mapping(nets_sorted: List[Union[IPv4Network, IPv6Network]]) -> Tuple[List[Union[IPv4Network , IPv6Network]], Dict[str, List[str]]]:
    """
    对给定（已排序）的网络列表做 collapse，并构造 mapping。
    对于每个 collapsed 前缀，列出它包含的原始前缀（只在“同一 ASN 内部”调用）。
    """
    collapsed = list(collapse_addresses(nets_sorted))
    collapsed.sort(key=lambda n: (int(n.network_address), n.prefixlen))
    mapping = {str(c): [] for c in collapsed}

    # 线性分配：由于同 ASN 内规模通常可控，简单线性搜索即可（也可用二分/双指针优化）。
    for orig in nets_sorted:
        # 找到第一个能包含 orig 的 collapsed 前缀
        placed = False
        # 小优化：按网络地址的先后，可以break提前结束
        for c in collapsed:
            if orig.subnet_of(c):
                mapping[str(c)].append(str(orig))
                placed = True
                break
            if int(c.network_address) > int(orig.network_address):
                break
        if not placed:
            # 理论上不应发生
            # 为稳妥起见，不抛异常，直接跳过
            pass

    return collapsed, mapping

def analyze_per_asn(details: Dict[str, Dict], do_v4: bool, do_v6: bool, with_mapping: bool,
                    out_prefix: str):
    """
    逐 ASN 聚合，写出：
      - {out_prefix}_collapse_summary.json
      - {out_prefix}_v6_collapsed.json / {out_prefix}_v4_collapsed.json
      - {out_prefix}_v6_mapping.json  / {out_prefix}_v4_mapping.json （可选）
    """
    summary = {}

    v6_collapsed_dict = {}
    v6_mapping_dict = {}

    v4_collapsed_dict = {}
    v4_mapping_dict = {}

    for asn, item in details.items():
        summary[asn] = {}
        # -------- IPv6 --------
        if do_v6:
            v6_list = parse_nets(item.get("ipv6_prefixes", []), want_v6=True)
            original = len(v6_list)
            if original == 0:
                summary[asn]["v6"] = {"original": 0, "collapsed": 0, "ratio": None}
                v6_collapsed_dict[asn] = []
                if with_mapping:
                    v6_mapping_dict[asn] = {}
            else:
                if with_mapping:
                    collapsed, mapping = collapse_with_mapping(v6_list)
                else:
                    collapsed = list(collapse_addresses(v6_list))
                    collapsed.sort(key=lambda n: (int(n.network_address), n.prefixlen))
                    mapping = None
                collapsed_s = [str(c) for c in collapsed]
                ratio = round(len(collapsed) / original, 6)

                summary[asn]["v6"] = {"original": original, "collapsed": len(collapsed), "ratio": ratio}
                v6_collapsed_dict[asn] = collapsed_s
                if with_mapping:
                    v6_mapping_dict[asn] = mapping

        # -------- IPv4 --------
        if do_v4:
            v4_list = parse_nets(item.get("ipv4_prefixes", []), want_v6=False)
            original = len(v4_list)
            if original == 0:
                summary[asn]["v4"] = {"original": 0, "collapsed": 0, "ratio": None}
                v4_collapsed_dict[asn] = []
                if with_mapping:
                    v4_mapping_dict[asn] = {}
            else:
                if with_mapping:
                    collapsed, mapping = collapse_with_mapping(v4_list)
                else:
                    collapsed = list(collapse_addresses(v4_list))
                    collapsed.sort(key=lambda n: (int(n.network_address), n.prefixlen))
                    mapping = None
                collapsed_s = [str(c) for c in collapsed]
                ratio = round(len(collapsed) / original, 6)

                summary[asn]["v4"] = {"original": original, "collapsed": len(collapsed), "ratio": ratio}
                v4_collapsed_dict[asn] = collapsed_s
                if with_mapping:
                    v4_mapping_dict[asn] = mapping

    # 写文件
    safe_write_json(f"{out_prefix}_collapse_summary.json", summary)
    if do_v6:
        safe_write_json(f"{out_prefix}_v6_collapsed.json", v6_collapsed_dict)
        if with_mapping:
            safe_write_json(f"{out_prefix}_v6_mapping.json", v6_mapping_dict)
    if do_v4:
        safe_write_json(f"{out_prefix}_v4_collapsed.json", v4_collapsed_dict)
        if with_mapping:
            safe_write_json(f"{out_prefix}_v4_mapping.json", v4_mapping_dict)

def main():
    ap = argparse.ArgumentParser(description="Collapse prefixes per ASN (internal aggregation).")
    ap.add_argument("--input", default="asn_prefix_details.json", help="输入：每 ASN 的 v4/v6 明细 JSON")
    ap.add_argument("--family", choices=["v6", "v4", "both"], default="v6", help="聚合的地址族（默认 v6）")
    ap.add_argument("--no-mapping", action="store_true", help="不输出『聚合前缀 -> 原始前缀』映射文件")
    ap.add_argument("--out-prefix", default="per_asn", help="输出文件名前缀")
    args = ap.parse_args()

    details = load_json(args.input)

    do_v6 = args.family in ("v6", "both")
    do_v4 = args.family in ("v4", "both")
    analyze_per_asn(details, do_v4=do_v4, do_v6=do_v6, with_mapping=not args.no_mapping,
                    out_prefix=args.out_prefix)

    print("✅ 完成")
    print(f"- 汇总：{args.out_prefix}_collapse_summary.json")
    if do_v6:
        print(f"- v6 聚合后：{args.out_prefix}_v6_collapsed.json")
        if not args.no_mapping:
            print(f"- v6 映射：{args.out_prefix}_v6_mapping.json")
    if do_v4:
        print(f"- v4 聚合后：{args.out_prefix}_v4_collapsed.json")
        if not args.no_mapping:
            print(f"- v4 映射：{args.out_prefix}_v4_mapping.json")

if __name__ == "__main__":
    main()
