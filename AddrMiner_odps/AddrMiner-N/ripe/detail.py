#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import time
import os
import sys
import requests
from ipaddress import ip_network

API_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
ASN_FILE = "asn_list.txt"                 # 输入：每行一个 ASN（如 AS13335 或 13335 均可）
DETAILS_FILE = "asn_prefix_details.json"  # 文件2：明细（按 v4/v6 分开）
STATS_FILE = "asn_prefix_stats.json"      # 文件3：统计（总数、v4、v6）
STATUS_FILE = "asn_result_status.json"    # 文件1：成功/失败 ASN

# ========== 可调参数 ==========
TIMEOUT = 15                 # 单次请求超时（秒）
RETRIES = 3                  # 重试次数
BACKOFF_BASE = 1.5           # 指数退避基数
WRITE_EVERY = 1              # 每处理多少个 ASN 落盘一次（1=每个都落）
# ============================

def load_asns(file_path):
    """从文件读取 ASN 列表；允许 'AS13335' 或 '13335'；输出标准化为 'ASxxxx'"""
    asns = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            if s.upper().startswith("AS"):
                num = s[2:].strip()
            else:
                num = s
            if not num.isdigit():
                print(f"跳过非法 ASN 行: {s}", file=sys.stderr)
                continue
            asns.append(f"AS{int(num)}")
    return asns

def safe_load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default

def safe_write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)

def fetch_prefixes(asn, session: requests.Session):
    """调用 RIPE API，带重试与指数退避；返回 list[str]（可能为空）"""
    url = API_URL.format(asn=asn)
    last_exc = None
    for attempt in range(1, RETRIES + 1):
        try:
            resp = session.get(url, timeout=TIMEOUT)
            # 某些 4xx 也许是可恢复（429 等），这里统一重试直至用尽
            if resp.status_code >= 400:
                raise requests.HTTPError(f"HTTP {resp.status_code} - {resp.text[:200]}")
            data = resp.json()
            prefixes = [p.get("prefix") for p in data.get("data", {}).get("prefixes", []) if p.get("prefix")]
            return prefixes
        except Exception as e:
            last_exc = e
            wait = (BACKOFF_BASE ** (attempt - 1))
            print(f"[{asn}] 请求失败（第 {attempt}/{RETRIES} 次）：{e}；{wait:.1f}s 后重试", file=sys.stderr)
            time.sleep(wait)
    # 用尽重试仍失败
    print(f"[{asn}] 最终失败：{last_exc}", file=sys.stderr)
    return None  # 用 None 区分“失败”与“成功但无前缀（空列表）”

def classify_prefixes(prefixes):
    """将前缀列表分为 v4/v6，过滤非法项，并去重、排序"""
    v4, v6 = set(), set()
    for p in prefixes:
        try:
            net = ip_network(p, strict=False)
            if net.version == 4:
                v4.add(str(net))
            else:
                v6.add(str(net))
        except Exception:
            # 非法前缀丢弃
            continue
    return sorted(v4), sorted(v6)

def main():
    # 载入输入 ASN 列表
    asns = load_asns(ASN_FILE)
    if not asns:
        print("ASN 列表为空，退出。", file=sys.stderr)
        return

    # 载入已有数据（支持断点续跑）
    details = safe_load_json(DETAILS_FILE, default={})   # { "ASxxxx": {"ipv4_prefixes":[...], "ipv6_prefixes":[...]}, ... }
    stats   = safe_load_json(STATS_FILE,   default={})   # { "ASxxxx": {"total": n, "ipv4": n4, "ipv6": n6}, ... }
    status  = safe_load_json(STATUS_FILE,  default={"success": [], "failed": []})
    # 转为 set 以便快速判重
    success_set = set(status.get("success", []))
    failed_set  = set(status.get("failed", []))

    session = requests.Session()
    processed = 0

    for asn in asns:
        # 若已处理过（无论成功/失败），则跳过
        if asn in success_set or asn in failed_set:
            print(f"跳过已处理 ASN: {asn}")
            continue

        print(f"查询 ASN: {asn}")
        prefixes = fetch_prefixes(asn, session)

        if prefixes is None:
            # 查询失败
            failed_set.add(asn)
        else:
            # 查询成功（可能为空列表）
            v4_list, v6_list = classify_prefixes(prefixes)

            details[asn] = {
                "ipv4_prefixes": v4_list,
                "ipv6_prefixes": v6_list,
            }
            stats[asn] = {
                "total": len(v4_list) + len(v6_list),
                "ipv4": len(v4_list),
                "ipv6": len(v6_list),
            }
            success_set.add(asn)

        processed += 1
        # 按配置频率落盘，减少中断损失
        if processed % WRITE_EVERY == 0:
            status_obj = {"success": sorted(success_set), "failed": sorted(failed_set)}
            safe_write_json(DETAILS_FILE, details)
            safe_write_json(STATS_FILE, stats)
            safe_write_json(STATUS_FILE, status_obj)
            print(f"已保存进度（处理 {processed} / {len(asns)} 个 ASN）")

    # 最终写回
    status_obj = {"success": sorted(success_set), "failed": sorted(failed_set)}
    safe_write_json(DETAILS_FILE, details)
    safe_write_json(STATS_FILE, stats)
    safe_write_json(STATUS_FILE, status_obj)

    print("全部完成 ✅")
    print(f"- 成功 ASN 数：{len(success_set)}")
    print(f"- 失败 ASN 数：{len(failed_set)}")
    print(f"- 明细文件：{DETAILS_FILE}")
    print(f"- 统计文件：{STATS_FILE}")
    print(f"- 成败文件：{STATUS_FILE}")

if __name__ == "__main__":
    main()
