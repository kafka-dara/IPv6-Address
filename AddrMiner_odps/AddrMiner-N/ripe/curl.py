import requests
import json

API_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
ASN_FILE = "asn_list.txt"          # 存放 ASN 的文件，每行一个 ASN
OUTPUT_FILE = "asn_prefixes.json"  # 输出结果文件


def load_asns(file_path):
    """从文件读取 ASN 列表"""
    with open(file_path, "r") as f:
        return [line.strip() for line in f if line.strip()]


def fetch_prefixes(asn):
    """请求 RIPE API 获取 ASN 公告前缀"""
    url = API_URL.format(asn=asn)
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        prefixes = [p["prefix"] for p in data.get("data", {}).get("prefixes", [])]
        return prefixes
    except Exception as e:
        print(f"请求 {asn} 失败: {e}")
        return []


def main():
    asns = load_asns(ASN_FILE)

    # 如果文件不存在或为空，初始化一个空 dict
    try:
        with open(OUTPUT_FILE, "r") as f:
            result = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        result = {}

    for asn in asns:
        if asn in result:
            print(f"跳过已查询的 ASN: {asn}")
            continue

        print(f"查询 ASN: {asn}")
        prefixes = fetch_prefixes(asn)
        result[asn] = prefixes

        # 每次查询后立即写回文件
        with open(OUTPUT_FILE, "w") as f:
            json.dump(result, f, indent=2)

        print(f"已保存 ASN {asn} 的结果到 {OUTPUT_FILE}")

    print("全部完成 ✅")


if __name__ == "__main__":
    main()
