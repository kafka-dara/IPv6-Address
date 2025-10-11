import pickle
import pprint  # 更好地格式化输出

# 你的 pkl 文件路径
pkl_file = "bgp_with_patterns_clean.pkl"

with open(pkl_file, "rb") as f:
    data = pickle.load(f)

print("=== 数据类型 ===")
print(type(data))

print("\n=== 数据内容预览 ===")
# 如果是字典/列表比较大，用 pprint 格式化输出前几个元素
if isinstance(data, dict):
    for i, (k, v) in enumerate(data.items()):
        print(f"{i}. key={k} -> type={type(v)}, value={v}")
        if i >= 10:  # 只看前 10 个，避免爆屏
            break
elif isinstance(data, (list, tuple, set)):
    for i, v in enumerate(data):
        print(f"{i}. type={type(v)}, value={v}")
        if i >= 10:
            break
else:
    pprint.pprint(data)
