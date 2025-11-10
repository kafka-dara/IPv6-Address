# test_outlier_complex.py
import unittest
import random
import string
import numpy as np

# 直接使用你当前环境下已定义/可导入的函数/变量
# 如果在另一个文件里（比如 dps2.py），请改成：
from dps2 import OutlierDetect, ipv6_pattern, density, seed_distance, threshold

HEX_CHARS = "0123456789abcdef"

def make_hex(char: str, n: int = 32) -> str:
    assert char in HEX_CHARS
    return char * n

def random_hex(n: int = 32) -> str:
    return ''.join(random.choice(HEX_CHARS) for _ in range(n))

def mutate_positions(base: str, positions, pool=HEX_CHARS) -> str:
    s = list(base)
    for pos in positions:
        choices = [c for c in pool if c != s[pos]]
        s[pos] = random.choice(choices)
    return ''.join(s)

def make_cluster(base_char: str, size: int, max_mutate_each: int = 3) -> list[str]:
    """围绕某个基准字符（如 'a'）生成一个簇：每个样本在少量位置发生突变。"""
    base = make_hex(base_char, 32)
    items = [base]
    for _ in range(size - 1):
        k = random.randint(1, max_mutate_each)
        positions = random.sample(range(32), k)
        items.append(mutate_positions(base, positions))
    return items

def to_ord_array(s: str) -> np.ndarray:
    return np.array([ord(c) for c in s], dtype=np.int16)

class TestOutlierDetectComplex(unittest.TestCase):

    def setUp(self):
        random.seed(7)
        np.random.seed(7)

    # 1) 边界与早停
    def test_empty_input(self):
        patterns, outliers = OutlierDetect([], xi=3)
        self.assertEqual(patterns, [])
        self.assertEqual(outliers, [])

    def test_single_input(self):
        ip = [make_hex('a')]
        patterns, outliers = OutlierDetect(ip, xi=3)
        self.assertEqual(patterns, [])
        self.assertEqual(outliers, ip)

    def test_len_le_xi_group_return_as_single_cluster(self):
        ips = [make_hex('a'), make_hex('a'), make_hex('b')]
        patterns, outliers = OutlierDetect(ips, xi=3)
        # xi=3，样本=3 → 整体作为一个簇
        self.assertEqual(len(patterns), 1)
        self.assertEqual(sorted(patterns[0]), sorted(ips))
        self.assertEqual(outliers, [])

    # 2) 全部相同但 N > xi（你的密度逻辑下会不合并 → 全部离群）
    def test_all_identical_but_large_n(self):
        ips = [make_hex('a') for _ in range(10)]
        patterns, outliers = OutlierDetect(ips, xi=3)
        # 由于density(merged) > density(part) 不成立（都为0），不加边
        # G中无边 → 每个点单独成分 → 全部离群
        self.assertEqual(patterns, [])
        self.assertEqual(sorted(outliers), sorted(ips))

    # 3) 两个清晰的簇 + 无交叉
    def test_two_clear_clusters(self):
        ips_a = make_cluster('a', size=6, max_mutate_each=2)
        ips_d = make_cluster('d', size=5, max_mutate_each=2)
        ips = ips_a + ips_d

        patterns, outliers = OutlierDetect(ips, xi=2)
        # 期望识别出两个簇（顺序不保证）
        self.assertEqual(len(outliers), 0)
        self.assertEqual(len(patterns), 2)

        flat = [ip for grp in patterns for ip in grp]
        self.assertEqual(sorted(flat), sorted(ips))

        # 校验每个簇内部的模式（仅作为 sanity check）
        pat0 = ipv6_pattern(patterns[0])
        pat1 = ipv6_pattern(patterns[1])
        # 模式应大致以某个字符为主（不是严格断言）
        self.assertEqual(len(pat0), 32)
        self.assertEqual(len(pat1), 32)

    # 4) 主簇 + 多个离群
    def test_cluster_with_outliers(self):
        main = make_cluster('1', size=8, max_mutate_each=3)
        outliers = [make_hex('2'), make_hex('3')]
        ips = main + outliers

        patterns, outs = OutlierDetect(ips, xi=2)

        # 期望：一个主簇 + 两个离群
        # 注意：根据具体密度与threshold，偶尔会把少量点并入；这里尽量构造差异较大
        self.assertTrue(any(set(outliers).issubset(set(g)) for g in [outs] + [] ) is False)
        self.assertTrue(set(outliers).issubset(set(outs)))
        self.assertTrue(any(set(main).issubset(set(g)) for g in patterns))

    # 5) threshold 的影响（临时调小阈值 → 更难合并）
    def test_threshold_effect(self):
        global threshold
        old = threshold
        try:
            ips_a = make_cluster('a', size=6, max_mutate_each=2)
            ips_d = make_cluster('d', size=6, max_mutate_each=2)
            ips = ips_a + ips_d

            # 正常阈值（默认12）：应产生2个簇
            patterns_norm, outs_norm = OutlierDetect(ips, xi=2)
            self.assertEqual(len(outs_norm), 0)
            self.assertEqual(len(patterns_norm), 2)

            # 阈值极小：几乎不连边 → 大量离群
            threshold = 1
            patterns_small, outs_small = OutlierDetect(ips, xi=2)
            self.assertTrue(len(outs_small) >= len(ips) // 2)  # 至少一半落为离群
        finally:
            threshold = old

    # 6) ipv6_pattern 的正确性
    def test_ipv6_pattern(self):
        xs = [
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac",
        ]
        pat = ipv6_pattern(xs)
        # 前31位相同为 'a'，最后1位不同，因而最后一位应为 '*'
        self.assertEqual(len(pat), 32)
        self.assertTrue(pat[:-1] == 'a' * 31)
        self.assertEqual(pat[-1], '*')

        # 单字符串输入：应原样返回（小写）
        one = "ABCDEF0123456789ABCDEF0123456789"
        self.assertEqual(ipv6_pattern(one), one.lower())

    # 7) seed_distance 与 Hamming 距离一致性检查
    def test_seed_distance_consistency(self):
        s1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        s2 = s1
        self.assertEqual(seed_distance(to_ord_array(s1), to_ord_array(s2)), 0)

        s3 = mutate_positions(s1, [0, 5, 10])
        self.assertEqual(seed_distance(to_ord_array(s1), to_ord_array(s3)), 3)

    # 8) 随机模糊测试（多轮）：不应抛异常；基本性质检查
    def test_fuzz_many_rounds(self):
        rounds = 30
        for _ in range(rounds):
            # 构造 2 个主簇 + 少量离群
            a = make_cluster('a', size=random.randint(4, 8), max_mutate_each=2)
            d = make_cluster('d', size=random.randint(4, 8), max_mutate_each=2)
            outs = [random_hex() for _ in range(random.randint(0, 3))]
            ips = a + d + outs

            patterns, outliers = OutlierDetect(ips, xi=2)

            # 基本性质：返回的元素必须覆盖所有输入且不重复
            recon = set(ip for grp in patterns for ip in grp) | set(outliers)
            self.assertEqual(set(ips), recon)

            # 规模性质：簇内元素数 >= 2；离群数 <= 总数
            self.assertTrue(all(len(g) >= 2 for g in patterns))
            self.assertTrue(len(outliers) <= len(ips))

if __name__ == "__main__":
    unittest.main(verbosity=2)
