from odps.udf import annotate
import ipaddress
import os
import random
from copy import deepcopy
import re

def _norm(s):
    return s.strip().lower() if isinstance(s, str) else None

def _get_triple(lst):
    # 期待 [country, org, descr]；长度不足的补 None，多余的忽略
    if not isinstance(lst, (list, tuple)):
        return None, None, None
    v = list(lst) + [None, None, None]
    return _norm(v[0]), _norm(v[1]), _norm(v[2])

def _load_vocab_once():
    """
    从与本文件同目录或工作目录加载 vocab.txt（每行一个词，支持 # 注释）。
    仅加载一次并缓存。
    """
    if hasattr(_load_vocab_once, "_cache"):
        return _load_vocab_once._cache

    vocab = set()
    candidates = [
        os.path.join(os.path.dirname(__file__), "vocab.txt"),
        "vocab.txt",
    ]
    for p in candidates:
        try:
            if os.path.exists(p):
                with open(p, "r", encoding="utf-8") as f:
                    for line in f:
                        w = line.strip()
                        if not w or w.startswith("#"):
                            continue
                        vocab.add(w.lower())
                break
        except Exception:
            # 读取失败时忽略，保持空词表
            pass

    _load_vocab_once._cache = vocab
    return vocab

@annotate("array<string>,array<string>->double")
class CorrelatePairUDF(object):
    """
    输入:
      lhs = ARRAY<STRING>(country, org, descr)
      rhs = ARRAY<STRING>(country, org, descr)
    词表:
      运行时从同目录 vocab.txt 读取（仅首次调用时加载并缓存）
    输出:
      double 分数
    规则:
      - 组织名完全匹配 +2.0
      - 国家代码完全匹配 +1.0
      - 描述字段中与词表命中词的交集：每个词 +0.5（要求两侧 descr 都包含该词；大小写不敏感）
    """
    def evaluate(self, lhs, rhs):
        countryn, orgn, descrn = _get_triple(lhs)
        country,  org,  descr  = _get_triple(rhs)
        vocab = _load_vocab_once()

        score = 0.0

        # 组织名：完全匹配 +2
        if org and orgn and org == orgn:
            score += 2.0

        # 国家代码：完全匹配 +1
        if country and countryn and country == countryn:
            score += 1.0

        # 描述字段：词表交集命中，每个 +0.5
        if descr and descrn and vocab:
            for w in vocab:
                try:
                    if w in descr and w in descrn:
                        score += 0.5
                except Exception:
                    continue

        return float(score)
    
def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default
    
def _hex2ten(ch: str) -> int:
    base_map = {'0': 0, '1': 1, '2': 2, '3': 3, '4': 4, '5': 5, '6': 6, '7': 7, '8': 8, '9': 9,
                'a': 10, 'b': 11, 'c': 12, 'd': 13, 'e': 14, 'f': 15}
    return base_map[ch]

def _ten2hex(num: int) -> str:
    base_map = {0: '0', 1: '1', 2: '2', 3: '3', 4: '4', 5: '5', 6: '6', 7: '7',
                8: '8', 9: '9', 10: 'a', 11: 'b', 12: 'c', 13: 'd', 14: 'e', 15: 'f'}
    return base_map[num]


def _gen_list(a: str, b: str):
    res = []
    for i in range(_hex2ten(a), _hex2ten(b) + 1):
        res.append(_ten2hex(i))
    return res

def _std_ipv6(addr: str):
    return ipaddress.ip_address(addr)
    
def _str2ipv6(a: str):
    pattern = re.compile('.{4}')
    addr = ':'.join(pattern.findall(a))
    return str(_std_ipv6(addr))


def genAddrByPattern(pattern: str, start: int, num: int):
    """
    按照模式顺序生成地址
    """
    target = set()
    if '[' in pattern: 
        li_l = pattern.index('[')
        li_r = pattern.index(']')
        li = _gen_list(pattern[li_l + 1], pattern[li_r - 1])
        free_num = pattern.count('*') + 1
        for i in range(start, num + start):
            hex_repr = (free_num - len(hex(i)[2:])) * '0' + hex(i)[2:]
            tmp = deepcopy(pattern)
            try:
                addr = tmp[:li_l] + li[int(hex_repr[0])]
            except Exception:
                continue
            for ch in hex_repr[1:]:
                tmp = tmp.replace('*', ch, 1)
            addr += tmp[li_r + 1:]
            addr = _str2ipv6(addr)
            target.add(addr)
    else:
        free_num = pattern.count('*')
        for i in range(start, num + start):
            hex_repr = (free_num - len(hex(i)[2:])) * '0' + hex(i)[2:]
            tmp = deepcopy(pattern)
            for ch in hex_repr:
                tmp = tmp.replace('*', ch, 1)
            target.add(_str2ipv6(tmp))
    return target

def random_genAddrByPattern(pattern: str, num: int):
    """
    按照模式随机生成地址
    """
    target = set()
    if '[' in pattern:
        li_l = pattern.index('[')
        li_r = pattern.index(']')
        li = _gen_list(pattern[li_l + 1], pattern[li_r - 1])
        free_num = pattern.count('*') + 1
        for _ in range(0, num):
            ran = int(random.random() * pow(16, free_num))
            str_hex = (free_num - len(hex(ran)[2:])) * '5' + hex(ran)[2:]
            hex_list = list(str_hex)
            for idx in range(len(hex_list)):
                if hex_list[idx] == '0':
                    hex_list[idx] = '2'
                if hex_list[idx] == '1':
                    hex_list[idx] = '3'
            tmp = deepcopy(pattern)
            try:
                addr = tmp[:li_l] + li[int(hex_list[0])]
            except Exception:
                continue
            for ch in hex_list[1:]:
                tmp = tmp.replace('*', ch, 1)
            addr += tmp[li_r + 1:]
            addr = _str2ipv6(addr)
            target.add(addr)
    else:
        free_num = pattern.count('*')
        for _ in range(0, num):
            ran = int(random.random() * pow(16, free_num))
            str_hex = (free_num - len(hex(ran)[2:])) * '5' + hex(ran)[2:]
            hex_list = list(str_hex)
            for idx in range(len(hex_list)):
                if hex_list[idx] == '0':
                    hex_list[idx] = '2'
                if hex_list[idx] == '1':
                    hex_list[idx] = '3'
            tmp = deepcopy(pattern)
            for ch in hex_list:
                tmp = tmp.replace('*', ch, 1)
            target.add(_str2ipv6(tmp))
    return target

@annotate("string,bigint,bigint->array<string>")
class GenAddrByPatternUDF(object):
    """
    Wraps tools.genAddrByPattern for ODPS.
    """

    def evaluate(self, pattern, start, num):
        if not pattern:
            return []

        start_idx = _safe_int(start)
        amount = max(0, _safe_int(num))

        try:
            generated = genAddrByPattern(pattern, start_idx, amount)
        except Exception:
            return []

        return sorted(generated)
    
@annotate("string,bigint->array<string>")
class RandomGenAddrByPatternUDF(object):
    """
    Wraps tools.random_genAddrByPattern for ODPS.
    """

    def evaluate(self, pattern, num):
        if not pattern:
            return []

        amount = max(0, _safe_int(num))

        try:
            generated = random_genAddrByPattern(pattern, amount)
        except Exception:
            return []

        return sorted(generated)
