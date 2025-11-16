from odps.udf import annotate
from copy import deepcopy
import ipaddress
import json
import math
import os
import random
import re
from typing import List


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_json_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _stdprefix(name: str) -> str:
    try:
        head, tail = name.split('...')
        pre = head.split('.')
        pre = ':'.join(pre)
        prefix = pre + '::/' + tail[:-5]
    except Exception:
        head, tail = name.split('.._')
        pre = head.split('.')
        pre = ':'.join(pre)
        prefix = pre + '::/' + tail[:-5]
    return prefix


def _inv_stdprefix(stdpre: str):
    if stdpre is None:
        return '', '', ''
    try:
        prefix, plen = stdpre.split('::/')
        dotted = '.'.join(prefix.split(':'))
        name1 = dotted + '...' + plen + '.json'
        name2 = dotted + '...' + 'json'
        name3 = dotted + '.._' + plen + '.json'
        return name1, name2, name3
    except Exception:
        return '', '', ''


def _find_whois(bgp: str):
    """
    查找给定bgp对应的whois文件
    """
    candidates = _inv_stdprefix(bgp)
    for candidate in candidates:
        if not candidate:
            continue
        path = os.path.join('whois', candidate)
        if os.path.isfile(path):
            try:
                with open(path, 'r') as fp:
                    whois = json.load(fp)
                    return (
                        whois.get('country', ''),
                        whois.get('org', ''),
                        whois.get('ipdescr', ''),
                    )
            except Exception:
                continue
    return '', '', ''


def correlation_fn(bgp_n: str, bgps: list, vocab: list):
    """
    多层关联策略
    """
    scores_with_bgp = {}
    countryn, orgn, descrn = _find_whois(bgp_n)
    for bgp in bgps:
        score = 0
        country, org, descr = _find_whois(bgp)
        if org == orgn and org:
            score += 2
        if country == countryn and country:
            score += 1
        for word in vocab:
            try:
                if (word in descr) and (word in descrn):
                    score += 0.5
            except Exception:
                continue
        if score not in scores_with_bgp:
            scores_with_bgp[score] = []
        scores_with_bgp[score].append(bgp)
    sorted_bgps = sorted(scores_with_bgp.items(), key=lambda top_bgps: top_bgps[0], reverse=True)
    return sorted_bgps


def _std_ipv6(addr: str):
    return ipaddress.ip_address(addr)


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


def _str2ipv6(a: str):
    pattern = re.compile('.{4}')
    addr = ':'.join(pattern.findall(a))
    return str(_std_ipv6(addr))


def sequential_gen(pattern: str, start: int, num: int):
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


def random_gen(pattern: str, num: int):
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


@annotate("string,string,string->string")
class CorrelationUDF(object):
    """
    Runs correlation.correlation and returns a JSON string with score/prefix pairs.
    """

    def evaluate(self, bgp_prefix, bgps_json, vocab_json):
        if not bgp_prefix:
            return json.dumps([])
        bgps = _parse_json_list(bgps_json)
        vocab = _parse_json_list(vocab_json)

        try:
            ranked = correlation_fn(bgp_prefix, bgps, vocab)
        except Exception:
            return json.dumps([])

        normalized = [{"score": score, "prefixes": candidates} for score, candidates in ranked]
        return json.dumps(normalized, ensure_ascii=False)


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
            generated = sequential_gen(pattern, start_idx, amount)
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
            generated = random_gen(pattern, amount)
        except Exception:
            return []

        return sorted(generated)
