#!/usr/bin/env python3
# coding: utf-8
"""
生成无种子前缀的探测 IP 列表（基于已有的 pattern -> 迁移）
用法示例:
  python3 gen_no_seed.py --bgp_path Data/bgp-n_1000 --outdir generated --top_k 3 --per_prefix_budget 200 --logfile run.log
"""
import os
import argparse
import pickle as pkl
from pathlib import Path
from tools import genAddrByPattern
import correlation as corr

def sanitize_prefix(prefix: str) -> str:
    """把前缀转成文件名安全字符串"""
    return prefix.replace(":", "_").replace("/", "s").replace(" ", "")

def load_vocab(vocab_path, log):
    if vocab_path and os.path.exists(vocab_path):
        with open(vocab_path, "r", encoding="utf-8") as f:
            vocab = [l.strip() for l in f if l.strip()]
        log(f"Loaded vocab file {vocab_path}, size={len(vocab)}")
        return vocab
    else:
        log(f"Vocab file {vocab_path} not found, skip")
        return None

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bgp_path", required=True, help="无种子前缀文件，一行一个前缀（例如 2404:e800::/31）")
    p.add_argument("--bgp_with_patterns", default="Data/bgp_with_patterns_clean.pkl",
                   help="有种子 BGP -> patterns 映射（pattern_generate 会生成）")
    p.add_argument("--vocab", default="Data/vocab.txt", help="vocab 用于 correlation（可选）")
    p.add_argument("--outdir", default="generated", help="输出目录，默认 generated/")
    p.add_argument("--top_k", type=int, default=3, help="为每个无种子前缀选 top_k 个最相似的有种子 BGP")
    p.add_argument("--per_prefix_budget", type=int, default=200,
                   help="每个无种子前缀希望生成的候选地址总数（会按 pattern margin 截断）")
    p.add_argument("--mini_per_pattern", type=int, default=64,
                   help="从每个单一 pattern 最少尝试生成多少（上限受 pattern.margin 限制）")
    p.add_argument("--logfile", type=str, default="gen_no_seed.log", help="日志文件路径")
    args = p.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    log_f = open(args.logfile, "w", encoding="utf-8")
    def log(msg):
        log_f.write(msg + "\n")
        log_f.flush()

    log("==== 无种子前缀预测地址生成开始 ====")
    log(f"参数: bgp_path={args.bgp_path}, bgp_with_patterns={args.bgp_with_patterns}, outdir={args.outdir}")
    log(f"top_k={args.top_k}, per_prefix_budget={args.per_prefix_budget}, mini_per_pattern={args.mini_per_pattern}")

    # 检查输入
    if not os.path.exists(args.bgp_path):
        log(f"[错误] 找不到无种子前缀文件: {args.bgp_path}")
        raise SystemExit()
    if not os.path.exists(args.bgp_with_patterns):
        log(f"[错误] 找不到有种子 pattern 映射文件: {args.bgp_with_patterns}")
        log("请先运行 pattern_generate 以生成 Data/bgp_with_patterns_clean.pkl")
        raise SystemExit()

    # load bgp->patterns 映射
    with open(args.bgp_with_patterns, "rb") as f:
        bgp_with_patterns = pkl.load(f)
    log(f"成功加载有种子 BGP->patterns 映射, 总共 {len(bgp_with_patterns)} 个 BGP 条目")

    vocab = load_vocab(args.vocab, log)

    # 读取无种子前缀列表
    prefixes = []
    with open(args.bgp_path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s:
                prefixes.append(s)
    log(f"无种子前缀文件读取完成，共 {len(prefixes)} 个前缀")

    master_targets = set()
    for prefix in prefixes:
        log(f"\n>>> 开始处理前缀: {prefix}")
        try:
            ranked = corr.correlation(prefix, list(bgp_with_patterns.keys()), vocab)
            log(f"相似度计算完成, 返回 {len(ranked)} 个候选")
        except Exception as e:
            log(f"[警告] correlation 出错: {e}")
            ranked = []

        bgp_candidates = []
        for item in ranked:
            if isinstance(item, (list, tuple)):
                for t in item:
                    if isinstance(t, str):
                        bgp_candidates.append(t)
                        break
            elif isinstance(item, str):
                bgp_candidates.append(item)
        if not bgp_candidates:
            bgp_candidates = list(bgp_with_patterns.keys())[:args.top_k]
        bgp_candidates = bgp_candidates[: args.top_k]
        log(f"候选 BGP 选取: {bgp_candidates}")

        targets = set()
        for bgp in bgp_candidates:
            patterns = bgp_with_patterns.get(bgp, [])
            if not patterns:
                continue
            log(f"  处理 BGP {bgp}, 含 {len(patterns)} 个模式")
            for node in patterns:
                if hasattr(node, "pattern"):
                    orig_pattern = node.pattern
                else:
                    orig_pattern = str(node)

                new_pattern = None
                if hasattr(node, "prefixReplace"):
                    try:
                        node.prefixReplace(prefix)
                        new_pattern = getattr(node, "new_pattern", None)
                        log(f"    prefixReplace 成功: {new_pattern[:40]}...")
                    except Exception as e:
                        log(f"    prefixReplace 失败: {e}")
                        new_pattern = None
                if not new_pattern:
                    new_pattern = orig_pattern
                    log(f"    使用原始模式替换: {new_pattern[:40]}...")

                gen_max = args.mini_per_pattern
                if hasattr(node, "margin"):
                    try:
                        gen_max = min(gen_max, max(1, int(node.margin)))
                    except Exception:
                        pass
                remaining = args.per_prefix_budget - len(targets)
                if remaining <= 0:
                    break
                to_gen = min(gen_max, remaining)

                try:
                    generated = genAddrByPattern(new_pattern, 0, to_gen)
                    log(f"    从模式生成 {len(generated)} 个地址")
                except Exception as e:
                    log(f"    [错误] genAddrByPattern 失败: {e}")
                    generated = set()

                for a in generated:
                    if len(targets) >= args.per_prefix_budget:
                        break
                    targets.add(a)

            if len(targets) >= args.per_prefix_budget:
                break

        safe_name = sanitize_prefix(prefix)
        outpath = outdir / f"{safe_name}_targets.txt"
        with open(outpath, "w", encoding="utf-8") as f:
            for ip in sorted(targets):
                f.write(ip + "\n")
        log(f"<<< 前缀 {prefix} 完成, 共生成 {len(targets)} 个地址, 输出文件 {outpath}")
        master_targets.update(targets)

    master_file = outdir / "master_targets.txt"
    with open(master_file, "w", encoding="utf-8") as f:
        for ip in sorted(master_targets):
            f.write(ip + "\n")
    log(f"\n==== 全部完成，总计 {len(master_targets)} 个地址, master 文件 {master_file} ====")

    log_f.close()

if __name__ == "__main__":
    main()
