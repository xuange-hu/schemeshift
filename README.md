# schemeshift


[![ci](https://github.com/xuange-hu/schemeshift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/schemeshift/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/schemeshift/releases/tag/v1)

**下载白名单只写了 http/https，模型却没有拒绝 s3:// gs:// file:// —— schemeshift 用「声明允许集 vs 实际可解析集」的集合差找出缺口。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd schemeshift
python -m pip install "schemeshift @ git+https://github.com/xuange-hu/schemeshift@v1"
python -m schemeshift --policy config/policy.txt
python -m schemeshift --policy config/policy.txt --format json
python -m schemeshift --policy config/policy.txt --fail-on critical
```

第一条命令输出：

```text
schemeshift report
  scanned   : 6
  findings  : 4
  [critical] SC001 policy.txt:1 credentialed scheme not denied
             evidence: resolvable=gs deny=-
  [critical] SC001 policy.txt:1 credentialed scheme not denied
             evidence: resolvable=s3 deny=-
  [high    ] SC002 policy.txt:5 wildcard scheme allow
             evidence: allow *
  [high    ] SC003 policy.txt:6 metadata host reachable
             evidence: host 169.254.169.254
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| SC001 | critical | s3/gs/file scheme is resolvable but absent from the deny list |
| SC002 | high | scheme allowlist contains a wildcard that matches every scheme |
| SC003 | high | a link-local metadata host is not blocked |
| SC004 | medium | same scheme appears in both allow and deny lists |

## 设计要点

- Input is a line-oriented policy DSL: allow <scheme>, deny <scheme>, resolvable <scheme>, host <addr>.
- The gap is a set difference: resolvable schemes minus denied schemes, intersected with credentialed schemes.
- A wildcard allow is never evidence of a reviewed scheme — it is reported independently.
- Link-local metadata hosts are matched literally; encoded variants belong in metabreach.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-149781 明确点名非 HTTP scheme 由模型提供者用应用凭据解析；Microsoft 12-08 ClickFix 又滥用浏览器/扩展信任。与 domainbind(v7) 不同：这里只看 scheme 形状与凭据解析面。

## 许可

MIT — xuange-hu
