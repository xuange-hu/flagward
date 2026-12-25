# flagward


[![ci](https://github.com/xuange-hu/flagward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/flagward/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/flagward/releases/tag/v1)

Feature flag lifecycle and safety auditor。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

A flag is 'security' when it gates an auth, payment or permission control; partial rollout is critical. / Orphan detection compares the inventory against syntactic references in the source tree.

## 三步跑通

```bash
cd flagward
python -m pip install "flagward @ git+https://github.com/xuange-hu/flagward@v1"
python -m flagward --config config/example.json --src config
python -m flagward --config config/example.json --src config --format json
python -m flagward --config config/example.json --src config --max-age-days 90
```

第一条命令输出：

```text
flagward report
  flags       : 2
  references  : 1
  files       : 1
  findings    : 4
  [critical] FW004 example.json:4 security flag partial rollout
             evidence: flag=auth_v2 security=true rollout=40%
  [medium  ] FW001 example.json:0 orphan flag
             evidence: flag=auth_v2 never referenced
  [medium  ] FW003 example.json:3 stale flag
             evidence: flag=new_checkout age=723d limit=180d
  [medium  ] FW003 example.json:4 stale flag
             evidence: flag=auth_v2 age=358d limit=180d
  note: source matching is syntactic; dynamic flag names require runtime telemetry
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制 findings 退出码；解析或 I/O 错误固定退出 2。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- A flag is 'security' when it gates an auth, payment or permission control; partial rollout is critical.
- Orphan detection compares the inventory against syntactic references in the source tree.
- Environment divergence is reported with the full env→value map, not a boolean.

## 许可

MIT
