# flagward

Feature flag lifecycle and safety auditor。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

A flag is 'security' when it gates an auth, payment or permission control; partial rollout is critical. / Orphan detection compares the inventory against syntactic references in the source tree.

## 三步跑通

```bash
cd flagward
python -m pip install -e .
python -m flagward --config config/example.json --src config
python -m flagward --config config/example.json --src config --format json
python -m flagward --config config/example.json --src config --max-age-days 90
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制退出码。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- A flag is 'security' when it gates an auth, payment or permission control; partial rollout is critical.
- Orphan detection compares the inventory against syntactic references in the source tree.
- Environment divergence is reported with the full env→value map, not a boolean.

## 许可

MIT
