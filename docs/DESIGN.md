# flagward — 设计说明

## 判定边界

- A flag is 'security' when it gates an auth, payment or permission control; partial rollout is critical.
- Orphan detection compares the inventory against syntactic references in the source tree.
- Environment divergence is reported with the full env→value map, not a boolean.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

`render_text` 与 `render_json` 只消费同一个 `Report` 对象；规则选择、排序、严重度过滤
全部在 `audit()` 内完成。禁止在格式化函数里二次筛选。

## 静默可见

零 finding 时必须写一条 note，明确"未命中不等于安全"。输入解析失败写 errors，不静默跳过。
