# pairwise-submit-idempotent-guard

## 领域

应用开发

## 主题

重复提交与幂等防护

## 说明

提交按单次令牌、重试按幂等键、状态按互斥机。

## 目录

- `fullstack/__init__.py`
- `fullstack/submitguard.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_submitguard.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
