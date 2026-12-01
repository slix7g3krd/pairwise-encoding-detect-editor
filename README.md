# pairwise-encoding-detect-editor

## 领域

应用开发

## 主题

文本编码探测与安全回写

## 说明

编码按统计探测、保存按可表示性校验、写回按原子替换。

## 目录

- `desktop/__init__.py`
- `desktop/encdetect.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_encdetect.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
