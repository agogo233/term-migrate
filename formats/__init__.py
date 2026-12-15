"""term-migrate: 终端工具会话库互转。

formats/ 下每个模块对应一个工具, 提供:
  read_xxx(path, ...) -> ir.IRDatabase
  write_xxx(db, path, ...) -> None
"""

from __future__ import annotations
