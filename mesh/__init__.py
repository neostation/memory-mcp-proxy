"""
mesh - 純局域網 P2P 自組織狀態同步網格模組
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

__version__ = "2.0.0"

from .daemon import MeshDaemon
from .autostart import AutostartManager

__all__ = ["MeshDaemon", "AutostartManager"]
