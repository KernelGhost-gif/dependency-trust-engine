from .cargo import CargoAdapter
from .npm import NpmAdapter
from .pnpm import PnpmAdapter
from .python import PythonAdapter
from .yarn import YarnAdapter

DEFAULT_ADAPTERS = [CargoAdapter(), NpmAdapter(), PnpmAdapter(), YarnAdapter(), PythonAdapter()]


def register_adapter(adapters: list, adapter) -> None:
    """Register an adapter in the caller-owned registry; no plugin code is auto-imported."""
    if not hasattr(adapter, "detect") or not hasattr(adapter, "parse") or not getattr(adapter, "name", None):
        raise TypeError("adapter must expose name, detect(root), and parse(root)")
    if any(existing.name == adapter.name for existing in adapters):
        raise ValueError(f"adapter already registered: {adapter.name}")
    adapters.append(adapter)
