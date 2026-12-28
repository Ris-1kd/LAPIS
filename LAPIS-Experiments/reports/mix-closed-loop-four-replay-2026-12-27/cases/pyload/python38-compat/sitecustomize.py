"""Python 3.8 compatibility for Pyload's use of importlib.resources.files."""
import importlib.resources

try:
    import importlib_resources
except ImportError:
    importlib_resources = None

if importlib_resources is not None and not hasattr(importlib.resources, "files"):
    importlib.resources.files = importlib_resources.files
