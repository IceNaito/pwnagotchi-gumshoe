import pwnagotchi._version as pwn_version
import pwnagotchi.plugins as plugins
from pwnagotchi.ui.components import LabeledValue, Text


def test_pwnagotchi_reference_imports():
    assert pwn_version.__version__ == "2.9.5.3"
    assert hasattr(plugins, "Plugin")
    assert LabeledValue is not None
    assert Text is not None


def test_gumshoe_loads_without_errors():
    import gumshoe

    assert "gumshoe" in plugins.loaded
    plugin = plugins.loaded["gumshoe"]
    assert isinstance(plugin, gumshoe.Gumshoe)
