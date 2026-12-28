from pathlib import Path
import sys
import types
from unittest.mock import MagicMock
import pytest

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
PWN_SITE_PACKAGES = WORKSPACE_ROOT / ".pwn" / "lib" / "python3.11" / "site-packages"

if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

if PWN_SITE_PACKAGES.is_dir() and str(PWN_SITE_PACKAGES) not in sys.path:
    sys.path.append(str(PWN_SITE_PACKAGES))

if "prctl" not in sys.modules:
    sys.modules["prctl"] = types.SimpleNamespace(set_name=lambda *_args, **_kwargs: None)

if "toml" not in sys.modules:
    import tomllib

    toml_mod = types.ModuleType("toml")
    toml_mod.loads = tomllib.loads
    toml_mod.load = lambda fp: tomllib.loads(fp.read())
    enc_mod = types.ModuleType("toml.encoder")
    enc_mod.TomlEncoder = object
    enc_mod._dump_str = repr
    toml_mod.encoder = enc_mod
    sys.modules["toml"] = toml_mod
    sys.modules["toml.encoder"] = enc_mod

if "distutils" not in sys.modules:
    du_mod = types.ModuleType("distutils")
    du_dir = types.ModuleType("distutils.dir_util")
    du_dir.copy_tree = lambda *_a, **_kw: None
    du_mod.dir_util = du_dir
    sys.modules["distutils"] = du_mod
    sys.modules["distutils.dir_util"] = du_dir


@pytest.fixture(autouse=True)
def cleanup_plugin_queues():
    import pwnagotchi.plugins as plugins

    yield
    for queue_worker in list(plugins.plugin_event_queues.values()):
        queue_worker.keep_going = False
    plugins.plugin_event_queues.clear()


@pytest.fixture
def mock_ui():
    ui = MagicMock()
    ui._lock = MagicMock()
    ui._lock.__enter__ = MagicMock(return_value=None)
    ui._lock.__exit__ = MagicMock(return_value=False)
    return ui


@pytest.fixture
def mock_agent():
    agent = MagicMock()
    agent.config.return_value = {
        "main": {
            "iface": "wlan0mon",
            "mon_start_cmd": "/usr/bin/monstart",
            "mon_stop_cmd": "/usr/bin/monstop",
            "plugins": {},
        },
        "bettercap": {
            "handshakes": "/home/pi/handshakes",
        },
    }
    return agent
