from unittest.mock import Mock, patch

import pytest

import config as node_config


def test_explicit_node_address_does_not_use_network(tmp_path, monkeypatch):
    path = tmp_path / "node.yaml"
    path.write_text("node:\n  host: 192.0.2.20\n", encoding="utf-8")
    monkeypatch.setenv("NODE_MANAGER_CONFIG", str(path))
    with patch.object(node_config.requests, "get", side_effect=AssertionError("unexpected public lookup")):
        assert node_config.load_config().node.host == "192.0.2.20"


@pytest.mark.parametrize("settings", [None, "node: {}\n", "node:\n  host: auto\n"])
def test_automatic_node_address_is_resolved_once(tmp_path, monkeypatch, settings):
    path = tmp_path / "node.yaml"
    if settings is not None:
        path.write_text(settings, encoding="utf-8")
    monkeypatch.setenv("NODE_MANAGER_CONFIG", str(path))
    response = Mock(text="192.0.2.21\n")
    with patch.object(node_config.requests, "get", return_value=response) as lookup:
        assert node_config.load_config().node.host == "192.0.2.21"
    lookup.assert_called_once()


@pytest.mark.parametrize("setting", [
    "health_check_fail_threshold: 0", "health_check_batch_size: 0",
    "health_check_tcp_timeout_seconds: .nan", "health_check_tcp_timeout_seconds: .inf",
])
def test_invalid_health_checker_settings_fail_during_config_load(tmp_path, monkeypatch, setting):
    path = tmp_path / "node.yaml"
    path.write_text(f"node:\n  host: 192.0.2.20\nmonitoring:\n  {setting}\n", encoding="utf-8")
    monkeypatch.setenv("NODE_MANAGER_CONFIG", str(path))
    with pytest.raises(ValueError, match=setting.split(":")[0]):
        node_config.load_config()
