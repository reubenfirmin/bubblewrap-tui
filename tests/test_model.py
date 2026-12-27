"""Tests for typed SandboxConfig sections, UIField default_factory, and network_filter."""

from __future__ import annotations

import pytest

from bui.core.model.network_filter import FilterMode, NetworkMode
from bui.core.model.sandbox_config import SandboxConfig
from bui.core.model.sections import NetworkConfig
from bui.core.model.ui_field import UIField


class TestUIFieldDefaultFactory:
    """Test UIField default_factory for mutable defaults (lists, dicts)."""

    def test_default_factory_returns_independent_copies(self):
        class Config:
            items = UIField(list, None, "items-list", "Items", "Item list", default_factory=list)

        a = Config()
        b = Config()
        a.items.append("x")
        assert b.items == []

    def test_default_factory_used_when_no_value_set(self):
        class Config:
            tags = UIField(list, None, "tags-list", "Tags", "Tag list", default_factory=list)

        c = Config()
        assert c.tags == []
        c.tags.append("hello")
        assert c.tags == ["hello"]

    def test_default_without_factory(self):
        field = UIField(bool, False, "opt-test", "Test", "Test field")
        assert field.default_factory is None
        assert field.default is False

    def test_widget_id_attribute(self):
        field = UIField(bool, True, "my-widget", "Label", "Explanation")
        assert field.widget_id == "my-widget"


class TestSectionResetAndIndependence:
    """Test typed section dataclass defaults, independence, and in-place reset."""

    def test_sections_have_independent_lists(self):
        s1 = NetworkConfig()
        s2 = NetworkConfig()
        s1.hostname_hosts.append("x")
        assert s2.hostname_hosts == []

    def test_reset_to_defaults_clears_list_in_place(self):
        section = NetworkConfig()
        old_list = section.hostname_hosts
        old_list.extend(["a.com", "b.com"])
        section.network_mode = "filter"

        section.reset_to_defaults()

        assert section.network_mode == "off"
        assert section.hostname_hosts is old_list
        assert old_list == []


class TestNetworkFilterProperty:
    """Test SandboxConfig.network_filter property reconstruction."""

    def test_default_network_filter_is_off(self):
        config = SandboxConfig()
        assert config.network_filter.mode == NetworkMode.OFF

    def test_filter_mode_from_section(self):
        config = SandboxConfig()
        config.network.network_mode = "filter"
        assert config.network_filter.mode == NetworkMode.FILTER

    def test_hostname_filter_from_section(self):
        config = SandboxConfig()
        config.network.hostname_mode = "whitelist"
        config.network.hostname_hosts = ["github.com"]
        nf = config.network_filter
        assert nf.hostname_filter.mode == FilterMode.WHITELIST
        assert nf.hostname_filter.hosts == ["github.com"]

    def test_ip_filter_from_section(self):
        config = SandboxConfig()
        config.network.ip_mode = "blacklist"
        config.network.ip_cidrs = ["10.0.0.0/8"]
        nf = config.network_filter
        assert nf.ip_filter.mode == FilterMode.BLACKLIST
        assert nf.ip_filter.cidrs == ["10.0.0.0/8"]

    def test_port_forwarding_from_section(self):
        config = SandboxConfig()
        config.network.expose_ports = [8080, 3000]
        config.network.host_ports = [5432]
        nf = config.network_filter
        assert nf.port_forwarding.expose_ports == [8080, 3000]
        assert nf.port_forwarding.host_ports == [5432]

    def test_requires_pasta_with_port_forwards(self):
        config = SandboxConfig()
        config.network.network_mode = "filter"
        config.network.expose_ports = [5173]
        assert config.network_filter.requires_pasta() is True

    def test_requires_pasta_false_when_off(self):
        config = SandboxConfig()
        config.network.network_mode = "off"
        config.network.expose_ports = [5173]
        assert config.network_filter.requires_pasta() is False

    def test_shared_list_reference(self):
        config = SandboxConfig()
        config.network.expose_ports = [8080]
        nf = config.network_filter
        assert nf.port_forwarding.expose_ports is config.network.expose_ports


class TestNetworkFilterFields:
    """Test that network filter UIFields are registered on NetworkConfig."""

    def test_network_section_has_filter_fields(self):
        field_names = [item.name for item in NetworkConfig.ui_fields]
        assert "network_mode" in field_names
        assert "hostname_mode" in field_names
        assert "hostname_hosts" in field_names
        assert "ip_mode" in field_names
        assert "ip_cidrs" in field_names
        assert "expose_ports" in field_names
        assert "host_ports" in field_names

    def test_network_mode_default(self):
        config = SandboxConfig()
        assert config.network.network_mode == "off"

    def test_network_mode_reset_to_defaults(self):
        config = SandboxConfig()
        config.network.network_mode = "filter"
        config.network.reset_to_defaults()
        assert config.network.network_mode == "off"

    def test_list_fields_are_independent_across_configs(self):
        c1 = SandboxConfig()
        c2 = SandboxConfig()
        c1.network.expose_ports.append(8080)
        assert c2.network.expose_ports == []


class TestProfileLoadPreservesListReferences:
    """Test that _restore_group_values mutates lists in-place and supports both wire & flat JSON."""

    def test_restore_preserves_list_identity(self):
        from bui.core.profiles import _restore_group_values

        config = SandboxConfig()
        original_list = config.network.hostname_hosts

        data = {
            "_network_group": {
                "_values": {
                    "hostname_hosts": ["github.com", "example.com"],
                }
            }
        }
        _restore_group_values(config, data)

        assert config.network.hostname_hosts is original_list
        assert original_list == ["github.com", "example.com"]

    def test_restore_preserves_port_list_identity(self):
        from bui.core.profiles import _restore_group_values

        config = SandboxConfig()
        original_ports = config.network.expose_ports

        data = {
            "_network_group": {
                "_values": {
                    "expose_ports": [8080, 3000],
                }
            }
        }
        _restore_group_values(config, data)

        assert config.network.expose_ports is original_ports
        assert original_ports == [8080, 3000]

    def test_restore_clears_old_values(self):
        from bui.core.profiles import _restore_group_values

        config = SandboxConfig()
        config.network.hostname_hosts.extend(["old.com", "stale.com"])

        data = {
            "_network_group": {
                "_values": {
                    "hostname_hosts": ["new.com"],
                }
            }
        }
        _restore_group_values(config, data)

        assert config.network.hostname_hosts == ["new.com"]

    def test_non_list_values_and_flat_section_format(self):
        from bui.core.profiles import _restore_group_values

        config = SandboxConfig()
        _restore_group_values(
            config,
            {"network": {"network_mode": "filter", "share_net": False}},
        )

        assert config.network.network_mode == "filter"
        assert config.network.share_net is False
