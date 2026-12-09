"""The built-in library is consistent: profiles use existing protocols, templates use existing profiles and presets."""

from __future__ import annotations

from otgen.controller.library import PLC_TAGS, PROFILES, TEMPLATES
from otgen.core import registry


def test_profiles_use_known_protocols_and_unique_ids() -> None:
    plugins = registry.plugins()
    ids = [p["id"] for p in PROFILES]
    assert len(ids) == len(set(ids))
    for prof in PROFILES:
        for role in prof["spec"]["roles"]:
            assert role["protocol"] in plugins, (prof["id"], role["protocol"])
            assert role["role"] in plugins[role["protocol"]].roles, (prof["id"], role)


def test_a_device_never_runs_two_servers_on_one_port() -> None:
    plugins = registry.plugins()
    for prof in PROFILES:
        ports = []
        for role in prof["spec"]["roles"]:
            if role["protocol"] == "masquerade":
                continue
            plugin = plugins[role["protocol"]]
            ports.append((plugin.transport, role["params"].get("port", plugin.default_port)))
        ports = [p for p in ports if p[1] is not None]
        assert len(ports) == len(set(ports)), (prof["id"], ports)


def test_templates_reference_existing_profiles_presets_and_server_roles() -> None:
    plugins = registry.plugins()
    profiles = {p["id"]: p for p in PROFILES}
    for tpl in TEMPLATES:
        refs = {d["ref"]: d for d in tpl["devices"]}
        for d in tpl["devices"]:
            assert d["profile"] in profiles, (tpl["id"], d["profile"])
            assert d["segment"] in tpl["segments"], (tpl["id"], d["segment"])
        for c in tpl["connections"]:
            plugin = plugins[c["protocol"]]
            assert c["preset"] in {p.key for p in plugin.presets}, (tpl["id"], c["protocol"], c["preset"])
            target = profiles[refs[c["target"]]["profile"]]
            if c["protocol"] != "masquerade":
                assert any(r["protocol"] == c["protocol"] for r in target["spec"]["roles"]), (tpl["id"], c)


def test_new_protocols_have_presets_and_tag_addresses() -> None:
    plugins = registry.plugins()
    for name in ("mms", "fins", "melsec", "knx", "fox", "hartip", "srtp", "pcworx"):
        assert plugins[name].presets, name
    mapped = {proto for tag in PLC_TAGS for proto in tag["addresses"]}
    assert {"mms", "fins", "melsec", "srtp", "hartip"} <= mapped
