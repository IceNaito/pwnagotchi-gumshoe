import json
from unittest.mock import MagicMock, patch

import pytest

import gumshoe


def test_lookup_mac_vendor_uses_system_hwdb_and_overrides():
    vendor_hp, rand_hp = gumshoe.lookup_mac_vendor("00:1e:0b:11:22:33")
    assert "hewlett packard" in vendor_hp.lower()
    assert rand_hp is False

    vendor_syn, _ = gumshoe.lookup_mac_vendor("00:11:32:11:22:33")
    assert "synology" in vendor_syn.lower()

    vendor_sam, _ = gumshoe.lookup_mac_vendor("dc:44:b6:11:22:33")
    assert "samsung" in vendor_sam.lower()

    vendor_apple, _ = gumshoe.lookup_mac_vendor("a4:83:e7:11:22:33")
    assert "apple" in vendor_apple.lower()

    # 36-bit IEEE MA-S sub-block takes priority over 24-bit MA-L
    assert gumshoe.lookup_mac_vendor("70:b3:d5:00:3a:bc") == ("Anyroam", False)

    # Override in gumshoe_data/profiles.json
    assert gumshoe.lookup_mac_vendor("00:06:91:af:9d:70") == ("PT Inovacao / MEO", False)

    # Locally-administered randomized MAC
    assert gumshoe.lookup_mac_vendor("da:a1:19:11:22:33") == ("Randomized MAC", True)


def test_resolve_port_service_uses_etc_services_and_overrides():
    assert gumshoe.resolve_port_service(22) == "ssh"
    assert gumshoe.resolve_port_service(80) == "http"
    assert gumshoe.resolve_port_service(62078) == "ios-sync"
    assert gumshoe.resolve_port_service(8291) == "winbox"


def test_load_cracked_credentials_potfile_and_pcap(tmp_path):
    potfile = tmp_path / "wpa-sec.cracked.potfile"
    potfile.write_text(
        "112233445566:aabbccddeeff:Wifi@Splendid Guest:super:secret12\n"
        "badline\n"
        "aabbccddeeff:111111111111:ShortPwd:123\n",
        encoding="utf-8",
    )
    hs_dir = tmp_path / "handshakes"
    hs_dir.mkdir()
    (hs_dir / "GalaxyA04s7088_9e2c8c54a84e.pcap.cracked").write_text("myphonepass\n", encoding="utf-8")

    creds = gumshoe.load_cracked_credentials(str(potfile), str(hs_dir), use_pcap_cracked=True)
    assert creds["by_bssid"]["11:22:33:44:55:66"]["password"] == "super:secret12"
    assert creds["by_ssid"]["Wifi@Splendid Guest"] == "super:secret12"
    assert "aa:bb:cc:dd:ee:ff" not in creds["by_bssid"]
    assert creds["by_bssid"]["9e:2c:8c:54:a8:4e"]["password"] == "myphonepass"


def test_build_wpa_supplicant_conf_ieee_vector():
    conf = gumshoe.build_wpa_supplicant_conf("IEEE", "password")
    assert f"ssid={b'IEEE'.hex()}" in conf
    assert "psk=f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e" in conf


@pytest.mark.parametrize(
    "ip,gw,mac,ports,hostname,banners,expected_tag",
    [
        ("192.168.1.1", "192.168.1.1", "00:06:91:af:9d:70", [53, 80], "", {}, "Router / Gateway"),
        ("192.168.1.2", "192.168.1.1", "24:a4:3c:11:22:33", [22, 443], "unifi-ap", {}, "Access Point / Mesh"),
        ("192.168.1.10", "192.168.1.1", "00:1e:0b:11:22:33", [80, 9100], "NPI123", {}, "Printer / Scanner"),
        ("192.168.1.15", "192.168.1.1", "00:11:32:11:22:33", [5000, 5001], "diskstation", {}, "NAS / Storage"),
        ("192.168.1.18", "192.168.1.1", "52:54:00:11:22:33", [22, 8006], "pve", {}, "Server / Hypervisor"),
        ("192.168.1.19", "192.168.1.1", "b8:27:eb:11:22:33", [22], "raspberrypi", {}, "Raspberry Pi / SBC"),
        ("192.168.1.25", "192.168.1.1", "02:00:00:11:22:33", [80, 554], "cam-front", {}, "IP Camera / NVR"),
        ("192.168.1.28", "192.168.1.1", "02:00:00:11:22:33", [], "playstation5", {}, "Game Console"),
        ("192.168.1.30", "192.168.1.1", "3c:5a:b4:11:22:33", [8008, 8009], "living-tv", {}, "Smart TV / Media"),
        ("192.168.1.35", "192.168.1.1", "24:6f:28:11:22:33", [1883], "esp-plug", {}, "Smart Home / IoT"),
        ("192.168.1.40", "192.168.1.1", "da:a1:19:11:22:33", [], "", {}, "Phone / Tablet"),
        ("192.168.1.41", "192.168.1.1", "a4:83:e7:11:22:33", [62078], "", {}, "Phone / Tablet"),
        ("192.168.1.45", "192.168.1.1", "a4:83:e7:11:22:33", [22, 548], "macbook-pro", {}, "Mac"),
        ("192.168.1.50", "192.168.1.1", "00:13:e8:11:22:33", [139, 445, 3389], "DESKTOP-DEV", {}, "Windows PC"),
        ("192.168.1.55", "192.168.1.1", "00:13:e8:11:22:33", [22], "ubuntu-box", {"ssh": "OpenSSH Ubuntu"}, "Linux PC / Host"),
    ],
)
def test_infer_device_tag_all_categories(ip, gw, mac, ports, hostname, banners, expected_tag):
    vendor, is_random = gumshoe.lookup_mac_vendor(mac)
    tag, reason = gumshoe.infer_device_tag(ip, gw, mac, vendor, is_random, ports, hostname, banners)
    assert tag == expected_tag
    assert reason


def test_per_lan_storage_and_cooldown_isolation(tmp_path, mock_agent):
    save_dir = tmp_path / "gumshoe"
    rec = {
        "id": gumshoe.lan_record_id("Cafe@Guest", "11:22:33:44:55:66"),
        "ssid": "Cafe@Guest",
        "bssid": "11:22:33:44:55:66",
        "channel": 6,
        "rssi": -62,
        "cidr": "192.168.1.0/24",
        "gateway": "192.168.1.1",
        "local_ip": "192.168.1.44",
        "scanned_at": "2026-12-27 19:00 UTC",
        "devices": [{"ip": "192.168.1.1", "tag": "Router / Gateway", "ports": [53, 80], "services": ["domain", "http"], "banners": {}}],
    }
    saved = gumshoe.save_lan_record(str(save_dir), rec)
    assert saved.name == "Cafe_Guest_112233445566.json"
    # Hidden cooldowns file must NOT show up as a LAN record
    (save_dir / ".cooldowns.json").write_text('{"aa:bb:cc:dd:ee:ff": 9999999999}', encoding="utf-8")
    lans = gumshoe.list_lan_records(str(save_dir))
    assert len(lans) == 1
    assert lans[0]["id"] == "Cafe_Guest_112233445566"

    # Failed recon attempt must NOT create a LAN JSON file, only update .cooldowns.json
    plugin = gumshoe.Gumshoe()
    potfile = tmp_path / "potfile"
    potfile.write_text("ccddeeff0011:111111111111:FailNet:secretpass123\n", encoding="utf-8")
    plugin.options = {
        "save_dir": str(save_dir),
        "potfile": str(potfile),
        "handshakes_dir": str(tmp_path),
        "fail_cooldown_sec": 900,
    }
    mock_agent.view.return_value = MagicMock()
    with (
        patch.object(gumshoe, "_run_cmd", return_value=MagicMock(stdout="", returncode=0)),
        patch("time.sleep", return_value=None),
        patch.object(gumshoe, "build_wpa_supplicant_conf", side_effect=RuntimeError("assoc fail")),
    ):
        plugin.on_wifi_update(mock_agent, [{"hostname": "FailNet", "mac": "cc:dd:ee:ff:00:11", "channel": 1, "rssi": -60}])

    mock_agent.run.assert_any_call("wifi.recon off")
    mock_agent.run.assert_any_call("wifi.recon on")
    assert len(gumshoe.list_lan_records(str(save_dir))) == 1
    assert plugin._select_target_ap() is None


def test_detective_voice_and_no_permanent_ui(mock_ui, mock_agent):
    plugin = gumshoe.Gumshoe()
    assert not hasattr(plugin, "on_ui_setup")
    assert not hasattr(plugin, "on_ui_update")

    mock_view = MagicMock()
    mock_agent.view.return_value = mock_view
    plugin._say(mock_agent, "scanning", ssid="CoffeeShop", ip="192.168.1.42")
    calls = dict(c.args for c in mock_view.set.call_args_list)
    assert calls["face"] == "(⚆_⚆)⌕"
    assert "CoffeeShop" in calls["status"]
    mock_view.update.assert_called_with(force=True)

    plugin.on_unload(mock_ui)
    mock_ui.remove_element.assert_called_once_with("woop_woop")


def test_webhook_routes_and_template(tmp_path):
    from flask import Flask

    save_dir = tmp_path / "gumshoe"
    gumshoe.save_lan_record(str(save_dir), {
        "id": "Lab_112233445566",
        "ssid": "Lab",
        "bssid": "11:22:33:44:55:66",
        "channel": 1,
        "rssi": -55,
        "cidr": "192.168.1.0/24",
        "gateway": "192.168.1.1",
        "local_ip": "192.168.1.10",
        "scanned_at": "2026-12-27 19:00 UTC",
        "devices": [],
    })

    script_section = gumshoe.WEB_TEMPLATE.split("{% block script %}", 1)[1]
    assert "<script" not in script_section.lower()
    assert "<details class=\"gs-lan\"" in gumshoe.WEB_TEMPLATE

    plugin = gumshoe.Gumshoe()
    plugin.options = {"save_dir": str(save_dir)}
    app = Flask(__name__)

    with app.test_request_context("/plugins/gumshoe/json"):
        data = json.loads(plugin.on_webhook("json", MagicMock(method="GET")).get_data(as_text=True))
        assert data["total_lans"] == 1

    with app.test_request_context("/plugins/gumshoe/lan/Lab_112233445566"):
        lan_data = json.loads(plugin.on_webhook("lan/Lab_112233445566", MagicMock(method="GET")).get_data(as_text=True))
        assert lan_data["ssid"] == "Lab"

    with app.test_request_context("/plugins/gumshoe/delete", method="POST", data={"id": "Lab_112233445566"}):
        req = MagicMock(method="POST", form={"id": "Lab_112233445566"})
        resp = plugin.on_webhook("delete", req)
        assert resp.status_code == 302
        assert gumshoe.list_lan_records(str(save_dir)) == []


def test_save_lan_record_permissions_0644(tmp_path):
    save_dir = tmp_path / "gumshoe"
    saved = gumshoe.save_lan_record(str(save_dir), {"id": "Perm_112233445566", "ssid": "Perm", "devices": []})
    # Note: on WSL /mnt/d mode may vary, so check tmp_path (Linux /tmp ext4/tmpfs)
    assert (saved.stat().st_mode & 0o777) == 0o644


def test_pause_agent_activity_mutes_background_threads(mock_agent):
    import threading

    plugin = gumshoe.Gumshoe()
    mock_view = MagicMock()
    mock_agent.view.return_value = mock_view
    orig_run = mock_agent.run
    orig_set = mock_view.set

    with plugin._pause_agent_activity(mock_agent):
        # Calls on the recon thread itself must pass through
        mock_agent.run("wifi.recon off")
        mock_view.set("status", "Snooping ...")
        assert orig_run.call_count == 1
        assert orig_set.call_count == 1

        # Calls from another thread must be muted
        def bg_worker():
            res = mock_agent.run("wifi.recon.channel 6")
            assert res == {"success": True}
            mock_view.set("status", "Waiting ...")
            mock_view.set("face", "(⇀‿‿↼)")

        t = threading.Thread(target=bg_worker)
        t.start()
        t.join()
        assert orig_run.call_count == 1
        assert orig_set.call_count == 1

    # After exiting, original methods are restored
    mock_agent.run("wifi.recon on")
    mock_view.set("status", "Back!")
    assert orig_run.call_count == 2
    assert orig_set.call_count == 2


def test_scan_network_includes_gateway_via_post_tcp_arp_or_open_ports():
    async def fake_probe(ip, gateway_ip, ports, timeout, sem, prof):
        return {
            "ip": ip,
            "ports": [53, 80],
            "hostname": "meo.lan",
            "banners": {"http": "FiberGateway"},
        }

    with (
        patch.object(gumshoe, "discover_hosts", return_value={}),
        patch.object(gumshoe, "probe_host_async", side_effect=fake_probe),
        patch.object(gumshoe, "read_kernel_arp", return_value={"192.168.4.254": "cc:19:a8:53:63:84"}),
    ):
        cidr, devices = gumshoe.scan_network(
            "wlan0",
            "192.168.4.64/24",
            gateway_ip="192.168.4.254",
            ap_bssid="cc:19:a8:53:63:84",
        )

    assert cidr == "192.168.4.0/24"
    assert len(devices) == 1
    assert devices[0]["ip"] == "192.168.4.254"
    assert devices[0]["mac"] == "cc:19:a8:53:63:84"
    assert devices[0]["tag"] == "Router / Gateway"


def test_version_and_noir_template_and_available_profiles_fallback(tmp_path):
    assert gumshoe.Gumshoe.__version__ == "1.1.0"
    assert "GUMSHOE // DETECTIVE AGENCY" in gumshoe.WEB_TEMPLATE
    assert "gs-caret" in gumshoe.WEB_TEMPLATE

    fake_avail = tmp_path / "profiles.json"
    fake_avail.write_text('{"ports": [22, 80]}', encoding="utf-8")
    with (
        patch.object(gumshoe, "DEFAULT_PROFILES_PATH", tmp_path / "missing.json"),
        patch.object(gumshoe, "AVAILABLE_PROFILES_PATH", fake_avail),
    ):
        gumshoe._PROFILES_CACHE["path"] = None
        prof = gumshoe.load_profiles()
        assert prof["ports"] == [22, 80]
    gumshoe._PROFILES_CACHE["path"] = None


