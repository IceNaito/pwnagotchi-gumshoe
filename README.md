# gumshoe `(⚆_⚆)⌕`

A lightweight, noir-themed **LAN reconnaissance & device-profiling plugin** for **Pwnagotchi** (`v2.9.5.3+`).

When your Pwnagotchi spots a strong, cracked, non-whitelisted Wi-Fi network, `gumshoe` slips inside undercover, maps the local subnet, fingerprints each device, files a JSON dossier in `/home/pi/gumshoe/`, tips its fedora, and jumps right back into monitor mode—all with playful 1940s detective quips on the e-ink display.

---

## Highlights

- **Zero extra packages required** — pure Python stdlib + Pwnagotchi + Flask.
- **Reuses system databases** — queries systemd's pre-installed `/usr/lib/udev/hwdb.d/20-OUI.hwdb` (53k+ IEEE MA-L/MA-M/MA-S entries) via zero-RAM byte-offset binary search and resolves port names via `/etc/services`.
- **Pi Zero W friendly** — paced 64-IP chunked kernel neighbor discovery avoids overflowing the `brcmfmac` (`BCM43430`) SDIO queue, and background `MainThread` `wifi.*` calls are muted while a case is active.
- **14 suspect device profiles** — `Router / Gateway`, `Access Point / Mesh`, `Printer / Scanner`, `NAS / Storage`, `Server / Hypervisor`, `Raspberry Pi / SBC`, `IP Camera / NVR`, `Game Console`, `Smart TV / Media`, `Smart Home / IoT`, `Phone / Tablet`, `Mac`, `Windows PC`, `Linux PC / Host`, and `Unknown`.
- **Per-LAN dossiers** — each successful scan is saved atomically to `/home/pi/gumshoe/<SSID>_<bssid12>.json` (`0644` permissions). Cooldowns live separately in `/home/pi/gumshoe/.cooldowns.json`.
- **No permanent e-ink clutter** — no fixed HUD widget; only temporary detective speech lines & verified `DejaVuSansMono-Bold` faces during active recon.
- **Offline Noir Casebook Web UI** — accessible right from the Pwnagotchi **Plugins** tab at `/plugins/gumshoe` with expandable manila dossier cards, suspect lineup tables, live search, tag filter pills, raw JSON export, and confirmation-guarded shred actions.

---

## Installation & GitHub Auto-Update

Add this repository archive URL to `main.custom_plugin_repos` in `/etc/pwnagotchi/config.toml`:

```toml
main.custom_plugin_repos = [
    "https://github.com/IceNaito/pwnagotchi-gumshoe/archive/main.zip",
]
main.plugins.gumshoe.enabled = true
```

Then pull and install/upgrade straight from GitHub:

```bash
sudo pwnagotchi plugins update
sudo pwnagotchi plugins install gumshoe   # first time
sudo pwnagotchi plugins upgrade gumshoe   # future updates
sudo systemctl restart pwnagotchi
```

To include your saved LAN dossiers in `auto_backup`, add `"/home/pi/gumshoe"` to `main.plugins.auto_backup.files`.

---

## Configuration Options

All options are optional and have sensible defaults:

| Option | Default | Description |
| :--- | :--- | :--- |
| `save_dir` | `"/home/pi/gumshoe"` | Folder for per-LAN JSON dossiers and `.cooldowns.json` |
| `potfile` | `"/home/pi/handshakes/wpa-sec.cracked.potfile"` | Path to cracked WPA potfile |
| `handshakes_dir` | `"/home/pi/handshakes"` | Directory scanned for `*.pcap.cracked` files |
| `use_pcap_cracked` | `true` | Match local `*.pcap.cracked` files by BSSID/SSID |
| `sta_iface` | `"wlan0"` | Station interface used during recon |
| `min_rssi` | `-85` | Minimum AP signal strength (dBm) to trigger recon |
| `cooldown_sec` | `21600` | Seconds before re-scanning the same AP (6h) |
| `fail_cooldown_sec` | `900` | Backoff seconds after a failed connection/DHCP attempt (15m) |
| `port_timeout` | `0.55` | TCP connect timeout per port (seconds) |
| `concurrency` | `24` | Max concurrent async port checks |
| `skip_ssids` | `[]` | Extra SSIDs to ignore (in addition to `main.whitelist`) |

---

## Local Development & Tests

```bash
pytest -v
```
