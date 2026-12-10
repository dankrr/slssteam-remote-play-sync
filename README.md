# SLSsteam Remote Play Sync

A self-contained LuaJIT plugin for SLSsteam that bidirectionally synchronizes `AdditionalApps` library entries and installed-app metadata between Linux PCs and Steam Decks over an authenticated direct TCP connection.

## Features

- Bidirectional synchronization of SLSsteam `AdditionalApps` entries and installed game titles/manifests
- Direct peer-to-peer TCP transport with mutual PSK-HMAC-SHA-256 handshake and per-direction session keys
- Pure LuaJIT + Linux kernel syscall FFI (`statx`, `getrandom`, `CLOCK_BOOTTIME`, nonblocking sockets) with zero external runtime libraries or `dlopen` calls
- Preserves ownership of genuinely subscribed games (`CUser::isSubscribed`)
- Exposes `RemotePlaySync.remoteLibraries` and `RemotePlaySync.snapshotsApplied` for companion plugins (e.g., HollowBridge)

Synchronizes library metadata, not installed game files or saves.

## Requirements

- Linux Steam (64-bit `steamrt64/steam`; on Steam Deck ensure `~/.steam/steam/.steam-disable-steamrt64-client` is absent)
- SLSsteam with `Plugins: yes` in `~/.config/SLSsteam/config.yaml`
- Private IPv4 connectivity between devices (e.g., Tailscale `100.64.0.0/10` or LAN RFC 1918; public IPs are rejected)
- Free TCP port on both devices (default `47999`; note: conflicts with Sunshine if bound to the same IP/port)

## Installation

1. Generate paired owner-only (`0600`) configuration files using the standalone CLI:
   ```sh
   mkdir -p ./pair-configs
   luajit remote_play_sync.lua --init-pair \
     --out-a ./pair-configs/desktop.conf --host-a <DESKTOP_PRIVATE_IP> \
     --out-b ./pair-configs/deck.conf --host-b <DECK_PRIVATE_IP> \
     --port 47999
   ```
   Validate a config file at any time with:
   ```sh
   luajit remote_play_sync.lua --validate-config --config ~/.config/SLSsteam/remote_play_sync.conf
   ```
2. Install the matching config (`0600`) and plugin (`0700`, atomic rename) on each device:
   ```sh
   install -m 0600 pair-configs/desktop.conf ~/.config/SLSsteam/remote_play_sync.conf
   install -m 0700 remote_play_sync.lua ~/.config/SLSsteam/plugins/remote_play_sync.lua.tmp
   mv -f ~/.config/SLSsteam/plugins/remote_play_sync.lua.tmp ~/.config/SLSsteam/plugins/remote_play_sync.lua
   ```
   (Copy `pair-configs/deck.conf` to `~/.config/SLSsteam/remote_play_sync.conf` on the Steam Deck with mode `0600`.)
3. Enable `Plugins: yes` in `~/.config/SLSsteam/config.yaml` and restart Steam on both devices.

## Updating

Replace `remote_play_sync.lua` atomically (`install -m 0700` to a `.tmp` file then `mv -f`) and restart Steam.

## Uninstalling

Close Steam, remove both the plugin and its PSK configuration file, then restart Steam:
```sh
rm -f ~/.config/SLSsteam/plugins/remote_play_sync.lua \
      ~/.config/SLSsteam/remote_play_sync.conf
```

## Testing

Run the offline and loopback regression suites with LuaJIT:
```sh
tmp=$(mktemp -d)
luajit tests/test_remote_play_sync_comprehensive.lua remote_play_sync.lua "$tmp"
luajit tests/test_cleanup_regressions.lua remote_play_sync.lua "$tmp"
luajit tests/test_manifest_discovery.lua remote_play_sync.lua "$tmp"
rm -rf -- "$tmp"
```

## Disclaimer

Independent community plugin. Not affiliated with Valve or SLSsteam.
