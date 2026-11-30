<p align="center">
  <img src="design/bedlock-logo.svg" alt="bedlock logo" width="120">
</p>

# bedlock

Web-based client viewer for GL.iNet routers running OpenWrt. Displays configured network clients (from `gl-client` UCI config) and allows blocking/unblocking via the blacklist.

<p align="center">
  <img src="design/app-screenshot.png" alt="bedlock client list on a phone" width="320">
</p>

**⚠ This project was AI-generated. Use at your own risk. Review the code before deploying.**

## Quick start

Build on a computer with Go 1.25+, then deploy to the router:

```sh
# on your dev machine
git clone git@github.com:dlawregiets/bedlock.git
cd bedlock
make arm64
scp bedlock root@192.168.1.1:/tmp/

# on the router
mv /tmp/bedlock /usr/bin/bedlock
chmod +x /usr/bin/bedlock
bedlock install              # copies init script, creates default config
/etc/init.d/bedlock enable   # enable at boot
/etc/init.d/bedlock start    # start now
```

Open `http://192.168.1.1:9090`.

## Build

```sh
make          # build for current platform
make arm64    # cross-compile for arm64 (typical router arch)
make build    # same as `make`
```

Building requires Go 1.25+. The router's `opkg` only provides Go 1.17, so cross-compile on a desktop or build server.

## Deploy

```sh
bedlock install              # copies init script, creates default config
/etc/init.d/bedlock enable   # enable at boot
/etc/init.d/bedlock start    # start now
/etc/init.d/bedlock stop     # stop
/etc/init.d/bedlock restart  # restart
/etc/init.d/bedlock disable  # disable at boot
bedlock uninstall            # remove binary and init script
```

`bedlock install` also adds the binary, config, init script, and `/etc/uci-defaults/99-bedlock-enable` to `/etc/sysupgrade.conf`. The uci-defaults script re-enables the service after a firmware upgrade.

## Config

JSON file at `/etc/bedlock/config.json` (default) or set via `CONFIG_PATH` env:

```json
{
  "show_classes": ["smartappliances"],
  "hide_classes": [],
  "password": ""
}
```

| Field | Description |
|---|---|
| `show_classes` | Only show these classes (empty = all) |
| `hide_classes` | Hide these classes |
| `password` | Set to require a login password |

Restart the service after editing the config file.

## Auth

Set `"password"` in config.json to enable password protection. Login sessions last 30 days.

## Routes

| Path | Description |
|---|---|
| `/` | Client list UI |
| `/login` | POST login form (`application/x-www-form-urlencoded`) |
| `/logout` | POST to clear the session |
| `/api/clients` | JSON list of clients with block info |
| `/api/block` | POST to block/unblock a MAC |

## Dependencies

- Go 1.25+ (for building)
- `uci` (on router, part of OpenWrt)
- GL.iNet router with `gl-client` and `gl-black_white_list` UCI packages
