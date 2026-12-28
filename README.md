<p align="center"><img src="app/static/icon.svg" width="96" alt="AppGlance icon"></p>

# AppGlance

**Every app on your NAS at a glance.** AppGlance finds the apps installed on a TerraMaster NAS (TOS 7 App Center) by itself, watches whether each one still answers, keeps 90 days of uptime and response-time history, and tells you on your phone when one stops or comes back.

It is a small, original Python application written for NAS users who install many apps and only notice that one of them died when they need it.

[简体中文说明](#简体中文)

![Dashboard](docs/screenshots/01-dashboard.png)

## What it does

- **Finds your apps without setup.** On first start AppGlance scans ports 8000–19999 of the NAS (the range TOS 7 App Center apps publish their web pages on) plus the TOS desktop ports, asks each open port what it is, and starts watching every web app it found. A built-in catalog of 170+ App Center apps gives them their real names and help links. Nothing outside the NAS is ever scanned automatically.
- **Notices new apps.** Once a day (at an hour you choose) it scans again and tells you when a newly installed app appears, so it can be watched with one click.
- **Checks web pages and ports.** HTTP/HTTPS checks with accepted status codes, an optional text that must appear on the page and optional certificate validation; plain TCP checks for anything that is not a web page. Other devices on your network (router, printer, cameras) can be added by address.
- **Alerts where you already look.** ntfy, Gotify, Telegram, Bark, DingTalk, Feishu/Lark, WeCom, ServerChan, PushPlus, Discord, Slack, email (SMTP) and a generic JSON webhook. Alerts are sent after a configurable number of failed checks, again when the app is back (with the outage length), and before an HTTPS certificate expires. Each app can be muted for 1 hour to 7 days.
- **History.** Uptime for 24 hours, 7 and 30 days, a response-time chart, and an outage log per app.
- **Public status page (optional).** A read-only page behind a random link that shows only the checks you mark as public, with names and uptime but no addresses. Handy for the rest of the family.
- **Three languages.** English, Simplified Chinese and Traditional Chinese for the interface and the notifications.
- **Backup.** Export all checks, channels and settings to one JSON file and import it again.

## Install on a TerraMaster NAS

Install **AppGlance** from the TOS 7 App Center, then open it from the desktop (port 18255).

The administrator password is generated on first start and written to
`DockerAppData/plainkit-appglance/login/admin-password.txt` (user name `admin`). Change it under **Settings → Password**. Forgot it? Create an empty file named `reset-password` in the same folder and restart the app; a new password is written there.

## Run with Docker anywhere else

```yaml
services:
  appglance:
    image: plainkit/appglance:1.0.0
    container_name: appglance
    restart: unless-stopped
    user: "1000:1000"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    ports:
      - "18255:8080"
    volumes:
      - ./data:/data
      - ./login:/login
```

On a plain Docker host, AppGlance scans the Docker host (the container's default gateway). Set another address under **Settings → NAS address** if needed.

## Privacy and security

- All data stays in the `data` folder (one SQLite database). There is no telemetry and no update check.
- AppGlance only connects to the addresses you watch, the NAS ports listed above during a scan, and the notification services you add.
- Runs as an unprivileged user (UID 1000) with a read-only root file system and no Linux capabilities. It needs no access to the Docker socket, shared folders or the host network.
- Passwords are stored as scrypt hashes; sessions are HttpOnly SameSite=Strict cookies; state-changing requests need a custom header, so other web sites cannot trigger them; login attempts are rate limited.
- Notification secrets are never sent back to the browser. The backup file does contain them: keep it private.

## Development

Plain Python 3 standard library, no third-party packages; the web interface is plain HTML, CSS and JavaScript without a build step.

```
app/server.py     web server, JSON API, login
app/monitor.py    scheduler, state changes, alerts, statistics
app/checks.py     HTTP/HTTPS/TCP checks, NAS address detection
app/discover.py   port scan and app fingerprinting
app/notify.py     notification channels
app/db.py         SQLite storage
app/catalog.json  App Center apps known by port
app/static/       web interface (index.html, app.js, i18n.js, style.css, status page)
tests/            unit and API tests:  python tests/test_appglance.py
```

Build a multi-architecture image:

```
docker buildx build --platform linux/amd64,linux/arm64 -t plainkit/appglance:1.0.0 --push .
```

Bug reports and ideas: [GitHub Issues](https://github.com/xietoutou/appglance/issues).

## License

MIT, see [LICENSE](LICENSE).

---

## 简体中文

**NAS 上所有应用的状态，一眼看清。** AppGlance 会自动找出 TerraMaster NAS（TOS 7 应用中心）上已安装的应用，持续检测每个应用是否还在正常响应，保存 90 天的在线率和响应时间记录，并在应用停止或恢复时推送通知到你的手机。

- **零配置发现应用**：首次启动时扫描本机 NAS 的 8000–19999 端口（应用中心应用发布网页的端口范围）和 TOS 桌面端口，识别每个端口上的服务并自动开始监控；内置 170 多个应用中心应用的名称和帮助链接。不会自动扫描 NAS 以外的设备。
- **发现新装的应用**：每天在指定时间重新扫描，发现新应用时通知你，一键加入监控。
- **网页和端口检测**：HTTP/HTTPS 检测（可设正常状态码、页面必须包含的文字、是否校验证书），以及 TCP 端口检测；也可以添加路由器、打印机、摄像头等局域网设备。
- **多种通知渠道**：钉钉、飞书、企业微信、Server 酱、PushPlus、Bark、ntfy、Gotify、Telegram、Discord、Slack、邮件和通用 Webhook。连续失败指定次数后提醒，恢复时再提醒并附离线时长，HTTPS 证书到期前提醒；每个应用可静音 1 小时到 7 天。
- **历史记录**：24 小时 / 7 天 / 30 天在线率、响应时间曲线和离线记录。
- **公开状态页（可选）**：通过随机链接分享的只读页面，只显示你标记为公开的项目，不显示地址。
- **三种语言**：界面和通知支持英文、简体中文、繁体中文。

安装后从 TOS 桌面打开（端口 18255）。管理员用户名 `admin`，首次启动生成的密码在 `DockerAppData/plainkit-appglance/login/admin-password.txt`。忘记密码时，在同一文件夹新建名为 `reset-password` 的空文件并重启应用即可生成新密码。

所有数据只保存在 NAS 上，没有任何统计上报。应用以普通用户（UID 1000）运行，根文件系统只读、不需要任何特权，也不访问 Docker 套接字、共享文件夹或主机网络。
