# Root Access Mobile

A web app for your Unraid server, built for phones. It works on tablets and computers too.

<p>
<img src="screenshots/home.png" width="250" alt="Home screen with CPU, memory, temperature, network speed and favorites">
<img src="screenshots/docker.png" width="250" alt="Docker screen listing containers">
<img src="screenshots/container.png" width="250" alt="A container with live CPU and memory, and buttons to open, restart, stop and read logs">
<img src="screenshots/alerts.png" width="250" alt="Settings with alerts turned on">
<img src="screenshots/setup.png" width="250" alt="Setup screen with three steps">
</p>

- CPU, memory, CPU temperature and network speed
- Array space, disks, disk health, shares and parity checks
- System logs
- Alerts on your phone for Unraid warnings and stopped containers. They need an https address, and on iPhone the app has to be on your Home Screen
- Start, stop, restart and update containers, read logs, and see what's using CPU and memory
- Start, shut down and reboot VMs
- Read and archive notifications
- Favorites on the home screen, opened at the right address for where you are

This is a community project. It isn't made or endorsed by Unraid.

## Set it up

**You need:** Unraid 7.3.2 or later, and to be on your home network. You don't need a domain or a reverse proxy.

### 1. Install the app

1. In Unraid, open **Apps** and search for **Root Access Mobile**.
2. Click **Install**.
3. Fill in one setting, **Unraid address**. It's the address you type to open Unraid at home. Copy it from your browser and leave off everything after the IP and port:

   | Your browser shows | Enter |
   | --- | --- |
   | `http://192.168.1.10/Main` | `http://192.168.1.10` |
   | `https://192.168.1.10:4430/Dashboard` | `https://192.168.1.10:4430` |
   | `http://tower.local/Main` | `http://` and your server's IP |

4. Leave everything else as it is and click **Apply**.

### 2. Open it

On your phone, on your home Wi-Fi, go to `http://YOUR-SERVER-IP:8891`. For example, `http://192.168.1.10:8891`.

The app checks that it can reach Unraid. If it can't, it tells you what's wrong and what to change.

### 3. Create a key

The key lets the app talk to your server.

1. Tap **Create a key**. Unraid opens in a new tab.
2. Sign in to Unraid if it asks. If you land on Unraid's main page, go back to the app and tap **Create a key** again.
3. Tap **Continue**. The permissions are already filled in.
4. Tap **Authorize**.
5. Tap the copy icon next to the new key.

### 4. Paste it

Go back to the app, paste the key and tap **Connect**. That's it.

Each phone or computer does steps 2 to 4 once. To keep the app with your others:

- **iPhone:** Share, then Add to Home Screen
- **Android:** the browser menu, then Add to Home screen

It may ask for the key once more there.

## Use it away from home

This part is optional. Pick one way.

### With a VPN (easiest, no domain needed)

Connect your phone to your home with WireGuard or Tailscale, then open the same address, `http://YOUR-SERVER-IP:8891`.

Tailscale gives devices addresses the app doesn't count as home. If you use it, edit the container, turn on **Advanced View**, and add `,100.64.0.0/10` to the end of **Home networks**.

### With your own domain

Choose any name you own, such as `unraid.example.com`, and point it at this app in your reverse proxy. You don't enter this name anywhere in the app.

**Nginx Proxy Manager:** add a proxy host.

| Field | Value |
| --- | --- |
| Domain Names | `unraid.example.com` |
| Scheme | `http` |
| Forward Hostname / IP | your server's IP |
| Forward Port | `8891` |
| Websockets Support | on |
| SSL | choose your certificate and turn on Force SSL |

**Traefik:** put the container on Traefik's network and add these labels. Change the entrypoint to match yours.

| Label | Value |
| --- | --- |
| `traefik.http.routers.root-access-mobile.rule` | ``Host(`unraid.example.com`)`` |
| `traefik.http.routers.root-access-mobile.entrypoints` | `https` |
| `traefik.http.routers.root-access-mobile.tls` | `true` |
| `traefik.http.services.root-access-mobile.loadbalancer.server.port` | `8080` |

**Any other proxy:** forward to port 8891 over http, allow websockets, and pass `X-Forwarded-For` and `X-Forwarded-Proto`.

If your proxy runs on a different machine, add that machine's IP to **Trusted proxies** (Advanced View). Otherwise the app thinks every visitor is at home.

### Make Open work when you're away

At home, **Open** uses each container's own address. Away from home it needs a web address, so tell it once for each container: tap the container, then **Web address**, and enter something like `https://sonarr.example.com`.

If you open Unraid itself through a domain, enter that address in the **Unraid web address** setting to get the **Full Unraid page** button when you're away.

## If something doesn't work

| What you see | What to do |
| --- | --- |
| The page doesn't open at all | Check that the container is started and that you're using the server's IP and port 8891, with `http://`. |
| Unraid not connected | Follow the fix on the screen. It's nearly always the **Unraid address** setting. |
| Your browser says the connection isn't private | That's Unraid's own certificate. Check that the address is your server's, then continue. |
| Unraid doesn't know that key | Copy the whole key again, or create a new one. |
| Your API key isn't allowed to do that | The key is missing permissions. Create a new one with the button in the app. |
| "Home network" shows when you're away | Add your reverse proxy to **Trusted proxies**. |
| "Away from home" shows at home | Add your network to **Home networks**, such as `172.20.0.0/16`. |
| "Reading usage" never changes | Turn on websockets in your reverse proxy. |

Still stuck? [Open an issue](https://github.com/eisean2/root-access-mobile/issues) with what the screen says and your Unraid version. Never post your key.

## All settings

Only the first one is required.

| Setting | Variable | What it does |
| --- | --- | --- |
| Unraid address | `UNRAID_URL` | Where Unraid is at home. |
| Unraid web address | `PUBLIC_URL` | Where Unraid is when you're away. |
| Protected containers | `PROTECTED_CONTAINERS` | Names, separated by commas. Update all skips them. List your reverse proxy, so you don't cut yourself off. |
| Home networks | `HOME_NETWORKS` | Visitors from these networks get home addresses. |
| Trusted proxies | `TRUSTED_PROXIES` | Where your reverse proxy runs. The default covers Docker networks. |
| Network interface | `NETWORK_INTERFACE` | The interface shown as network speed. |
| Verify certificate | `VERIFY_CERTIFICATE` | `true` checks Unraid's certificate. |
| User and group | `PUID`, `PGID` | Who the app runs as. |

Web addresses you set in the app are saved in `/config/addresses.json`.

While alerts are on, the app also saves how full each disk is once a day, in `/config/storage.jsonl`. A later version will use it to estimate when you'll run out of space. It stays on your server.

## Security

- If you turn on alerts, the server keeps a copy of that device's key in `push.json` in the settings folder, readable only by the app's user. It's removed when the last device turns alerts off.
- Alerts travel through your phone maker's push service (Apple, Google, Mozilla or Microsoft), encrypted so only your device can read them.
- Nothing works without an Unraid API key. The key made by **Create a key** can read system info, shares, disk health and system logs, and read and control the array, Docker, VMs and notifications. It can't delete containers or change Unraid settings.
- Each phone or computer keeps its own key in a cookie. The server stores one only while alerts are on.
- Lost a phone? In Unraid, go to Settings > Management Access > API Keys and delete its key.
- If you put the app on the internet, always use HTTPS. Anyone who opens the page can see your Unraid web address, if you set one.

## License

MIT
