<p align="right">
  <a href="https://trapster.cloud">
    <img src="https://github.com/user-attachments/assets/8b658484-c2ea-4c52-86b5-fe346dc37622" width="25%" alt="Trapster logo" />
  </a>
</p>



<h1 align="center" >Trapster Community </h1>
<p align="center"><a href="https://trapster.cloud/">🌐 Website</a> · <a href="https://docs.trapster.cloud/">📚 Documentation</a> · <a href="https://discord.gg/nNJv8Hj5EE">💬 Discord</a></p>
<br />

Trapster Community is a low-interaction honeypot for internal networks. It runs fake
services that look like real servers: nmap and netexec see a Debian host or a Windows
domain controller, not a honeypot. Nobody has a reason to connect to it, so every scan,
connection or login attempt is a strong signal of an intruder or an infected machine.

## Features

- **15 protocols**: SSH, RDP, LDAP/LDAPS, MSSQL, MySQL, PostgreSQL, HTTP/HTTPS, FTP, Telnet, VNC, DNS, SNMP and rsync, each answering like the real server it imitates.
- **Credentials captured**: passwords in cleartext, or hashes ready for hashcat (NetNTLM, PostgreSQL SCRAM, VNC).
- **HTTP engine with AI**: clone any website with a YAML configuration, and let AI generate the responses to some HTTP requests.
- **Logs your way**: JSON or ECS events, to the terminal, a file, an HTTP API or Redis.
- **Quick to deploy**: one JSON file (`trapster.conf`), an interactive setup wizard and a Docker image.

## Trapster commercial version

Visit the [Trapster website](https://trapster.cloud) for the commercial version: a pre-configured
hardened OS, automatic deployment, a central dashboard, webhooks and SIEM integration.

## Supported Protocols

| Protocol | Notes |
|----------|-------------|
| FTP (21) | Capture FTP login attempts |
| SSH (22) | Capture SSH login attempts |
| Telnet (23) | Capture TELNET login attempts |
| DNS (53) | Works as a proxy to a real DNS server, and log queries |
| HTTP/HTTPS (80/443) | Copy website, features custom YAML configuration templating engine |
| SNMP (161) | Log SNMP queries |
| LDAP (389) | Capture LDAP login attempts and queries |
| LDAPS (636) | Capture LDAP login attempts and queries over TLS |
| Rsync (873) | Capture RSYNC login attempts |
| MSSQL (1433) | Capture MSSQL login attempts |
| MySQL (3306) | Capture MySQL login attempts |
| RDP (3389) | Capture RDP login attempts |
| PostgreSQL (5432) | Capture POSTGRES login attempts |
| VNC (5900) | Capture VNC login attempts |

## Documentation and installation guide

https://docs.trapster.cloud/community/

## Quick start
Quick start with a demo configuration file:
```bash
git clone https://github.com/0xBallpoint/trapster-community
cd trapster-community
docker compose up --build
```
For a quick start with AI responses for HTTP (port 8081), just add a `.env` file, and run `docker compose up` again:
```
AI_MODEL=o4-mini
AI_BASE_URL=https://api.openai.com/v1/
AI_API_KEY=<YOUR_OPENAI_API_KEY>
```

## Configuration wizard

You can start from the example **`trapster/data/trapster.conf`**, or run the helper script to create **`./trapster.generated.conf`** interactively.

```bash
bash scripts/trapster-wizard.sh
```

From a checkout: uv installs the locked, hash-checked dependencies into a `.venv` virtualenv, then Trapster runs with that venv's Python:

```bash
uv sync --locked --no-build --no-install-project
source .venv/bin/activate
bash scripts/trapster-wizard.sh
python main.py -c ./trapster.generated.conf
```

Without uv, `pip install -e .` in a venv also works, but installs the newest versions allowed by `pyproject.toml` instead of the locked ones.

The example configuration listens on well-known ports; binding them usually requires elevated privileges. Run as **root**, or use **`sudo -E`** (keeps your environment, e.g. an activated venv) when starting Trapster with Python.

## Logs

Trapster now separates:

- **format**: how events are structured (`default` or `ecs`)
- **output**: where events are sent (`terminal`, `file`, `api`, `redis`)

This lets you combine them freely, for example:
- default JSON -> terminal
- default JSON -> API
- ECS -> API

### Event types
Each module can generate up to 4 event actions: `connection`, `data`, `login`, and `query`.
- `connection`: a connection has been made to the module
- `data`: raw payload received (hex-encoded in the `data` field)
- `login`: authentication attempt
- `query`: processed protocol request which is not an authentication attempt

### Formats

#### `default`
The original Trapster event structure:
```json
{
  "device": "trapster-1",
  "logtype": "ftp.login",
  "dst_ip": "10.0.0.10",
  "dst_port": 21,
  "src_ip": "10.0.0.50",
  "src_port": 49152,
  "timestamp": "2026-05-08 10:00:00.123456",
  "data": "68656c6c6f",
  "extra": {
    "username": "admin",
    "password": "admin"
  }
}
```

NTLM logins (RDP, LDAP, MSSQL) carry the user and its domain separately, and the
password is the NetNTLM hash, ready for hashcat (mode 5600 for NetNTLMv2, 5500 for NetNTLMv1):
```json
"extra": {
  "username": "alice",
  "domain": "CORP",
  "password": "alice::CORP:1122334455667788:0d5b...:0101..."
}
```

#### `ecs`
Elastic Common Schema format, with protocol details under `trapster.<protocol>.*`:
```json
{
  "@timestamp": "2026-05-08T10:00:00.123456Z",
  "ecs": { "version": "8.11.0" },
  "event": {
    "category": ["authentication", "network"],
    "type": ["start", "info"],
    "action": "login",
    "outcome": "failure",
    "dataset": "trapster.ftp"
  },
  "network": {
    "transport": "tcp",
    "protocol": "ftp",
    "application": "ftp",
    "type": "ipv4"
  },
  "trapster": {
    "raw": "68656c6c6f",
    "login": {
      "username": "admin",
      "password": "admin"
    },
    "ftp": {}
  }
}
```

### Trusted reverse proxies

When a reverse proxy fronts the service, events record the proxy address as
the client. A global `trusted_proxies` option (a list of IP addresses or CIDR
networks) makes the `X-Forwarded-For` / `X-Real-IP` headers sent by those
peers provide the real client address:

```json
"trusted_proxies": ["127.0.0.1", "::1", "10.0.0.0/8"]
```

The client address is the rightmost non-trusted address of the
`X-Forwarded-For` chain (repeated headers are joined in order); any
unparseable entry ends the walk. `X-Real-IP` is used only as an alternative
source, when no `X-Forwarded-For` header was sent and `X-Real-IP` appears
exactly once. Headers sent by any other peer are ignored. A `trusted_proxies`
entry on a service overrides the global value for that service. Without the
option nothing changes.

Configure your proxy to strip or overwrite inbound `X-Forwarded-For` / `X-Real-IP` headers, otherwise a client behind the proxy can forge them and spoof the recorded address.

### Configuration examples

#### 1) Default JSON -> terminal
```json
"logger": {
  "output": "terminal",
  "format": "default",
  "kwargs": {}
}
```

#### 2) ECS -> API
```json
"logger": {
  "output": "api",
  "format": "ecs",
  "kwargs": {
    "url": "https://example.local/ingest",
    "headers": {
      "Authorization": "Bearer <token>"
    }
  }
}
```

#### 3) Default JSON -> file
```json
"logger": {
  "output": "file",
  "format": "default",
  "kwargs": {
    "logfile": "/var/log/trapster-community.log",
    "mode": "a"
  }
}
```

The file logger appends (`mode: "a"`), so the log survives restarts, and it writes
through a `WatchedFileHandler` that reopens the file when it is rotated out from
under it. Rotation is left to the system; a `logrotate` drop-in is all you need:

```
/var/log/trapster-community.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
}
```

`delaycompress` matters here: it keeps the just-rotated file uncompressed for one
cycle, so the handler always has a readable file to reopen on its next write. No
`copytruncate` or `postrotate` HUP is required.

### Retrocompatibility
Existing logger configuration still works (`name` + `kwargs`):
```json
"logger": {
  "name": "JsonLogger",
  "kwargs": {}
}
```

And also:
- `FileLogger`
- `ApiLogger`
- `RedisLogger`
- `EcsLogger`

## HTTP Engine

### Configuration
The HTTP module can emulate any website. It works with YAML configuration files to match requests using regular expressions, and can generate responses using either a template or an AI model.

The configuration are stored in [trapster/data/http](trapster/data/http), each folder represent a website.

`demo_api` ([trapster/data/http/demo_api](trapster/data/http/demo_api)) is a reference skin: every entry in its `config.yaml`
and template exists specifically to demonstrate one capability of the HTTP engine, so it's the
place to look when writing your own. It shows, among others:

- **`http_version: "2"`**: advertise HTTP/2 over ALPN (only takes effect when the skin is served over HTTPS).
- **Custom reason phrases**: override the HTTP/1.1 status line's reason (`reason:`), either a fixed string or a per-request Jinja expression.
- **ETags & conditional GET**: `etag()` generates IIS-style or hashed ETags from a per-deployment seed; a matching `If-None-Match` on a later request gets an automatic `304`.
- **Deploy-time `vars`**: values resolved once at startup from a random per-deployment seed, so they're identical across every request but unique per deployment.
- **Per-request templating**: `.j2` files re-render on every request (`request.form`, `request.query_string`, `uuid()`, `quote` filter, etc.), while inline `content`/`headers` are frozen at startup unless they reference `request`.
- **Static file serving, regex path/query matching, `default`/`errors`/`unknown_method` fallbacks.**

**Structure:**
- config.yaml: contains the configuration for the website.
- files/: contains the static files for the website.
- templates/: contains the templates for the website, it supports [jinja2](https://jinja.palletsprojects.com/en/3.1.x/) syntax.

Documentation : https://docs.trapster.cloud/community/modules/web/

### Example: Fortigate

The default HTTPS server shows a fortigate login page:
![image](https://github.com/user-attachments/assets/5b351089-c7b9-471b-ac33-fcc79454e73c)

If someone tries to login, you will get a log like this one:
```json
{
   "device":"trapster-1",
   "logtype":"https.login",
   "dst_ip":"127.0.0.1",
   "dst_port":8443,
   "src_ip":"127.0.0.1",
   "src_port":45182,
   "timestamp":"2025-02-28 18:53:18.498008",
   "data":"616a61783d3126757365726e616d653d61646d696e267365637265746b65793d61646d696e2672656469723d253246",
   "extra":{
      "method":"POST",
      "target":"/logincheck",
      "headers":{
         "host":"127.0.0.1:8443",
         "connection":"keep-alive",
         "content-length":"47",
         "cache-control":"no-store, no-cache, must-revalidate",
         "sec-ch-ua-platform":"\"Linux\"",
         "pragma":"no-cache",
         "sec-ch-ua":"\"Not(A:Brand\";v=\"99\", \"Google Chrome\";v=\"133\", \"Chromium\";v=\"133\"",
         "sec-ch-ua-mobile":"?0",
         "user-agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.3",
         "if-modified-since":"Sat, 1 Jan 2000 00:00:00 GMT",
         "content-type":"text/plain;charset=UTF-8",
         "accept":"*/*",
         "origin":"https://127.0.0.1:8443",
         "sec-fetch-site":"same-origin",
         "sec-fetch-mode":"cors",
         "sec-fetch-dest":"empty",
         "referer":"https://127.0.0.1:8443/login?redir=%2F",
         "accept-encoding":"gzip, deflate, br, zstd",
         "accept-language":"en-US,en;q=0.9"
      },
      "status_code":200,
      "username":"admin",
      "password":"admin"
   }
}
```

## AI support

> **Disclaimer:** AI-generated responses are not a substitute for intrusion detection. A
> motivated attacker can fingerprint them (latency, inconsistent state across requests, subtle
> phrasing) with a handful of probes, so this feature should not be relied on in a defensive or
> production deployment. It's intended for external CTI research, observing attacker tooling and
> behavior against a permissive AI-driven backend, not as a hardened detection control.

<details>
<summary>Show AI support details</summary>

To use AI, install the dependencies:
```bash
pip install trapster[ai]

# or locally
python3 -m pip install ".[ai]" 
```
Then, you need to set your environnement variables. First, copy the `example.env` file
```bash
cp example.env .env
```
Now, you can set:
```
AI_MODEL=
AI_BASE_URL=
AI_API_KEY=
AI_MEMORY_ENABLE=false
# AI_MEMORY_PATH=
```
AI_MEMORY_ENABLE and AI_MEMORY_PATH are optionnal, it allows you to set persistant data between session using a database. Sessions are based on the IP of the user, and the username. 
By default, if you set `AI_MEMORY_ENABLE=true`, then the database will be in `trapster/data/ai_memory.db`

You can also use `OPENAI_API_KEY` directly if you want to use the default `o4-mini` model:
```bash
export OPENAI_API_KEY=... && .venv/bin/python3 main.py
```

### AI for SSH
Trapster can generate fake shell responses when user connect to SSH.

To enable AI for SSH, allow the users to connect with username/password combination that you can define in the configuration file `trapster.conf` like :
```
...
 "ssh": [
      {
        "port": 2222,
        "version": "SSH-2.0-OpenSSH_8.1p1 Debian-1",
        "banner": null,
        "users": {
		      "guest":"guest",
            "admin":"admin",
            "ubuntu":"ubuntu",
            "pi":"raspberry",
            "debian":"password"
        }
      }
...
```

### AI for HTTP
To generate responses, you can use the `ai` field in the configuration. It will generate a response for the corresponding URL. You can change the prompt for each URL. This enable to fast, pre-determined responses for the honeypot website, and only AI responses when the URL is unkown.
For example, this image show a request to capture SQLi attempts. Only the SQLi attempts are generated by AI.

<img src="images/sqli_ai_response_1.png" width="60%">

A full example is available in `trapster/data/demo_ai`

</details>

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository.
2. Create a new branch (git checkout -b feature-branch).
3. Make your changes.
4. Commit your changes (git commit -m 'Add new feature').
5. Push to the branch (git push origin feature-branch).
6. Create a pull request.

## License

Trapster is licensed under the GNU Affero General Public License v3 or later (AGPLv3+). See the LICENSE file for more details.

