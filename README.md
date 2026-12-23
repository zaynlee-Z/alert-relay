# alert-relay

alert-relay is a small Go notification relay. HTTP and SMTP ingress normalize incoming alerts, route them to webhook, Telegram, Bark, or SMTP channels, and persist encrypted delivery state in SQLite. Workers provide retries, leases, rate limits, circuit breakers, and replayable history. The local Unix socket API provides operational status without exposing channel credentials.

## Quick start

The default deployment uses environment variables and does not require a `config.yaml` file.

```sh
cp deploy/.env.example deploy/.env
# Set ALERT_RELAY_MASTER_KEY, SOURCE_API_TOKEN, SMTP_IN_PASSWORD, and an outbound channel.
docker compose -f deploy/docker-compose.yaml up -d
```

For a local binary, export the same variables from `deploy/.env` and run `./alert-relay validate` followed by `./alert-relay serve`. For non-root bare-metal runs, set `ALERT_RELAY_DB_PATH=./alert-relay.db ALERT_RELAY_ADMIN_SOCKET=./admin.sock`. The command auto-detects `ALERT_RELAY_CONFIG` or `/config/config.yaml` before falling back to pure environment mode.

Advanced deployments can mount a YAML file for multiple sources and routes.

```sh
go build ./cmd/alert-relay
cp deploy/config.example.yaml config.yaml
./alert-relay validate -config config.yaml
./alert-relay serve -config config.yaml
```

Use a real secret environment file in production. The example configuration uses placeholder values and should be adapted for the deployment network.

## Configuration and encryption

`storage.encryption.key_env` selects the active 32-byte base64url key. Previous keys can remain available under `storage.encryption.keys` while a new `active_key_id` is selected. After deploying the new key, run `alert-relay rekey -config config.yaml`. Rekey rewrites event payloads and encrypted delivery errors, then old key material can be retired after all replicas have reloaded.

## HTTP integration

```sh
curl -X POST http://127.0.0.1:8080/v1/notify \
  -H 'X-API-Key: ...' -H 'Content-Type: application/json' \
  -d '{"title":"deploy","body":"finished","severity":"info"}'
```

```js
await fetch('http://127.0.0.1:8080/v1/notify/default', {
  method: 'POST',
  headers: {'X-API-Key': token, 'Content-Type': 'application/json'},
  body: JSON.stringify({title: 'health', body: 'ok', severity: 'info'})
})
```

vpskit and Komari webhooks can post their JSON payloads to `/v1/notify/default`. Komari JavaScript hooks can use the same `fetch()` example. CPA `lamplighter` integrations can send an HTTP POST with `title`, `body`, `severity`, and `host` fields. Set `field_map` when a producer uses different field names.

## SMTP integration

Enable `server.smtp`, authenticate with a configured source, and deliver to a route alias such as `critical@alerts.example`. A local msmtp client can use the SMTP listener as its host and submit a normal message with `From`, `To`, and `Subject` headers.

## Templates, themes, and locales

Built-in layouts work without an app adapter and cover `verification`, `alert`, and `digest` messages. Set `ALERT_RELAY_LOCALE`, `ALERT_RELAY_THEME`, `ALERT_RELAY_RENDER_STYLE`, `ALERT_RELAY_RENDER_ALIGN`, and `ALERT_RELAY_RENDER_LOGO` in the environment, or use the matching `render.locale`, `render.theme`, `render.style`, `render.align`, and `render.logo` YAML fields. The default theme is `apple` and the default email style is `open`. Available styles are `open` and `card`. Available themes are `apple`, `clean` (also `linear`), `github`, `morandi`, `ops`, `slate`, and `minimal`.

## Operations

The admin socket defaults to `/data/admin.sock` and is mode 0600.

```sh
alert-relay ctl status
alert-relay ctl queue list
alert-relay ctl queue retry 42
alert-relay ctl replay EVENT_ID
alert-relay ctl purge
alert-relay ctl test channel=telegram title=check body=hello
```

`SIGHUP` reloads the configuration and worker channels. `SIGTERM` and `SIGINT` drain HTTP, admin, and workers for up to 15 seconds before closing the SQLite database.

## Architecture

Ingress authenticates and normalizes a payload, the router selects channels, and the store commits an event plus one delivery per channel. Worker leases claim deliveries and atomically record success, retry, or dead outcomes. The admin API reads the same store and wakes channel workers after retry or replay operations.

## License

MIT
