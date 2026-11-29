# Targets

Local, intentionally vulnerable test environment. Only these assets are in scope.

```bash
docker compose up -d      # from repo root; Juice Shop takes ~30-60 s to become healthy
docker compose ps         # both services should show (healthy)
docker compose down       # stop and remove
```

| Asset | URL | Image | Criticality | Privileged data |
|---|---|---|---|---|
| `client-portal` | http://localhost:3000 | `bkimminich/juice-shop:v20.4.0` (OWASP Juice Shop) | High | Yes |
| `marketing-site` | http://localhost:8080 | `nginx:1.30.8-alpine` + `marketing-site/` | Low | No |

Both ports bind to `127.0.0.1` only. Juice Shop is deliberately vulnerable; never
publish it on `0.0.0.0` or a shared network.

The marketing site is a fictional firm with a few deliberate low-severity
weaknesses, listed in [`marketing-site/PLANTED_WEAKNESSES.md`](marketing-site/PLANTED_WEAKNESSES.md).
Juice Shop resets its database on every container restart.
