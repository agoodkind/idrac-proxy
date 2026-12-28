# idrac-proxy

`idrac-proxy` verifies Cloudflare Access JWT assertions (`Cf-Access-Jwt-Assertion` header or `CF_Authorization` cookie) against Cloudflare's JWKS endpoint and reverse-proxies authenticated requests to Dell iDRAC consoles using credentials read from environment variables.

## Configuration

Pass a JSON configuration file with `--config` (default `/etc/idrac-proxy/config.json`):

```json
{
  "team_domain": "goodkind.cloudflareaccess.com",
  "listen_addr": ":8080",
  "targets": [
    {
      "public_host": "collingwood-r640-1-idrac.infra.goodkind.io",
      "upstream_url": "https://idrac.r640.management.collingwood.goodkind.io",
      "audience": "<cloudflare-access-aud>",
      "username": "root",
      "password_env": "R640_IDRAC_PASSWORD",
      "insecure_skip_verify": true
    }
  ]
}
```

## Development

```bash
go test -race -count=1 ./...
go vet ./...
```
