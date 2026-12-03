# Agora

Live multiplayer session service for GeoLang composition documents. Each
document holds map layers, annotations, bookmarks and comments. Agora orders
edits and sends them to everyone who has the document open.

## Running

Set `PLATFORM_JWT_SECRET` to a shared HS256 secret of at least 32 bytes and
`DATABASE_URL` to a PostgreSQL connection string, then run:

```sh
cargo run -p agora-server
```

Migrations run at startup. Tagged container images are available at
`ghcr.io/geolang/agora`.

With a platform bearer token in `PLATFORM_TOKEN`, create a shared map.
The second request lists it alongside your other maps.

```sh
curl -fsS http://127.0.0.1:3000/documents \
  -H "Authorization: Bearer $PLATFORM_TOKEN" -H 'Content-Type: application/json' \
  --data '{"name":"Site survey"}'
curl -fsS http://127.0.0.1:3000/documents -H "Authorization: Bearer $PLATFORM_TOKEN"
```

## Documentation

- [Setup and database TLS](docs/reference.md#running)
- [Document state and project roles](docs/reference.md#document-state)
- [HTTP API](docs/reference.md#http-api) and [WebSocket protocol](docs/reference.md#websocket)
- [Sensor feeds](docs/reference.md#feeds) and [raster region watches](docs/reference.md#region-watches)
- [GitHub Pages](https://geolang.github.io/agora/)

## License

AGPL-3.0-or-later.
