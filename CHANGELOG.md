# Changelog

## [Unreleased]

## [0.3.0] - 2026-12-30

### Added

- 2026-12-25: **an alert when a sensor reading passes its limit**. It is set per
  reading kind, for one asset or all of them. Members get a notification, an open
  map gets a `readingAlert` frame, and a webhook can be called.
- 2026-12-28: **a list of a document's share links**. `GET /documents/{id}/links` has
  who made each one and when. `DELETE /documents/{id}/links/{linkId}` revokes one and
  replaces `DELETE /links/{token}`, which needed the link itself.

## [0.2.1] - 2026-12-24

### Fixed

- 2026-12-23: **an edit being saved when its sender loses access no longer blocks the
  document**. The op was stored but not sent to anyone, and every later edit was
  refused until everyone left. It now reaches the other clients.
- 2026-12-23: a document whose stored ops are ahead of the server, for example after a
  second agora wrote to it, reloads on the next edit and sends everyone a snapshot.
  Every edit was refused until everyone left.
- 2026-12-22: **a document with many region watches no longer delays the
  watches of other documents**. The scheduler ran the oldest due watches first,
  16 a tick, so 1000 watches on one document held back a single watch on another
  for about 48 minutes. Each tick now takes the oldest due watch of every
  document before the second of any.
- 2026-12-22: the server does not start when `PLATFORM_JWT_SECRET` is only
  whitespace. 32 spaces used to pass. The check is
  `platform_auth::check_signing_secret`, and `auth::MIN_SECRET_LEN` is deleted.

### Security

- 2026-12-22: sqlx is 0.9.1, which removes `rsa` 0.9 (GHSA-c38w-74pg-36hr) from
  `Cargo.lock`. `rsa` was listed for the MySQL driver, which agora does not build.
  Building from source now needs Rust 1.94.

## [0.2.0] - 2026-12-22

### Fixed

- 2026-12-17: **a document with many sensor readings no longer stalls the others**.
  Opening it read every reading of the last 30 days, and until that finished no
  other document could be joined, left or sent a reading. Only the newest reading
  of each asset and kind is read now, and one document never waits for another.
- 2026-12-17: **a refused edit says which edit it was**. The `error` frame carries
  the `clientSeq` of the refused op or batch, so a viewer can take that edit back.
- 2026-12-17: **an open socket loses access when the user does**. A removed or
  demoted member, a guest on a revoked link and a user dropped from the project
  kept their role until the socket closed. Changes made in agora apply at once, and
  an expired token or a membership dropped in ptolemy within about 90 seconds. A
  changed role sends a new `snapshot`, lost access closes the socket. A viewer older
  than this date keeps retrying with its expired token, so update viewtopia too.

### Added

- 2026-12-17: **per user quotas, each off when unset**. Attachment megabytes,
  attachment count and documents per user, through the `AGORA_MAX_*` variables in
  `docs/reference.md`. A signed in user could create documents and upload 16 MiB
  attachments without end. A refusal is a `403` with the limit in it. Migration 011
  indexes the creator columns the checks count on.
- 2026-10-19: **attachments take `application/geo+json`**, for a viewer layer
  too large to inline in a document value. Served with `nosniff` like images.

### Changed

- 2026-12-22: **reqwest is 0.13**. Root certificates for webhooks and calls to
  ptolemy are read from the system, where they were built into the binary. Outside
  the image, install `ca-certificates` or set `SSL_CERT_FILE`. Without either,
  webhooks fail with "could not build the webhook client", and agora exits at
  startup when a ptolemy or geoplumb url is set.
- 2026-11-04: **token checks and the webhook guard come from `platform-auth` and
  `platform-webhook`**. A refused webhook url now reads "webhook host is inside
  the platform network", and "webhook url has no host" is gone because such a url
  is refused as "webhook url is not a url". Webhook deliveries ignore
  `HTTP_PROXY` and `HTTPS_PROXY`. A platform token whose `role` is not a string
  is now refused with 401, where the role used to be ignored. A platform or tool
  token with a `token_use`, `agora_use` or `geolang_use` claim set to null, and a
  platform, tool or feed token with a non-string `aud`, used to pass and are now
  refused. `jsonwebtoken` moves from 9 to 11 on the aws-lc-rs backend.
- 2026-11-04: **webhook urls refuse more addresses**. Creating a watch and every
  delivery attempt now refuse 192.0.0.0/24, the 6to4 relay 192.88.99.0/24, the
  benchmarking range 198.18.0.0/15, the documentation ranges 192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and 3fff::/20, site-local
  fec0::/10 and the NAT64 local-use prefix 64:ff9b:1::/48. The same goes for a
  NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32` or IPv4-compatible
  `::/96` address whose embedded IPv4 address is not public, so
  `64:ff9b::a9fe:a9fe` no longer reaches 169.254.169.254. A watch stored earlier
  with such an address fails its deliveries and sends nothing.
- 2026-11-04: **the release workflow calls `docker-image.yml` in
  `GeoLang/.github`**. The image tags are unchanged. The actions move to checkout
  v7, setup-buildx v4, login v4 and build-push v7.
- 2026-11-03: **the watch scheduler backs off when no watch is due**. After 10
  minutes with none due it ticks every 30 minutes instead of every 30 seconds,
  and a tick that runs a watch returns it to 30 seconds. An idle database
  connection closes after 60 seconds, so Aurora can pause.

### Fixed

- 2026-11-26: **a watch on a geoplumb vector layer is refused** with a 422. The
  `kind` of each `GET {GEOPLUMB_URL}/layers` entry must be `raster`. A layer
  list with no `kind` on an entry is a 503.
- 2026-11-04: **the README and docs page now match resume and attachments**. A
  resume past 4 MiB of missed ops gets a snapshot, and the Limits table lists
  that cap. Attachments are described as images and GeoJSON files.
- 2026-09-24: **a resume whose missed ops exceed 4 MB gets a snapshot**.
  `MAX_REPLAY_BYTES` caps the replay, so an old `since` no longer loads up to
  4096 ops of 64 KB each per socket.
- 2026-09-23: **a geolang MCP token is no longer a caller**. A token carrying
  `geolang_use` is refused on every HTTP route and both sockets, the way one
  carrying `agora_use` already was. Tool tokens are unchanged.
- 2026-09-16: **four claims on the docs page now match the code**. The headline
  stat read "0 credentials in a share URL" when the token in that URL is the
  credential; it now says what is true, that no platform credential sits behind
  a share link. "Revocable at any time" left out that a socket already open on
  the revoked link keeps working until it drops. `GET /documents/{id}` was
  described as fetching the document when it answers name, creation details,
  project and members, the state arriving over the websocket. The checkpoint
  paragraph now names the numbers in `limits.rs`: a fold every 256 ops and a
  retained tail of 4096. The README was checked claim by claim against the
  router, the migrations and `limits.rs`, and needed no change.

### Added

- 2026-08-30: **a watch that crosses its threshold alerts**. A reading that
  satisfies `thresholdOp thresholdValue` where the one before it did not writes
  one notification per current member (migration 010: `notifications.comment_id`
  is nullable and a `watch_id` sits beside it, exactly one of the two set) and,
  when the watch carries a `webhookUrl`, posts
  `{event, occurredAt, data}` signed `X-Agora-Signature: sha256=<hmac>` beside
  `X-Agora-Event` and `X-Agora-Delivery`, the scheme ptolemy and tiletopia
  already send. Three attempts with a doubling backoff, no redirects, and a
  delivery that never lands leaves the reading and the notifications alone. The
  url is checked against the platform's own address ranges when the watch is
  made and again before every attempt, with the host pinned to the address that
  passed, since agora dials it from inside a network where the other services
  answer with no credential.

- 2026-08-30: **watches run on a schedule**. A background task ticks every 30
  seconds and runs the watches whose interval has run out, oldest first, up to
  16 a tick and one at a time. A run is one `POST {GEOPLUMB_URL}/zonal/{layer}`
  over the watch's region at 30 metre resolution, and the reducer's field out of
  the row it answers is stored in `watch_readings` and relayed to the room.
  Anything else lands in `lastError` and stores nothing, with the run still
  marked so the watch retries on its own interval. Watch readings age out on the
  30 day readings sweep, and a watch keeps its newest 10000.

- 2026-08-30: **watches on the document socket**. A join now carries a
  `watches` frame after `assets`, holding every watch on the document with no
  webhook url and no webhook secret in it, so a share link guest sees what is
  watched and not where its alerts go. A run relays
  `watchReading {watch, at, value, count, tripped}` to everyone looking.

- 2026-08-30: **region watches, stored and routed**. A document can hold watches
  over a region (`POST /documents/{id}/watches`, migration 009): a GeoJSON
  Polygon or MultiPolygon, one geoplumb layer, a reducer, an interval of at
  least 60 seconds, and optionally a threshold and a webhook. Edit role creates
  and deletes, any member lists them and reads a watch's history through
  `GET /documents/{id}/watches/{watchId}/readings`. The webhook url and secret
  reach a caller who can edit and are absent from everyone else's copy. The
  layer is checked against `GET {GEOPLUMB_URL}/layers` at create time, so an
  unknown one is a 422 naming it. `GEOPLUMB_URL` unset turns the feature off.

- 2026-08-30: **an unknown key is refused instead of ignored**. Every request
  body, query string and document socket frame now carries
  `serde(deny_unknown_fields)`, so a key the type does not define is an error
  rather than a silent no-op. A body key is a 422, the answer a missing field
  already gets, and a query key is a 400. On the socket it is a `malformed
  message` error, which also stops a client claiming `actor` on a `presence`
  frame. This is what turns a misspelling like `project_id` for `projectId` into
  a refusal instead of a document created with no project. The ingest wire
  format is the exception and stays tolerant: `readings` frames come from
  devices nobody here controls, and a firmware that adds a field must not start
  losing readings.

- 2026-08-25: **sensor feeds and asset liveness**. A document can register feeds
  (`POST /documents/{id}/feeds`, migration 008), each getting a token that
  reaches one new socket, `GET /feeds/ws`, and nothing else: every existing route
  and `/ws` now refuse a token carrying `agora_use`, and the socket also checks
  the feed row still exists on the document the token names, which is what
  deleting the feed revokes. A `readings` frame is stored in one insert, answered
  with `{"type": "ack", "count": N}` and fanned out to everyone on the document.
  `GET /documents/{id}/assets` answers the latest value per asset and kind with
  whether it is still reporting, and `?t=` on `/assets/at` answers the same as of
  a past moment. An asset that misses three of its feed's intervals gets a
  `liveness` frame, checked once a second over the documents somebody has open,
  and the next reading brings it back. A join now carries an `assets` frame
  between the snapshot and `peers`. Readings are kept 30 days. New `assets` op
  namespace for how a client draws them.

- 2026-08-23: **`GET /documents` lists what a project role reaches**. A caller
  who has no members row on a document but holds a role on the project it is
  linked to now finds it in their listing, at the wider of the two roles and
  once. The project half is resolved with one call to
  `GET {PTOLEMY_URL}/api/v1/projects` for the whole listing, so it is bounded by
  how many projects the caller belongs to rather than by how many documents are
  listed. No answer from ptolemy leaves the members table as the only authority,
  as everywhere else.

- 2026-08-23: **project roles reach documents**. A document can name a ptolemy
  project (`project_id`, migration 007), and a caller's role on that project
  counts on the document: `viewer` reads, `editor` and `owner` edit. It is the
  wider of that and the members row that applies, so a link never narrows access
  someone already had. Set it on `POST /documents` or through
  `PUT /documents/{id}/project`, which takes edit on the document and, when
  linking, editor or owner on the project asked fresh. Roles come from
  `GET {PTOLEMY_URL}/api/v1/projects/{id}` with the caller's own bearer token,
  cached 30 seconds per document and caller. Every failure leaves the caller with
  their members row alone: an unset `PTOLEMY_URL`, a refusal, a timeout, a scoped
  tool token, and a share link session, which carries no platform identity for
  ptolemy to answer about.

- 2026-08-13: **postgres over TLS**. sqlx gains the `tls-rustls-ring` backend, so
  the server can reach a database with `rds.force_ssl` set, which it previously
  could not do at all: with no backend compiled in, sqlx's default `prefer`
  quietly falls back to plaintext and the server refuses it. ring was already
  here through jsonwebtoken, so this adds rustls and no second TLS stack. The
  mode lives in `DATABASE_URL`, and hosted wants
  `sslmode=verify-full&sslrootcert=/etc/ssl/rds-global-bundle.pem`, not
  `sslmode=require`, which in sqlx encrypts without checking the certificate. The
  image now carries the RDS root bundle, since those roots are in no public trust
  store.

- 2026-08-09: **attachments expire once nothing points at them**. Attachments
  carry a `last_referenced_at` stamp (migration 006), set when they are uploaded
  and refreshed by a sweep that finds the attachment's url in the document's
  current state. Seven days unpointed at and the row goes. The sweep runs every
  six hours and only looks at documents holding an attachment already past its
  grace period, so a document with no attachments costs nothing. There is still
  no delete route: a client driven delete would fight undo and the reconnect
  tail. Reading an attachment does not refresh it, since reads are cached as
  immutable and agora never sees most of them.

- 2026-08-09: **document attachments**. `POST /documents/{id}/attachments`
  stores one image against a document, edit role only, raw body up to 16 MiB
  with the content type from the header. It answers `{"token", "url"}`, and
  `GET /attachments/{token}` serves those bytes to anyone holding the token,
  with no other credential and long lived immutable cache headers. The token is
  256 random bits stored as its SHA-256, the same way share links are kept.
  Attachments never change, so there is no update route, and deleting a document
  deletes them. Content types are limited to png, jpeg, webp, gif and avif,
  since a read carries no credential and runs on agora's own origin. Migration
  005.

- 2026-08-09: **batch replay keeps its frame**. Every op row carries the seq
  of its frame's first op (migration 004), so a reconnect with `since` replays
  a batch as the one `batch` frame it was applied in rather than N separate
  `op` frames.

- 2026-08-08: **mention notifications**. A comment value's `mentions` array
  (`{"userId": ...}` entries) is read on write, the one exception to comment
  opacity besides `meta/name`: each newly named user who is a document member
  and not the writer gets a row in the new `notifications` table, inserted on
  the op's own transaction. Rewrites diff against the key's previous value, so
  resolving or editing a comment never pings twice. Deleting a comment deletes
  its unread notifications, removing a member deletes theirs for that document.
  New routes: `GET /notifications` (latest 50, with document name) and
  `POST /notifications/read` (ids, or everything unread when absent), platform
  tokens only. Migration 003.
