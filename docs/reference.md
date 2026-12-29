# Agora reference

[Project overview](../README.md)

Live multiplayer session service for GeoLang composition documents. A document
is one JSON object holding map layers, annotations, bookmarks and comments. Agora
stores it, orders every edit and sends each edit to everyone who has the
document open.

Agora runs as a single instance. The server assigns a sequence number to every
op, and the last writer on a key wins.

## Running

```
PLATFORM_JWT_SECRET=... DATABASE_URL=postgres://... cargo run -p agora-server
```

Migrations run at startup. A pushed `v*` tag publishes the Dockerfile's image as
`ghcr.io/geolang/agora:<tag>` and `ghcr.io/geolang/agora:latest`.

| Variable | Required | Meaning |
| --- | --- | --- |
| `PLATFORM_JWT_SECRET` | yes | Shared HS256 secret, 32 bytes or more and not only whitespace. The same secret the other platform services validate. |
| `DATABASE_URL` | yes | Postgres connection string. Carries the TLS mode, see below. |
| `PORT` | no | Port to listen on, `3000` by default, which is the internal port the platform's nginx routes `/agora/` to. |
| `PTOLEMY_URL` | no | Ptolemy's base url, `http://` or `https://`. Turns on project roles, see below. Unset, only agora's own members reach a document, and startup says so. |
| `GEOPLUMB_URL` | no | Geoplumb's base url, `http://` or `https://`. Turns on region watches, see below. Unset, creating a watch is a 400 and nothing is scheduled. |
| `AGORA_MAX_ATTACHMENT_MEGABYTES_PER_USER` | no | Attachment storage one user may have. Unset, no limit. |
| `AGORA_MAX_ATTACHMENTS_PER_USER` | no | Attachments one user may have. Unset, no limit. |
| `AGORA_MAX_DOCUMENTS_PER_USER` | no | Documents one user may create. Unset, no limit. |

The `AGORA_MAX_*` quotas are checked in the same transaction as the insert they
limit, under a lock per user, so parallel requests cannot pass one together. A
refusal is a 403 whose body names the limit, for example `quota reached: the limit
on documents per user is 3`. A user is the token subject that created the row. An
attachment counts until the sweep deletes it, described under Expiry below. No
route deletes a document, so a document always counts. A value that is not a whole
number refuses startup.

Copy `.env.example` and fill it in. Nothing reads a `.env` file at runtime, the
variables come from the environment.

## Project roles

A document can name a ptolemy project, and then a caller's role on that project
counts on the document: `viewer` reads, `editor` and `owner` edit. It is combined
with the members table rather than replacing it, so whichever of the two is wider
wins and taking a document into a project never narrows who already had it.

Set the link with `POST /documents` (`projectId`) or `PUT /documents/{id}/project`
(`{"projectId": ...}`, `null` to unlink). Linking takes edit on the document and
editor or owner on the project, asked of ptolemy with a platform token, so a
scoped tool token cannot link. With `PTOLEMY_URL` unset, naming a project is a
400. Unlinking takes edit on the document alone.

Roles are read from ptolemy with the caller's own bearer token, cached for 30
seconds per document and caller. Every way that call can fail, an unset
`PTOLEMY_URL` included, leaves the caller with their members table role and
nothing else. A scoped tool token is never forwarded to ptolemy, so it gets no
project role either. Share link visitors never get a project role: the link is
their whole grant.

Mention and watch notifications go to members table rows only, so a caller who
reaches a document through a project role alone gets none.

### Database TLS

The server is built with sqlx's `tls-rustls-ring` backend, so it can open a TLS
connection. Whether it opens one, and whether it checks who answered, is entirely
up to the `sslmode` in `DATABASE_URL`.

Against RDS, which refuses plaintext because `rds.force_ssl` is set, use:

```
postgres://agora:PASSWORD@ENDPOINT/agora?sslmode=verify-full&sslrootcert=/etc/ssl/rds-global-bundle.pem
```

Not `sslmode=require`. In sqlx, `require` encrypts and then accepts whatever
certificate it is handed, so anything able to answer in the database's place
reads and rewrites the session, credentials included. Only `verify-ca` and
`verify-full` check the certificate, and only `verify-full` also checks that the
hostname matches. The RDS certificate carries the instance endpoint, so point the
URL at that endpoint and not at a CNAME in front of it.

`sslrootcert` is needed because the Amazon RDS roots are private and appear in no
public trust store. The image carries the bundle at
`/etc/ssl/rds-global-bundle.pem`, downloaded from
`https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem` at build time.
Running outside the image, pass a path to your own copy.

Local and CI Postgres have no TLS, so their URLs leave `sslmode` unset and get
sqlx's `prefer`, which is a plaintext connection when the server offers no TLS.

## Document state

```json
{
  "meta": {"name": "city plan"},
  "layers": {"roads": {"order": "a0", "...": "..."}},
  "annotations": {},
  "bookmarks": {},
  "comments": {},
  "assets": {"rule": {"...": "..."}}
}
```

A layer's `order` is a client convention, a fractional index string, so a reorder
is a write to one key rather than a rewrite of the list. The server neither reads
nor validates it: op validation covers the key shape and the value size and
nothing else. Layer, annotation, bookmark, comment and asset
values are opaque JSON to the server. Only `meta/name` has server meaning: it has
to be a string within the name cap, and it also updates the document row.

`assets` holds how a client turns sensor readings into what is drawn on the map,
under whatever keys it likes. Readings themselves are not document state: they
arrive on the ingest socket and are served by the asset routes below.

A comment thread is flat: a reply is its own key carrying its parent's id, and
the client groups them. The server enforces no authorship, so any editor can
overwrite or delete any comment key.

One exception to comment opacity: a comment value's `mentions` array of
`{"userId": "..."}` entries is read on write. Each user id that is a current
member of the document, was not in the key's previous value and is not the
writer gets a notification row, on the op's own transaction. Deleting a comment
deletes its unread notifications, and removing a member deletes their
notifications for that document. Notifications are served by `GET
/notifications`, so a member with no open socket finds out by polling.

## HTTP API

Every route needs `Authorization: Bearer <platform jwt>` except `GET /health`,
`GET /links/{token}` and `GET /attachments/{token}`, which carry no credential
beyond the token in the url. The two sockets, `/ws` and `/feeds/ws`, take their
token as described under Websocket and Feeds.

A scoped tool token is also accepted, on every route and on the websocket. It is
admitted when it carries `agora:read` for a `GET` or `HEAD` and `agora:write` for
anything else. The websocket takes `agora:write`, even to read.

| Route | Does |
| --- | --- |
| `POST /documents` `{"name": "...", "projectId": "..."}` | Creates a document. The caller becomes its edit member. `projectId` is optional and takes editor or owner on that project. |
| `GET /documents` | The caller's documents, newest first, as `{"id", "name", "role", "createdAt"}`. A document reached through a project role alone is listed too, with that role. |
| `GET /documents/{id}` | Name, creation details, project and members. |
| `PUT /documents/{id}/project` `{"projectId": "..."\|null}` | Links the document to a project or unlinks it. Edit role, plus editor or owner on the project when linking. |
| `PUT /documents/{id}/members/{userId}` `{"role": "view"\|"edit"}` | Adds a member or changes their role, edit role only. Idempotent. |
| `DELETE /documents/{id}/members/{userId}` | Removes a member, edit role only. |
| `POST /documents/{id}/links` `{"role": "view"\|"edit"}` | Mints a share link, edit role only. Returns `{"token": "..."}`. |
| `GET /documents/{id}/links` | The document's working share links, newest first, edit role only: `{"id", "role", "createdBy", "createdAt"}`. Never the token. |
| `DELETE /documents/{id}/links/{linkId}` | Revokes a share link, edit role only. |
| `POST /documents/{id}/attachments` | Stores one image or GeoJSON file against the document, edit role only. Raw body, `Content-Type` header. Returns `{"token": "...", "url": "/attachments/..."}`. |
| `POST /documents/{id}/feeds` `{"name": "...", "intervalSeconds": 5}` | Registers a sensor feed, edit role only. Returns `{"id", "name", "intervalSeconds", "token"}`, and the token appears here and nowhere else. |
| `GET /documents/{id}/feeds` | The document's feeds: `{"id", "name", "intervalSeconds", "createdBy", "createdAt"}`. Never the token. |
| `DELETE /documents/{id}/feeds/{feedId}` | Revokes a feed and deletes its readings, edit role only. |
| `POST /documents/{id}/watches` | Registers a region watch, edit role only. Returns the watch, webhook included. |
| `GET /documents/{id}/watches` | The document's watches. The webhook url and secret are there only for a caller who can edit, and absent rather than null for anyone else. |
| `DELETE /documents/{id}/watches/{watchId}` | Deletes a watch and its readings and notifications, edit role only. |
| `GET /documents/{id}/watches/{watchId}/readings?since=<rfc3339>&limit=` | The watch's readings, oldest first, after `since`. |
| `POST /documents/{id}/reading-alerts` | Registers a reading alert, edit role only. Returns the alert, webhook included. |
| `GET /documents/{id}/reading-alerts` | The document's reading alerts. The webhook url and secret are there only for a caller who can edit. |
| `DELETE /documents/{id}/reading-alerts/{alertId}` | Deletes a reading alert and its notifications, edit role only. |
| `GET /documents/{id}/assets` | What every asset the document's feeds report is doing now. |
| `GET /documents/{id}/assets/at?t=<rfc3339>` | The same as of `t`. A missing or unparsable `t` is a 400. |
| `GET /attachments/{token}` | Reads an attachment. No credential beyond the token. |
| `GET /links/{token}` | Resolves a link to `{"doc": "...", "role": "...", "sessionToken": "..."}`. |
| `GET /notifications` | The caller's latest 50 mention, watch and reading alert notifications, newest first. Hard capped, with no pagination and no total count, so a caller past 50 unread never sees the rest. |
| `POST /notifications/read` `{"ids": ["..."]}` | Marks the caller's notifications read, every unread one when `ids` is absent. |

Bodies and query strings are read strictly. A key the route does not define is
refused rather than ignored, so a client sending `project_id` where the route
reads `projectId` is told, instead of creating a document with no project. An
unknown body key is a 422, the same answer a missing or mistyped field already
gets, and an unknown query key is a 400.

`sessionToken` is a short lived HS256 JWT carrying the document, the role and a
random anonymous actor id. It is not a platform token and is refused everywhere a
platform token is required, so a share link cannot create documents or mint
further links.

A caller who cannot edit a document is told a link does not exist rather than
that it is forbidden, so link tokens cannot be probed.

There is no owner or admin role, so managing members needs the edit role and
nothing more, which an editor could already hand out as an edit link. A document
always keeps at least one edit member: removing or demoting the last editor is a
400, including when an editor is acting on themself.

A `userId` is a platform JWT subject. Agora has no user directory, so it is
taken as given and only checked for length, and adding a member who never signs
in costs nothing.

## Attachments

An op value is capped at 64 KiB, so a bitmap an overlay draws cannot travel as
one. It is uploaded on its own and the op carries its url.

```
POST /documents/{id}/attachments
Authorization: Bearer <platform jwt>
Content-Type: image/png

<the bytes>
```

The reply is `{"token": "...", "url": "/attachments/<token>"}`, and the url is
relative to the agora base url the client already uses. The token is 256 random
bits and the database stores only its SHA-256, so a database read hands over no
working url. Reading takes the token and nothing else, and it reaches that one
attachment.

An attachment never changes, so there is no update route and reads are served
`Cache-Control: public, max-age=31536000, immutable`. The schema cascades a
document's attachments away when the document row is deleted, but the API
registers no `DELETE /documents/{id}`, so that path is reachable only through
direct SQL.

The content type has to be `image/png`, `image/jpeg`, `image/webp`, `image/gif`,
`image/avif` or `application/geo+json`, sent without a charset or with one. The
viewer stores a layer too large to inline in a document value as GeoJSON. Anything a browser would
execute, `text/html` and `image/svg+xml` above all, is a 400: reads carry no
credential and come from agora's own origin, so a stored script would be an
editor's code running on the platform origin. Reads also carry
`X-Content-Type-Options: nosniff`.

Nothing caps how many attachments a document holds. `AGORA_MAX_ATTACHMENTS_PER_USER`
and `AGORA_MAX_ATTACHMENT_MEGABYTES_PER_USER` cap what one user uploads.

### Expiry

There is no delete route, because per user undo or the reconnect tail can put
back an entry that points at a deleted attachment. A sweep decides instead: an
attachment is live while the document's current state, the same state a joining
client is sent, carries its url. A sweep that finds the url refreshes the
attachment, and seven days without being found deletes it.

Keep the url the upload returned in the value. The sweep looks for
`/attachments/<token>` anywhere in the serialized state, so an absolute url
containing it counts too, but a value holding the bare token does not.

The seven days have to outlast anything that can restore a reference: a
session's undo stack, which is cleared when the session leaves, and the
reconnect tail.

Reading an attachment deliberately does not refresh it. Reads are cached as
immutable, so agora never sees most of them and read driven liveness would call
a live attachment dead.

The sweep runs every six hours, and only looks at documents holding an
attachment that is already past its grace period, so a document with no
attachments and a document whose attachments were confirmed recently both cost
nothing.

## Feeds

A feed is a sensor source reporting to one document. An editor registers it with
`POST /documents/{id}/feeds`, naming how often it reports, and gets a token back.
That reply is the only place the token exists: nothing stores it, and a lost one
is replaced by deleting the feed and registering another.

```
POST /documents/{id}/feeds
Authorization: Bearer <platform jwt>

{"name": "roof sensors", "intervalSeconds": 5}
```

The token is an HS256 JWT signed with the platform secret, carrying the feed id
as `sub`, the document as `doc` and `agora_use: "feed"`. It reaches the ingest
socket and nothing else: every other route and `/ws` refuse any token carrying
`agora_use` at all, so it is not a caller anywhere and grants no read of the
document. Deleting the feed row revokes it, since the ingest socket checks that
the feed still exists and is still on the document the token names.

### Ingesting readings

`GET /feeds/ws`, with the feed token offered the same way `/ws` takes one:

```js
new WebSocket(`${base}/feeds/ws`, ["bearer", feedToken])
```

```json
{"type": "readings", "readings": [{"asset": "TWIN-03", "kind": "temperature", "value": 21.5, "at": "2026-08-25T12:00:00Z"}]}
```

`at` is optional and defaults to when the server took the frame, which is what a
device with no clock relies on. `asset` and `kind` are opaque ids the feed
chooses, carrying no whitespace and no control characters. `value` is a finite
number.

A key not listed here is ignored rather than refused, which is the one place
agora tolerates one. Feeds are devices nobody here controls, and a firmware that
adds a field must not start losing readings.

An accepted frame answers `{"type": "ack", "count": 5}`, counting the readings
it carried, and goes out to everyone on the document as a `readings` frame. A
reading that repeats one already stored is dropped, so a feed replaying after a
reconnect costs nothing.

Anything refused answers `{"type": "error", "reason": "..."}` and closes the
connection, unlike the document socket, which stays open. A feed is a device
rather than a person: whatever it is sending it will keep sending, so the
refusal has to reach the code that reconnects. Deleting the feed while a socket
is open closes it on its next frame with `feed revoked`.

### Assets

An asset is whatever `asset` ids the readings carry. `GET /documents/{id}/assets`
answers with the latest reading of every kind per asset:

```json
{"assets": [{"asset": "TWIN-03", "feed": "...", "online": true, "values": [{"kind": "temperature", "value": 21.5, "at": "2026-08-25T12:00:00Z"}]}]}
```

`GET /documents/{id}/assets/at?t=<rfc3339>` answers the same shape as of `t`:
every value the latest at or before it, and `online` judged against it rather
than against now.

An asset is online while its newest reading of any kind is at or after now minus
three times its feed's interval. Three missed reports, so a single late one is
not an outage. When an asset crosses that line the document socket sends
`{"type": "liveness", "asset": "...", "online": false, "at": "..."}`, and the
next reading sends the same frame with `online: true`. The check runs once a
second over the documents somebody has open. A document nobody is looking at is
not checked, since there is nobody to tell, and its assets are judged again the
next time somebody joins.

Readings are kept for 30 days, and a sweep deletes what is older every hour.
Nothing caps how many feeds a document holds or how many assets a feed reports,
so the rate limit and the retention window are the only bounds on how many rows
a feed can write.

## Reading alerts

```
POST /documents/{id}/reading-alerts
{"name": "Boiler too hot", "asset": "TWIN-03", "kind": "temperature", "thresholdOp": "gt", "thresholdValue": 80, "webhookUrl": "https://example.com/hook", "webhookSecret": "..."}
```

`asset` is optional, and without it every asset reporting `kind` is checked on its
own. `thresholdOp` is `gt` or `lt`. The webhook is optional.

An alert goes out on the reading that passes the limit where the one before it did
not. Readings at or before the newest one checked are ignored. After an alert the
same asset gets no other for 5 minutes, also when its value goes back and passes
the limit again.

Every member with a members table row gets a notification with `alertId` set,
`authorName` the alert's name and `excerpt` such as `TWIN-03 temperature is 81.5, above 80`.
Everyone with the map open gets a `readingAlert` frame. The webhook is sent as a
watch's is, with the event `reading.alert`:

```
{"event": "reading.alert", "occurredAt": "...", "data": {"alertId": "...", "documentId": "...", "name": "Boiler too hot", "asset": "TWIN-03", "kind": "temperature", "value": 81.5, "thresholdOp": "gt", "thresholdValue": 80, "at": "..."}}
```

`lastError` has the reason of the newest delivery when it failed.

## Region watches

A watch is a region of the map, reduced over one geoplumb layer on a schedule.
An editor draws the region and names the layer, the reducer and how often to
run:

```
POST /documents/{id}/watches
Authorization: Bearer <platform jwt>

{
  "name": "reservoir",
  "layer": "ndvi",
  "region": {"type": "Polygon", "coordinates": [[[...]]]},
  "reducer": "mean",
  "intervalSeconds": 3600,
  "thresholdOp": "lt",
  "thresholdValue": 0.4,
  "webhookUrl": "https://hooks.example.test/basin",
  "webhookSecret": "..."
}
```

`region` is a GeoJSON `Polygon` or `MultiPolygon` in lon/lat degrees. `reducer`
is one of `mean`, `min`, `max`, `sum` or `count`. `thresholdOp` is `gt` or `lt`
and comes with a `thresholdValue` or not at all: a watch with no threshold
records its readings and alerts nobody. The webhook is optional, and both halves
of it come back only to a caller who can edit.

The layer is checked against `GET {GEOPLUMB_URL}/layers` while the create is
still in flight, so a name geoplumb does not serve is a 422 naming it rather
than a watch that fails every interval. A layer whose `kind` in that list is
`vector` is a 422 too, since a watch reduces raster pixel values. A geoplumb that does not answer is a
503, since a watch stored against an unchecked layer is a watch nobody knows is
broken.

Watches belong to the document rather than to whoever made one, so any editor
can delete one, and deleting the document takes them with it.

### Running a watch

A scheduler ticks every 30 seconds, takes the watches whose interval has run
out, and runs up to 16 of them one at a time. The oldest due watch of every
document comes first, then the second oldest of every document, so a document
with many watches does not delay the others. Each one is a
`POST {GEOPLUMB_URL}/zonal/{layer}` carrying the region as a one feature
collection at 30 metre resolution and no `t`, which leaves geoplumb on the
layer's own window. They run one at a time because geoplumb reduces four regions
at once and answers the rest a 503.

After 10 minutes in which no tick found a due watch, the scheduler ticks every
30 minutes, so a new watch or one with a long interval can run up to 30 minutes
late, and the delay carries into its next run. A tick that runs a watch returns
the scheduler to 30 seconds.

The reducer picks its own field out of the row that comes back, and that value
and the pixel count are stored against the watch. Anything else, a refusal, a
timeout, a body that is not a reduction, or a region that caught no pixels,
lands in `lastError` instead and stores nothing. Either way the run is marked,
so a watch geoplumb cannot answer retries on its own interval rather than on
every tick, and the next reading clears the error.

Readings are kept for 30 days, the same window a sensor reading gets, and a
watch keeps its newest 10000 whatever the window says.

### Tripping

A watch trips on the reading that satisfies `thresholdOp thresholdValue` where
the reading before it did not. Staying over the line does not trip again, and
coming back under and crossing a second time does. A first reading past the line
trips, since there is no earlier reading holding it back, and a watch with no
threshold never trips at all.

A trip writes one notification per current member, which they read through
`GET /notifications` beside their mentions: `watchId` names the watch,
`commentId` is null, `authorName` is the watch's name and `excerpt` reads
`reservoir: mean 0.31 lt 0.4`.

### Webhooks

A watch with a `webhookUrl` also gets a POST, inside the scheduler run and right
after the notification:

```
POST <webhookUrl>
Content-Type: application/json
X-Agora-Event: watch.tripped
X-Agora-Delivery: <uuid>
X-Agora-Signature: sha256=<hex>

{"event": "watch.tripped", "occurredAt": "...", "data": {"watchId": "...", "documentId": "...", "name": "reservoir", "layer": "ndvi", "reducer": "mean", "value": 0.31, "count": 4096, "at": "..."}}
```

The signature is the HMAC-SHA256 of the exact body under `webhookSecret`, and it
is absent when the watch carries no secret. Recompute it over the raw bytes
before trusting a delivery. Ptolemy and tiletopia sign their webhooks the same
way under their own header prefix, `X-Ptolemy-` and `X-TileTopia-`.

Three attempts, two seconds before the second and doubling after that, ten
seconds a try, and no redirects: a 3xx ends the attempt rather than being
followed, since the url it names is one nobody checked. A delivery that never
lands is recorded in `lastError` and costs the watch nothing else, its reading
and its notifications included.

Agora dials that url from inside the platform network, where ptolemy, geoplumb
and the database answer with no credential. So a url whose host resolves to a
loopback, link local, private or otherwise internal address is refused when the
watch is created, and again before every attempt, and a named host is pinned to
the address that check passed so nothing can move the name in between.
Deliveries connect directly and ignore `HTTP_PROXY` and `HTTPS_PROXY`, because a
proxy looks the name up again past that pin. A host that does not resolve is
accepted at create time and refused at delivery, which is what lets a receiver
be registered before it is up. Everything else on the internet is reachable, so
a webhook url is as much a way out of this network as any other outbound request
agora makes.

## Websocket

`GET /ws?doc=<id>` and optionally `&since=<seq>`.

Offer the token as a subprotocol, which is the platform handshake and the way
this should be used:

```js
new WebSocket(`${base}/ws?doc=${documentId}`, ["bearer", token])
```

That sends `Sec-WebSocket-Protocol: bearer, <token>`, with the marker first and
the token second. The response echoes `bearer` and never the token. Prefer it
over the url because proxies log urls and not headers.

Non browser clients may send `Authorization: Bearer <token>` and offer no
subprotocol. A `?token=` query param also works as a last resort. Agora never
logs a request url.

The token is either a platform JWT of a member of the document or a
`sessionToken` from a share link on that document.

On connect the server sends either a `snapshot` or the ops after `since`, then
`assets`, then `watches`, then `peers`. `peers` always ends the join sequence,
so a client knows it is caught up when `peers` arrives. Ops after `since` are
replayed only while the retained tail still reaches back that far and they come
to at most 4 MiB, otherwise the client gets a snapshot. A `since` equal to the
current seq gets no ops and no snapshot. `assets` and `watches` go out on every
join, a resume that missed nothing included, because neither is carried by ops
and neither can be replayed from the tail.

### Client to server

```json
{"type": "op", "clientSeq": 4, "key": "layers/roads", "value": {"order": "a0"}}
{"type": "op", "clientSeq": 5, "key": "layers/roads", "value": null}
{"type": "batch", "clientSeq": 6, "ops": [{"key": "layers/roads", "value": {"order": "a1"}}, {"key": "layers/rail", "value": null}]}
{"type": "presence", "cursor": [12.5, -3.25], "selection": ["layers/roads"], "viewport": {}}
```

`value: null` deletes the key. The field is required, so a message that omits it
is refused rather than deleting anything.

A frame on this socket carrying a key its type does not define is a `malformed
message` error. That covers `actor` on a `presence` frame and `seq` on an op,
both of which the server decides and a client may not claim. The ingest socket
is the exception and ignores an unknown key, described under Feeds above.

A `batch` is several ops the server applies all or nothing, which is what keeps a
multi feature paste or a multi layer reorder from rendering half done on a peer.
Every op is validated before any of them is ordered, so one bad op refuses the
whole frame with an `error` naming its position, and the document is left as it
was. Duplicate keys inside a batch are allowed and settle last writer wins, the
same as two separate ops. One `clientSeq` covers the batch and one `ack` answers
it.

Keys are `<namespace>/<id>` where the namespace is one of `meta`, `layers`,
`annotations`, `bookmarks`, `comments` or `assets`, and the id is letters,
digits, `-`, `_` or `.`. Anything else is refused.

### Server to client

```json
{"type": "snapshot", "seq": 12, "state": {}, "actor": "user-1", "role": "edit"}
{"type": "op", "seq": 13, "actor": "user-1", "key": "layers/roads", "value": null}
{"type": "batch", "actor": "user-1", "ops": [{"seq": 14, "key": "layers/roads", "value": {"order": "a1"}}, {"seq": 15, "key": "layers/rail", "value": null}]}
{"type": "ack", "clientSeq": 4, "seq": 13}
{"type": "peers", "peers": [{"actor": "user-1", "name": "Ada", "role": "edit"}]}
{"type": "presence", "actor": "user-1", "cursor": [12.5, -3.25], "selection": [], "viewport": null}
{"type": "readings", "feed": "...", "readings": [{"asset": "TWIN-03", "kind": "temperature", "value": 21.5, "at": "2026-08-25T12:00:00Z"}]}
{"type": "assets", "assets": [{"asset": "TWIN-03", "feed": "...", "online": true, "values": [{"kind": "temperature", "value": 21.5, "at": "2026-08-25T12:00:00Z"}]}]}
{"type": "liveness", "asset": "TWIN-03", "online": false, "at": "2026-08-25T12:00:16Z"}
{"type": "watches", "watches": [{"id": "...", "name": "reservoir", "layer": "ndvi", "region": {}, "reducer": "mean", "intervalSeconds": 3600, "thresholdOp": "lt", "thresholdValue": 0.4, "createdBy": "user-1", "createdAt": "2026-08-30T09:00:00Z", "lastRunAt": null, "lastError": null}]}
{"type": "watchReading", "watch": "...", "at": "2026-08-30T12:00:00Z", "value": 0.31, "count": 4096, "tripped": true}
{"type": "readingAlert", "alert": "...", "name": "Boiler too hot", "asset": "TWIN-03", "kind": "temperature", "value": 81.5, "at": "2026-12-25T12:00:03Z"}
{"type": "error", "clientSeq": 5, "reason": "edit role required"}
```

`readings`, `assets` and `liveness` carry no `seq` and are not ops. They come
from the feeds on the document, described under Feeds above, and `assets` holds
the same JSON as `GET /documents/{id}/assets`.

`watches` holds every watch on the document. It never carries `webhookUrl` or `webhookSecret`, so a share link
guest on this socket sees what a watch measures and not where its alerts go.
`watchReading` goes out on every watch run that produced a number, with
`tripped` set on the run that crossed the watch's threshold. Neither is an op
and neither carries a `seq`.

`peers` goes out on every join and leave. A refused message is an `error` and the
connection stays open, unless the credential itself is the problem, which is a
4xx before the handshake completes. A document already at its peer cap is a third
case: the handshake completes, then the server sends an `error` and closes.

An `error` about an op or a batch carries its `clientSeq`. Nothing in that frame was
applied, so a client takes its edit back. An `error` about anything else has no
`clientSeq`.

Apply ops in `seq` order. A client receives its own ops back alongside the `ack`,
which is what keeps two tabs of one account in step.

A batch takes one seq per op, so `batch` carries the same ops an `op` frame would
and only groups them. Apply them in the order given and treat the last seq as the
one reached. A batch of a single op relays as an `op`, since there is nothing to
hold together. A reconnect with `since` replays a batch as a `batch` frame, but
only the part of it after `since`: the replay selects on `seq > since`, so a
`since` landing inside a batch yields the remainder as a shorter `batch`, or as a
plain `op` when one op is left. What is guaranteed is that the ops arrive in
`seq` order and none is skipped, not that a batch is always whole.

A connection that falls far enough behind to lose messages is sent a fresh
`snapshot` instead of the ops it missed, so presence traffic can be dropped under
load without costing anyone a consistent document.

Every connection also gets a fresh `snapshot` when an edit finds that Postgres
has ops the server has not applied, for example after a second agora wrote to the
document. The edit is then stored on top of them.

A `snapshot` also tells a client its own `actor` and `role`, so it can filter
itself out of the peer list and know it is read only before an op is refused.

The token and the role are checked again while the socket is open: at once when a
member, the document's project or a share link is changed through agora, and every
60 seconds for a token that expired or a project membership dropped in ptolemy. A
changed role sends a `snapshot` with the new one. A client that lost access gets an
`error` with `access to this document ended`, then the socket closes. Nothing changes
while ptolemy or the database does not answer.

Presence is relayed and never stored. The `actor` is set by the server, so a
client cannot present itself as somebody else, and presence is never sent back to
the peer that produced it. The exclusion is per connection, so two tabs of one
account still see each other.

A refusal is best effort. A client that floods past the rate limit faster than it
reads loses some of its `error` and `ack` messages rather than the connection, and
reconnecting with `since` is what puts it back in step.

## Limits

All of these are named constants in `crates/agora-server/src/limits.rs`. Passing
one is an `error` message or a 4xx, never a panic.

| Limit | Value |
| --- | --- |
| Op key | 128 bytes |
| Op value | 64 KiB of JSON |
| Presence frame | 4 KiB |
| Websocket frame | 128 KiB, larger closes the connection |
| Client messages per connection | 60 per second, ops and presence together, a batch counting one per op |
| Ops in one batch | 60, which is the whole per second budget |
| Peers per document | 32 |
| Document name | 200 bytes |
| Member user id | 128 bytes |
| Document state | 4 MiB, measured as the sum over stored keys of the key length plus the JSON length of its value |
| Attachment | 16 MiB, refused while the body is still arriving |
| Feed name | 200 bytes, the same as a document name |
| Feed interval | 1 to 3600 seconds |
| Asset id and reading kind | 128 bytes each |
| Readings in one ingest frame | 256 |
| Readings per ingest connection | 200 per second, so a frame at the 256 cap is refused by the rate limit first |
| Watch name | 200 bytes, the same as a document name |
| Watch interval | 60 seconds or more |
| Watch region | 4000 ring positions and 256 KiB of JSON |
| Layer name | 128 bytes of letters, digits, `-` and `_`, so it stays one url path segment |
| Webhook url and secret | 2048 and 256 bytes |
| Watch readings per list call | 500 |
| Watch readings kept per watch | 10000, on top of the 30 day window |
| Watches run per tick | 16, one at a time, every 30 seconds, or every 30 minutes after 10 minutes with none due |
| Webhook delivery | 3 attempts, 10 seconds each, 2 seconds of backoff doubling between them |
| Ops replayed on a resume | 4 MiB of keys and values, past that the client gets a snapshot |

Share link tokens are 128 random bits and attachment tokens 256, url safe.
Session tokens expire after 12 hours and feed tokens after ten years, since a
feed is set up once and revoked by deleting its row rather than by expiry.

The database stores only the SHA-256 of a share link or attachment token, so a
database read hands over no working link and no working attachment url. The raw
token is returned once when it is minted and never again.

## Revoking a share link

A share link has no end date. Its id in the list is the stored hash of its token,
which opens nothing.

Revoking stops link resolution, closes every websocket opened with a session token
from that link and refuses new ones.

## Storage

Attachment bytes sit in Postgres beside everything else, in `attachments`,
sensor readings in `readings`, keyed by feed, asset, kind and time, and watch
readings in `watch_readings`, keyed by watch and time.

Ops are appended to `ops` and folded into `documents.checkpoint` every 256 ops
after the last fold (`seq - checkpoint_seq`). The fold and the prune run in one
transaction, and the last 4096 ops per document are kept so a reconnect that
missed at most 4 MiB of them can replay rather than resnapshot. A room is loaded
from the checkpoint plus that tail on the first join and dropped when the last
connection leaves. The interval is the stored gap, not ops in the current room
lifetime, so a document edited only in short sessions still folds once that gap
reaches 256.

## Tests

The suite needs a reachable Postgres. It creates its own tables and never drops
any, so it is safe to point at a scratch database and to run in parallel.

```
DATABASE_URL=postgres://postgres:postgres@localhost/agora_test cargo test --all
```

Without `DATABASE_URL` the tests try
`postgres://postgres:postgres@localhost/agora_test`.

## License

AGPL-3.0-or-later.
