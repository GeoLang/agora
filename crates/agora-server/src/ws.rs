use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::{MissedTickBehavior, interval, timeout};
use uuid::Uuid;

use crate::AppState;
use crate::assets::asset_states;
use crate::auth::{AGORA_WRITE_SCOPE, VerificationError, websocket_token};
use crate::documents::{effective_role, project_grant};
use crate::error::ApiError;
use crate::limits::{
    ACCESS_ENDED_GRACE, DIRECT_CHANNEL_CAPACITY, MAX_BATCH_OPS, MAX_INBOUND_FRAME_BYTES,
    MAX_PRESENCE_BYTES, MAX_REPLAY_BYTES, RateLimiter,
};
use crate::links::live_link;
use crate::protocol::{ClientMessage, Peer, ServerMessage, client_seq_of};
use crate::role::DocumentRole;
use crate::room::{JoinError, Room, RoomEvent, oldest_retained_op, ops_between, replay_bytes};
use crate::watches::watch_states;

/// Display name for anyone who arrived through a share link. They have no
/// platform identity, so there is no name to show beyond this.
pub const GUEST_NAME: &str = "guest";

/// No `Debug`: `token` is a bearer credential and must never reach a log line.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebsocketQuery {
    doc: Uuid,
    since: Option<u64>,
    token: Option<String>,
}

struct Identity {
    actor: String,
    name: String,
    role: DocumentRole,
    /// Ptolemy did not answer, so a wider role from the project may be missing.
    project_unanswered: bool,
}

#[derive(Clone)]
struct Connection {
    id: u64,
    actor: String,
    role: watch::Receiver<DocumentRole>,
}

/// Either a platform caller with a role on this document or a live share link
/// visitor. Everything else is refused before the handshake completes.
///
/// [`follow_access`] asks this again for as long as the connection is open.
async fn authenticate(
    state: &AppState,
    document_id: Uuid,
    token: &str,
) -> Result<Identity, ApiError> {
    match state.auth.verify_for_scope(token, AGORA_WRITE_SCOPE) {
        Ok(caller) => {
            let grant = project_grant(state, document_id, &caller).await?;
            let role = effective_role(&state.pool, document_id, &caller.user_id, grant)
                .await?
                .ok_or_else(|| {
                    if grant.is_unanswered() {
                        ApiError::service_unavailable("project membership could not be checked")
                    } else {
                        ApiError::forbidden("not a member of this document")
                    }
                })?;
            return Ok(Identity {
                actor: caller.user_id,
                name: caller.name,
                role,
                project_unanswered: grant.is_unanswered(),
            });
        }
        Err(VerificationError::MissingScope) => {
            return Err(ApiError::forbidden("required tool scope missing"));
        }
        Err(VerificationError::Invalid) => {}
    }

    if let Some(claims) = state.auth.verify_session(token) {
        if claims.doc != document_id {
            return Err(ApiError::forbidden("session token is for another document"));
        }
        // the row, not the claim, decides the role, so revoking a link stops
        // the next connection even while its token is still unexpired
        //
        // no project resolution here on purpose: a link visitor has no platform
        // identity for ptolemy to have a role for, so the link is the whole grant
        let link = live_link(&state.pool, &claims.link)
            .await?
            .ok_or_else(|| ApiError::forbidden("share link is revoked"))?;
        return Ok(Identity {
            actor: claims.sub,
            name: GUEST_NAME.to_string(),
            role: link.role,
            project_unanswered: false,
        });
    }

    Err(ApiError::unauthorized("invalid or expired token"))
}

pub async fn websocket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WebsocketQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let document_id = query.doc;
    let token = websocket_token(&headers, query.token.as_deref())
        .ok_or_else(|| ApiError::unauthorized("missing bearer token"))?
        .to_string();
    let identity = authenticate(&state, document_id, &token).await?;
    let since = match query.since {
        Some(since) => {
            Some(i64::try_from(since).map_err(|_| ApiError::bad_request("since out of range"))?)
        }
        None => None,
    };

    Ok(upgrade
        // echoing the marker is what lets a browser accept the 101, and only the
        // marker is echoed, never the token beside it
        .protocols([platform_auth::BEARER_SUBPROTOCOL])
        .max_message_size(MAX_INBOUND_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            run(state, socket, document_id, since, identity, &token).await;
        }))
}

async fn run(
    state: AppState,
    socket: WebSocket,
    document_id: Uuid,
    since: Option<i64>,
    identity: Identity,
    token: &str,
) {
    let peer = Peer {
        actor: identity.actor.clone(),
        name: identity.name.clone(),
        role: identity.role,
    };
    let joined = match state.rooms.join(&state.pool, document_id, peer).await {
        Ok(joined) => joined,
        Err(error) => {
            close_with(socket, join_refusal(&error)).await;
            return;
        }
    };

    let (mut sink, stream) = socket.split();
    let opening = opening_messages(
        &state.pool,
        document_id,
        since,
        joined.seq,
        joined.state,
        &identity,
    )
    .await;
    for message in opening {
        if sink
            .send(Message::text(message.encode().as_ref()))
            .await
            .is_err()
        {
            state.rooms.leave(document_id, joined.connection_id).await;
            return;
        }
    }

    let (direct_sender, direct_receiver) = mpsc::channel(DIRECT_CHANNEL_CAPACITY);
    let closing_sender = direct_sender.clone();
    let room = Arc::clone(&joined.room);
    let (role_sender, role) = watch::channel(identity.role);
    let connection = Connection {
        id: joined.connection_id,
        actor: identity.actor,
        role,
    };
    let mut sending = tokio::spawn(send_loop(
        sink,
        Arc::clone(&room),
        joined.receiver,
        direct_receiver,
        connection.clone(),
    ));

    let access_ended = tokio::select! {
        _ = &mut sending => false,
        () = receive_loop(
            &state,
            &room,
            &connection,
            stream,
            direct_sender,
        ) => false,
        () = follow_access(&state, &room, token, joined.connection_id, &role_sender) => true,
    };
    if access_ended {
        refuse(&closing_sender, "access to this document ended");
        // the send loop closes the socket once no sender is left
        drop(closing_sender);
        let _ = timeout(ACCESS_ENDED_GRACE, &mut sending).await;
    }
    sending.abort();
    state.rooms.leave(document_id, joined.connection_id).await;
}

/// Check the token and the role again after every access change and on a timer,
/// and return once the caller may no longer read the document. A check that
/// could not be made changes nothing.
async fn follow_access(
    state: &AppState,
    room: &Room,
    token: &str,
    connection_id: u64,
    role: &watch::Sender<DocumentRole>,
) {
    let mut changes = room.access_changes();
    // the first tick is immediate, which covers a change made while joining
    let mut checks = interval(state.access_check_interval);
    checks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = checks.tick() => {}
            _ = changes.changed() => {}
        }
        let current = match authenticate(state, room.document_id, token).await {
            Ok(identity) => identity,
            Err(error) if error.refuses_the_caller() => return,
            Err(_) => continue,
        };
        let held = *role.borrow();
        let narrowed_without_an_answer = current.project_unanswered && held.can_edit();
        if current.role == held || narrowed_without_an_answer {
            continue;
        }
        role.send_replace(current.role);
        room.set_role(connection_id, current.role).await;
    }
}

fn join_refusal(error: &JoinError) -> &'static str {
    match error {
        JoinError::DocumentNotFound => "no such document",
        JoinError::RoomFull => "document has too many peers",
        JoinError::Database(_) => "database error",
    }
}

/// A room that is full is refused after the handshake, because a peer slot can
/// only be claimed once the upgrade is certain to have happened.
async fn close_with(mut socket: WebSocket, reason: &str) {
    let message = ServerMessage::error(reason).encode();
    let _ = socket.send(Message::text(message.as_ref())).await;
    let _ = socket.close().await;
}

/// What a client is sent before the live stream starts: either the whole state
/// or the ops it missed, when the retained tail still reaches back that far,
/// then what every asset on the document is reporting and what every watch on
/// it is watching.
///
/// The asset and watch frames go out on every join, a resume that missed
/// nothing included, because neither is carried by ops and so neither can be
/// replayed from the tail.
async fn opening_messages(
    pool: &PgPool,
    document_id: Uuid,
    since: Option<i64>,
    seq: i64,
    state: serde_json::Value,
    identity: &Identity,
) -> Vec<ServerMessage> {
    let mut opening = document_messages(pool, document_id, since, seq, state, identity).await;
    opening.push(assets_message(pool, document_id).await);
    opening.push(watches_message(pool, document_id).await);
    opening
}

async fn document_messages(
    pool: &PgPool,
    document_id: Uuid,
    since: Option<i64>,
    seq: i64,
    state: serde_json::Value,
    identity: &Identity,
) -> Vec<ServerMessage> {
    let snapshot = || {
        vec![snapshot_message(
            seq,
            state.clone(),
            &identity.actor,
            identity.role,
        )]
    };
    let Some(since) = since else {
        return snapshot();
    };
    if since > seq {
        return snapshot();
    }
    if since == seq {
        return Vec::new();
    }
    match replay_bytes(pool, document_id, since, seq).await {
        Ok(bytes) if bytes <= MAX_REPLAY_BYTES => {}
        _ => return snapshot(),
    }
    match oldest_retained_op(pool, document_id).await {
        Ok(Some(oldest)) if oldest <= since + 1 => {
            match ops_between(pool, document_id, since, seq).await {
                Ok(replay) => replay,
                Err(_) => snapshot(),
            }
        }
        _ => snapshot(),
    }
}

/// A database failure here sends an empty asset list rather than dropping the
/// frame, so the join sequence a client waits on is always the same length.
/// The next reading or liveness frame corrects it.
async fn assets_message(pool: &PgPool, document_id: Uuid) -> ServerMessage {
    let assets = asset_states(pool, document_id, None, OffsetDateTime::now_utc())
        .await
        .unwrap_or_default();
    ServerMessage::Assets { assets }
}

/// A database failure sends an empty list, for the reason the asset frame does.
/// The frame carries no webhook, so a share link guest sees the same watches
/// every member does.
async fn watches_message(pool: &PgPool, document_id: Uuid) -> ServerMessage {
    let watches = watch_states(pool, document_id).await.unwrap_or_default();
    ServerMessage::Watches { watches }
}

fn snapshot_message(
    seq: i64,
    state: serde_json::Value,
    actor: &str,
    role: DocumentRole,
) -> ServerMessage {
    ServerMessage::Snapshot {
        seq,
        state,
        actor: actor.to_string(),
        role,
    }
}

async fn send_loop(
    mut sink: SplitSink<WebSocket, Message>,
    room: Arc<Room>,
    mut fanned: broadcast::Receiver<RoomEvent>,
    mut direct: mpsc::Receiver<Arc<str>>,
    mut connection: Connection,
) {
    loop {
        let text = tokio::select! {
            addressed = direct.recv() => match addressed {
                Some(text) => text,
                None => break,
            },
            relayed = fanned.recv() => match relayed {
                Ok(RoomEvent::Message { skip_connection, .. })
                    if skip_connection == Some(connection.id) => continue,
                Ok(RoomEvent::Message { text, .. }) => text,
                // a lagged connection fell too far behind to be caught up op by op
                Ok(RoomEvent::SnapshotNeeded) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    let (seq, state) = room.snapshot().await;
                    let role = *connection.role.borrow_and_update();
                    snapshot_message(seq, state, &connection.actor, role).encode()
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            // a snapshot is the one frame that carries a client's own role
            Ok(()) = connection.role.changed() => {
                let (seq, state) = room.snapshot().await;
                let role = *connection.role.borrow_and_update();
                snapshot_message(seq, state, &connection.actor, role).encode()
            }
        };
        if sink.send(Message::text(text.as_ref())).await.is_err() {
            break;
        }
    }
    let _ = sink.close().await;
}

/// Best effort delivery to one client. A burst of refusals larger than the
/// buffer loses messages rather than the connection, which is what keeps a rate
/// limited client connected.
fn deliver(direct: &mpsc::Sender<Arc<str>>, message: ServerMessage) {
    let _ = direct.try_send(message.encode());
}

fn refuse(direct: &mpsc::Sender<Arc<str>>, reason: &str) {
    deliver(direct, ServerMessage::error(reason));
}

fn refuse_frame(direct: &mpsc::Sender<Arc<str>>, client_seq: Option<i64>, reason: &str) {
    deliver(direct, ServerMessage::refusal(client_seq, reason));
}

async fn receive_loop(
    state: &AppState,
    room: &Arc<Room>,
    connection: &Connection,
    mut stream: SplitStream<WebSocket>,
    direct: mpsc::Sender<Arc<str>>,
) {
    let mut limiter = RateLimiter::new();
    while let Some(Ok(message)) = stream.next().await {
        match message {
            Message::Text(text) => {
                handle_text(
                    state,
                    room,
                    connection,
                    &direct,
                    &mut limiter,
                    text.as_str(),
                )
                .await;
            }
            Message::Binary(_) => refuse(&direct, "binary frames are not accepted"),
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }
}

async fn handle_text(
    state: &AppState,
    room: &Arc<Room>,
    connection: &Connection,
    direct: &mpsc::Sender<Arc<str>>,
    limiter: &mut RateLimiter,
    text: &str,
) {
    if !limiter.allow() {
        return refuse_frame(direct, client_seq_of(text), "rate limit exceeded");
    }
    let Ok(message) = serde_json::from_str::<ClientMessage>(text) else {
        return refuse_frame(direct, client_seq_of(text), "malformed message");
    };

    match message {
        ClientMessage::Op {
            client_seq,
            key,
            value,
        } => {
            if !connection.role.borrow().can_edit() {
                return refuse_frame(direct, Some(client_seq), "edit role required");
            }
            match room
                .apply_op(&state.pool, &connection.actor, client_seq, &key, value.0)
                .await
            {
                Ok(seq) => deliver(direct, ServerMessage::Ack { client_seq, seq }),
                Err(error) => refuse_frame(direct, Some(client_seq), error.reason()),
            }
        }
        ClientMessage::Batch { client_seq, ops } => {
            if !connection.role.borrow().can_edit() {
                return refuse_frame(direct, Some(client_seq), "edit role required");
            }
            if ops.is_empty() {
                return refuse_frame(direct, Some(client_seq), "batch carries no ops");
            }
            if ops.len() > MAX_BATCH_OPS {
                return refuse_frame(direct, Some(client_seq), "batch too large");
            }
            // the frame itself was charged above, so the rest of its ops are
            // charged here and grouping ops buys none of them
            if !limiter.allow_many(ops.len() - 1) {
                return refuse_frame(direct, Some(client_seq), "rate limit exceeded");
            }
            match room
                .apply_batch(&state.pool, &connection.actor, client_seq, ops)
                .await
            {
                Ok(seq) => deliver(direct, ServerMessage::Ack { client_seq, seq }),
                Err(error) => refuse_frame(direct, Some(client_seq), &error.reason()),
            }
        }
        ClientMessage::Presence {
            cursor,
            selection,
            viewport,
        } => {
            if text.len() > MAX_PRESENCE_BYTES {
                return refuse(direct, "presence too large");
            }
            room.relay_excluding(
                connection.id,
                &ServerMessage::Presence {
                    actor: connection.actor.clone(),
                    cursor,
                    selection,
                    viewport,
                },
            );
        }
    }
}
