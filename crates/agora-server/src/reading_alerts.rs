use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::AppState;
use crate::assets::{rfc3339, valid_reading_identifier};
use crate::auth::Caller;
use crate::documents::{project_grant, require_editor, require_member};
use crate::error::ApiError;
use crate::feeds::AcceptedReading;
use crate::limits::{MAX_LAST_ERROR_CHARS, READING_ALERT_QUIET_SECONDS};
use crate::notifications::{NotificationSource, notify_members};
use crate::protocol::{ServerMessage, ThresholdOp};
use crate::state::valid_name;
use crate::webhooks::{READING_ALERT_EVENT, check_webhook_request};

// no Debug, since webhook_secret is a signing key and must not reach a log line
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateReadingAlertRequest {
    name: String,
    #[serde(default)]
    asset: Option<String>,
    kind: String,
    threshold_op: ThresholdOp,
    threshold_value: f64,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    webhook_secret: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadingAlertSummary {
    id: Uuid,
    name: String,
    asset: Option<String>,
    kind: String,
    threshold_op: ThresholdOp,
    threshold_value: f64,
    created_by: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    webhook_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    webhook_secret: Option<String>,
}

const ALERT_COLUMNS: &str = "id, name, asset_id, kind, threshold_op, threshold_value, webhook_url,
     webhook_secret, created_by, created_at, last_error";

fn stored_threshold_op(row: &PgRow) -> Result<ThresholdOp, sqlx::Error> {
    ThresholdOp::parse(&row.try_get::<String, _>("threshold_op")?)
        .ok_or_else(|| sqlx::Error::Decode("unknown threshold operator".into()))
}

fn alert_summary(row: &PgRow, can_edit: bool) -> Result<ReadingAlertSummary, sqlx::Error> {
    let webhook_url: Option<String> = row.try_get("webhook_url")?;
    let webhook_secret: Option<String> = row.try_get("webhook_secret")?;
    Ok(ReadingAlertSummary {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        asset: row.try_get("asset_id")?,
        kind: row.try_get("kind")?,
        threshold_op: stored_threshold_op(row)?,
        threshold_value: row.try_get("threshold_value")?,
        created_by: row.try_get("created_by")?,
        created_at: row.try_get("created_at")?,
        last_error: row.try_get("last_error")?,
        webhook_url: webhook_url.filter(|_| can_edit),
        webhook_secret: webhook_secret.filter(|_| can_edit),
    })
}

pub async fn create_reading_alert(
    State(state): State<AppState>,
    caller: Caller,
    Path(document_id): Path<Uuid>,
    Json(request): Json<CreateReadingAlertRequest>,
) -> Result<(StatusCode, Json<ReadingAlertSummary>), ApiError> {
    let grant = project_grant(&state, document_id, &caller).await?;
    require_editor(&state.pool, document_id, &caller.user_id, grant).await?;

    let name = request.name.trim();
    if !valid_name(name) {
        return Err(ApiError::bad_request("invalid alert name"));
    }
    if request
        .asset
        .as_deref()
        .is_some_and(|asset| !valid_reading_identifier(asset))
    {
        return Err(ApiError::bad_request("invalid asset id"));
    }
    if !valid_reading_identifier(&request.kind) {
        return Err(ApiError::bad_request("invalid reading kind"));
    }
    if !request.threshold_value.is_finite() {
        return Err(ApiError::bad_request(
            "threshold value is not a finite number",
        ));
    }
    check_webhook_request(
        &state.webhooks,
        request.webhook_url.as_deref(),
        request.webhook_secret.as_deref(),
    )
    .await?;

    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "insert into reading_alerts
             (id, doc_id, name, asset_id, kind, threshold_op, threshold_value, webhook_url,
              webhook_secret, created_by)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         returning {ALERT_COLUMNS}"
    )))
    .bind(Uuid::new_v4())
    .bind(document_id)
    .bind(name)
    .bind(&request.asset)
    .bind(&request.kind)
    .bind(request.threshold_op.as_str())
    .bind(request.threshold_value)
    .bind(&request.webhook_url)
    .bind(&request.webhook_secret)
    .bind(&caller.user_id)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(alert_summary(&row, true)?)))
}

pub async fn list_reading_alerts(
    State(state): State<AppState>,
    caller: Caller,
    Path(document_id): Path<Uuid>,
) -> Result<Json<Vec<ReadingAlertSummary>>, ApiError> {
    let grant = project_grant(&state, document_id, &caller).await?;
    let role = require_member(&state.pool, document_id, &caller.user_id, grant).await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "select {ALERT_COLUMNS} from reading_alerts where doc_id = $1 order by created_at, id"
    )))
    .bind(document_id)
    .fetch_all(&state.pool)
    .await?;
    let summaries = rows
        .iter()
        .map(|row| alert_summary(row, role.can_edit()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(summaries))
}

pub async fn delete_reading_alert(
    State(state): State<AppState>,
    caller: Caller,
    Path((document_id, alert_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let grant = project_grant(&state, document_id, &caller).await?;
    require_editor(&state.pool, document_id, &caller.user_id, grant).await?;
    let deleted = sqlx::query("delete from reading_alerts where id = $1 and doc_id = $2")
        .bind(alert_id)
        .bind(document_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::not_found("no such alert"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// no Debug, since webhook_secret is a signing key and must not reach a log line
#[derive(Clone)]
struct ReadingAlert {
    id: Uuid,
    document_id: Uuid,
    name: String,
    asset: Option<String>,
    kind: String,
    threshold_op: ThresholdOp,
    threshold_value: f64,
    webhook_url: Option<String>,
    webhook_secret: Option<String>,
}

async fn alerts_on(
    pool: &PgPool,
    document_id: Uuid,
    readings: &[AcceptedReading],
) -> Result<Vec<ReadingAlert>, sqlx::Error> {
    let kinds: Vec<&str> = readings
        .iter()
        .map(|reading| reading.kind.as_str())
        .collect();
    let rows = sqlx::query(
        "select id, name, asset_id, kind, threshold_op, threshold_value, webhook_url, webhook_secret
         from reading_alerts where doc_id = $1 and kind = any($2) order by id",
    )
    .bind(document_id)
    .bind(&kinds)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(ReadingAlert {
                id: row.try_get("id")?,
                document_id,
                name: row.try_get("name")?,
                asset: row.try_get("asset_id")?,
                kind: row.try_get("kind")?,
                threshold_op: stored_threshold_op(row)?,
                threshold_value: row.try_get("threshold_value")?,
                webhook_url: row.try_get("webhook_url")?,
                webhook_secret: row.try_get("webhook_secret")?,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct AlertState {
    latest_at: Option<OffsetDateTime>,
    past_limit: bool,
    alerted_at: Option<OffsetDateTime>,
}

impl AlertState {
    fn alerts_on(&mut self, at: OffsetDateTime, past_limit: bool, now: OffsetDateTime) -> bool {
        // feeds send stored readings again after a reconnect
        if self.latest_at.is_some_and(|latest_at| at <= latest_at) {
            return false;
        }
        let crossed = past_limit && !self.past_limit;
        self.latest_at = Some(at);
        self.past_limit = past_limit;
        let quiet = Duration::seconds(READING_ALERT_QUIET_SECONDS);
        if !crossed
            || self
                .alerted_at
                .is_some_and(|alerted_at| now - alerted_at < quiet)
        {
            return false;
        }
        self.alerted_at = Some(now);
        true
    }
}

async fn crossings<'a>(
    pool: &PgPool,
    alert: &ReadingAlert,
    asset: &str,
    readings: &[&'a AcceptedReading],
    now: OffsetDateTime,
) -> Result<Vec<&'a AcceptedReading>, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "insert into reading_alert_states (alert_id, asset_id) values ($1, $2)
         on conflict do nothing",
    )
    .bind(alert.id)
    .bind(asset)
    .execute(&mut *transaction)
    .await?;
    let row = sqlx::query(
        "select latest_at, past_limit, alerted_at from reading_alert_states
         where alert_id = $1 and asset_id = $2 for update",
    )
    .bind(alert.id)
    .bind(asset)
    .fetch_one(&mut *transaction)
    .await?;
    let mut state = AlertState {
        latest_at: row.try_get("latest_at")?,
        past_limit: row.try_get("past_limit")?,
        alerted_at: row.try_get("alerted_at")?,
    };
    let crossed = readings
        .iter()
        .copied()
        .filter(|reading| {
            let past_limit = alert
                .threshold_op
                .satisfied(reading.value, alert.threshold_value);
            state.alerts_on(reading.at, past_limit, now)
        })
        .collect();
    sqlx::query(
        "update reading_alert_states set latest_at = $3, past_limit = $4, alerted_at = $5
         where alert_id = $1 and asset_id = $2",
    )
    .bind(alert.id)
    .bind(asset)
    .bind(state.latest_at)
    .bind(state.past_limit)
    .bind(state.alerted_at)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(crossed)
}

fn excerpt(alert: &ReadingAlert, reading: &AcceptedReading) -> String {
    let side = match alert.threshold_op {
        ThresholdOp::Gt => "above",
        ThresholdOp::Lt => "below",
    };
    format!(
        "{} {} is {}, {side} {}",
        reading.asset, reading.kind, reading.value, alert.threshold_value
    )
}

async fn send(state: &AppState, alert: &ReadingAlert, reading: &AcceptedReading) {
    if let Err(error) = notify_members(
        &state.pool,
        alert.document_id,
        NotificationSource::ReadingAlert(alert.id),
        &alert.name,
        &excerpt(alert, reading),
    )
    .await
    {
        eprintln!("alert {} could not notify its members: {error}", alert.id);
    }
    if let Some(room) = state.rooms.loaded(alert.document_id).await {
        room.relay(&ServerMessage::ReadingAlert {
            alert: alert.id,
            name: alert.name.clone(),
            asset: reading.asset.clone(),
            kind: reading.kind.clone(),
            value: reading.value,
            at: rfc3339(reading.at),
        });
    }
    let Some(url) = alert.webhook_url.clone() else {
        return;
    };
    let data = serde_json::json!({
        "alertId": alert.id,
        "documentId": alert.document_id,
        "name": alert.name,
        "asset": reading.asset,
        "kind": reading.kind,
        "value": reading.value,
        "thresholdOp": alert.threshold_op.as_str(),
        "thresholdValue": alert.threshold_value,
        "at": rfc3339(reading.at),
    });
    let (state, alert, at) = (state.clone(), alert.clone(), reading.at);
    // a webhook that does not answer is retried for seconds, and the feed's next frame waits for this function
    tokio::spawn(async move {
        let secret = alert.webhook_secret.as_deref();
        let delivered = state
            .webhooks
            .deliver(&url, secret, READING_ALERT_EVENT, at, data)
            .await;
        let last_error: Option<String> = delivered
            .err()
            .map(|reason| reason.chars().take(MAX_LAST_ERROR_CHARS).collect());
        if let Err(error) = sqlx::query("update reading_alerts set last_error = $2 where id = $1")
            .bind(alert.id)
            .bind(last_error)
            .execute(&state.pool)
            .await
        {
            eprintln!("alert {} could not record its delivery: {error}", alert.id);
        }
    });
}

pub async fn check_readings(
    state: &AppState,
    document_id: Uuid,
    readings: &[AcceptedReading],
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    let alerts = alerts_on(&state.pool, document_id, readings).await?;
    if alerts.is_empty() {
        return Ok(());
    }
    let mut in_time_order: Vec<&AcceptedReading> = readings.iter().collect();
    in_time_order
        .sort_by(|first, second| (&first.asset, first.at).cmp(&(&second.asset, second.at)));
    for alert in &alerts {
        let watched: Vec<&AcceptedReading> = in_time_order
            .iter()
            .copied()
            .filter(|reading| reading.kind == alert.kind)
            .filter(|reading| {
                alert
                    .asset
                    .as_ref()
                    .is_none_or(|asset| *asset == reading.asset)
            })
            .collect();
        for of_asset in watched.chunk_by(|first, second| first.asset == second.asset) {
            let asset = &of_asset[0].asset;
            for reading in crossings(&state.pool, alert, asset, of_asset, now).await? {
                send(state, alert, reading).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::seconds(seconds)
    }

    #[test]
    fn a_reading_alerts_when_it_passes_the_limit_and_not_while_it_stays_past_it() {
        let mut state = AlertState::default();
        assert!(!state.alerts_on(at(0), false, at(0)));
        assert!(state.alerts_on(at(1), true, at(1)));
        assert!(!state.alerts_on(at(2), true, at(2)));
        assert!(!state.alerts_on(at(3), false, at(3)));
        let later = 1 + READING_ALERT_QUIET_SECONDS;
        assert!(state.alerts_on(at(later), true, at(later)));
    }

    #[test]
    fn a_value_swinging_around_the_limit_alerts_once_in_the_quiet_time() {
        let mut state = AlertState::default();
        let alerts = (0..READING_ALERT_QUIET_SECONDS)
            .filter(|second| state.alerts_on(at(*second), second % 2 == 0, at(*second)))
            .count();
        assert_eq!(alerts, 1);
    }

    #[test]
    fn a_reading_sent_again_or_out_of_order_changes_nothing() {
        let mut state = AlertState::default();
        assert!(state.alerts_on(at(10), true, at(10)));
        let after_alert = state;
        assert!(!state.alerts_on(at(5), false, at(11)));
        assert!(!state.alerts_on(at(10), true, at(12)));
        assert_eq!(state, after_alert);
    }
}
