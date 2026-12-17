use sqlx::{PgConnection, Row};

use crate::error::ApiError;
use crate::limits::ATTACHMENT_GRACE_DAYS;

pub const MAX_ATTACHMENT_MEGABYTES_PER_USER_ENV: &str = "AGORA_MAX_ATTACHMENT_MEGABYTES_PER_USER";
pub const MAX_ATTACHMENTS_PER_USER_ENV: &str = "AGORA_MAX_ATTACHMENTS_PER_USER";
pub const MAX_DOCUMENTS_PER_USER_ENV: &str = "AGORA_MAX_DOCUMENTS_PER_USER";

const BYTES_PER_MEGABYTE: i64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserQuotas {
    pub attachment_bytes_per_user: Option<i64>,
    pub attachments_per_user: Option<i64>,
    pub documents_per_user: Option<i64>,
}

impl UserQuotas {
    pub fn from_env() -> Result<Self, String> {
        Self::resolve(|name| std::env::var(name).ok())
    }

    pub fn resolve(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let limit = |name: &str| parse_limit(name, lookup(name).as_deref());
        let attachment_bytes_per_user = limit(MAX_ATTACHMENT_MEGABYTES_PER_USER_ENV)?
            .map(|megabytes| {
                megabytes.checked_mul(BYTES_PER_MEGABYTE).ok_or_else(|| {
                    format!("{MAX_ATTACHMENT_MEGABYTES_PER_USER_ENV}={megabytes} is too large")
                })
            })
            .transpose()?;
        Ok(Self {
            attachment_bytes_per_user,
            attachments_per_user: limit(MAX_ATTACHMENTS_PER_USER_ENV)?,
            documents_per_user: limit(MAX_DOCUMENTS_PER_USER_ENV)?,
        })
    }
}

fn parse_limit(name: &str, raw: Option<&str>) -> Result<Option<i64>, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => value
            .parse::<i64>()
            .ok()
            .filter(|limit| *limit >= 0)
            .map(Some)
            .ok_or_else(|| format!("{name}={value} is not a whole number, unset it for no limit")),
    }
}

async fn lock_user_quota(connection: &mut PgConnection, user_id: &str) -> Result<(), sqlx::Error> {
    // arbitrary and fixed, so every agora process takes the same lock for a user
    const USER_QUOTA_LOCK_SPACE: i32 = 0x0A_60_7A_01;
    sqlx::query("select pg_advisory_xact_lock($1, hashtext($2))")
        .bind(USER_QUOTA_LOCK_SPACE)
        .bind(user_id)
        .execute(connection)
        .await?;
    Ok(())
}

fn quota_refusal(limit: i64, what: &str, detail: &str) -> ApiError {
    ApiError::forbidden(format!(
        "quota reached: the limit on {what} is {limit}{detail}"
    ))
}

pub async fn ensure_document_quota(
    connection: &mut PgConnection,
    quotas: &UserQuotas,
    user_id: &str,
) -> Result<(), ApiError> {
    let Some(limit) = quotas.documents_per_user else {
        return Ok(());
    };
    lock_user_quota(connection, user_id).await?;
    let documents: i64 = sqlx::query_scalar("select count(*) from documents where created_by = $1")
        .bind(user_id)
        .fetch_one(connection)
        .await?;
    if documents >= limit {
        return Err(quota_refusal(limit, "documents per user", ""));
    }
    Ok(())
}

pub async fn ensure_attachment_quota(
    connection: &mut PgConnection,
    quotas: &UserQuotas,
    user_id: &str,
    upload_bytes: i64,
) -> Result<(), ApiError> {
    if quotas.attachment_bytes_per_user.is_none() && quotas.attachments_per_user.is_none() {
        return Ok(());
    }
    lock_user_quota(connection, user_id).await?;
    let row = sqlx::query(
        "select count(*) as attachments, coalesce(sum(octet_length(bytes)), 0)::bigint as bytes
         from attachments where created_by = $1",
    )
    .bind(user_id)
    .fetch_one(connection)
    .await?;
    let attachments: i64 = row.try_get("attachments")?;
    let bytes: i64 = row.try_get("bytes")?;

    let unused_still_count =
        format!("an attachment no map uses is deleted after {ATTACHMENT_GRACE_DAYS} days");
    if let Some(limit) = quotas.attachments_per_user
        && attachments >= limit
    {
        return Err(quota_refusal(
            limit,
            "attachments per user",
            &format!(", {unused_still_count}"),
        ));
    }
    if let Some(limit) = quotas.attachment_bytes_per_user
        && bytes.saturating_add(upload_bytes) > limit
    {
        return Err(quota_refusal(
            limit,
            "attachment bytes per user",
            &format!(", {bytes} are used and this upload is {upload_bytes}, {unused_still_count}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn unset_and_blank_mean_no_limit_and_zero_is_a_limit() {
        assert_eq!(UserQuotas::resolve(|_| None), Ok(UserQuotas::default()));
        assert_eq!(
            UserQuotas::resolve(|_| Some("  ".to_string())),
            Ok(UserQuotas::default())
        );
        assert_eq!(
            UserQuotas::resolve(
                |name| (name == MAX_DOCUMENTS_PER_USER_ENV).then(|| "0".to_string())
            )
            .unwrap()
            .documents_per_user,
            Some(0)
        );
    }

    #[test]
    fn anything_but_a_whole_number_refuses_startup() {
        for raw in ["-1", "3.5", "three", "5OO"] {
            let error = UserQuotas::resolve(|name| {
                (name == MAX_ATTACHMENTS_PER_USER_ENV).then(|| raw.to_string())
            })
            .unwrap_err();
            assert!(error.contains(MAX_ATTACHMENTS_PER_USER_ENV), "{error}");
        }
    }

    #[test]
    fn attachment_megabytes_become_bytes() {
        let quotas = UserQuotas::resolve(|name| {
            (name == MAX_ATTACHMENT_MEGABYTES_PER_USER_ENV).then(|| "50".to_string())
        })
        .unwrap();
        assert_eq!(quotas.attachment_bytes_per_user, Some(52_428_800));
        assert_eq!(quotas.attachments_per_user, None);

        assert!(
            UserQuotas::resolve(|name| {
                (name == MAX_ATTACHMENT_MEGABYTES_PER_USER_ENV).then(|| i64::MAX.to_string())
            })
            .is_err()
        );
    }
}
