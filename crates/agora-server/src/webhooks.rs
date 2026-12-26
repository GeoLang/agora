//! Signed outbound POSTs for the one agora event that has them, `watch.tripped`.
//!
//! Agora posts to a url a document editor typed, so the url is untrusted input
//! that agora dials from inside the platform network. Two things keep that from
//! being a way to reach the services around it: the host is checked against the
//! private ranges before every attempt, and the client is pinned to the address
//! that check passed, so the name cannot be moved between the check and the
//! connect.

use std::time::Duration;

use platform_webhook::{
    PrivateHosts, WebhookUrl, check_webhook_registration, pinned_client, signature,
};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::assets::rfc3339;
use crate::error::ApiError;
use crate::limits::{
    MAX_WEBHOOK_SECRET_BYTES, MAX_WEBHOOK_URL_BYTES, WEBHOOK_ATTEMPTS, WEBHOOK_BACKOFF_SECONDS,
};

/// The event a tripped watch delivers, and the headers it carries. The same
/// scheme ptolemy and tiletopia send, so a receiver written for one reads all
/// three.
pub const WATCH_TRIPPED_EVENT: &str = "watch.tripped";
pub const READING_ALERT_EVENT: &str = "reading.alert";
pub const EVENT_HEADER: &str = "X-Agora-Event";
pub const DELIVERY_HEADER: &str = "X-Agora-Delivery";
pub const SIGNATURE_HEADER: &str = "X-Agora-Signature";

/// How a watch's alerts are delivered: how long between attempts, and whether
/// the platform's own network is reachable.
#[derive(Debug, Clone, Copy)]
pub struct Webhooks {
    backoff: Duration,
    pub(crate) private_hosts: PrivateHosts,
}

impl Webhooks {
    pub fn new(backoff: Duration, private_hosts: PrivateHosts) -> Self {
        Self {
            backoff,
            private_hosts,
        }
    }

    /// What the binary runs with.
    pub fn refusing_private_hosts() -> Self {
        Self::new(
            Duration::from_secs(WEBHOOK_BACKOFF_SECONDS),
            PrivateHosts::Refused,
        )
    }

    /// Post one event, retrying with a doubling backoff. The `Err` is what the
    /// watch records as its `last_error`.
    pub async fn deliver(
        &self,
        url: &str,
        secret: Option<&str>,
        event: &str,
        occurred_at: OffsetDateTime,
        data: Value,
    ) -> Result<(), String> {
        let parsed = WebhookUrl::parse(url).map_err(|error| error.to_string())?;
        let body = serde_json::json!({
            "event": event,
            "occurredAt": rfc3339(occurred_at),
            "data": data,
        });
        let body = serde_json::to_vec(&body)
            .map_err(|_| "could not encode the webhook body".to_string())?;
        let delivery = Uuid::new_v4();

        let mut refused = String::new();
        for attempt in 1..=WEBHOOK_ATTEMPTS {
            match self.attempt(&parsed, secret, event, delivery, &body).await {
                Ok(()) => return Ok(()),
                Err(reason) => refused = reason,
            }
            if attempt < WEBHOOK_ATTEMPTS {
                tokio::time::sleep(self.backoff * 2u32.pow(attempt - 1)).await;
            }
        }
        Err(refused)
    }

    async fn attempt(
        &self,
        url: &WebhookUrl,
        secret: Option<&str>,
        event: &str,
        delivery: Uuid,
        body: &[u8],
    ) -> Result<(), String> {
        let client = pinned_client(url, self.private_hosts)
            .await
            .map_err(|error| error.to_string())?;
        let mut request = client
            .post(url.as_url().clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(EVENT_HEADER, event)
            .header(DELIVERY_HEADER, delivery.to_string());
        if let Some(secret) = secret {
            request = request.header(SIGNATURE_HEADER, signature(secret, body));
        }
        match request.body(body.to_vec()).send().await {
            Ok(response) if response.status().is_success() => Ok(()),
            Ok(response) => Err(format!("webhook answered {}", response.status())),
            Err(_) => Err("webhook did not answer".to_string()),
        }
    }
}

/// A webhook url has to be one agora can post to. The scheme and host are
/// checked here, and where it resolves to is checked again at delivery time.
fn valid_webhook_url(url: &str) -> Result<WebhookUrl, String> {
    if url.len() > MAX_WEBHOOK_URL_BYTES {
        return Err("webhook url too long".to_string());
    }
    WebhookUrl::parse(url).map_err(|error| error.to_string())
}

pub async fn check_webhook_request(
    webhooks: &Webhooks,
    url: Option<&str>,
    secret: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(url) = url {
        let url = valid_webhook_url(url).map_err(ApiError::bad_request)?;
        check_webhook_registration(&url, webhooks.private_hosts)
            .await
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
    }
    if secret.is_some_and(|secret| secret.is_empty() || secret.len() > MAX_WEBHOOK_SECRET_BYTES) {
        return Err(ApiError::bad_request("invalid webhook secret"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn a_webhook_url_must_be_http_with_a_host() {
        assert!(valid_webhook_url("https://example.test/hook").is_ok());
        assert!(valid_webhook_url("http://example.test:9000/hook").is_ok());
        for url in [
            "file:///etc/passwd",
            "ftp://example.test/hook",
            "gopher://example.test",
            "javascript:alert(1)",
            "data:text/plain,hi",
            "not a url",
            "",
        ] {
            assert!(valid_webhook_url(url).is_err(), "{url:?}");
        }
        let long = format!("https://example.test/{}", "a".repeat(MAX_WEBHOOK_URL_BYTES));
        assert_eq!(
            valid_webhook_url(&long),
            Err("webhook url too long".to_string())
        );
    }

    const TLS_HANDSHAKE_RECORD: u8 = 0x16;

    #[tokio::test]
    async fn an_https_webhook_starts_a_tls_handshake() -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let url = format!("https://{address}/hook");
        let first_received_byte = async {
            let (mut stream, _) = listener.accept().await?;
            stream.read_u8().await
        };
        let webhooks = Webhooks::new(Duration::ZERO, PrivateHosts::AllowedForTestReceiver);
        let first_byte = tokio::select! {
            byte = first_received_byte => byte?,
            result = webhooks.deliver(
                &url,
                None,
                WATCH_TRIPPED_EVENT,
                OffsetDateTime::UNIX_EPOCH,
                Value::Null,
            ) => panic!("delivery ended before a handshake: {result:?}"),
        };
        assert_eq!(first_byte, TLS_HANDSHAKE_RECORD);
        Ok(())
    }
}
