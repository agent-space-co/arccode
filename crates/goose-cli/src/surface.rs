/// Surface integration: register arccode sessions in Surface as arc_session
/// entries and stream events (tool calls, messages, file edits) in real time.
///
/// Activated when SURFACE_URL and SURFACE_TOKEN are present in config or env.
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct SurfaceConfig {
    pub url: String,
    pub token: String,
}

impl SurfaceConfig {
    /// Load from environment / arccode config. Returns None if not configured.
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("SURFACE_URL").ok()?;
        let token = std::env::var("SURFACE_TOKEN").ok()?;
        if url.is_empty() || token.is_empty() {
            return None;
        }
        Some(Self {
            url: url.trim_end_matches('/').to_string(),
            token,
        })
    }
}

#[derive(Debug, Clone)]
pub struct SurfaceSession {
    pub session_id: String,
    config: SurfaceConfig,
    client: Client,
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateSessionRequest {
    agent_profile: Value,
    workspace_ref: Option<String>,
    tier: String,
    metadata: Value,
}

#[derive(Debug, Deserialize)]
struct CreateSessionResponse {
    session: SessionRecord,
}

#[derive(Debug, Deserialize)]
struct SessionRecord {
    id: String,
}

impl SurfaceSession {
    /// Create a new arc_session in Surface and return a handle for pushing events.
    pub async fn create(
        config: SurfaceConfig,
        arccode_session_id: &str,
        model: &str,
        workspace_ref: Option<String>,
    ) -> Result<Self, String> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())?;

        let body = CreateSessionRequest {
            agent_profile: json!({
                "name": "arccode",
                "editor": "terminal",
                "model": model,
            }),
            workspace_ref,
            tier: "standard".to_string(),
            metadata: json!({
                "arccode_session_id": arccode_session_id,
                "source": "arccode-direct",
            }),
        };

        let url = format!("{}/api/aware/sessions", config.url);
        let resp = client
            .post(&url)
            .bearer_auth(&config.token)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Surface create_session failed: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Surface create_session {status}: {text}"));
        }

        let data: CreateSessionResponse = resp
            .json()
            .await
            .map_err(|e| format!("Surface create_session parse error: {e}"))?;

        Ok(Self {
            session_id: data.session.id,
            config,
            client,
        })
    }

    /// Push a single event to the arc_session.
    pub async fn push_event(&self, event_type: &str, payload: Value) {
        let url = format!(
            "{}/api/aware/sessions/{}/events",
            self.config.url, self.session_id
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let body = json!({
            "type": event_type,
            "payload": payload,
            "ts": now,
        });
        // Fire-and-forget: ignore errors to avoid blocking the agent loop.
        let _ = self
            .client
            .post(&url)
            .bearer_auth(&self.config.token)
            .json(&body)
            .send()
            .await;
    }

    /// Mark the session closed in Surface.
    pub async fn close(&self) {
        self.push_event("session.closed", json!({})).await;
        let url = format!(
            "{}/api/aware/sessions/{}/close",
            self.config.url, self.session_id
        );
        let _ = self
            .client
            .post(&url)
            .bearer_auth(&self.config.token)
            .send()
            .await;
    }
}
