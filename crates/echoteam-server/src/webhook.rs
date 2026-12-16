//! Webhook 投递 worker（M3）。
//!
//! ## 为什么是"排队 + worker"而不是"发消息时同步 POST"
//!
//! 同步发有三个必死的问题：订阅方慢 → 拖慢发消息；订阅方挂 → 消息发送失败；
//! 一次失败就丢事件。所以 `dispatch::publish_event` 只落库，worker 异步投递，
//! 失败按指数退避重试（10s → 20s → 40s → 80s，5 次后放弃）。
//!
//! ## 签名
//!
//! `X-EchoTeam-Signature: sha256=<hex hmac_sha256(secret, timestamp + "." + body)>`
//!
//! 把时间戳纳入签名，并单独发 `X-EchoTeam-Timestamp`，是为了让订阅方能拒绝
//! 重放（超过 5 分钟的请求视为无效）。只签 body 的话，攻击者可以重放旧请求。
//!
//! ## 已知取舍
//!
//! worker 是**单进程内存队列**：服务重启时正在重试的投递会保留在库里（因为
//! `webhook_deliveries` 是持久的），但不会重排 worker 内部的计时器——实际上
//! 因为每次都从库里按 `next_retry_at <= now` 取，重启后自然继续。这是对的。

use std::time::Duration;

use echoteam_domain::id::now_millis;

// HMAC-SHA256 只有一份实现：`push::hmac_sha256`（那边有 RFC 4231 向量单测）。
// 这里原先另抄了一份，两处只要有一处改错，订阅方验签就会静默失败。
use crate::push::hmac_sha256;
use crate::state::AppState;


/// 计算签名头（供 worker 与测试共用）。
pub fn sign(secret: &str, timestamp_ms: i64, body: &str) -> String {
    let material = format!("{timestamp_ms}.{body}");
    format!("sha256={}", hex::encode(hmac_sha256(secret.as_bytes(), material.as_bytes())))
}

/// 起后台 worker。间隔取配置值（默认 5 秒），一次最多 10 条。
pub fn spawn_worker(state: AppState) {
    let interval = Duration::from_secs(state.config.webhook_poll_secs.max(1));
    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            // 不跟随重定向：订阅方返回 302 到内网地址时，跟随会让服务端变成 SSRF 跳板
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "webhook HTTP 客户端构造失败，投递功能停用");
                return;
            }
        };
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            deliver_batch(&state, &client).await;
        }
    });
}

async fn deliver_batch(state: &AppState, client: &reqwest::Client) {
    let due = state.store.due_deliveries(10);
    if due.is_empty() {
        return;
    }
    for (id, url, secret, payload, attempts) in due {
        let timestamp = now_millis();
        let signature = sign(&secret, timestamp, &payload);
        let result = client
            .post(&url)
            .header("content-type", "application/json")
            .header("x-echoteam-timestamp", timestamp.to_string())
            .header("x-echoteam-signature", signature)
            .header("user-agent", "EchoTeam-Webhook/1")
            .body(payload.clone())
            .send()
            .await;

        match result {
            Ok(resp) => {
                let code = resp.status().as_u16() as i64;
                if (200..300).contains(&code) {
                    state.store.finish_delivery(id, Some(code), None, attempts);
                    tracing::debug!(delivery = id, code, "webhook 投递成功");
                } else {
                    state
                        .store
                        .finish_delivery(id, Some(code), Some(&format!("HTTP {code}")), attempts);
                    tracing::warn!(delivery = id, code, attempt = attempts, "webhook 投递失败");
                }
            }
            Err(e) => {
                // 网络错误：status 用 None，按失败处理并安排重试
                state
                    .store
                    .finish_delivery(id, None, Some(&e.to_string()), attempts);
                tracing::warn!(delivery = id, error = %e, attempt = attempts, "webhook 网络失败");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_covers_timestamp_and_body() {
        let a = sign("s", 1000, "{\"a\":1}");
        assert!(a.starts_with("sha256="));
        // 改时间戳、改 body 都必须变
        assert_ne!(a, sign("s", 1001, "{\"a\":1}"));
        assert_ne!(a, sign("s", 1000, "{\"a\":2}"));
        assert_ne!(a, sign("t", 1000, "{\"a\":1}"));
        // 同输入稳定
        assert_eq!(a, sign("s", 1000, "{\"a\":1}"));
    }
}
