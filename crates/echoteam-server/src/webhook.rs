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
use sha2::{Digest, Sha256};

use crate::state::AppState;

/// HMAC-SHA256（RFC 2104）。与 `echoteam_domain::auth` 里的实现同源，
/// 但那边是私有的；订阅方验签只需要算法一致，重复 20 行比把 auth 的内部
/// 实现变成公开 API 更安全。
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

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
    fn hmac_matches_rfc4231_case2() {
        let out = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(out),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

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
