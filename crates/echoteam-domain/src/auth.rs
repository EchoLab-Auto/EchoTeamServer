//! 鉴权：签名令牌 + 密码材料。
//!
//! 设计取舍（M0）：
//!
//! - **令牌是自包含的**（`member_id|exp|nonce` + HMAC-SHA256），服务端不必
//!   存会话表，重启不失效；`nonce` 让同一秒签发的两个令牌不同。
//! - **密码用 PBKDF2-lite**（sha256 迭代 + 每用户盐）。真正的 PBKDF2/argon2
//!   等 M2 引入依赖时替换，`Credential` 已把迭代次数与盐随记录存下，老密码
//!   不会因升级而失效。
//! - 所有比较走 [`constant_time_eq`]，避免逐字节时序侧信道。

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::id::{mint, now_secs};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("令牌格式非法")]
    Malformed,
    #[error("令牌签名不匹配")]
    BadSignature,
    #[error("令牌已过期")]
    Expired,
}

/// 已解析的令牌内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims {
    pub member_id: String,
    pub expires_at: i64,
    pub nonce: String,
}

/// 签发与校验令牌。
#[derive(Debug, Clone)]
pub struct TokenAuthority {
    secret: Vec<u8>,
    ttl_secs: i64,
}

impl TokenAuthority {
    pub fn new(secret: impl Into<Vec<u8>>, ttl_secs: i64) -> Self {
        Self {
            secret: secret.into(),
            ttl_secs: ttl_secs.max(60),
        }
    }

    /// 生成一个随机密钥（首次启动、未配置密钥时写进配置文件）。
    pub fn random_secret() -> String {
        // mint 的熵 + 前缀足够当密钥材料
        format!("{}{}", mint("sec"), mint("ret"))
    }

    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    /// 签发令牌，返回 `(token, expires_at)`。
    pub fn issue(&self, member_id: &str) -> (String, i64) {
        let expires_at = now_secs() + self.ttl_secs;
        let nonce = mint("non");
        let payload = format!("{member_id}|{expires_at}|{nonce}");
        let sig = hmac_sha256(&self.secret, payload.as_bytes());
        let token = format!(
            "{}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes()),
            hex::encode(sig)
        );
        (token, expires_at)
    }

    /// 校验令牌；`now` 由调用方传入便于测试。
    pub fn verify_at(&self, token: &str, now: i64) -> Result<TokenClaims, AuthError> {
        let (body, sig_hex) = token.split_once('.').ok_or(AuthError::Malformed)?;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| AuthError::Malformed)?;
        let payload = std::str::from_utf8(&payload).map_err(|_| AuthError::Malformed)?;
        let expected = hmac_sha256(&self.secret, payload.as_bytes());
        let presented = hex::decode(sig_hex).map_err(|_| AuthError::Malformed)?;
        if !constant_time_eq(&expected, &presented) {
            return Err(AuthError::BadSignature);
        }
        let mut parts = payload.split('|');
        let member_id = parts.next().ok_or(AuthError::Malformed)?.to_string();
        let expires_at: i64 = parts
            .next()
            .ok_or(AuthError::Malformed)?
            .parse()
            .map_err(|_| AuthError::Malformed)?;
        let nonce = parts.next().ok_or(AuthError::Malformed)?.to_string();
        if expires_at <= now {
            return Err(AuthError::Expired);
        }
        Ok(TokenClaims {
            member_id,
            expires_at,
            nonce,
        })
    }

    pub fn verify(&self, token: &str) -> Result<TokenClaims, AuthError> {
        self.verify_at(token, now_secs())
    }
}

// ─────────────────────────── 密码材料 ───────────────────────────

/// 当前默认迭代次数。提高它可以渐进加固（老记录自带次数）。
pub const DEFAULT_ITERATIONS: u32 = 12_000;

/// 生成新密码材料。
pub fn hash_password(password: &str) -> (String, String, u32) {
    let salt = mint("slt");
    let hash = derive_password(password, &salt, DEFAULT_ITERATIONS);
    (salt, hash, DEFAULT_ITERATIONS)
}

/// 按给定盐与迭代次数派生。
pub fn derive_password(password: &str, salt: &str, iterations: u32) -> String {
    let mut current = Sha256::new();
    current.update(salt.as_bytes());
    current.update(password.as_bytes());
    let mut digest = current.finalize();
    for _ in 1..iterations.max(1) {
        let mut h = Sha256::new();
        h.update(digest);
        h.update(salt.as_bytes());
        digest = h.finalize();
    }
    hex::encode(digest)
}

/// 校验密码（常量时间比较摘要）。
pub fn verify_password(password: &str, salt: &str, expected_hash: &str, iterations: u32) -> bool {
    let actual = derive_password(password, salt, iterations);
    constant_time_eq(actual.as_bytes(), expected_hash.as_bytes())
}

// ─────────────────────────── 基础原语 ───────────────────────────

/// HMAC-SHA256（RFC 2104）。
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
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// 长度不等直接判否；长度相等时按位累积差异，不提前返回。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip_and_expiry() {
        let auth = TokenAuthority::new("test-secret", 3600);
        let (token, exp) = auth.issue("usr_abc");
        let claims = auth.verify(&token).unwrap();
        assert_eq!(claims.member_id, "usr_abc");
        assert_eq!(claims.expires_at, exp);
        // 过期判定
        assert_eq!(
            auth.verify_at(&token, exp + 1),
            Err(AuthError::Expired)
        );
    }

    #[test]
    fn token_tamper_is_rejected() {
        let auth = TokenAuthority::new("test-secret", 3600);
        let (token, _) = auth.issue("usr_abc");
        // 改一个字
        let mut tampered = token.clone();
        tampered.pop();
        tampered.push(if token.ends_with('0') { '1' } else { '0' });
        assert!(auth.verify(&tampered).is_err());
        // 换密钥
        let other = TokenAuthority::new("another-secret", 3600);
        assert_eq!(other.verify(&token), Err(AuthError::BadSignature));
    }

    #[test]
    fn password_roundtrip() {
        let (salt, hash, iters) = hash_password("s3cret!");
        assert!(verify_password("s3cret!", &salt, &hash, iters));
        assert!(!verify_password("wrong", &salt, &hash, iters));
        // 同一密码不同盐 → 不同摘要
        let (salt2, hash2, _) = hash_password("s3cret!");
        assert_ne!(hash, hash2);
        assert_ne!(salt, salt2);
    }

    #[test]
    fn hmac_matches_reference_vector() {
        // RFC 4231 Test Case 2
        let out = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(out),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
