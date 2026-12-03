//! 自包含的 Web Push 实现：VAPID（ES256 JWT）+ RFC 8291/8188 `aes128gcm` 内容加密
//! + 一个极简 HTTP/1.1 发送端。
//!
//! ============================================================================
//! 为什么全部手写（不引 `web-push` / `josekit` / `ring` / `p256` / `reqwest`）
//! ============================================================================
//! 1. 这个项目的依赖面被刻意收窄：workspace 只放 `sha2`/`hex`/`base64`/`serde`/`tokio`
//!    这类"无 C 依赖、无构建脚本"的小 crate。Web Push 只需要 5 个原语（HMAC、HKDF、
//!    P-256 点乘、ECDSA、AES-128-GCM），为了它们拖进 `ring`（C/汇编 + cc 构建）或
//!    `rustls`（一大串传递依赖）会显著抬高构建成本与审计面。
//! 2. 推送是"可失败、可重试"的旁路功能。这里的目标是**正确且可测**，不是高性能：
//!    手写实现的吞吐量足够（单条推送的密码学开销在毫秒级），一旦 TLS 需求落地，
//!    也只需要在 `send()` 一处替换传输层，密码学部分不受影响。
//! 3. 所有原语都有公开测试向量背书（RFC 4231 / RFC 5869 / FIPS-197 / McGrew-Viega），
//!    并且整条 `encrypt_payload` 链路可用独立实现（Node.js crypto）解密验证。
//!
//! ============================================================================
//! 各原语的实现范围与取舍
//! ============================================================================
//! * **HMAC-SHA256**：完整 RFC 2104（含 key > block 时先哈希）。底层用 `sha2`。
//! * **HKDF-SHA256**：完整 extract + expand（RFC 5869），expand 上限 255*32 字节。
//! * **P-256 域运算**：4×u64 小端 limb，mod p 的加/减/乘/逆（逆用费马小定理
//!   a^(p-2)）。乘法是 256×256→512 位 schoolbook，再用**二进制长除法**做一次
//!   512→256 位取模。选长除法而不是 Montgomery/特殊形式规约，是因为它"显然正确"
//!   （每一步都可以对照定义）；代价是慢：release 下 `encrypt_payload` 约 25ms、
//!   VAPID 签名约 14ms（debug 再慢 5~8 倍）。对"事件驱动的离线推送"够用，
//!   但订阅量大时应把 `send()` 丢到后台任务里，不要阻塞请求处理。
//! * **P-256 点运算**：Jacobian 坐标 + a=-3 的倍点公式与 add-1998-cmo 点加，
//!   左到右双倍-加法标量乘。**非常量时间**（见"已知限制"）。
//! * **ECDSA (ES256)**：随机 k（来自 /dev/urandom，64 字节取模 n 以消除偏置），
//!   输出 r||s 原始格式（JWT 要求，不是 DER），并把 s 归一化到低半区（low-S），
//!   因为部分推送服务/验签实现会拒绝高 s 的 ES256 签名。另实现了 verify 用于自测。
//! * **AES-128**：完整密钥扩展 + 加密（FIPS-197）。S-box 不硬编码 256 字节常量，
//!   而是启动时用 GF(2^8) 求逆 + 仿射变换生成一次（`OnceLock` 缓存）。
//!   只实现加密方向——GCM 只需要加密。
//! * **AES-128-GCM**：GHASH 用 GF(2^128) 的比特串行乘法（GCM 规范 Algorithm 1），
//!   慢但直白；支持 AAD（Web Push 用空 AAD）、任意长度明文、96 位 nonce。
//!   同时实现了带 tag 校验的解密，供测试与自检使用。
//! * **HTTP/1.1**：只支持 `POST` + `Content-Length`、`Connection: close`，
//!   响应只读状态行（不读 body）。够用且不引入超时/分块/重定向的复杂度。
//!
//! ============================================================================
//! 已知限制（重要）
//! ============================================================================
//! 1. **TLS 未实现**：本构建没有任何 TLS 后端。`send()` 遇到 `https://` endpoint
//!    直接返回 [`PushError::TlsUnsupported`]。
//!    生产部署需要启用 TLS 特性：依赖面允许时（本 workspace 已有 `reqwest` +
//!    rustls）最省事的做法是把 `send()` 的传输层换成 `reqwest`，或者把这里的
//!    `TcpStream` 包成 rustls 流——两种情况都只改 `send()` 内部，密码学部分不动。
//!    开发环境可以用 http endpoint，或让前置代理（nginx/caddy）终止 TLS 再转发。
//! 2. **非常量时间**：标量乘/域运算/`m_inv` 都有依赖输入的循环与分支，理论上可被
//!    本地侧信道攻击（Cache/Timing）还原 VAPID 私钥与临时私钥。威胁模型是"攻击者
//!    已在同机执行代码"——那种情况下进程内存本来就可读。若要防御，需换
//!    常数时间实现（`p256` crate）而不是继续加分支。
//! 3. **单条记录**：`encrypt_payload` 只产出 1 条 RFC 8188 记录（rs=4096，
//!    明文上限 4079 字节）。推送 payload 本来就限制在 4KB 以内，不需要多记录。
//! 4. **性能**：每次 `encrypt_payload` 要现生成临时的 P-256 密钥对并做两次标量乘，
//!    release 下 ~25ms/订阅。批量推送请放到独立任务（`tokio::spawn`）里串行做，
//!    或按订阅 fan-out 到多个任务，避免拖慢主请求路径。
//! 5. **不校验订阅 p256dh 的曲线归属**、不做 DNS 解析以外的重定向处理：
//!    endpoint 由浏览器给出，若被恶意改动，最多导致该条推送失败。
//!
//! 所有 base64 一律 `base64::engine::general_purpose::URL_SAFE_NO_PAD`（JWT/RFC 8291 要求）。

// 这个模块先于 main.rs 的接线落地，允许暂时"未被使用"而不刷警告。
#![allow(dead_code)]

use std::io::Read as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Serialize;
use sha2::{Digest, Sha256};

// ============================================================================
// 错误类型
// ============================================================================

/// Web Push 全流程的错误。
///
/// 分类原则（调用方据此决定"删订阅"还是"稍后重试"）：
/// * 密钥/密文相关（`Base64`/`Length`/`InvalidKey`/`InvalidPoint`/`InvalidScalar`/
///   `PayloadTooLarge`）——**不可重试**，说明订阅或配置坏了；
/// * `Io`/`Timeout`/`HttpStatus(5xx)`/`Protocol`——**可重试**；
/// * `TlsUnsupported`——配置问题，重试无用；
/// * `HttpStatus(4xx)` 不会走到这里（见 [`send`] 的返回约定）。
#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("base64url 解码失败（{field}）：{source}")]
    Base64 {
        field: &'static str,
        #[source]
        source: base64::DecodeError,
    },
    #[error("长度非法（{field}）：期望 {expected}，实际 {actual} 字节")]
    Length {
        field: &'static str,
        expected: &'static str,
        actual: usize,
    },
    #[error("密钥非法：{0}")]
    InvalidKey(&'static str),
    #[error("P-256 点非法：{0}")]
    InvalidPoint(&'static str),
    #[error("P-256 标量非法：{0}")]
    InvalidScalar(&'static str),
    #[error("ECDH 结果是无穷远点（对方公钥是非法的小子群元素）")]
    EcdhInfinity,
    #[error("明文过长：{actual} 字节，单条记录上限 {max} 字节")]
    PayloadTooLarge { actual: usize, max: usize },
    #[error("JSON 序列化失败：{0}")]
    Json(#[from] serde_json::Error),
    #[error("endpoint 无法解析：{0}")]
    InvalidEndpoint(String),
    #[error("系统熵不可用（/dev/urandom）：{0}")]
    Entropy(String),
    #[error(
        "endpoint 是 https，但本构建没有 TLS 后端（未引入 rustls/native-tls）。生产部署需要启用 \
         TLS 特性；开发环境可用 http endpoint，或由前置代理终止 TLS 后转发到本服务"
    )]
    TlsUnsupported,
    #[error("网络 I/O 错误：{0}")]
    Io(#[from] std::io::Error),
    #[error("请求超时（{0:?}）")]
    Timeout(Duration),
    #[error("推送服务返回 {0}（服务端错误，可稍后重试）")]
    HttpStatus(u16),
    #[error("协议错误：{0}")]
    Protocol(String),
}

// ============================================================================
// 小工具：base64url、系统熵、时间
// ============================================================================

fn b64u_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn b64u_decode(field: &'static str, text: &str) -> Result<Vec<u8>, PushError> {
    URL_SAFE_NO_PAD
        .decode(text.trim().as_bytes())
        .map_err(|source| PushError::Base64 { field, source })
}

/// 从 `/dev/urandom` 取熵。
///
/// 为什么不用 `getrandom`：又是个依赖。Linux 上 `/dev/urandom` 自 3.17 起是
/// ChaCha20 的 CSPRNG，读 32~64 字节不会有 "启动时熵不足" 的问题；本项目部署在
/// Linux 容器里，这是可接受的最小方案（非 Linux 平台会直接报 `Entropy` 错误，
/// 而不是静默退化到弱随机）。
fn random_bytes(len: usize) -> Result<Vec<u8>, PushError> {
    let mut buf = vec![0u8; len];
    let mut file =
        std::fs::File::open("/dev/urandom").map_err(|e| PushError::Entropy(e.to_string()))?;
    file.read_exact(&mut buf)
        .map_err(|e| PushError::Entropy(e.to_string()))?;
    Ok(buf)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// HMAC-SHA256（RFC 2104）
// ============================================================================

const SHA256_OUT: usize = 32;
const SHA256_BLOCK: usize = 64;

/// HMAC-SHA256。
///
/// 实现即 RFC 2104 定义：`H((K' ^ opad) || H((K' ^ ipad) || m))`，其中 K' 在
/// |K| > 64 时取 `H(K)` 再左补零。没有用 `sha2` 的 `hmac` 变体，因为项目里只有
/// `sha2` 本身；这一段 40 行、有 RFC 4231 向量背书，比多一个依赖划算。
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; SHA256_OUT] {
    let mut block = [0u8; SHA256_BLOCK];
    if key.len() > SHA256_BLOCK {
        block[..SHA256_OUT].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; SHA256_BLOCK];
    let mut outer_pad = [0x5cu8; SHA256_BLOCK];
    for i in 0..SHA256_BLOCK {
        inner_pad[i] ^= block[i];
        outer_pad[i] ^= block[i];
    }

    let mut h = Sha256::new();
    h.update(inner_pad);
    h.update(msg);
    let inner = h.finalize();

    let mut h = Sha256::new();
    h.update(outer_pad);
    h.update(inner);
    let outer = h.finalize();

    let mut out = [0u8; SHA256_OUT];
    out.copy_from_slice(&outer);
    out
}

// ============================================================================
// HKDF-SHA256（RFC 5869）
// ============================================================================

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_OUT] {
    // RFC 5869 §2.2：salt 为空时等价于 HashLen 个 0 字节。
    if salt.is_empty() {
        hmac_sha256(&[0u8; SHA256_OUT], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, PushError> {
    if len > 255 * SHA256_OUT {
        return Err(PushError::InvalidKey("HKDF 输出长度超过 255*HashLen"));
    }
    let mut okm = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new(); // T(0) = 空
    let mut counter: u8 = 1;
    while okm.len() < len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        prev = hmac_sha256(prk, &msg).to_vec();
        okm.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(len);
    Ok(okm)
}

/// 一步到位的 HKDF（extract + expand）。Web Push 的三处派生都走这里。
fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, PushError> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(&prk, info, len)
}

// ============================================================================
// 256 位大数与模运算（P-256 域 / 标量域共用）
// ============================================================================
//
// 表示：`[u64; 4]`，下标 0 是最低 64 位（小端 limb 序），数值本身按常规大端解读。
// 这么选是因为加减乘法都用 u128 中间量最顺手，而序列化（DER/JWT/ECDH）在边界上
// 转成大端字节即可。

/// 4×u64 = 256 位无符号整数。
type Fe = [u64; 4];
/// 8×u64 = 512 位（乘法的中间结果）。
type Wide = [u64; 8];

/// P-256 的域模数 p = 2^256 - 2^224 + 2^192 + 2^96 - 1。
const P: Fe = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// 曲线阶 n（基点 G 的阶，ECDSA 的标量域模数）。
const N: Fe = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// 曲线方程 y² = x³ - 3x + b 的 b。
const CURVE_B: Fe = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// 基点 G 的 x。
const GX: Fe = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];

/// 基点 G 的 y。
const GY: Fe = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

const ZERO: Fe = [0, 0, 0, 0];
const ONE: Fe = [1, 0, 0, 0];

#[inline]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let r = (a as u128) + (b as u128) + (carry as u128);
    (r as u64, (r >> 64) as u64)
}

#[inline]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    // u128 下的减法：借位时高位全 1，取最低位即为 borrow 标志。
    let r = (a as u128)
        .wrapping_sub(b as u128)
        .wrapping_sub(borrow as u128);
    (r as u64, ((r >> 64) as u64) & 1)
}

fn limbs_add(a: &Fe, b: &Fe) -> (Fe, u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (v, c) = adc(a[i], b[i], carry);
        out[i] = v;
        carry = c;
    }
    (out, carry)
}

fn limbs_sub(a: &Fe, b: &Fe) -> (Fe, u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (v, br) = sbb(a[i], b[i], borrow);
        out[i] = v;
        borrow = br;
    }
    (out, borrow)
}

fn is_zero(a: &Fe) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0
}

/// `a >= b`（无符号 256 位）。
fn cmp_ge(a: &Fe, b: &Fe) -> bool {
    for i in (0..4).rev() {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
    }
    true
}

/// `a + b mod m`。要求 `a, b < m`。
fn m_add(a: &Fe, b: &Fe, m: &Fe) -> Fe {
    let (sum, carry) = limbs_add(a, b);
    // sum 可能是 a+b（< 2m < 2^257），carry 表示真实的第 257 位。
    if carry != 0 || cmp_ge(&sum, m) {
        limbs_sub(&sum, m).0
    } else {
        sum
    }
}

/// `a - b mod m`。要求 `a, b < m`。
fn m_sub(a: &Fe, b: &Fe, m: &Fe) -> Fe {
    let (diff, borrow) = limbs_sub(a, b);
    if borrow != 0 {
        // 借位时 diff = a-b+2^256，再 +m 后仍 < m，直接丢弃进位。
        limbs_add(&diff, m).0
    } else {
        diff
    }
}

/// 256×256 → 512 位 schoolbook 乘法。
fn mul_wide(a: &Fe, b: &Fe) -> Wide {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u64;
        for j in 0..4 {
            let cur = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + (carry as u128);
            t[i + j] = cur as u64;
            carry = (cur >> 64) as u64;
        }
        // 此时 t[i+4] 一定是 0（前一轮只写过 t[i+3]），可以直接赋值。
        t[i + 4] = carry;
    }
    t
}

/// `w mod m`，`w` 是 512 位数。
///
/// 用二进制长除法：从最高位开始，逐位做 `rem = rem*2 + bit` 并在 `rem >= m` 时减 m。
/// 要求 `m > 2^255`（P-256 的 p 与 n 都满足），这样才能保证每一步 `rem < 2m`，
/// 也就是一次减法足够。512 轮 × 4 limb 的固定开销换取"看着就能验证正确性"。
fn m_reduce(w: &Wide, m: &Fe) -> Fe {
    let mut rem = ZERO;
    for i in (0..512).rev() {
        let bit = (w[i / 64] >> (i % 64)) & 1;
        // rem = rem*2
        let mut shifted = ZERO;
        let mut carry = 0u64;
        for k in 0..4 {
            shifted[k] = (rem[k] << 1) | carry;
            carry = rem[k] >> 63;
        }
        shifted[0] |= bit;
        if carry != 0 || cmp_ge(&shifted, m) {
            shifted = limbs_sub(&shifted, m).0;
        }
        rem = shifted;
    }
    rem
}

fn m_mul(a: &Fe, b: &Fe, m: &Fe) -> Fe {
    m_reduce(&mul_wide(a, b), m)
}

/// `a^e mod m`，e 为 256 位（小端 limb）。平方-乘法，从最高位往下。
fn m_pow(a: &Fe, e: &Fe, m: &Fe) -> Fe {
    let mut r = ONE;
    for i in (0..256).rev() {
        r = m_mul(&r, &r, m);
        if (e[i / 64] >> (i % 64)) & 1 == 1 {
            r = m_mul(&r, a, m);
        }
    }
    r
}

/// `a^-1 mod m`（费马小定理：m 为素数时 a^(m-2)）。a == 0 返回 0，调用方负责拒绝。
fn m_inv(a: &Fe, m: &Fe) -> Fe {
    if is_zero(a) {
        return ZERO;
    }
    let two: Fe = [2, 0, 0, 0];
    let exp = m_sub(m, &two, m);
    m_pow(a, &exp, m)
}

/// 大端字节 → 256 位整数。
fn fe_from_be_bytes(bytes: &[u8; 32]) -> Fe {
    let mut out = ZERO;
    for i in 0..4 {
        let mut v = 0u64;
        for j in 0..8 {
            v = (v << 8) | bytes[i * 8 + j] as u64;
        }
        out[3 - i] = v;
    }
    out
}

/// 256 位整数 → 大端字节。
fn fe_to_be_bytes(v: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let limb = v[3 - i];
        for j in 0..8 {
            out[i * 8 + j] = (limb >> (8 * (7 - j))) as u8;
        }
    }
    out
}

/// 任意长度大端字节 → 512 位（只取最低 64 字节，多余的高位丢弃）。
fn wide_from_be_bytes(bytes: &[u8]) -> Wide {
    let mut w = [0u64; 8];
    let take = bytes.len().min(64);
    let skip = bytes.len() - take;
    for i in 0..take {
        let byte = bytes[skip + take - 1 - i];
        w[i / 8] |= (byte as u64) << (8 * (i % 8));
    }
    w
}

// ---- 域运算（mod p）的便捷包装 ----

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    m_add(a, b, &P)
}
#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    m_sub(a, b, &P)
}
#[inline]
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    m_mul(a, b, &P)
}
#[inline]
fn fe_sqr(a: &Fe) -> Fe {
    m_mul(a, a, &P)
}
#[inline]
fn fe_inv(a: &Fe) -> Fe {
    m_inv(a, &P)
}
#[inline]
fn fe_dbl(a: &Fe) -> Fe {
    fe_add(a, a)
}
/// 小倍数 `k*a`（k ≤ 8），用重复加法实现——比一次乘法更省，且没有进位陷阱。
fn fe_mul_small(a: &Fe, k: u8) -> Fe {
    let mut r = ZERO;
    for _ in 0..k {
        r = fe_add(&r, a);
    }
    r
}

// ============================================================================
// P-256 点运算（Jacobian 坐标）
// ============================================================================
//
// 为什么用 Jacobian：标量乘要做几百次点加/倍点，仿射坐标每次都要一次域逆
// （~256 次域乘），会慢两个数量级。Jacobian 只在最后转回仿射时求一次逆。

/// 仿射点（无穷远点用 `Option::None` 表示）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Affine {
    x: Fe,
    y: Fe,
}

/// Jacobian 点：`(X/Z², Y/Z³)`；`z == 0` 表示无穷远点。
#[derive(Clone, Copy, Debug)]
struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
}

fn jac_infinity() -> Jac {
    Jac {
        x: ZERO,
        y: ZERO,
        z: ZERO,
    }
}

fn jac_from_affine(p: &Affine) -> Jac {
    Jac {
        x: p.x,
        y: p.y,
        z: ONE,
    }
}

/// 倍点公式（Jacobian，a = -3 的专用形式，比通用公式少两次乘法）。
/// y == 0 时自然得到 z3 == 0，即无穷远点，无需特判。
fn jac_double(p: &Jac) -> Jac {
    if is_zero(&p.z) {
        return *p;
    }
    let delta = fe_sqr(&p.z); // Z²
    let gamma = fe_sqr(&p.y); // Y²
    let beta = fe_mul(&p.x, &gamma); // X*Y²
    let alpha = fe_mul_small(&fe_mul(&fe_sub(&p.x, &delta), &fe_add(&p.x, &delta)), 3); // 3*(X-Z²)*(X+Z²)

    let x3 = fe_sub(&fe_sqr(&alpha), &fe_mul_small(&beta, 8));
    let z3 = {
        let t = fe_sqr(&fe_add(&p.y, &p.z));
        fe_sub(&fe_sub(&t, &gamma), &delta)
    };
    let y3 = {
        let t = fe_mul(&alpha, &fe_sub(&fe_mul_small(&beta, 4), &x3));
        fe_sub(&t, &fe_mul_small(&fe_sqr(&gamma), 8))
    };
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// 点加（Jacobian + Jacobian，add-1998-cmo）。处理 P == Q 与互为逆元两种情况。
fn jac_add(p: &Jac, q: &Jac) -> Jac {
    if is_zero(&p.z) {
        return *q;
    }
    if is_zero(&q.z) {
        return *p;
    }
    let z1z1 = fe_sqr(&p.z);
    let z2z2 = fe_sqr(&q.z);
    let u1 = fe_mul(&p.x, &z2z2);
    let u2 = fe_mul(&q.x, &z1z1);
    let s1 = fe_mul(&fe_mul(&p.y, &q.z), &z2z2);
    let s2 = fe_mul(&fe_mul(&q.y, &p.z), &z1z1);

    if u1 == u2 {
        if s1 == s2 {
            return jac_double(p); // 同一个点
        }
        return jac_infinity(); // P == -Q
    }

    let h = fe_sub(&u2, &u1);
    let i = fe_sqr(&fe_dbl(&h));
    let j = fe_mul(&h, &i);
    let r = fe_dbl(&fe_sub(&s2, &s1));
    let v = fe_mul(&u1, &i);

    let x3 = fe_sub(&fe_sub(&fe_sqr(&r), &j), &fe_dbl(&v));
    let y3 = fe_sub(&fe_mul(&r, &fe_sub(&v, &x3)), &fe_dbl(&fe_mul(&s1, &j)));
    let z3 = fe_mul(
        &fe_sub(&fe_sub(&fe_sqr(&fe_add(&p.z, &q.z)), &z1z1), &z2z2),
        &h,
    );
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_to_affine(p: &Jac) -> Option<Affine> {
    if is_zero(&p.z) {
        return None;
    }
    let zinv = fe_inv(&p.z);
    let zinv2 = fe_sqr(&zinv);
    Some(Affine {
        x: fe_mul(&p.x, &zinv2),
        y: fe_mul(&p.y, &fe_mul(&zinv2, &zinv)),
    })
}

/// `k * P`（k 为 32 字节大端标量，左到右双倍-加法）。**不是常数时间**。
fn scalar_mul_jac(k: &[u8; 32], p: &Affine) -> Jac {
    let base = jac_from_affine(p);
    let mut acc = jac_infinity();
    // k 是大端字节序：bit 0 是最高位。double-and-add 必须从最高位扫到最低位，
    // 也就是让 i 递增（写成 `(0..256).rev()` 会把标量按位反转，得到 bitrev(k)*P）。
    for i in 0..256 {
        acc = jac_double(&acc);
        let bit = (k[i / 8] >> (7 - (i % 8))) & 1;
        if bit == 1 {
            acc = jac_add(&acc, &base);
        }
    }
    acc
}

fn scalar_mul(k: &[u8; 32], p: &Affine) -> Option<Affine> {
    jac_to_affine(&scalar_mul_jac(k, p))
}

fn generator() -> Affine {
    Affine { x: GX, y: GY }
}

/// `k * G`。
fn mul_g(k: &Fe) -> Option<Affine> {
    scalar_mul(&fe_to_be_bytes(k), &generator())
}

/// 曲线方程校验：y² == x³ - 3x + b。
fn is_on_curve(p: &Affine) -> bool {
    let y2 = fe_sqr(&p.y);
    let x3 = fe_mul(&fe_sqr(&p.x), &p.x);
    let rhs = fe_add(&fe_sub(&x3, &fe_mul_small(&p.x, 3)), &CURVE_B);
    y2 == rhs
}

/// 解析未压缩公钥 `0x04 || X || Y`（65 字节），并做在曲线上校验。
fn point_from_uncompressed(bytes: &[u8]) -> Result<Affine, PushError> {
    if bytes.len() != 65 {
        return Err(PushError::Length {
            field: "public_key",
            expected: "65（0x04 || X || Y）",
            actual: bytes.len(),
        });
    }
    if bytes[0] != 0x04 {
        return Err(PushError::InvalidPoint(
            "未压缩点必须以 0x04 开头（压缩点未实现）",
        ));
    }
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    xb.copy_from_slice(&bytes[1..33]);
    yb.copy_from_slice(&bytes[33..65]);
    let x = fe_from_be_bytes(&xb);
    let y = fe_from_be_bytes(&yb);
    // 坐标必须规范小于 p，否则同一个点可以有多种编码（防止"等价类"绕过去重）。
    if cmp_ge(&x, &P) || cmp_ge(&y, &P) {
        return Err(PushError::InvalidPoint("坐标 >= p，不是规范编码"));
    }
    let point = Affine { x, y };
    if !is_on_curve(&point) {
        return Err(PushError::InvalidPoint("点不在 P-256 曲线上"));
    }
    Ok(point)
}

fn point_to_uncompressed(p: &Affine) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&fe_to_be_bytes(&p.x));
    out[33..65].copy_from_slice(&fe_to_be_bytes(&p.y));
    out
}

/// 标量合法性：0 < k < n。
fn scalar_from_bytes(bytes: &[u8; 32]) -> Result<Fe, PushError> {
    let k = fe_from_be_bytes(bytes);
    if is_zero(&k) {
        return Err(PushError::InvalidScalar("标量为 0"));
    }
    if cmp_ge(&k, &N) {
        return Err(PushError::InvalidScalar("标量 >= 曲线阶 n"));
    }
    Ok(k)
}

/// 均匀随机标量 k ∈ [1, n-1]。
///
/// 取 64 字节（512 位）再 `mod n`：n ≈ 2^256，所以偏差相对量级 ~2^-256，可以忽略；
/// 比"取 32 字节再 mod n"（偏差 ~2^-32）干净，代价只是多读 32 字节熵。
fn random_scalar() -> Result<Fe, PushError> {
    loop {
        let raw = random_bytes(64)?;
        let candidate = m_reduce(&wide_from_be_bytes(&raw), &N);
        if !is_zero(&candidate) {
            return Ok(candidate);
        }
    }
}

// ============================================================================
// ECDSA (ES256)
// ============================================================================

/// 把 32 字节 SHA-256 摘要解释成标量并模 n（FIPS 186-4 的 bits2int 对 256 位曲线
/// 就是"原样取 256 位"，再做一次 mod n）。
fn digest_to_scalar(digest: &[u8; 32]) -> Fe {
    m_reduce(&wide_from_be_bytes(digest), &N)
}

/// ECDSA 签名，返回原始格式 `(r, s)`（各 32 字节，**不是 DER**——JWT 要求 r||s）。
///
/// k 每次新取（随机化签名）。s 归一化到低半区：一部分 ES256 验签实现（以及部分
/// 推送服务的策略）只接受 low-S，否则会有可塑性（malleability）问题。
fn ecdsa_sign(digest: &[u8; 32], d: &Fe) -> Result<(Fe, Fe), PushError> {
    let e = digest_to_scalar(digest);
    loop {
        let k = random_scalar()?;
        let k_inv = m_inv(&k, &N);
        // R = k*G
        let r_point = match mul_g(&k) {
            Some(p) => p,
            None => continue, // 概率可忽略
        };
        // r = R.x mod n
        let r = m_reduce(&wide_from_be_bytes(&fe_to_be_bytes(&r_point.x)), &N);
        if is_zero(&r) {
            continue;
        }
        // s = k^-1 * (e + r*d) mod n
        let rd = m_mul(&r, d, &N);
        let sum = m_add(&e, &rd, &N);
        let s = m_mul(&k_inv, &sum, &N);
        if is_zero(&s) {
            continue;
        }
        // low-S：s' = min(s, n-s)
        let neg = m_sub(&N, &s, &N);
        let s = if cmp_ge(&s, &neg) { neg } else { s };
        return Ok((r, s));
    }
}

/// ECDSA 验签（只用于测试与自检，不参与线上路径）。
fn ecdsa_verify(digest: &[u8; 32], q: &Affine, r: &Fe, s: &Fe) -> bool {
    if is_zero(r) || is_zero(s) || cmp_ge(r, &N) || cmp_ge(s, &N) {
        return false;
    }
    let e = digest_to_scalar(digest);
    // s != 0 已在上面校验，m_inv 不会返回 0。
    let w = m_inv(s, &N);
    let u1 = m_mul(&e, &w, &N);
    let u2 = m_mul(r, &w, &N);

    let acc = jac_add(
        &scalar_mul_jac(&fe_to_be_bytes(&u1), &generator()),
        &scalar_mul_jac(&fe_to_be_bytes(&u2), q),
    );
    let Some(point) = jac_to_affine(&acc) else {
        return false;
    };
    let v = m_reduce(&wide_from_be_bytes(&fe_to_be_bytes(&point.x)), &N);
    v == *r
}

// ============================================================================
// AES-128（FIPS-197，仅加密方向）
// ============================================================================

/// GF(2^8) 乘法，模多项式 0x11b（AES 的规定）。
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// GF(2^8) 幂（平方-乘法）。
fn gf_pow(a: u8, mut e: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    while e > 0 {
        if e & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

/// AES 的 S-box：先取 GF(2^8) 乘法逆（a^254，0 映射到 0），再做那个固定的仿射变换。
///
/// 为什么现算而不是抄一张 256 字节表：手抄表是最容易打错一个字节而"大部分向量
/// 还能过"的地方；用定义生成，错了就是整片错，测试会立刻挂。
fn sbox(x: u8) -> u8 {
    let inv = gf_pow(x, 254);
    let mut y = 0u8;
    for i in 0..8u32 {
        let bit = ((inv >> i) & 1)
            ^ ((inv >> ((i + 4) % 8)) & 1)
            ^ ((inv >> ((i + 5) % 8)) & 1)
            ^ ((inv >> ((i + 6) % 8)) & 1)
            ^ ((inv >> ((i + 7) % 8)) & 1)
            ^ ((0x63u8 >> i) & 1);
        y |= bit << i;
    }
    y
}

/// S-box 缓存：只有 256 项，进程内算一次就够。
fn sbox_table() -> &'static [u8; 256] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u8; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u8; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            *slot = sbox(i as u8);
        }
        table
    })
}

/// 单块 AES-128。状态按列主序存放在 16 字节数组里：`block[4*col + row]`，
/// 与 FIPS-197 的 `s[r][c]` 一一对应。
struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Self {
        let table = sbox_table();
        let mut w = [[0u8; 4]; 44];
        for i in 0..4 {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1u8;
        for i in 4..44 {
            let mut temp = w[i - 1];
            if i % 4 == 0 {
                temp = [temp[1], temp[2], temp[3], temp[0]]; // RotWord
                for b in temp.iter_mut() {
                    *b = table[*b as usize]; // SubWord
                }
                temp[0] ^= rcon;
                rcon = gf_mul(rcon, 2); // xtime
            }
            for j in 0..4 {
                w[i][j] = w[i - 4][j] ^ temp[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 11];
        for r in 0..11 {
            for c in 0..4 {
                round_keys[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Aes128 { round_keys }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let table = sbox_table();
        add_round_key(block, &self.round_keys[0]);
        for round in 1..10 {
            sub_bytes(block, table);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &self.round_keys[round]);
        }
        sub_bytes(block, table);
        shift_rows(block);
        add_round_key(block, &self.round_keys[10]);
    }
}

fn add_round_key(state: &mut [u8; 16], key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= key[i];
    }
}

fn sub_bytes(state: &mut [u8; 16], table: &[u8; 256]) {
    for b in state.iter_mut() {
        *b = table[*b as usize];
    }
}

/// 行移位：第 r 行循环左移 r 字节。
fn shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for row in 0..4 {
        for col in 0..4 {
            state[4 * col + row] = old[4 * ((col + row) % 4) + row];
        }
    }
}

/// 列混淆：每列乘固定矩阵 [2 3 1 1]。
fn mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let a = [
            state[4 * col],
            state[4 * col + 1],
            state[4 * col + 2],
            state[4 * col + 3],
        ];
        state[4 * col] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
        state[4 * col + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
        state[4 * col + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
        state[4 * col + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
    }
}

// ============================================================================
// AES-128-GCM（NIST SP 800-38D / McGrew-Viega）
// ============================================================================

/// GF(2^128) 乘法（GCM 规范 Algorithm 1，比特串行）。
///
/// 慢（128 轮），但完全对照规范写，没有查表也没有 SIMD 的隐含假设。
/// Web Push 的 payload 只有几 KB，这点开销无所谓。
fn ghash_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - (i % 8))) & 1 == 1 {
            for k in 0..16 {
                z[k] ^= v[k];
            }
        }
        let lsb = v[15] & 1;
        // v >>= 1（大端 128 位）
        let mut carry = 0u8;
        for byte in v.iter_mut() {
            let next = *byte & 1;
            *byte = (*byte >> 1) | (carry << 7);
            carry = next;
        }
        if lsb == 1 {
            v[0] ^= 0xe1; // R = 11100001 || 0^120
        }
    }
    z
}

/// GHASH_H(A || C)：AAD 与密文各按 16 字节零填充，末尾补 64+64 位长度（单位：bit）。
fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    for block in aad.chunks(16) {
        let mut buf = [0u8; 16];
        buf[..block.len()].copy_from_slice(block);
        for k in 0..16 {
            y[k] ^= buf[k];
        }
        y = ghash_mul(&y, h);
    }
    for block in ciphertext.chunks(16) {
        let mut buf = [0u8; 16];
        buf[..block.len()].copy_from_slice(block);
        for k in 0..16 {
            y[k] ^= buf[k];
        }
        y = ghash_mul(&y, h);
    }
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    for k in 0..16 {
        y[k] ^= lens[k];
    }
    ghash_mul(&y, h)
}

/// GCM 的计数器块生成：J0 = nonce || 0x00000001，数据块从 inc32(J0) 开始。
fn gcm_ctr_block(j0: &[u8; 16], counter: u32) -> [u8; 16] {
    let mut block = *j0;
    block[12..].copy_from_slice(&counter.to_be_bytes());
    block
}

/// AES-128-GCM 加密，返回 `(ciphertext, tag)`。AAD 只有 Web Push 的"无"这一种用法，
/// 但接口保留，方便测试向量（McGrew-Viega 的部分用例带 AAD）。
fn gcm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let cipher = Aes128::new(key);

    let mut h = [0u8; 16];
    cipher.encrypt_block(&mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut counter = 1u32;

    let mut out = Vec::with_capacity(plaintext.len());
    for block in plaintext.chunks(16) {
        counter = counter.wrapping_add(1);
        let mut keystream = gcm_ctr_block(&j0, counter);
        cipher.encrypt_block(&mut keystream);
        for (i, b) in block.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }

    let s = ghash(&h, aad, &out);
    let mut tag = j0;
    cipher.encrypt_block(&mut tag);
    for i in 0..16 {
        tag[i] ^= s[i];
    }
    (out, tag)
}

/// AES-128-GCM 解密；tag 不匹配返回 `None`（同时覆盖"篡改密文"与"篡改 tag"两种情况）。
fn gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let cipher = Aes128::new(key);

    let mut h = [0u8; 16];
    cipher.encrypt_block(&mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(&h, aad, ciphertext);
    let mut expect = j0;
    cipher.encrypt_block(&mut expect);
    let mut diff = 0u8;
    for i in 0..16 {
        expect[i] ^= s[i];
        diff |= expect[i] ^ tag[i]; // 不提前 return，避免把 tag 比较变成时序旁路
    }
    if diff != 0 {
        return None;
    }

    let mut counter = 1u32;
    let mut out = Vec::with_capacity(ciphertext.len());
    for block in ciphertext.chunks(16) {
        counter = counter.wrapping_add(1);
        let mut keystream = gcm_ctr_block(&j0, counter);
        cipher.encrypt_block(&mut keystream);
        for (i, b) in block.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }
    Some(out)
}

// ============================================================================
// VAPID（RFC 8292）：P-256 ECDSA + JWT
// ============================================================================

/// VAPID JWT 的有效期：12 小时。RFC 8292 要求不超过 24 小时，12 小时足够给时钟
/// 偏移留余量，又不至于让"服务器与浏览器时钟不同步"变成常见故障。
const VAPID_EXP_SECS: u64 = 12 * 3600;

/// 推送 TTL（推送服务最多替我们排队多久）。
const PUSH_TTL_SECS: u32 = 24 * 3600;

/// 单条 RFC 8188 记录的最大明文长度：rs(4096) - 1（分隔符） - 16（GCM tag）。
const MAX_PLAINTEXT: usize = 4096 - 17;

const RECORD_SIZE: u32 = 4096;

/// VAPID 密钥对。
///
/// 公钥是"未压缩点"（65 字节，`0x04 || X || Y`），私钥是 32 字节标量 `d`，
/// 两者都是 base64url（无填充）。这正好是浏览器 `PushManager.subscribe` 与
/// 各家推送服务约定的格式，也是 `openssl ec` 能直接导出的形状。
#[derive(Debug, Clone)]
pub struct VapidKeys {
    /// base64url(未压缩公钥，65 字节 0x04||X||Y)
    pub public_key: String,
    /// 私钥标量（32 字节，base64url）
    private_key: String,
    /// 联系邮箱或 URL，如 "mailto:admin@example.com"
    pub subject: String,
}

impl VapidKeys {
    /// 从已有的 base64url 私钥标量 `d` 与公钥 `X||Y` 构造。
    ///
    /// 会校验三件事（都属于"配错了要立刻炸"而不是"跑起来再说"）：
    /// 1. 私钥 32 字节且 `0 < d < n`；
    /// 2. 公钥 65 字节、`0x04` 开头、坐标 < p、点在曲线上；
    /// 3. **公钥确实等于 d*G**——两者来自不同配置项时最常见的事故就是拿错了一对，
    ///    这会导致所有推送被服务端 401，而日志里看不出原因。
    pub fn from_parts(
        private_key_b64: &str,
        public_key_b64: &str,
        subject: &str,
    ) -> Result<Self, PushError> {
        let d_bytes = b64u_decode("vapid private_key", private_key_b64)?;
        if d_bytes.len() != 32 {
            return Err(PushError::Length {
                field: "vapid private_key",
                expected: "32",
                actual: d_bytes.len(),
            });
        }
        let mut d_arr = [0u8; 32];
        d_arr.copy_from_slice(&d_bytes);
        let d = scalar_from_bytes(&d_arr)?;

        let pub_bytes = b64u_decode("vapid public_key", public_key_b64)?;
        let public_point = point_from_uncompressed(&pub_bytes)?;

        let derived = mul_g(&d).ok_or(PushError::InvalidScalar("私钥乘 G 得到无穷远点"))?;
        if derived != public_point {
            return Err(PushError::InvalidKey(
                "VAPID 公私钥不匹配（public_key != private_key * G）",
            ));
        }

        Ok(VapidKeys {
            public_key: b64u_encode(&pub_bytes),
            private_key: b64u_encode(&d_arr),
            subject: subject.to_string(),
        })
    }

    /// 生成一对新密钥。
    ///
    /// 私钥取 64 字节系统熵模 n（见 [`random_scalar`]），公钥用本模块的 P-256
    /// 标量乘算出——这样就不必要求部署环境有 openssl 命令行。
    /// 注意：VAPID 密钥应该**持久化**（配置里回写），每次重启都换一对会让所有
    /// 已注册的订阅静默失效。
    pub fn generate(subject: &str) -> Result<Self, PushError> {
        let d = random_scalar()?;
        let point = mul_g(&d).ok_or(PushError::InvalidScalar("私钥乘 G 得到无穷远点"))?;
        Ok(VapidKeys {
            public_key: b64u_encode(&point_to_uncompressed(&point)),
            private_key: b64u_encode(&fe_to_be_bytes(&d)),
            subject: subject.to_string(),
        })
    }

    /// 私钥的 base64url 形式（32 字节标量）。
    ///
    /// 字段本身保持私有（不希望到处都能读到私钥），但启动流程需要把"首次生成的
    /// 密钥"回写配置文件，否则每次重启都换一对、既有订阅全废——所以开这一个出口。
    pub fn private_key_b64(&self) -> String {
        self.private_key.clone()
    }

    /// 私钥标量（`0 < d < n`）。
    fn private_scalar(&self) -> Result<Fe, PushError> {
        let bytes = b64u_decode("vapid private_key", &self.private_key)?;
        if bytes.len() != 32 {
            return Err(PushError::Length {
                field: "vapid private_key",
                expected: "32",
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        scalar_from_bytes(&arr)
    }

    /// 公钥点。
    fn public_point(&self) -> Result<Affine, PushError> {
        let bytes = b64u_decode("vapid public_key", &self.public_key)?;
        point_from_uncompressed(&bytes)
    }

    /// 签一个 ES256 JWT（`header.claims.signature` 三段 base64url）。
    ///
    /// header 固定 `{"typ":"JWT","alg":"ES256"}`；claims 是
    /// `{"aud":<endpoint 的 origin>,"exp":<now+12h>,"sub":<subject>}`。
    /// 签名是 `r||s`（各 32 字节）而不是 DER —— RFC 7515 的 ES256 就是这么规定的。
    pub fn sign_jwt(&self, audience: &str, exp: u64) -> Result<String, PushError> {
        #[derive(Serialize)]
        struct Header {
            typ: &'static str,
            alg: &'static str,
        }
        #[derive(Serialize)]
        struct Claims<'a> {
            aud: &'a str,
            exp: u64,
            sub: &'a str,
        }

        let header = serde_json::to_vec(&Header {
            typ: "JWT",
            alg: "ES256",
        })?;
        let claims = serde_json::to_vec(&Claims {
            aud: audience,
            exp,
            sub: &self.subject,
        })?;
        let signing_input = format!("{}.{}", b64u_encode(&header), b64u_encode(&claims));

        let d = self.private_scalar()?;
        let digest: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
        let (r, s) = ecdsa_sign(&digest, &d)?;

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&fe_to_be_bytes(&r));
        sig[32..].copy_from_slice(&fe_to_be_bytes(&s));

        Ok(format!("{}.{}", signing_input, b64u_encode(&sig)))
    }

    /// 当前时间的 `Authorization` 头值：`vapid t=<JWT>,k=<public_key>`。
    ///
    /// `aud` 必须是 endpoint 的 **origin**（scheme://host[:port]），不能带路径——
    /// 推送服务会拿它跟自己比，带路径就 401。
    pub fn authorization_header(&self, endpoint: &str) -> Result<String, PushError> {
        let audience = endpoint_origin(endpoint)?;
        let exp = now_unix_secs() + VAPID_EXP_SECS;
        let jwt = self.sign_jwt(&audience, exp)?;
        Ok(format!("vapid t={},k={}", jwt, self.public_key))
    }
}

/// 取 endpoint 的 origin：`scheme://authority`，丢掉路径/查询/片段。
fn endpoint_origin(endpoint: &str) -> Result<String, PushError> {
    let (scheme, rest) = endpoint
        .split_once("://")
        .ok_or_else(|| PushError::InvalidEndpoint(endpoint.to_string()))?;
    if scheme.is_empty() {
        return Err(PushError::InvalidEndpoint(endpoint.to_string()));
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return Err(PushError::InvalidEndpoint(endpoint.to_string()));
    }
    Ok(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

// ============================================================================
// 订阅与 payload
// ============================================================================

/// 一个浏览器推送订阅（对应浏览器 `PushSubscription.toJSON()`）。
#[derive(Debug, Clone)]
pub struct Subscription {
    pub endpoint: String,
    /// base64url(p256dh 公钥，65 字节未压缩)
    pub p256dh: String,
    /// base64url(16 字节 auth secret)
    pub auth: String,
}

impl Subscription {
    pub fn new(
        endpoint: impl Into<String>,
        p256dh: impl Into<String>,
        auth: impl Into<String>,
    ) -> Self {
        Subscription {
            endpoint: endpoint.into(),
            p256dh: p256dh.into(),
            auth: auth.into(),
        }
    }

    /// 从浏览器上报的 JSON 解析：`{"endpoint":..., "keys":{"p256dh":...,"auth":...}}`。
    ///
    /// 前端直接把 `PushSubscription.toJSON()` 的结果 POST 上来即可。
    pub fn from_json(text: &str) -> Result<Self, PushError> {
        #[derive(serde::Deserialize)]
        struct Keys {
            p256dh: String,
            auth: String,
        }
        #[derive(serde::Deserialize)]
        struct Raw {
            endpoint: String,
            keys: Keys,
        }
        let raw: Raw = serde_json::from_str(text)?;
        Ok(Subscription {
            endpoint: raw.endpoint,
            p256dh: raw.keys.p256dh,
            auth: raw.keys.auth,
        })
    }
}

/// 推送给前端的 JSON 载荷。前端 Service Worker 的 `push` 事件里
/// `event.data.json()` 拿到的就是它。
#[derive(Debug, Clone, Default, Serialize)]
pub struct PushPayload {
    pub title: String,
    pub body: String,
    /// 点击通知时打开的相对路径，如 `/` 或 `/c/chn_xxx`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// 通知去重标签（同一 tag 的新通知会替换旧的）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl PushPayload {
    pub fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        PushPayload {
            title: title.into(),
            body: body.into(),
            url: None,
            tag: None,
        }
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// 序列化成要加密的 JSON 字节。
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, PushError> {
        Ok(serde_json::to_vec(self)?)
    }
}

// ============================================================================
// RFC 8291 / RFC 8188：aes128gcm 内容加密
// ============================================================================

/// 把 `plaintext` 加密成一条 Web Push 请求体（`Content-Encoding: aes128gcm`）。
///
/// 完整流程（RFC 8291 §3.3-3.5）：
/// 1. 生成一次性 P-256 密钥对 (as_private, as_public)；
/// 2. `ecdh(as_private, ua_public)` 取共享点的 **X 坐标**（32 字节）作为共享密钥；
/// 3. `IKM = HKDF(salt=auth_secret, ikm=shared, info="WebPush: info" || 0x00 ||
///    ua_public || as_public, 32)`；
///    （RFC 8291 原文的 key_info 里那个 0x00 是**必须的**分隔符，少它推送服务解不开。）
/// 4. `CEK = HKDF(salt, IKM, "Content-Encoding: aes128gcm" || 0x00, 16)`；
/// 5. `NONCE = HKDF(salt, IKM, "Content-Encoding: nonce" || 0x00, 12)`；
/// 6. 明文尾部加 RFC 8188 的"最后一条记录"分隔符 `0x02`，用 AES-128-GCM 加密
///    （**无 AAD**，RFC 8291 §4 明确 AAD 为空）；
/// 7. 输出 `salt(16) || rs(4, BE) || idlen(1)=65 || keyid(as_public, 65) || 密文+tag`。
pub fn encrypt_payload(sub: &Subscription, plaintext: &[u8]) -> Result<Vec<u8>, PushError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(PushError::PayloadTooLarge {
            actual: plaintext.len(),
            max: MAX_PLAINTEXT,
        });
    }

    // 用户代理（浏览器）的公钥与 auth secret。
    let ua_pub_bytes = b64u_decode("p256dh", &sub.p256dh)?;
    let ua_pub = point_from_uncompressed(&ua_pub_bytes)?;
    let auth = b64u_decode("auth", &sub.auth)?;
    if auth.len() != 16 {
        return Err(PushError::Length {
            field: "auth",
            expected: "16",
            actual: auth.len(),
        });
    }

    // 一次性（应用服务器）密钥对。
    let as_private = random_scalar()?;
    let as_pub_point =
        mul_g(&as_private).ok_or(PushError::InvalidScalar("临时私钥乘 G 得到无穷远点"))?;
    let as_pub = point_to_uncompressed(&as_pub_point);

    // ECDH：只取 X 坐标。
    let shared_point =
        scalar_mul(&fe_to_be_bytes(&as_private), &ua_pub).ok_or(PushError::EcdhInfinity)?;
    let shared = fe_to_be_bytes(&shared_point.x);

    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\x00");
    key_info.extend_from_slice(&ua_pub_bytes);
    key_info.extend_from_slice(&as_pub);
    let ikm = hkdf(&auth, &shared, &key_info, 32)?;

    let salt = random_bytes(16)?;
    let cek = hkdf(&salt, &ikm, b"Content-Encoding: aes128gcm\x00", 16)?;
    let nonce = hkdf(&salt, &ikm, b"Content-Encoding: nonce\x00", 12)?;

    // RFC 8188 §2：单条记录时明文尾部是 0x02（"这是最后一条记录"的分隔符）。
    let mut record = Vec::with_capacity(plaintext.len() + 1);
    record.extend_from_slice(plaintext);
    record.push(0x02);

    let mut key = [0u8; 16];
    key.copy_from_slice(&cek);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&nonce);
    let (ciphertext, tag) = gcm_encrypt(&key, &iv, &record, &[]);

    let mut body = Vec::with_capacity(16 + 4 + 1 + 65 + ciphertext.len() + 16);
    body.extend_from_slice(&salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(65); // idlen：keyid 就是 65 字节的 as_public
    body.extend_from_slice(&as_pub);
    body.extend_from_slice(&ciphertext);
    body.extend_from_slice(&tag);
    Ok(body)
}

// ============================================================================
// 极简 HTTP/1.1 客户端
// ============================================================================

/// 解析后的 endpoint。
#[derive(Debug, Clone)]
struct HttpEndpoint {
    scheme: String,
    host: String,
    port: u16,
    /// 请求行里的 path（含 query），至少是 "/"。
    path: String,
    /// `Host` 头的内容（默认端口不写）。
    host_header: String,
}

fn parse_endpoint(endpoint: &str) -> Result<HttpEndpoint, PushError> {
    let invalid = || PushError::InvalidEndpoint(endpoint.to_string());
    let (scheme, rest) = endpoint.split_once("://").ok_or_else(invalid)?;
    let scheme = scheme.to_ascii_lowercase();

    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let mut path = rest[end..].to_string();
    if let Some(hash) = path.find('#') {
        path.truncate(hash); // 片段不发给服务器
    }
    if path.is_empty() {
        path.push('/');
    }

    let default_port = match scheme.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return Err(invalid()),
    };

    // 去掉 userinfo（推送 endpoint 里不该有，但别让 '@' 把 host 解析歪了）。
    let host_port = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        // IPv6 字面量：[::1]:8080
        let close = stripped.find(']').ok_or_else(invalid)?;
        let host = stripped[..close].to_string();
        let after = &stripped[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid())?,
            None => default_port,
        };
        (host, port)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h.to_string(), p.parse::<u16>().map_err(|_| invalid())?)
            }
            _ => (host_port.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err(invalid());
    }

    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    Ok(HttpEndpoint {
        scheme,
        host,
        port,
        path,
        host_header,
    })
}

/// 拼一个只要 `POST` + `Content-Length` 的 HTTP/1.1 请求。
fn build_http_request(ep: &HttpEndpoint, authorization: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: {}\r\n\
         Content-Encoding: aes128gcm\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {}\r\n\
         TTL: {}\r\n\
         Urgency: normal\r\n\
         Connection: close\r\n\
         \r\n",
        ep.path,
        ep.host_header,
        authorization,
        body.len(),
        PUSH_TTL_SECS
    );
    let mut request = Vec::with_capacity(head.len() + body.len());
    request.extend_from_slice(head.as_bytes());
    request.extend_from_slice(body);
    request
}

/// 从响应里只取状态码：足够判断 2xx / 4xx / 5xx，且不需要处理 chunked/body。
fn parse_status_code(response: &[u8]) -> Result<u16, PushError> {
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(response.len());
    let head = &response[..head_end];
    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let line = String::from_utf8_lossy(&head[..first_line_end]);
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(PushError::Protocol(format!("响应状态行非法：{line}")));
    }
    let code = parts
        .next()
        .ok_or_else(|| PushError::Protocol(format!("响应状态行缺少状态码：{line}")))?;
    code.parse::<u16>()
        .map_err(|_| PushError::Protocol(format!("状态码不是数字：{line}")))
}

/// 状态码 → 调用方语义。
///
/// * 2xx → `Ok(true)`：送达（或已被推送服务接管）。
/// * 404 / 410 → `Ok(false)`：订阅不存在了，**应当删除**。
/// * 429 / 5xx → `Err`：推送服务过载或临时故障，**可以重试**。
/// * 400 / 401 / 403 / 413 → `Err`：是我们这边的问题（VAPID 配错、payload 太大），
///   删订阅没用，重试也没用，但也不该静默丢弃——返回错误让调用方看到日志。
/// * 其它 4xx → `Ok(false)`：按"订阅不可用"处理。
fn classify_status(code: u16) -> Result<bool, PushError> {
    match code {
        200..=299 => Ok(true),
        404 | 410 => Ok(false),
        400 | 401 | 403 | 413 | 429 => Err(PushError::HttpStatus(code)),
        500..=599 => Err(PushError::HttpStatus(code)),
        _ => Ok(false),
    }
}

/// 发送一条推送。
///
/// 返回约定（调用方据此决定删订阅还是重试）：
/// * `Ok(true)`：2xx，推送已被接受；
/// * `Ok(false)`：订阅已失效（404/410 等），应删除；
/// * `Err`：网络/加密/服务端临时故障，可重试。
///
/// **TLS 限制**：`https://` endpoint 会直接返回 [`PushError::TlsUnsupported`]。
/// 本构建没有 TLS 后端——生产部署需要启用 TLS 特性（把这里的 `TcpStream` 换成
/// TLS 流即可，其余逻辑不变），开发环境可以用 http endpoint，或由前置代理
/// （nginx/caddy）终止 TLS 后反向代理到本服务。
pub async fn send(
    keys: &VapidKeys,
    sub: &Subscription,
    payload: &PushPayload,
    timeout: std::time::Duration,
) -> Result<bool, PushError> {
    // 先看 endpoint：协议不支持/TLS 缺失属于"配置错"，应该在花掉一次
    // 椭圆曲线密钥协商之前就失败。
    let ep = parse_endpoint(&sub.endpoint)?;
    if ep.scheme == "https" {
        return Err(PushError::TlsUnsupported);
    }
    if ep.scheme != "http" {
        return Err(PushError::InvalidEndpoint(format!(
            "不支持的协议：{}",
            ep.scheme
        )));
    }

    // 再做本地能做的全部工作（序列化 + 内容加密 + VAPID 签名）。
    let json = payload.to_json_bytes()?;
    let body = encrypt_payload(sub, &json)?;

    let authorization = keys.authorization_header(&sub.endpoint)?;
    let request = build_http_request(&ep, &authorization, &body);

    let exchange = async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect((ep.host.as_str(), ep.port)).await?;
        stream.write_all(&request).await?;
        stream.flush().await?;

        // 只读响应头。状态行在第一行，读到空行就可以停下（不关心 body）。
        let mut buf: Vec<u8> = Vec::with_capacity(1024);
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if buf.len() > 64 * 1024 {
                return Err(PushError::Protocol("响应头超过 64KB".to_string()));
            }
        }
        if buf.is_empty() {
            return Err(PushError::Protocol("对端关闭连接且没有响应".to_string()));
        }
        parse_status_code(&buf)
    };

    let code = match tokio::time::timeout(timeout, exchange).await {
        // 超时覆盖"连接 + 写 + 读"，不会出现只连上不算超时的半吊子状态。
        Err(_) => return Err(PushError::Timeout(timeout)),
        Ok(Err(err)) => return Err(err),
        Ok(Ok(code)) => code,
    };
    classify_status(code)
}

/// 便捷入口：把订阅当成"已失效需删除"的信号直接折成 `bool`，
/// 让上层的清理逻辑（删订阅）写得短一些。
pub async fn send_and_should_remove(
    keys: &VapidKeys,
    sub: &Subscription,
    payload: &PushPayload,
    timeout: std::time::Duration,
) -> (bool, Option<PushError>) {
    match send(keys, sub, payload, timeout).await {
        Ok(true) => (false, None),
        Ok(false) => (true, None),
        Err(err) => (false, Some(err)),
    }
}

// ============================================================================
// 测试
// ============================================================================
//
// 覆盖原则：每个密码学原语都对着**公开测试向量**（RFC 4231 / RFC 5869 / FIPS-197 /
// McGrew-Viega）验一遍，再用一个"外部实现生成的向量"（Node.js crypto / OpenSSL）
// 交叉验证 ECDSA；最后把整条 encrypt_payload 链路按 RFC 8291 的**接收方视角**解密回来，
// 确保派生顺序、info 字符串、分隔符、header 布局全部对齐。

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 测试里反复用到的一对"浏览器侧"密钥（固定值，方便复现）。
    /// 私钥 d 是随便挑的合法标量，公钥由本模块算出——它同时也在 `p256_*` 测试里
    /// 被拿来跟外部向量对照。
    const UA_PRIV_HEX: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

    fn hx(text: &str) -> Vec<u8> {
        hex::decode(text.replace([' ', '\n', '\t'], "")).expect("测试向量 hex 非法")
    }

    fn arr<const N: usize>(text: &str) -> [u8; N] {
        let bytes = hx(text);
        assert_eq!(bytes.len(), N, "向量长度应为 {N}");
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        out
    }

    fn ua_keypair() -> (Fe, Affine) {
        let d = scalar_from_bytes(&arr::<32>(UA_PRIV_HEX)).expect("固定私钥非法");
        let point = mul_g(&d).expect("私钥乘 G 失败");
        (d, point)
    }

    fn ua_subscription(endpoint: &str) -> Subscription {
        let (_, point) = ua_keypair();
        Subscription::new(
            endpoint,
            b64u_encode(&point_to_uncompressed(&point)),
            b64u_encode(&[0x42u8; 16]),
        )
    }

    /// 按 RFC 8291 的**接收方**流程解密 `encrypt_payload` 的输出。
    /// 这是整条链路的黄金测试：任何一处 info 字符串/派生顺序/分隔符写错都会在这里炸。
    fn decrypt_as_user_agent(body: &[u8], ua_priv: &Fe, ua_pub: &Affine, auth: &[u8]) -> Vec<u8> {
        assert!(
            body.len() > 16 + 4 + 1 + 65 + 16,
            "body 太短，缺 header 或 tag"
        );
        let salt = &body[..16];
        let rs = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
        assert_eq!(rs, 4096, "记录大小必须是 4096");
        let idlen = body[20] as usize;
        assert_eq!(idlen, 65, "idlen 必须是 65");
        let as_pub = point_from_uncompressed(&body[21..21 + idlen]).expect("keyid 不是合法点");
        let payload = &body[21 + idlen..];
        let (ciphertext, tag) = payload.split_at(payload.len() - 16);

        let shared = scalar_mul(&fe_to_be_bytes(ua_priv), &as_pub).expect("ECDH 无穷远点");
        let mut key_info = b"WebPush: info\x00".to_vec();
        key_info.extend_from_slice(&point_to_uncompressed(ua_pub));
        key_info.extend_from_slice(&point_to_uncompressed(&as_pub));
        let ikm = hkdf(auth, &fe_to_be_bytes(&shared.x), &key_info, 32).unwrap();
        let cek = hkdf(salt, &ikm, b"Content-Encoding: aes128gcm\x00", 16).unwrap();
        let nonce = hkdf(salt, &ikm, b"Content-Encoding: nonce\x00", 12).unwrap();

        let mut key = [0u8; 16];
        key.copy_from_slice(&cek);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&nonce);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);

        let mut plaintext =
            gcm_decrypt(&key, &iv, ciphertext, &[], &tag_arr).expect("GCM tag 校验失败");
        assert_eq!(plaintext.pop(), Some(0x02), "最后一条记录应以 0x02 结尾");
        plaintext
    }

    // ---- HMAC / HKDF ------------------------------------------------------

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 §4 的 1/2/3/6/7 号用例；6、7 覆盖"key 长于 block"的分支。
        let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                vec![0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (key, msg, expect) in cases {
            assert_eq!(hex::encode(hmac_sha256(&key, &msg)), expect);
        }
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_case1() {
        let ikm = vec![0x0b; 22];
        let salt = hx("000102030405060708090a0b0c");
        let info = hx("f0f1f2f3f4f5f6f7f8f9");

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );

        let okm = hkdf(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // expand 必须是"流式"的：L=42 的前 32 字节应等于 L=32 的结果。
        let okm32 = hkdf(&salt, &ikm, &info, 32).unwrap();
        assert_eq!(&okm[..32], &okm32[..]);
    }

    // ---- P-256 ------------------------------------------------------------

    #[test]
    fn p256_small_multiples_match_known_vectors() {
        let g = generator();
        assert!(is_on_curve(&g), "基点必须在曲线上");
        assert_eq!(
            hex::encode(point_to_uncompressed(&g)),
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
                .replace([' ', '\n'], "")
        );

        // 1*G == G
        assert_eq!(mul_g(&ONE).unwrap(), g);

        // 2*G、3*G：NIST P-256 公开向量（与 Node/OpenSSL 一致）
        let two = mul_g(&[2, 0, 0, 0]).unwrap();
        assert_eq!(
            hex::encode(point_to_uncompressed(&two)),
            "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978\
             07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
        );
        let three = mul_g(&[3, 0, 0, 0]).unwrap();
        assert_eq!(
            hex::encode(point_to_uncompressed(&three)),
            "045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c\
             8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"
        );
        // 加法自洽：G + G == 2G，G + 2G == 3G
        let sum = jac_to_affine(&jac_add(&jac_from_affine(&g), &jac_from_affine(&g))).unwrap();
        assert_eq!(sum, two);
        let sum = jac_to_affine(&jac_add(&jac_from_affine(&g), &jac_from_affine(&two))).unwrap();
        assert_eq!(sum, three);
        // G + (-G) = 无穷远
        let neg_g = Affine {
            x: GX,
            y: fe_sub(&ZERO, &GY),
        };
        assert!(jac_to_affine(&jac_add(&jac_from_affine(&g), &jac_from_affine(&neg_g))).is_none());
    }

    #[test]
    fn p256_order_times_generator_is_infinity() {
        // n*G == 无穷远点（阶的定义）
        assert!(
            scalar_mul(&fe_to_be_bytes(&N), &generator()).is_none(),
            "n*G 必须是无穷远点"
        );
        // (n-1)*G == -G
        let n_minus_1 = m_sub(&N, &ONE, &N);
        let p = mul_g(&n_minus_1).unwrap();
        assert_eq!(p.x, GX);
        assert_eq!(p.y, fe_sub(&ZERO, &GY));
    }

    #[test]
    fn p256_ecdh_is_symmetric() {
        let a = random_scalar().unwrap();
        let b = random_scalar().unwrap();
        let a_pub = mul_g(&a).unwrap();
        let b_pub = mul_g(&b).unwrap();
        let s1 = scalar_mul(&fe_to_be_bytes(&a), &b_pub).unwrap();
        let s2 = scalar_mul(&fe_to_be_bytes(&b), &a_pub).unwrap();
        assert_eq!(s1, s2, "a*B 必须等于 b*A");
        assert!(is_on_curve(&s1));
    }

    // ---- ECDSA ------------------------------------------------------------

    #[test]
    fn ecdsa_signature_roundtrip_and_tamper_detection() {
        let (d, q) = ua_keypair();
        let digest: [u8; 32] = Sha256::digest(b"echoteam push").into();
        let (r, s) = ecdsa_sign(&digest, &d).unwrap();
        assert!(ecdsa_verify(&digest, &q, &r, &s), "自签名必须能自验通过");

        // low-S：s <= n-s（即 s 不超过 n/2）
        let neg_s = m_sub(&N, &s, &N);
        assert!(cmp_ge(&neg_s, &s), "s 必须归一化到低半区（s <= n-s）");

        // 改 r、改 s、改消息摘要，都必须失败
        assert!(!ecdsa_verify(&digest, &q, &m_add(&r, &ONE, &N), &s));
        assert!(!ecdsa_verify(&digest, &q, &r, &m_add(&s, &ONE, &N)));
        let mut other = digest;
        other[0] ^= 0x01;
        assert!(!ecdsa_verify(&other, &q, &r, &s));
    }

    #[test]
    fn ecdsa_verifies_external_signature_vector() {
        // 向量由 Node.js（OpenSSL）生成：P-256 私钥 sha256("hello echoteam")，raw r||s。
        let q = point_from_uncompressed(&hx(
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        ))
        .unwrap();
        let r = fe_from_be_bytes(&arr::<32>(
            "3229ccf78efc37aa727fc1279fb532555219b810435c0c8b4ca2650b5f786dc4",
        ));
        let s = fe_from_be_bytes(&arr::<32>(
            "5ed45c55107ce50b0d6d809275e007a327695e592ff55ba94766d890d063d43c",
        ));
        let digest: [u8; 32] = Sha256::digest(b"hello echoteam").into();
        assert!(ecdsa_verify(&digest, &q, &r, &s), "必须接受 OpenSSL 的签名");

        // s 换成 n-s（等价签名）在数学上也应该通过；这不是 bug，只是记录一下。
        let neg_s = m_sub(&N, &s, &N);
        assert!(ecdsa_verify(&digest, &q, &r, &neg_s));

        // 但摘要换了就一定失败
        let wrong: [u8; 32] = Sha256::digest(b"hello echoteam!").into();
        assert!(!ecdsa_verify(&wrong, &q, &r, &s));
    }

    // ---- AES-128 / GCM ----------------------------------------------------

    #[test]
    fn aes128_matches_fips197_appendix_c1() {
        let key = arr::<16>("000102030405060708090a0b0c0d0e0f");
        let mut block = arr::<16>("00112233445566778899aabbccddeeff");
        Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(hex::encode(block), "69c4e0d86a7b0430d8cdb78070b4c55a");

        // S-box 的两个边界值，顺手确认它不是"全错但恰好这组向量过"。
        let table = sbox_table();
        assert_eq!(table[0x00], 0x63);
        assert_eq!(table[0x01], 0x7c);
        assert_eq!(table[0xff], 0x16);
    }

    #[test]
    fn aes_gcm_matches_mcgrew_viega_vectors() {
        let zero_key = [0u8; 16];
        let zero_nonce = [0u8; 12];

        // Test Case 1：空明文
        let (ct, tag) = gcm_encrypt(&zero_key, &zero_nonce, &[], &[]);
        assert!(ct.is_empty());
        assert_eq!(hex::encode(tag), "58e2fccefa7e3061367f1d57a4e7455a");

        // Test Case 2：全零 key/nonce + 1 个全零块
        let (ct, tag) = gcm_encrypt(&zero_key, &zero_nonce, &[0u8; 16], &[]);
        assert_eq!(hex::encode(&ct), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex::encode(tag), "ab6e47d42cec13bdf53a67b21257bddf");

        // Test Case 3：4 个块
        let key = arr::<16>("feffe9928665731c6d6a8f9467308308");
        let nonce = arr::<12>("cafebabefacedbaddecaf888");
        let plaintext = hx(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let (ct, tag) = gcm_encrypt(&key, &nonce, &plaintext, &[]);
        assert_eq!(
            hex::encode(&ct),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
        );
        assert_eq!(hex::encode(tag), "4d5c2af327cd64a62cf35abd2ba6fab4");

        // Test Case 4：同上但带 AAD（验证 GHASH 的 AAD 分支与长度块）
        let plaintext = hx(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = hx("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let (ct, tag) = gcm_encrypt(&key, &nonce, &plaintext, &aad);
        assert_eq!(
            hex::encode(&ct),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        );
        assert_eq!(hex::encode(tag), "5bc94fbc3221a5db94fae95ae7121a47");
    }

    #[test]
    fn aes_gcm_roundtrip_and_tamper_detection() {
        let key = *b"0123456789abcdef";
        let nonce = *b"nonce_123456";
        let plaintext = "EchoTeam 推送载荷：hello".as_bytes();

        let (ct, tag) = gcm_encrypt(&key, &nonce, plaintext, b"aad");
        assert_eq!(ct.len(), plaintext.len());
        assert_eq!(
            gcm_decrypt(&key, &nonce, &ct, b"aad", &tag).unwrap(),
            plaintext.to_vec()
        );

        // 篡改密文：必须失败
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(gcm_decrypt(&key, &nonce, &bad_ct, b"aad", &tag).is_none());

        // 篡改 tag：必须失败
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(gcm_decrypt(&key, &nonce, &ct, b"aad", &bad_tag).is_none());

        // 篡改 AAD：必须失败
        assert!(gcm_decrypt(&key, &nonce, &ct, b"aae", &tag).is_none());

        // 换 nonce：必须失败
        assert!(gcm_decrypt(&key, b"nonce_123457", &ct, b"aad", &tag).is_none());
    }

    // ---- Web Push 加密 ----------------------------------------------------

    #[test]
    fn encrypt_payload_has_rfc8188_header_layout() {
        let sub = ua_subscription("https://push.example.com/push/1");
        let plaintext = b"hello";
        let body = encrypt_payload(&sub, plaintext).unwrap();

        // salt(16) || rs(4, BE) || idlen(1) || keyid(65) || 密文+tag
        assert_eq!(&body[16..20], &[0x00, 0x00, 0x10, 0x00], "rs 必须是 4096");
        assert_eq!(body[20], 65, "idlen 必须是 65");
        assert_eq!(body[21], 0x04, "keyid 是未压缩点");
        assert!(
            point_from_uncompressed(&body[21..86]).is_ok(),
            "keyid 必须是合法曲线点"
        );
        assert_eq!(
            body.len(),
            16 + 4 + 1 + 65 + plaintext.len() + 1 + 16,
            "总长度 = header + (明文 + 0x02) + tag"
        );
        // salt 与临时公钥每次都不同（随机性冒烟测试）
        let body2 = encrypt_payload(&sub, plaintext).unwrap();
        assert_ne!(&body[..16], &body2[..16], "salt 必须随机");
        assert_ne!(&body[21..86], &body2[21..86], "临时公钥必须每次新生成");
    }

    #[test]
    fn encrypt_payload_roundtrips_with_user_agent_decryption() {
        let (ua_priv, ua_pub) = ua_keypair();
        let auth = [0x42u8; 16];
        let sub = Subscription::new(
            "https://push.example.com/push/1",
            b64u_encode(&point_to_uncompressed(&ua_pub)),
            b64u_encode(&auth),
        );
        let plaintext = r#"{"title":"新消息","body":"你好，世界","url":"/c/chn_1","tag":"msg-1"}"#;
        let body = encrypt_payload(&sub, plaintext.as_bytes()).unwrap();
        let decrypted = decrypt_as_user_agent(&body, &ua_priv, &ua_pub, &auth);
        assert_eq!(decrypted, plaintext.as_bytes().to_vec());

        // 空 payload 也要能走通（只有分隔符）
        let body = encrypt_payload(&sub, b"").unwrap();
        assert!(decrypt_as_user_agent(&body, &ua_priv, &ua_pub, &auth).is_empty());
    }

    #[test]
    fn encrypt_payload_rejects_bad_inputs() {
        let sub = ua_subscription("https://push.example.com/push/1");

        // 明文超过单条记录上限
        let too_long = vec![b'x'; MAX_PLAINTEXT + 1];
        assert!(matches!(
            encrypt_payload(&sub, &too_long).unwrap_err(),
            PushError::PayloadTooLarge { .. }
        ));
        // 刚好到上限可以
        assert!(encrypt_payload(&sub, &vec![b'x'; MAX_PLAINTEXT]).is_ok());

        // p256dh 不是合法点
        let bad = Subscription::new(
            "https://push.example.com/push/1",
            b64u_encode(&[0x04u8; 65]),
            b64u_encode(&[0x42u8; 16]),
        );
        assert!(matches!(
            encrypt_payload(&bad, b"x").unwrap_err(),
            PushError::InvalidPoint(_)
        ));

        // auth 长度不对
        let bad_auth = Subscription::new(
            sub.endpoint.clone(),
            sub.p256dh.clone(),
            b64u_encode(&[0x42u8; 15]),
        );
        assert!(matches!(
            encrypt_payload(&bad_auth, b"x").unwrap_err(),
            PushError::Length { .. }
        ));
    }

    // ---- VAPID ------------------------------------------------------------

    #[test]
    fn vapid_authorization_header_format() {
        let keys = VapidKeys::generate("mailto:admin@example.com").unwrap();
        let header = keys
            .authorization_header("https://push.example.com:8443/push/abc?x=1")
            .unwrap();

        // vapid t=<jwt>,k=<public_key>
        let (t_part, k_part) = header
            .strip_prefix("vapid ")
            .expect("必须带 vapid 前缀")
            .split_once(",k=")
            .expect("必须同时带 t= 与 k=");
        assert_eq!(k_part, keys.public_key, "k 必须等于 base64url 公钥");

        let jwt = t_part.strip_prefix("t=").expect("缺少 t=");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT 必须是三段");

        let header_json: serde_json::Value =
            serde_json::from_slice(&b64u_decode("jwt.header", parts[0]).unwrap()).unwrap();
        assert_eq!(header_json["typ"], "JWT");
        assert_eq!(header_json["alg"], "ES256");

        let claims: serde_json::Value =
            serde_json::from_slice(&b64u_decode("jwt.claims", parts[1]).unwrap()).unwrap();
        // aud 只取 origin：不带路径、不带 query
        assert_eq!(claims["aud"], "https://push.example.com:8443");
        assert_eq!(claims["sub"], "mailto:admin@example.com");
        let exp = claims["exp"].as_u64().unwrap();
        let now = now_unix_secs();
        assert!(exp >= now + VAPID_EXP_SECS - 60, "exp 应为 now+12h");
        assert!(exp <= now + VAPID_EXP_SECS + 60);

        // 签名是 r||s，各 32 字节
        assert_eq!(b64u_decode("jwt.signature", parts[2]).unwrap().len(), 64);
    }

    #[test]
    fn vapid_jwt_signature_verifies_with_public_key() {
        let (d, q) = ua_keypair();
        let keys = VapidKeys::from_parts(
            &b64u_encode(&fe_to_be_bytes(&d)),
            &b64u_encode(&point_to_uncompressed(&q)),
            "https://echoteam.example.com",
        )
        .unwrap();

        let jwt = keys
            .sign_jwt("https://push.example.com", 1_900_000_000)
            .unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = b64u_decode("jwt.signature", parts[2]).unwrap();
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig[..32]);
        s_bytes.copy_from_slice(&sig[32..]);

        let digest: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
        assert!(
            ecdsa_verify(
                &digest,
                &q,
                &fe_from_be_bytes(&r_bytes),
                &fe_from_be_bytes(&s_bytes)
            ),
            "JWT 签名必须能用公钥验过"
        );
    }

    #[test]
    fn vapid_from_parts_rejects_mismatched_keypair() {
        let a = VapidKeys::generate("mailto:a@example.com").unwrap();
        let b = VapidKeys::generate("mailto:a@example.com").unwrap();
        assert_ne!(a.public_key, b.public_key);

        let err = VapidKeys::from_parts(&a.private_key, &b.public_key, "mailto:a@example.com")
            .unwrap_err();
        assert!(
            matches!(err, PushError::InvalidKey(_)),
            "拿错公私钥必须报错"
        );

        // 正确的一对可以通过，而且能被规范化后重新导出
        let ok =
            VapidKeys::from_parts(&a.private_key, &a.public_key, "mailto:a@example.com").unwrap();
        assert_eq!(ok.public_key, a.public_key);
        assert_eq!(ok.private_key, a.private_key);
    }

    // ---- payload JSON -----------------------------------------------------

    #[test]
    fn push_payload_serializes_to_expected_json() {
        let payload = PushPayload::new("标题", "正文")
            .with_url("/c/chn_1")
            .with_tag("msg-1");
        let value: serde_json::Value =
            serde_json::from_slice(&payload.to_json_bytes().unwrap()).unwrap();
        assert_eq!(value["title"], "标题");
        assert_eq!(value["body"], "正文");
        assert_eq!(value["url"], "/c/chn_1");
        assert_eq!(value["tag"], "msg-1");

        // 可选字段缺省时不出现在 JSON 里（前端 `data.url ?? "/"` 才有意义）
        let minimal = PushPayload::new("t", "b");
        let value: serde_json::Value =
            serde_json::from_slice(&minimal.to_json_bytes().unwrap()).unwrap();
        assert!(value.get("url").is_none());
        assert!(value.get("tag").is_none());
        assert_eq!(value["title"], "t");
    }

    #[test]
    fn subscription_parses_browser_json() {
        let (_, point) = ua_keypair();
        let p256dh = b64u_encode(&point_to_uncompressed(&point));
        let auth = b64u_encode(&[0x42u8; 16]);
        let text = format!(
            r#"{{"endpoint":"https://push.example.com/push/1","expirationTime":null,"keys":{{"p256dh":"{p256dh}","auth":"{auth}"}}}}"#
        );
        let sub = Subscription::from_json(&text).unwrap();
        assert_eq!(sub.endpoint, "https://push.example.com/push/1");
        assert_eq!(sub.p256dh, p256dh);
        assert_eq!(sub.auth, auth);
    }

    // ---- send() -----------------------------------------------------------

    /// 起一个只服务一次的假推送服务，返回端口与"收到的原始请求"。
    async fn spawn_stub(
        response: &'static str,
    ) -> (u16, std::sync::Arc<tokio::sync::Mutex<Vec<u8>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let sink = captured.clone();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                let n = match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                    let len = head
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + len {
                        break;
                    }
                }
            }
            *sink.lock().await = buf;
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.flush().await;
        });
        (port, captured)
    }

    #[tokio::test]
    async fn send_https_endpoint_returns_tls_unsupported() {
        let keys = VapidKeys::generate("mailto:admin@example.com").unwrap();
        let sub = ua_subscription("https://push.example.com/push/abc");
        let err = send(
            &keys,
            &sub,
            &PushPayload::new("t", "b"),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PushError::TlsUnsupported));
        // 错误文案必须说清楚"生产要启用 TLS、开发可用 http/前置代理"
        let text = err.to_string();
        assert!(text.contains("TLS"), "错误信息应提到 TLS：{text}");
        assert!(text.contains("https"), "错误信息应提到 https：{text}");
    }

    #[tokio::test]
    async fn send_http_posts_encrypted_body() {
        let (port, captured) =
            spawn_stub("HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        let keys = VapidKeys::generate("mailto:admin@example.com").unwrap();
        let sub = ua_subscription(&format!("http://127.0.0.1:{port}/push/abc"));
        let payload = PushPayload::new("标题", "正文").with_url("/c/chn_1");

        let ok = send(&keys, &sub, &payload, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(ok, "2xx 应返回 Ok(true)");

        let raw = captured.lock().await.clone();
        let head_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("请求缺少头部结束符");
        let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
        let body = &raw[head_end + 4..];

        assert!(
            head.starts_with("POST /push/abc HTTP/1.1\r\n"),
            "请求行：{head}"
        );
        assert!(head.contains("Content-Encoding: aes128gcm"));
        assert!(head.contains("Content-Type: application/octet-stream"));
        assert!(head.contains("Authorization: vapid t="));
        assert!(head.contains(&format!("TTL: {PUSH_TTL_SECS}")));
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "Content-Length 必须等于实际 body 长度"
        );

        // body 是合法的 aes128gcm 密文，并且能被 UA 解开
        assert_eq!(&body[16..20], &[0x00, 0x00, 0x10, 0x00]);
        assert_eq!(body[20], 65);
        let (ua_priv, ua_pub) = ua_keypair();
        let plaintext = decrypt_as_user_agent(body, &ua_priv, &ua_pub, &[0x42u8; 16]);
        let value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(value["title"], "标题");
        assert_eq!(value["url"], "/c/chn_1");
    }

    #[tokio::test]
    async fn send_http_maps_status_codes_to_retry_semantics() {
        // 410 Gone → 订阅已失效，Ok(false)
        let (port, _cap) =
            spawn_stub("HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let keys = VapidKeys::generate("mailto:admin@example.com").unwrap();
        let sub = ua_subscription(&format!("http://127.0.0.1:{port}/push/abc"));
        assert!(
            !send(
                &keys,
                &sub,
                &PushPayload::new("t", "b"),
                Duration::from_secs(5)
            )
            .await
            .unwrap(),
            "410 应返回 Ok(false)（删订阅）"
        );

        // 503 → 服务端临时故障，Err（可重试）
        let (port, _cap) = spawn_stub(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let sub = ua_subscription(&format!("http://127.0.0.1:{port}/push/abc"));
        let err = send(
            &keys,
            &sub,
            &PushPayload::new("t", "b"),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, PushError::HttpStatus(503)),
            "503 应可重试：{err}"
        );

        // 401 → 我们的 VAPID 配错了，也是 Err，但绝不能当成"删订阅"
        let (port, _cap) = spawn_stub(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let sub = ua_subscription(&format!("http://127.0.0.1:{port}/push/abc"));
        let err = send(
            &keys,
            &sub,
            &PushPayload::new("t", "b"),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PushError::HttpStatus(401)));
    }

    // ---- endpoint 解析 -----------------------------------------------------

    #[test]
    fn endpoint_parsing_covers_common_shapes() {
        let ep = parse_endpoint("https://push.example.com/push/abc?x=1").unwrap();
        assert_eq!(ep.scheme, "https");
        assert_eq!(ep.host, "push.example.com");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/push/abc?x=1");
        assert_eq!(ep.host_header, "push.example.com");

        let ep = parse_endpoint("http://127.0.0.1:8080").unwrap();
        assert_eq!(ep.port, 8080);
        assert_eq!(ep.path, "/");
        assert_eq!(ep.host_header, "127.0.0.1:8080");

        // IPv6 字面量 + 片段（片段不应进入请求行）
        let ep = parse_endpoint("http://[::1]:9000/a/b#frag").unwrap();
        assert_eq!(ep.host, "::1");
        assert_eq!(ep.port, 9000);
        assert_eq!(ep.path, "/a/b");

        // 非法输入
        assert!(matches!(
            parse_endpoint("push.example.com/x").unwrap_err(),
            PushError::InvalidEndpoint(_)
        ));
        assert!(matches!(
            parse_endpoint("ftp://push.example.com/x").unwrap_err(),
            PushError::InvalidEndpoint(_)
        ));

        // origin 提取：VAPID 的 aud 只认 origin
        assert_eq!(
            endpoint_origin("https://Push.Example.com:8443/push?id=1#x").unwrap(),
            "https://push.example.com:8443"
        );
        assert!(endpoint_origin("没有 scheme").is_err());
    }
}
