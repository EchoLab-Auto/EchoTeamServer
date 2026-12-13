//! 客户端发行包登记表：回答两个问题——「最新版是哪个」「谁还在旧版本上」。
//!
//! ## 为什么是 JSON 文件而不是数据库表
//!
//! 发行包是**运维资产**，不是业务数据：一次发布几条、一年几十条，量级和消息
//! 表完全不是一回事。放在 `data/releases/index.json` 里的好处是运维能直接看、
//! 直接改、出问题时 `cat` 一下就知道服务器认为的最新版是什么——不需要开
//! SQLite。代价是并发写要靠锁，但写频率是「人工发布」，锁不可能成为瓶颈。
//!
//! ## 目录布局
//!
//! ```text
//! data/releases/
//! ├── index.json        ← 清单（本模块唯一负责写的文件）
//! └── files/            ← 安装包原件（运维用 scp 放进来的）
//!     └── EchoTeam_0.2.0_x64-setup.exe
//! ```
//!
//! 服务端**不负责上传**：安装包几十到上百 MB，走 HTTP 上传要么撑爆内存要么
//! 要写流式落盘，收益却只是省一条 `scp`。发布流程是「scp 放文件 → 调接口登记」，
//! 登记时服务端自己算 SHA-256 和字节数，避免两边手抄出错。
//!
//! ## 版本比较
//!
//! 只接受严格的 `X.Y.Z`（三段十进制数字）。带 `-beta` 之类的预发布标签会被
//! 登记接口拒绝——因为「`0.2.0-beta` 和 `0.2.0` 谁新」这件事一旦要客户端判断，
//! 每个客户端都得实现一遍 semver 优先级规则，而收益只是提前发个测试版。
//! 要发测试版就用 `0.1.99` 这种降级版本号。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use echoteam_domain::protocol::UpdateRelease;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 清单里的一条记录：某个平台 + 架构 + 安装方式的一份包。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseEntry {
    /// 目标版本（严格的 `X.Y.Z`）。
    pub version: String,
    /// 发行说明（纯文本，客户端原样展示）。
    #[serde(default)]
    pub notes: String,
    /// 登记时间（Unix 毫秒）。
    pub pub_date: i64,
    /// `windows` | `macos` | `linux` | `web`。
    pub platform: String,
    /// `x86_64` | `aarch64` | `armv7` | `any`。
    pub arch: String,
    /// `nsis` | `app` | `appimage` | `deb` | `web`。
    pub kind: String,
    /// `files/` 下的文件名。`web` 形态为空串（浏览器形态没有可下载的东西，
    /// 更新就是重新加载页面拿新的前端产物）。
    #[serde(default)]
    pub file: String,
    pub size: u64,
    /// 小写十六进制 SHA-256。
    pub sha256: String,
}

impl ReleaseEntry {
    /// 转成下发给客户端的形状。
    fn to_release(&self) -> UpdateRelease {
        UpdateRelease {
            version: self.version.clone(),
            notes: self.notes.clone(),
            // `web` 形态没有文件，url 给空串：客户端据此知道"不需要下载"。
            url: if self.file.is_empty() {
                String::new()
            } else {
                format!("/releases/{}", self.file)
            },
            size: self.size,
            sha256: self.sha256.clone(),
            pub_date: self.pub_date,
            kind: self.kind.clone(),
        }
    }

    /// 某个查询目标（platform + arch）能否用这一条。
    ///
    /// `arch = "any"` 通配：浏览器形态与"一个包通吃"的发行用它。
    fn matches(&self, platform: &str, arch: &str) -> bool {
        self.platform == platform && (self.arch == "any" || self.arch == arch)
    }
}

/// 一条在线连接自报的身份。断开即删，不落盘。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub version: String,
    pub platform: String,
    pub arch: String,
    /// `desktop` | `web`
    pub flavor: String,
}

impl ClientIdentity {
    /// 查更新时用的目标平台：浏览器形态统一按 `web` 找，不按桌面平台找
    /// （否则一个在 Firefox 里打开的标签页会去匹配 Windows 的 `.exe`）。
    fn target_platform(&self) -> &str {
        if self.flavor == "web" {
            "web"
        } else {
            &self.platform
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    entries: Vec<ReleaseEntry>,
    clients: HashMap<u64, ClientIdentity>,
}

/// 清单 + 在线客户端版本的登记表。
pub struct ReleaseStore {
    dir: PathBuf,
    inner: RwLock<Inner>,
}

#[derive(Debug, Deserialize, Serialize)]
struct IndexFile {
    /// 清单格式版本：将来结构变了靠它做迁移。
    format: u32,
    releases: Vec<ReleaseEntry>,
}

impl ReleaseStore {
    /// 打开（必要时创建）`dir`，载入已有清单。
    ///
    /// 清单损坏不致命：记一条错误日志、从空清单开始。因为发行包是"没有就
    /// 不推送更新"，服务照常跑；而启动直接失败会让整个 IM 因为一个坏 JSON
    /// 起不来，代价完全不对等。
    pub fn open(dir: PathBuf) -> Self {
        let mut entries = Vec::new();
        let path = dir.join("index.json");
        if path.exists() {
            match fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<IndexFile>(&raw) {
                    Ok(index) => entries = index.releases,
                    Err(e) => tracing::error!(
                        path = %path.display(),
                        error = %e,
                        "发行清单解析失败，按空清单启动（不会向客户端推更新）"
                    ),
                },
                Err(e) => tracing::error!(path = %path.display(), error = %e, "发行清单读不出来"),
            }
        }
        if let Err(e) = fs::create_dir_all(dir.join("files")) {
            tracing::error!(dir = %dir.display(), error = %e, "发行目录建不出来");
        }
        Self {
            dir,
            inner: RwLock::new(Inner {
                entries,
                clients: HashMap::new(),
            }),
        }
    }

    /// 安装包原件目录。
    pub fn files_dir(&self) -> PathBuf {
        self.dir.join("files")
    }

    /// 全部登记项（管理端点用）。
    pub fn entries(&self) -> Vec<ReleaseEntry> {
        self.lock().entries.clone()
    }

    /// 登记一条发行。调用方负责先把文件放进 `files/`。
    ///
    /// 重复登记（同 version + platform + arch）会**覆盖**旧记录：重新打一次包
    /// 换个文件名重发是常见操作，报错反而要人多做一步删除。
    pub fn publish(&self, entry: ReleaseEntry) -> Result<ReleaseEntry, String> {
        if let Err(e) = validate_version(&entry.version) {
            return Err(e);
        }
        if entry.file.is_empty() && entry.kind != "web" {
            return Err("非 web 形态必须指定文件名".to_string());
        }
        let mut inner = self.lock();
        inner
            .entries
            .retain(|e| !(e.version == entry.version && e.platform == entry.platform && e.arch == entry.arch));
        inner.entries.push(entry.clone());
        // 新版本排前面：管理端列表和"取最新"都希望先看到它
        inner.entries.sort_by(|a, b| {
            compare_version(&b.version, &a.version)
                .then_with(|| a.platform.cmp(&b.platform))
                .then_with(|| a.arch.cmp(&b.arch))
        });
        let snapshot: Vec<ReleaseEntry> = inner.entries.clone();
        drop(inner);
        self.persist(&snapshot)?;
        Ok(entry)
    }

    /// 删除一条发行记录（不动 `files/` 里的文件——那是运维的事）。
    pub fn remove(&self, version: &str, platform: &str, arch: &str) -> Result<bool, String> {
        let mut inner = self.lock();
        let before = inner.entries.len();
        inner
            .entries
            .retain(|e| !(e.version == version && e.platform == platform && e.arch == arch));
        let removed = inner.entries.len() != before;
        let snapshot: Vec<ReleaseEntry> = inner.entries.clone();
        drop(inner);
        if removed {
            self.persist(&snapshot)?;
        }
        Ok(removed)
    }

    /// 给「平台 + 架构 + 当前版本」挑出该升到的版本；没有更新时返回 `None`。
    pub fn check(&self, platform: &str, arch: &str, current: &str) -> Option<UpdateRelease> {
        let inner = self.lock();
        inner
            .entries
            .iter()
            .filter(|e| e.matches(platform, arch))
            .filter(|e| is_newer(&e.version, current))
            .max_by(|a, b| compare_version(&a.version, &b.version))
            .map(ReleaseEntry::to_release)
    }

    // ───────────── 在线客户端 ─────────────

    /// 记下这条连接的身份（收到 `ClientHello` 时调）。
    pub fn register_client(&self, conn_id: u64, identity: ClientIdentity) {
        self.lock().clients.insert(conn_id, identity);
    }

    pub fn unregister_client(&self, conn_id: u64) {
        self.lock().clients.remove(&conn_id);
    }

    /// 这条连接该升到的版本（考虑它自报的平台 / 形态）。
    pub fn check_for_conn(&self, conn_id: u64) -> Option<UpdateRelease> {
        let identity = self.lock().clients.get(&conn_id).cloned()?;
        self.check(
            identity.target_platform(),
            identity.arch.as_str(),
            identity.version.as_str(),
        )
    }

    /// 全部「版本落后」的在线连接 + 各自该升到的版本。
    ///
    /// 发布新版本后调用，逐个推 `UpdateAvailable`。一次性算完再推，避免一边
    /// 遍历连接一边拿写锁。
    pub fn stale(&self) -> Vec<(u64, UpdateRelease)> {
        let clients: Vec<(u64, ClientIdentity)> = self
            .lock()
            .clients
            .iter()
            .map(|(id, identity)| (*id, identity.clone()))
            .collect();
        clients
            .into_iter()
            .filter_map(|(conn_id, identity)| {
                self.check(
                    identity.target_platform(),
                    identity.arch.as_str(),
                    identity.version.as_str(),
                )
                .map(|release| (conn_id, release))
            })
            .collect()
    }

    /// 在线客户端数量（`/api/health` 用）。
    pub fn online_clients(&self) -> usize {
        self.lock().clients.len()
    }

    // ───────────── 内部 ─────────────

    fn lock(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        // 锁中毒时继续用：里面只是一个 Vec + HashMap，没有"写一半"的中间态
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// 原子落盘：先写 `index.json.tmp` 再 rename。
    ///
    /// 直接覆盖原文件时，进程在写一半被杀掉会留下半个 JSON——下次启动清单就
    /// 废了。rename 在同一文件系统内是原子的，最坏情况是"这次没写成，旧清单
    /// 还在"。
    fn persist(&self, entries: &[ReleaseEntry]) -> Result<(), String> {
        let payload = IndexFile {
            format: 1,
            releases: entries.to_vec(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        let path = self.dir.join("index.json");
        let tmp = self.dir.join("index.json.tmp");
        fs::create_dir_all(&self.dir).map_err(|e| format!("创建 {}: {e}", self.dir.display()))?;
        fs::write(&tmp, json).map_err(|e| format!("写 {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &path).map_err(|e| format!("替换 {}: {e}", path.display()))?;
        Ok(())
    }
}

// ─────────────────────────── 版本与校验 ───────────────────────────

/// 校验版本号形状：只接受 `X.Y.Z`（三段十进制）。
pub fn validate_version(version: &str) -> Result<(), String> {
    if parse_version(version).is_some() {
        Ok(())
    } else {
        Err(format!(
            "版本号必须是三段数字（如 0.2.0），收到 {version:?}；预发布标签请改用降级版本号"
        ))
    }
}

/// 解析 `X.Y.Z`。任何多余字符（含 `-beta`、前导 `v`）都算失败——
/// 宽松解析会让「0.2.0 和 0.2 谁新」变成每个调用点自己猜。
pub fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// 三段依次比较，返回 `Ordering`。无法解析的一方按 `0.0.0` 处理（清单里
/// 的版本在登记时已经校验过，这里只是防御手改文件）。
pub fn compare_version(a: &str, b: &str) -> std::cmp::Ordering {
    let a = parse_version(a).unwrap_or((0, 0, 0));
    let b = parse_version(b).unwrap_or((0, 0, 0));
    a.cmp(&b)
}

/// `candidate` 是否比 `current` 新。相等或更旧都返回 `false`。
pub fn is_newer(candidate: &str, current: &str) -> bool {
    compare_version(candidate, current) == std::cmp::Ordering::Greater
}

/// 算文件的 SHA-256（小写十六进制）与字节数。同步 IO，调用方应在
/// `spawn_blocking` 里跑——几十 MB 的文件放 tokio worker 上会卡住整条链路。
pub fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let bytes = fs::read(path)?;
    let size = bytes.len() as u64;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok((hex::encode(hasher.finalize()), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(version: &str, platform: &str, arch: &str, kind: &str) -> ReleaseEntry {
        ReleaseEntry {
            version: version.to_string(),
            notes: String::new(),
            pub_date: 1,
            platform: platform.to_string(),
            arch: arch.to_string(),
            kind: kind.to_string(),
            file: if kind == "web" {
                String::new()
            } else {
                format!("EchoTeam_{version}_{platform}_{arch}.{kind}")
            },
            size: 1024,
            sha256: "00".to_string(),
        }
    }

    fn store() -> (tempfile::TempDir, ReleaseStore) {
        let dir = tempfile::tempdir().expect("建临时目录");
        let store = ReleaseStore::open(dir.path().to_path_buf());
        (dir, store)
    }


    #[test]
    fn 版本比较按三段数字走() {
        assert!(is_newer("0.2.0", "0.1.9"));
        assert!(is_newer("0.1.10", "0.1.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
    }

    #[test]
    fn 只接受三段数字版本号() {
        assert!(validate_version("0.2.0").is_ok());
        assert!(validate_version("v0.2.0").is_err());
        assert!(validate_version("0.2").is_err());
        assert!(validate_version("0.2.0-beta").is_err());
        assert!(validate_version("0.2.0.1").is_err());
    }

    #[test]
    fn 没有登记项时不推更新() {
        let (_dir, store) = store();
        assert!(store.check("windows", "x86_64", "0.1.0").is_none());
    }

    #[test]
    fn 取该平台上不比当前旧的最新一条() {
        let (_dir, store) = store();
        store.publish(entry("0.2.0", "windows", "x86_64", "nsis")).unwrap();
        store.publish(entry("0.3.0", "windows", "x86_64", "nsis")).unwrap();
        store.publish(entry("9.9.9", "macos", "aarch64", "app")).unwrap();

        let found = store.check("windows", "x86_64", "0.1.0").expect("该有更新");
        assert_eq!(found.version, "0.3.0");
        assert_eq!(found.kind, "nsis");
        assert_eq!(found.url, "/releases/EchoTeam_0.3.0_windows_x86_64.nsis");

        // 已经是最新：不再推
        assert!(store.check("windows", "x86_64", "0.3.0").is_none());
        // 比服务端还新（灰度/回滚）：也不推
        assert!(store.check("windows", "x86_64", "0.4.0").is_none());
    }

    #[test]
    fn any_架构通配到具体架构() {
        let (_dir, store) = store();
        store.publish(entry("0.2.0", "web", "any", "web")).unwrap();
        let found = store.check("web", "aarch64", "0.1.0").expect("any 应匹配");
        assert_eq!(found.version, "0.2.0");
        assert_eq!(found.url, "", "web 形态没有可下载的文件");
    }

    #[test]
    fn 浏览器形态按_web_找包而不是按桌面平台() {
        let (_dir, store) = store();
        store.publish(entry("0.2.0", "windows", "x86_64", "nsis")).unwrap();
        store.publish(entry("0.2.0", "web", "any", "web")).unwrap();

        // 在 Windows 机器上开的浏览器标签页：它要的是新前端，不是 .exe
        store.register_client(
            7,
            ClientIdentity {
                version: "0.1.0".into(),
                platform: "windows".into(),
                arch: "x86_64".into(),
                flavor: "web".into(),
            },
        );
        let release = store.check_for_conn(7).expect("浏览器形态该收到更新");
        assert_eq!(release.kind, "web");

        // 同一台机器上的桌面程序：要的才是 .exe
        store.register_client(
            8,
            ClientIdentity {
                version: "0.1.0".into(),
                platform: "windows".into(),
                arch: "x86_64".into(),
                flavor: "desktop".into(),
            },
        );
        let release = store.check_for_conn(8).expect("桌面形态该收到更新");
        assert_eq!(release.kind, "nsis");
    }

    #[test]
    fn 断开后不再推送() {
        let (_dir, store) = store();
        store.publish(entry("0.2.0", "linux", "x86_64", "appimage")).unwrap();
        store.register_client(
            1,
            ClientIdentity {
                version: "0.1.0".into(),
                platform: "linux".into(),
                arch: "x86_64".into(),
                flavor: "desktop".into(),
            },
        );
        assert_eq!(store.stale().len(), 1);
        store.unregister_client(1);
        assert!(store.stale().is_empty());
        assert_eq!(store.online_clients(), 0);
    }

    #[test]
    fn 清单落盘后重新打开还在() {
        let dir = tempfile::tempdir().expect("建临时目录");
        {
            let store = ReleaseStore::open(dir.path().to_path_buf());
            store.publish(entry("0.2.0", "linux", "x86_64", "appimage")).unwrap();
        }
        let reopened = ReleaseStore::open(dir.path().to_path_buf());
        assert_eq!(reopened.entries().len(), 1);
        assert!(reopened.check("linux", "x86_64", "0.1.0").is_some());
    }

    #[test]
    fn 同版本同平台重复登记覆盖旧记录() {
        let (_dir, store) = store();
        let mut first = entry("0.2.0", "linux", "x86_64", "appimage");
        first.file = "old.AppImage".into();
        store.publish(first).unwrap();
        let mut second = entry("0.2.0", "linux", "x86_64", "appimage");
        second.file = "new.AppImage".into();
        store.publish(second).unwrap();

        assert_eq!(store.entries().len(), 1);
        let found = store.check("linux", "x86_64", "0.1.0").unwrap();
        assert_eq!(found.url, "/releases/new.AppImage");
    }

    #[test]
    fn 清单文件损坏时按空清单启动() {
        let dir = tempfile::tempdir().expect("建临时目录");
        std::fs::write(dir.path().join("index.json"), "{ 这不是 json").unwrap();
        let store = ReleaseStore::open(dir.path().to_path_buf());
        assert!(store.entries().is_empty());
        // 还能正常登记——坏文件不该让后续发布也失败
        store.publish(entry("0.2.0", "linux", "x86_64", "appimage")).unwrap();
        assert_eq!(store.entries().len(), 1);
    }
}
