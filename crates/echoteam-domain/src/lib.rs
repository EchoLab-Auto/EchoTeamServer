//! EchoTeam 领域层：模型、线协议、存储、鉴权。
//!
//! 这一层**不认识 HTTP / WebSocket**——它只描述"一个即时通讯系统里有什么"，
//! 以及人类客户端与 Agent 网关各自收发什么形状的帧。传输装配在
//! `echoteam-server` 里。
//!
//! 核心立场：**Agent 是一等成员，不是外挂机器人。**
//! [`MemberKind::Agent`] 的成员和人类共用同一张成员表、同一套频道成员关系、
//! 同一条消息流；区别只在它多一个 [`AgentProfile`]（能力声明 / 工具清单 /
//! 订阅频道）并且通过专用的 Agent 网关连接。

pub mod auth;
pub mod id;
pub mod model;
pub mod protocol;
pub mod store;

pub use auth::{AuthError, TokenAuthority};
pub use model::*;
pub use protocol::*;
pub use store::{Store, StoreError};
