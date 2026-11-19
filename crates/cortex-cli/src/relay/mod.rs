//! Self-hosted append-only Cortex Relay HTTP/1.1 server and blocking HTTP/1.1 sync client (`P2`).

#![forbid(unsafe_code)]

pub mod client;
pub mod server;

pub use client::{
    DEFAULT_RELAY_HTTP_TIMEOUT, PullEventsResponse, PushEventResponse, RelayClient,
    ShredNoticeRequest, ShredNoticeResponse, StoredRelayEvent,
};
pub use server::{
    MAX_RELAY_REQUEST_BYTES, RelayServerConfig, RelayServerHandle, start_relay_server,
    validate_relay_bind_addr,
};
