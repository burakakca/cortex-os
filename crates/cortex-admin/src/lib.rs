//! Read-only administrative query layer for `cortex tui`, `cortex ui`, `cortex stats tokens`,
//! and `cortex serve` admin IPC endpoints.

#![forbid(unsafe_code)]

pub mod dto;
pub mod queries;

pub use dto::{
    AdminEntityRevisionItem, AdminFinOpsReport, AdminGovernanceEventItem, AdminNodeItem,
    AdminOverviewSnapshot, AdminPendingHitlItem, AdminRuleItem, AdminShadowCandidateItem,
    AdminViolationHeatmapRow,
};
pub use queries::AdminReadStore;
