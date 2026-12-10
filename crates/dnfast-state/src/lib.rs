// SPDX-License-Identifier: GPL-2.0-or-later
#![deny(warnings)]

mod error;
mod fault;
mod fs;
mod group;
mod log;
mod model;
mod reason;
mod recovery;
mod store;

pub use error::StateError;
pub use fault::{FaultPlan, FaultPoint};
pub use group::{GroupRecord, GroupStateStore};
pub use log::LogAppend;
pub use model::{
    CallbackSummary, JournalEntry, NativeResult, ReconcileResult, RecoveryAction, TransactionId,
    TransactionState,
};
pub use reason::{
    InstalledIdentity, PlannedIdentity, ReasonDecision, ReasonStateStore, ReconciledReason,
    proposals_from_plan, reconcile_reasons,
};
pub use recovery::{recover, recover_with_staging};
pub use store::{JournalStore, TransactionJournal};
