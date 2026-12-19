//! Server compatibility facade for the shared infra database initializer.
//!
//! The implementation lives in `openmybot-infra` because Desktop Local must execute the exact same
//! fresh/legacy/native migration decision rather than maintaining a transport-owned copy.

pub use openmybot_infra::db::initialization::{
    DatabaseInitializationError, DatabaseOrigin, initialize,
};
