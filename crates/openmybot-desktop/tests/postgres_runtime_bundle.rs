//! Opens a tree produced by `cargo xtask postgres bundle` with the release-side verifier.
#![cfg(feature = "postgres-sidecar")]

use openmybot_desktop::postgres_sidecar::{
    PostgresBundleDigest, ReviewedPostgresSigningIdentity, VerifiedPostgresBundle,
};
use sha2::{Digest as _, Sha256};

#[test]
#[ignore = "needs WROK_BOT_TEST_POSTGRES_RUNTIME_BUNDLE from `cargo xtask postgres bundle`"]
fn produced_runtime_bundle_is_accepted_by_the_sidecar_verifier() {
    let root = std::env::var_os("WROK_BOT_TEST_POSTGRES_RUNTIME_BUNDLE").unwrap();
    let identity =
        std::env::var("WROK_BOT_TEST_POSTGRES_RUNTIME_IDENTITY").unwrap_or_else(|_| "-".into());
    let manifest = std::fs::read(std::path::Path::new(&root).join("manifest.json")).unwrap();
    let digest =
        PostgresBundleDigest::from_hex(&format!("{:x}", Sha256::digest(&manifest))).unwrap();
    let identity = ReviewedPostgresSigningIdentity::from_reviewed_release(identity).unwrap();
    let bundle = VerifiedPostgresBundle::open(&root, digest, &identity).unwrap();
    assert!(bundle.postgres().ends_with("bin/postgres"));
    assert!(bundle.initdb().ends_with("bin/initdb"));
    assert!(bundle.pg_ctl().ends_with("bin/pg_ctl"));
}
