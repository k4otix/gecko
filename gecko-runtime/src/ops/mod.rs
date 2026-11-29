//! The operations behind the `gecko` commands.

use std::path::Path;

use gecko_engine::db::router::TypeDbRouter;
use gecko_extension_api::GeckoExtension;
use tracing::info;

use crate::config::check_extension_schemas;
use crate::error::RuntimeError;

/// Applies the core schema (embedded or a custom file) plus every extension
/// schema, and runs each extension's init hook. Safe to re-run on every sync:
/// unchanged types re-`define` idempotently, functions the database already holds
/// are `redefine`d, and each extension's pending schema migrations bring changed
/// type annotations forward first.
pub async fn apply_all_schemas(
    db: &mut TypeDbRouter,
    extensions: &[Box<dyn GeckoExtension>],
    custom_schema: Option<&Path>,
) -> Result<(), RuntimeError> {
    // A custom core schema may still carry text a migration replaces, which the
    // migration would then make `define` refuse, so only the embedded one migrates.
    let (core_schema, core_migrations) = if let Some(path) = custom_schema {
        let text = tokio::fs::read_to_string(path).await.map_err(|e| {
            RuntimeError::io(
                &format!("Failed to read schema file: {}", path.display()),
                e,
            )
        })?;
        (text, &[][..])
    } else {
        (
            gecko_engine::db::CORE_SCHEMA.to_string(),
            gecko_engine::db::CORE_MIGRATIONS,
        )
    };

    check_extension_schemas(&core_schema, extensions)?;

    let address = db.address().to_string();
    db.apply_schema_with_migrations(&core_schema, core_migrations)
        .await
        .map_err(|e| RuntimeError::from_db(e, &address, Some("Failed to apply core schema")))?;
    info!("Core schema applied");

    for ext in extensions {
        let schema = ext.schema();
        if !schema.trim().is_empty() {
            db.apply_schema_with_migrations(schema, ext.schema_migrations())
                .await
                .map_err(|e| {
                    RuntimeError::from_db(
                        e,
                        &address,
                        Some(&format!("Failed to apply {} schema", ext.name())),
                    )
                })?;
            info!(extension = ext.name(), "Extension schema applied");
        }

        ext.on_init().map_err(|e| RuntimeError::Internal {
            message: format!("Extension {} init failed: {}", ext.name(), e),
            source: None,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BadExt;
    use gecko_engine::db::router::DbConfig;

    /// Regression test: a refused extension schema never reaches the database.
    #[tokio::test]
    async fn apply_all_schemas_refuses_before_touching_the_database() {
        // Port 1 is unreachable: any database contact would surface a connection error.
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let exts: Vec<Box<dyn GeckoExtension>> = vec![mem_gecko::extension(), Box::new(BadExt)];
        let err = apply_all_schemas(&mut db, &exts, None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
        let source = std::error::Error::source(&err).expect("the registry error is the source");
        assert!(
            matches!(
                source.downcast_ref::<mem_gecko::RegistryError>(),
                Some(mem_gecko::RegistryError::ModifiesBase { .. })
            ),
            "expected a registry refusal, got {err}"
        );
    }

    #[tokio::test]
    async fn apply_all_schemas_reports_an_unreadable_schema_file() {
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.tql");
        let err = apply_all_schemas(&mut db, &[], Some(&missing))
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Io { .. }), "{err}");
        assert!(
            err.to_string().starts_with(&format!(
                "Failed to read schema file: {}",
                missing.display()
            )),
            "{err}"
        );
    }

    /// With the server unreachable, the connection failure is classified as such and
    /// keeps the operation that was attempted.
    #[tokio::test]
    async fn apply_all_schemas_classifies_an_unreachable_server() {
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let err = apply_all_schemas(&mut db, &[mem_gecko::extension()], None)
            .await
            .unwrap_err();
        match &err {
            RuntimeError::TypeDbUnreachable {
                address,
                orchestrated_hint: false,
                ..
            } => assert_eq!(address, "127.0.0.1:1"),
            other => panic!("expected TypeDbUnreachable, got {other}"),
        }
        assert!(
            err.to_string()
                .starts_with("Failed to apply core schema: TypeDB connection error"),
            "{err}"
        );
    }
}
