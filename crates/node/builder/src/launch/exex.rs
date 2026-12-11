//! Support for launching execution extensions.

use alloy_eips::{eip2124::Head, BlockNumHash};
use futures::future;
use reth_chain_state::ForkChoiceSubscriptions;
use reth_chainspec::EthChainSpec;
use reth_exex::{
    ExExContext, ExExHandle, ExExManager, ExExManagerHandle, ExExNotificationSource, ExExWalMode,
    Wal, DEFAULT_EXEX_MANAGER_CAPACITY, DEFAULT_WAL_BLOCKS_WARNING,
};
use reth_node_api::{FullNodeComponents, NodePrimitives, NodeTypes, PrimitivesTy};
use reth_provider::CanonStateSubscriptions;
use reth_tracing::tracing::{debug, info, warn};
use std::{env::VarError, fmt, fmt::Debug, path::Path};
use tracing::Instrument;

use crate::{common::WithConfigs, exex::BoxedLaunchExEx};

/// Environment switch that disables the ExEx WAL when set to `true`.
const EXEX_WAL_DISABLED_ENV: &str = "DIESIS_EXEX_WAL_DISABLED";

/// Can launch execution extensions.
pub struct ExExLauncher<Node: FullNodeComponents> {
    head: Head,
    extensions: Vec<(String, Box<dyn BoxedLaunchExEx<Node>>)>,
    components: Node,
    config_container: WithConfigs<<Node::Types as NodeTypes>::ChainSpec>,
    /// The threshold for the number of blocks in the WAL before emitting a warning.
    wal_blocks_warning: usize,
    /// The max notification buffer capacity for the ExEx manager.
    capacity: usize,
    /// Whether notifications are written to the ExEx WAL.
    wal_mode: ExExWalMode,
}

impl<Node: FullNodeComponents> ExExLauncher<Node> {
    /// Create a new `ExExLauncher` with the given extensions.
    pub const fn new(
        head: Head,
        components: Node,
        extensions: Vec<(String, Box<dyn BoxedLaunchExEx<Node>>)>,
        config_container: WithConfigs<<Node::Types as NodeTypes>::ChainSpec>,
    ) -> Self {
        Self {
            head,
            extensions,
            components,
            config_container,
            wal_blocks_warning: DEFAULT_WAL_BLOCKS_WARNING,
            capacity: DEFAULT_EXEX_MANAGER_CAPACITY,
            wal_mode: ExExWalMode::Enabled,
        }
    }

    /// Sets whether notifications are written to the ExEx WAL.
    ///
    /// See [`ExExWalMode::Disabled`] for the recovery trade-off.
    ///
    /// `DIESIS_EXEX_WAL_DISABLED=true|false` overrides this setting at launch.
    pub const fn with_wal_mode(mut self, mode: ExExWalMode) -> Self {
        self.wal_mode = mode;
        self
    }

    /// Sets the threshold for the number of blocks in the WAL before emitting a warning.
    ///
    /// For L2 chains with faster block times, this value should be increased proportionally
    /// to avoid excessive warnings. For example, a chain with 2-second block times might use
    /// a value 6x higher than the default (768 instead of 128).
    pub const fn with_wal_blocks_warning(mut self, threshold: usize) -> Self {
        self.wal_blocks_warning = threshold;
        self
    }

    /// Sets the max notification buffer capacity for the [`ExExManager`].
    pub const fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Launches all execution extensions.
    ///
    /// Spawns all extensions and returns the handle to the exex manager if any extensions are
    /// installed.
    pub async fn launch(
        self,
    ) -> eyre::Result<Option<ExExManagerHandle<PrimitivesTy<Node::Types>>>> {
        let Self {
            head,
            extensions,
            components,
            config_container,
            wal_blocks_warning,
            capacity,
            wal_mode,
        } = self;
        let head = BlockNumHash::new(head.number, head.hash);

        if extensions.is_empty() {
            // nothing to launch
            return Ok(None)
        }

        let wal_mode = wal_mode_from_env(std::env::var(EXEX_WAL_DISABLED_ENV), wal_mode)?;
        let exex_wal = open_wal(
            wal_mode,
            &config_container
                .config
                .datadir
                .clone()
                .resolve_datadir(config_container.config.chain.chain())
                .exex_wal(),
        )?;

        let mut exex_handles = Vec::with_capacity(extensions.len());
        let mut exexes = Vec::with_capacity(extensions.len());

        for (id, exex) in extensions {
            // create a new exex handle
            let (handle, events, notifications) = ExExHandle::new(
                id.clone(),
                head,
                components.provider().clone(),
                components.evm_config().clone(),
                exex_wal.handle(),
            );
            exex_handles.push(handle);

            // create the launch context for the exex
            let context = ExExContext {
                head,
                config: config_container.config.clone(),
                reth_config: config_container.toml_config.clone(),
                components: components.clone(),
                events,
                notifications,
            };

            let executor = components.task_executor().clone();
            exexes.push(async move {
                debug!(target: "reth::cli", id, "spawning exex");
                let span = reth_tracing::tracing::info_span!("exex", id);

                // init the exex
                let exex = exex.launch(context).instrument(span.clone()).await?;

                // spawn it as a crit task
                executor.spawn_critical_task(
                    "exex",
                    async move {
                        info!(target: "reth::cli", "ExEx started");
                        match exex.await {
                            Ok(_) => panic!("ExEx {id} finished. ExExes should run indefinitely"),
                            Err(err) => panic!("ExEx {id} crashed: {err}"),
                        }
                    }
                    .instrument(span),
                );

                Ok::<(), eyre::Error>(())
            });
        }

        future::try_join_all(exexes).await?;

        // spawn exex manager
        debug!(target: "reth::cli", "spawning exex manager");
        let exex_manager = ExExManager::new(
            components.provider().clone(),
            exex_handles,
            capacity,
            exex_wal,
            components.provider().finalized_block_stream(),
        )
        .with_wal_blocks_warning(wal_blocks_warning);
        let exex_manager_handle = exex_manager.handle();
        components.task_executor().spawn_critical_task("exex manager", async move {
            exex_manager.await.expect("exex manager crashed");
        });

        // send notifications from the blockchain tree to exex manager
        let mut canon_state_notifications = components.provider().subscribe_to_canonical_state();
        let mut handle = exex_manager_handle.clone();
        components.task_executor().spawn_critical_task(
            "exex manager blockchain tree notifications",
            async move {
                while let Ok(notification) = canon_state_notifications.recv().await {
                    handle
                        .send_async(ExExNotificationSource::BlockchainTree, notification.into())
                        .await
                        .expect("blockchain tree notification could not be sent to exex manager");
                }
            },
        );

        info!(target: "reth::cli", "ExEx Manager started");

        Ok(Some(exex_manager_handle))
    }
}

impl<Node: FullNodeComponents> Debug for ExExLauncher<Node> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExExLauncher")
            .field("head", &self.head)
            .field("extensions", &self.extensions.iter().map(|(id, _)| id).collect::<Vec<_>>())
            .field("components", &"...")
            .field("config_container", &self.config_container)
            .field("wal_blocks_warning", &self.wal_blocks_warning)
            .finish()
    }
}

/// Opens the WAL in `directory`, or returns an inert one when it is disabled.
///
/// A disabled WAL leaves files from an earlier run in place without opening them, so a corrupt or
/// outdated file cannot stop the launch or reach an ExEx.
fn open_wal<N: NodePrimitives>(mode: ExExWalMode, directory: &Path) -> eyre::Result<Wal<N>> {
    if mode.is_enabled() {
        info!(target: "reth::cli", "Loading ExEx Write-Ahead Log...");
        return Ok(Wal::new(directory)?)
    }
    match Wal::<N>::count_files(directory) {
        Ok(0) => info!(target: "reth::cli", "ExEx WAL is disabled"),
        Ok(files) => warn!(
            target: "reth::cli",
            files,
            ?directory,
            "ExEx WAL is disabled; files from an earlier run are kept but will not be read or finalized"
        ),
        Err(error) => warn!(
            target: "reth::cli",
            %error,
            ?directory,
            "ExEx WAL is disabled; could not check for files from an earlier run"
        ),
    }
    Ok(Wal::disabled())
}

/// Resolves the WAL mode from the strict `true`/`false` value of [`EXEX_WAL_DISABLED_ENV`].
fn wal_mode_from_env(
    value: Result<String, VarError>,
    configured: ExExWalMode,
) -> eyre::Result<ExExWalMode> {
    match value.as_deref() {
        Err(VarError::NotPresent) => Ok(configured),
        Ok("true") => Ok(ExExWalMode::Disabled),
        Ok("false") => Ok(ExExWalMode::Enabled),
        Ok(other) => {
            eyre::bail!("{EXEX_WAL_DISABLED_ENV} must be `true` or `false`, got `{other}`")
        }
        Err(error) => eyre::bail!("{EXEX_WAL_DISABLED_ENV} must be `true` or `false`: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_mode_env_accepts_only_true_or_false() {
        let parse = |value: &str, configured| wal_mode_from_env(Ok(value.to_owned()), configured);
        for configured in [ExExWalMode::Enabled, ExExWalMode::Disabled] {
            let unset = wal_mode_from_env(Err(VarError::NotPresent), configured);
            assert_eq!(unset.unwrap(), configured);
            assert_eq!(parse("true", configured).unwrap(), ExExWalMode::Disabled);
            assert_eq!(parse("false", configured).unwrap(), ExExWalMode::Enabled);
            for value in ["", "1", "TRUE", "yes"] {
                assert!(parse(value, configured).is_err());
            }
            assert!(
                wal_mode_from_env(Err(VarError::NotUnicode("true".into())), configured).is_err()
            );
        }
    }

    #[test]
    fn disabled_wal_ignores_and_keeps_files_from_an_earlier_run() {
        let datadir = tempfile::tempdir().unwrap();
        let directory = datadir.path().join("wal");

        // A disabled WAL does not create its directory.
        let wal: Wal = open_wal(ExExWalMode::Disabled, &directory).unwrap();
        assert!(!wal.is_enabled());
        assert!(!directory.exists());

        let corrupt = [(directory.join("0.wal"), "corrupt"), (directory.join("x.wal"), "name")];
        std::fs::create_dir(&directory).unwrap();
        for (path, contents) in &corrupt {
            std::fs::write(path, contents).unwrap();
        }
        let enabled: eyre::Result<Wal> = open_wal(ExExWalMode::Enabled, &directory);
        assert!(enabled.is_err());
        let wal: Wal = open_wal(ExExWalMode::Disabled, &directory).unwrap();
        assert_eq!(wal.num_blocks(), 0);
        assert!(wal.iter_notifications().unwrap().next().is_none());
        for (path, contents) in &corrupt {
            assert_eq!(std::fs::read_to_string(path).unwrap(), *contents);
        }
    }
}
