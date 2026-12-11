//! Prometheus recorder

use eyre::WrapErr;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use metrics_util::layers::{PrefixLayer, Stack};
use std::{
    env::VarError,
    sync::{atomic::AtomicBool, OnceLock},
};

/// Installs the Prometheus recorder as the global recorder.
///
/// Note: This must be installed before any metrics are `described`.
///
/// Caution: This only configures the global recorder and does not spawn the exporter.
/// Callers must run [`PrometheusRecorder::spawn_upkeep`] manually.
///
/// Use [`init_prometheus_recorder`] to install a custom recorder.
pub fn install_prometheus_recorder() -> &'static PrometheusRecorder {
    PROMETHEUS_RECORDER_HANDLE.get_or_init(|| {
        PrometheusRecorder::install().expect("Failed to install Prometheus recorder")
    })
}

/// Installs the provided recorder as the global recorder.
///
/// To customize the builder, first construct a recorder with
/// [`PrometheusRecorder::install_with_builder`], then pass it here.
///
/// # Panics
///
/// Panics if a recorder has already been installed.
pub fn init_prometheus_recorder(recorder: PrometheusRecorder) -> &'static PrometheusRecorder {
    PROMETHEUS_RECORDER_HANDLE.set(recorder).expect("Prometheus recorder already installed");
    PROMETHEUS_RECORDER_HANDLE.get().expect("Prometheus recorder is set")
}

/// Environment switch that renders histograms as fixed buckets instead of summaries.
pub const HISTOGRAM_BUCKETS_ENV: &str = "DIESIS_METRICS_HISTOGRAM_BUCKETS";

/// Millisecond buckets for histograms whose names end in `_ms`.
const MILLISECOND_BUCKETS: &[f64] = &[
    0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1_000.0, 2_500.0,
    5_000.0, 10_000.0, 30_000.0, 60_000.0,
];

/// Default buckets for every other histogram: seconds, counts and sizes on a 1-2.5-5 scale.
const DEFAULT_BUCKETS: &[f64] = &[
    0.000_01, 0.000_025, 0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025,
    0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1e3, 2.5e3, 5e3,
    1e4, 2.5e4, 5e4, 1e5, 2.5e5, 5e5, 1e6, 1e7, 1e8, 1e9,
];

/// Returns the builder used by [`install_prometheus_recorder`].
///
/// Histograms render as summaries with `quantile` series unless
/// `DIESIS_METRICS_HISTOGRAM_BUCKETS=true`, which renders fixed `_bucket` series instead.
/// Both forms keep the `_sum` and `_count` series.
pub fn default_prometheus_builder() -> eyre::Result<PrometheusBuilder> {
    prometheus_builder(histogram_buckets_from_env(std::env::var(HISTOGRAM_BUCKETS_ENV))?)
}

fn histogram_buckets_from_env(value: Result<String, VarError>) -> eyre::Result<bool> {
    match value.as_deref() {
        Err(VarError::NotPresent) | Ok("false") => Ok(false),
        Ok("true") => Ok(true),
        Ok(other) => {
            eyre::bail!("{HISTOGRAM_BUCKETS_ENV} must be `true` or `false`, got `{other}`")
        }
        Err(error) => eyre::bail!("{HISTOGRAM_BUCKETS_ENV} must be `true` or `false`: {error}"),
    }
}

fn prometheus_builder(histogram_buckets: bool) -> eyre::Result<PrometheusBuilder> {
    let builder = PrometheusBuilder::new();
    if !histogram_buckets {
        return Ok(builder)
    }
    builder
        .set_buckets(DEFAULT_BUCKETS)
        .and_then(|builder| {
            builder.set_buckets_for_metric(Matcher::Suffix("_ms".to_string()), MILLISECOND_BUCKETS)
        })
        .wrap_err("invalid histogram buckets")
}

/// The default Prometheus recorder handle. We use a global static to ensure that it is only
/// installed once.
static PROMETHEUS_RECORDER_HANDLE: OnceLock<PrometheusRecorder> = OnceLock::new();

/// Installs the Prometheus recorder with a custom builder.
///
/// Returns an error if a recorder has already been installed.
pub fn try_install_prometheus_recorder_with_builder(
    builder: PrometheusBuilder,
) -> eyre::Result<&'static PrometheusRecorder> {
    let recorder = PrometheusRecorder::install_with_builder(builder)?;
    PROMETHEUS_RECORDER_HANDLE
        .set(recorder)
        .map_err(|_| eyre::eyre!("Prometheus recorder already installed"))?;
    Ok(PROMETHEUS_RECORDER_HANDLE.get().expect("recorder is set"))
}

/// A handle to the Prometheus recorder.
///
/// This is intended to be used as the global recorder.
/// Callers must ensure that [`PrometheusRecorder::spawn_upkeep`] is called once.
#[derive(Debug)]
pub struct PrometheusRecorder {
    handle: PrometheusHandle,
    upkeep: AtomicBool,
}

impl PrometheusRecorder {
    const fn new(handle: PrometheusHandle) -> Self {
        Self { handle, upkeep: AtomicBool::new(false) }
    }

    /// Returns a reference to the [`PrometheusHandle`].
    pub const fn handle(&self) -> &PrometheusHandle {
        &self.handle
    }

    /// Spawns the upkeep task if there hasn't been one spawned already.
    ///
    /// ## Panics
    ///
    /// This method must be called from within an existing Tokio runtime or it will panic.
    ///
    /// See also [`PrometheusHandle::run_upkeep`]
    pub fn spawn_upkeep(&self) {
        if self
            .upkeep
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }

        let handle = self.handle.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                handle.run_upkeep();
            }
        });
    }

    /// Installs Prometheus as the metrics recorder.
    ///
    /// Caution: This only configures the global recorder and does not spawn the exporter.
    /// Callers must run [`Self::spawn_upkeep`] manually.
    pub fn install() -> eyre::Result<Self> {
        Self::install_with_builder(default_prometheus_builder()?)
    }

    /// Installs Prometheus as the metrics recorder with a custom builder.
    ///
    /// Caution: This only configures the global recorder and does not spawn the exporter.
    /// Callers must run [`Self::spawn_upkeep`] manually.
    pub fn install_with_builder(builder: PrometheusBuilder) -> eyre::Result<Self> {
        let recorder = builder.build_recorder();
        let handle = recorder.handle();

        // Build metrics stack
        Stack::new(recorder)
            .push(PrefixLayer::new("reth"))
            .install()
            .wrap_err("Couldn't set metrics recorder.")?;

        Ok(Self::new(handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Dependencies using different version of the `metrics` crate (to be exact, 0.21 vs 0.22)
    // may not be able to communicate with each other through the global recorder.
    //
    // This test ensures that `metrics-process` dependency plays well with the current
    // `metrics-exporter-prometheus` dependency version.
    #[test]
    fn process_metrics() {
        let recorder = install_prometheus_recorder();

        let process = metrics_process::Collector::default();
        process.describe();
        process.collect();

        let metrics = recorder.handle().render();
        assert!(metrics.contains("process_cpu_seconds_total"), "{metrics:?}");
    }

    fn render_histograms(histogram_buckets: bool) -> String {
        let recorder = prometheus_builder(histogram_buckets).unwrap().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            for value in [0.3, 4.0, 40.0] {
                metrics::histogram!("test_latency_ms").record(value);
                metrics::histogram!("test_duration").record(value / 1_000.0);
            }
        });
        handle.render()
    }

    #[test]
    fn histograms_stay_summaries_unless_buckets_are_enabled() {
        let summary = render_histograms(false);
        assert!(summary.contains("test_latency_ms{quantile=\"0.5\"}"), "{summary}");
        assert!(!summary.contains("_bucket"), "{summary}");

        let buckets = render_histograms(true);
        assert!(!buckets.contains("quantile="), "{buckets}");
        assert!(buckets.contains("test_latency_ms_bucket{le=\"0.5\"} 1"), "{buckets}");
        assert!(buckets.contains("test_latency_ms_bucket{le=\"5\"} 2"), "{buckets}");
        assert!(buckets.contains("test_latency_ms_bucket{le=\"+Inf\"} 3"), "{buckets}");
        assert!(buckets.contains("test_duration_bucket{le=\"0.0005\"} 1"), "{buckets}");

        for rendered in [summary, buckets] {
            for name in ["test_latency_ms", "test_duration"] {
                assert!(rendered.contains(&format!("{name}_sum ")), "{rendered}");
                assert!(rendered.contains(&format!("{name}_count 3")), "{rendered}");
            }
        }
    }

    #[test]
    fn histogram_bucket_env_accepts_only_true_or_false() {
        let parse = |value: &str| histogram_buckets_from_env(Ok(value.to_owned()));
        assert!(!histogram_buckets_from_env(Err(VarError::NotPresent)).unwrap());
        assert!(!parse("false").unwrap());
        assert!(parse("true").unwrap());
        for value in ["", "1", "TRUE"] {
            assert!(parse(value).is_err());
        }
        assert!(histogram_buckets_from_env(Err(VarError::NotUnicode("true".into()))).is_err());
    }
}
