use serde::Serialize;
use shadow_rs::shadow;

pub mod admin;
pub mod config;
pub mod metrics;
pub mod proxy;
pub mod quic;
pub mod telemetry;
pub mod tlstcp;
pub mod tunnel;

shadow!(build);

/// Build metadata exposed by `/meta`.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct BuildInfo {
    pub pkg_version: &'static str,
    pub commit: &'static str,
    pub git_clean: bool,
    pub build_time: &'static str,
}

/// The version line a binary prints and reports as `service.version`.
pub fn version(program: &str) -> String {
    let hash = build::SHORT_COMMIT;
    let dirty = if build::GIT_CLEAN { "" } else { "*" };
    let build_time = build::BUILD_TIME
        .rsplit_once(' ')
        .map(|(time, _)| time)
        .unwrap_or(build::BUILD_TIME);

    format!(
        "{program} {} ({hash}{dirty} {build_time})",
        build::PKG_VERSION
    )
}

pub fn build_info() -> BuildInfo {
    BuildInfo {
        pkg_version: build::PKG_VERSION,
        commit: build::SHORT_COMMIT,
        git_clean: build::GIT_CLEAN,
        build_time: build::BUILD_TIME,
    }
}

pub fn print_version(program: &str) {
    println!("{}", version(program));
}
