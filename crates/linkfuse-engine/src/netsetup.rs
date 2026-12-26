//! Why Windows could not make the virtual adapter: a known reason is a disabled Windows service.
//! LinkFuse only says so. It never changes the service.

use crate::pairing_record::reg;
use linkfuse_tun::SystemError;
use std::io;

const KEY: &str = r"SYSTEM\CurrentControlSet\Services\NetSetupSvc";
/// `Start` of a service that Windows never starts.
const DISABLED: u32 = 4;

const ADVICE: &str = "Windows' service \"Network Setup Service\" (NetSetupSvc) is disabled, and that may be the reason. \
    Some PC optimizers do that. To allow it again, run this as administrator, then start LinkFuse: \
    sc.exe config NetSetupSvc start= demand";

/// How Windows starts the service.
pub(crate) fn start_type() -> io::Result<u32> {
    reg(reg(windows_registry::LOCAL_MACHINE.open(KEY))?.get_u32("Start"))
}

/// What to add to `error`. `start` is asked only when the adapter could not be made; without a
/// clear answer there is no guess.
fn advice(error: &SystemError, start: impl FnOnce() -> io::Result<u32>) -> Option<&'static str> {
    let disabled = matches!(error, SystemError::Adapter(_)) && start().is_ok_and(|start| start == DISABLED);
    disabled.then_some(ADVICE)
}

/// `error` with the advice at its end, if there is any.
pub(crate) fn explain(error: SystemError, start: impl FnOnce() -> io::Result<u32>) -> SystemError {
    match (advice(&error, start), error) {
        (Some(advice), SystemError::Adapter(why)) => SystemError::Adapter(io::Error::other(format!("{why}. {advice}"))),
        (_, error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed() -> SystemError {
        SystemError::Adapter(io::Error::other("the setup failed"))
    }

    #[test]
    fn a_disabled_service_is_named_only_when_the_adapter_failed() {
        assert_eq!(advice(&failed(), || Ok(4)), Some(ADVICE));
        for start in [0, 1, 2, 3, 5] {
            assert_eq!(advice(&failed(), || Ok(start)), None, "{start}");
        }
        for unknown in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            assert_eq!(advice(&failed(), || Err(unknown.into())), None, "{unknown:?}");
        }
        assert_eq!(advice(&SystemError::NotElevated, || panic!("not read")), None);
    }

    /// As the window and the console show it.
    #[test]
    fn the_advice_comes_after_the_reason() {
        let text = |start| format!("{:#}", anyhow::Error::new(explain(failed(), || Ok(start))).context("starting"));
        let plain = "starting: cannot create the LinkFuse virtual adapter: the setup failed";
        assert_eq!(text(3), plain);
        assert_eq!(text(4), format!("{plain}. {ADVICE}"));
        assert!(matches!(explain(SystemError::NotElevated, || Ok(4)), SystemError::NotElevated));
    }
}
