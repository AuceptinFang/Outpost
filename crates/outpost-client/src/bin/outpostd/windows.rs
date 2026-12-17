use anyhow::Result;
use outpost_client::service::NAME;
use std::{ffi::OsString, time::Duration};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

define_windows_service!(entry, service_main);

pub(super) fn dispatch() -> Result<()> {
    service_dispatcher::start(NAME, entry)?;
    Ok(())
}

fn service_main(_: Vec<OsString>) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut stop = Some(tx);
    let Ok(handle) = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop.take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let status = |state, exit| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    let result: Result<()> = (|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(super::serve(
            super::settings()?,
            || {
                status(ServiceState::Running, 0)?;
                Ok(())
            },
            async {
                let _ = rx.await;
            },
        ))
    })();
    let _ = status(ServiceState::Stopped, u32::from(result.is_err()));
}
