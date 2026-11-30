use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;

use crate::protocol::{ApnsExtensionDescriptor, ApnsPushRequest, ApnsPushStatus, ServerFrame};

/// Pluggable boundary for the APNs push notification extension.
///
/// M1 ships with [`DisabledApnsProvider`], which advertises no APNs capability
/// and returns a structured `"disabled"` response to any `relay.push` frame.
/// Future milestones can inject a real APNs provider implementing this trait
/// without changing the relay wire protocol version or router architecture.
pub trait ApnsProvider: Send + Sync + Debug {
    /// Returns whether APNs push delivery is enabled on this relay instance.
    fn is_enabled(&self) -> bool;

    /// Returns the optional `extensions.apns` descriptor to include in `relay.result`
    /// when a host registers.
    fn host_descriptor(
        &self,
        host_id: &str,
        requested_apns: bool,
    ) -> Option<ApnsExtensionDescriptor>;

    /// Handles a `relay.push` extension frame from an authenticated host.
    fn handle_push<'a>(
        &'a self,
        host_id: &'a str,
        request: ApnsPushRequest,
    ) -> Pin<Box<dyn Future<Output = ServerFrame> + Send + 'a>>;
}

/// Default M1 APNs extension implementation that cleanly reports APNs as disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledApnsProvider;

impl ApnsProvider for DisabledApnsProvider {
    fn is_enabled(&self) -> bool {
        false
    }

    fn host_descriptor(
        &self,
        _host_id: &str,
        requested_apns: bool,
    ) -> Option<ApnsExtensionDescriptor> {
        if requested_apns {
            Some(ApnsExtensionDescriptor {
                enabled: false,
                challenge: None,
                environments: Vec::new(),
            })
        } else {
            None
        }
    }

    fn handle_push<'a>(
        &'a self,
        _host_id: &'a str,
        request: ApnsPushRequest,
    ) -> Pin<Box<dyn Future<Output = ServerFrame> + Send + 'a>> {
        Box::pin(async move {
            ServerFrame::PushResult {
                request_id: request.request_id,
                status: ApnsPushStatus::Disabled,
                message: Some("APNs push extension is disabled on this relay".to_owned()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_provider_returns_structured_disabled_status() {
        let provider = DisabledApnsProvider;
        assert!(!provider.is_enabled());
        assert_eq!(provider.host_descriptor("a", false), None);
        assert_eq!(
            provider.host_descriptor("a", true),
            Some(ApnsExtensionDescriptor {
                enabled: false,
                challenge: None,
                environments: Vec::new(),
            })
        );

        let response = provider
            .handle_push(
                "host",
                ApnsPushRequest {
                    request_id: Some("req-1".to_owned()),
                    ..Default::default()
                },
            )
            .await;

        assert_eq!(
            response,
            ServerFrame::PushResult {
                request_id: Some("req-1".to_owned()),
                status: ApnsPushStatus::Disabled,
                message: Some("APNs push extension is disabled on this relay".to_owned()),
            }
        );
    }
}
