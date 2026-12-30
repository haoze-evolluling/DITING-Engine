use std::sync::Arc;

use crate::engine::Engine;
use crate::mitm::cancel::{wait_cancelled, Cancel};
use crate::mitm::http::Protocol;
use crate::mitm::limits::MitmLimits;
use crate::mitm::stream::ClientStream;
use crate::tunnel::gate::FlowContext;
use crate::tunnel::queue::FlowKey;
use crate::tunnel::stats::TunnelCounters;

#[derive(Clone, Copy)]
pub(crate) struct RelayPeek<'a> {
    pub(crate) engine: &'a Arc<Engine>,
    pub(crate) counters: &'a Arc<TunnelCounters>,
    pub(crate) flow: FlowKey,
    pub(crate) context: &'a FlowContext,
    pub(crate) cancel: &'a Cancel,
    pub(crate) limits: &'a MitmLimits,
    pub(crate) protocol: Protocol,
}

impl RelayPeek<'_> {
    pub(crate) async fn run(self, hostname: Option<&str>, stream: ClientStream) {
        let RelayPeek {
            engine,
            counters,
            flow,
            context,
            cancel,
            limits,
            protocol,
        } = self;
        let mut stream = stream;
        if let Some(host) = hostname {
            if let Some(reason) = super::handler::blocked_reason(engine, host, &context.app) {
                if let Some(mitm) = engine.mitm_state().session() {
                    super::handler::log_http(
                        engine,
                        &mitm,
                        &context.app,
                        host,
                        protocol.name(),
                        "blocked",
                        &reason,
                    );
                } else {
                    engine.mitm_state().settings().log_http(
                        &context.app,
                        host,
                        protocol.name(),
                        "blocked",
                        &reason,
                    );
                }
                stream.close_write();
                return;
            }
        }
        let key = flow.key;
        let abort_handle = stream.abort_handle();
        let route = engine.outbound().route_for(context.uid);
        let upstream = tokio::select! {
            _ = wait_cancelled(cancel) => {
                abort_handle.abort();
                return;
            }
            upstream = super::handler::dial_upstream(
                engine,
                counters,
                key,
                context.uid,
                route,
                hostname,
                limits.upstream_connect_timeout(),
            ) => upstream,
        };
        let upstream = match upstream {
            Ok(upstream) => upstream,
            Err(_) => {
                abort_handle.abort();
                return;
            }
        };
        let (mut upstream_read, mut upstream_write) = upstream.into_split();
        let (mut client_read, mut client_write) = tokio::io::split(stream);
        let upstream_leg = async {
            let copied = tokio::io::copy(&mut client_read, &mut upstream_write).await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut upstream_write).await;
            copied.is_ok()
        };
        let client_leg = async {
            let copied = tokio::io::copy(&mut upstream_read, &mut client_write).await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_write).await;
            copied.is_ok()
        };
        let forwarded = tokio::select! {
            _ = wait_cancelled(cancel) => {
                abort_handle.abort();
                return;
            }
            (forwarded, _) = async { tokio::join!(upstream_leg, client_leg) } => forwarded,
        };
        let _ = forwarded;
        abort_handle.close_write();
    }
}
