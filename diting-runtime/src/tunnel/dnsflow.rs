use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::connection_limit::BucketKind;
use crate::engine::Engine;
use crate::netstack::UdpDatagram;
use crate::tunnel::gate::FlowContext;
use crate::tunnel::queue::{Event, Events, FlowKey};
use frames::Frames;

mod frames;
pub use frames::take_frame;

pub const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub enum Inbound {
    Data(Vec<u8>),
    Eof,
}

pub async fn serve_udp(
    engine: Arc<Engine>,
    events: Arc<Events>,
    datagram: UdpDatagram,
    context: FlowContext,
) {
    let Some(response) = crate::dns::serve_for_app(&engine, &datagram.payload, &context.app).await
    else {
        return;
    };
    crate::dns::remember_answers(&engine, &datagram.payload, &response);
    let response = crate::dns::fit_udp_response(&datagram.payload, response);
    engine
        .traffic()
        .record(context.uid, 0, response.len() as i64);
    events.push_command(Event::Datagram {
        local: datagram.local,
        peer: datagram.peer,
        payload: response,
    });
}

pub async fn serve_tcp(
    engine: Arc<Engine>,
    events: Arc<Events>,
    flow: FlowKey,
    mut inbound: mpsc::Receiver<Inbound>,
    context: FlowContext,
) {
    let mut buffer: Vec<u8> = Vec::new();
    // Bytes still owed to an oversized frame whose tail has not arrived.
    let mut skip = 0usize;
    loop {
        let next = match tokio::time::timeout(DNS_IDLE_TIMEOUT, inbound.recv()).await {
            Err(_) => break,
            Ok(None) => break,
            Ok(Some(Inbound::Eof)) => break,
            Ok(Some(Inbound::Data(data))) => data,
        };
        buffer.extend_from_slice(&next);

        // A batch yields at most MAX_BATCH_FRAMES; pipelined frames
        // left in the buffer are served by another pass right away
        // instead of waiting for input that may never come.
        let mut frames = Frames::new(&mut buffer, &mut skip);
        loop {
            while let Some(query) = frames.next() {
                if !engine.allow_connection_rate(
                    BucketKind::Query,
                    context.uid,
                    crate::resolver::now_ns(),
                ) {
                    events.push_command(Event::CloseWrite(flow));
                    return;
                }
                let Some(response) = crate::dns::serve_for_app(&engine, query, &context.app).await
                else {
                    continue;
                };
                crate::dns::remember_answers(&engine, query, &response);
                let mut framed = Vec::with_capacity(2 + response.len());
                framed.extend_from_slice(&(response.len() as u16).to_be_bytes());
                framed.extend_from_slice(&response);
                engine.traffic().record(context.uid, 0, framed.len() as i64);
                events.push_command(Event::Write(flow, framed, None));
            }
            if !frames.batch_full() {
                break;
            }
            frames.reset_batch();
        }
    }
    events.push_command(Event::CloseWrite(flow));
}
