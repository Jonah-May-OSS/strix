//! Test the HTTP client's real handshake against a loopback-only TLS peer.
use crate::tracker::tls_config;
use rustls::{
    crypto::aws_lc_rs::{default_provider, kx_group},
    pki_types::PrivatePkcs8KeyDer,
    NamedGroup, ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::Arc,
    time::Duration,
};
use ureq::tls::{Certificate, RootCerts};

fn negotiate(strict: bool, classical_only: bool, trust: bool) -> Option<NamedGroup> {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut provider = default_provider();
    if classical_only {
        provider.kx_groups = vec![kx_group::X25519];
    }
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key.into())
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let timeout = Some(Duration::from_secs(5));
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(timeout).unwrap();
        let connection = ServerConnection::new(Arc::new(server)).unwrap();
        let mut tls = StreamOwned::new(connection, socket);
        let mut input = BufReader::new(&mut tls);
        loop {
            let mut line = String::new();
            if input.read_line(&mut line).ok()? == 0 {
                return None;
            }
            if line == "\r\n" {
                break;
            }
        }
        let group = tls.conn.negotiated_key_exchange_group()?.name();
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        tls.flush().unwrap();
        Some(group)
    });
    let mut config = tls_config(strict);
    if trust {
        config = config.root_certs(RootCerts::new_with_certs(&[
            Certificate::from_der(&der).to_owned()
        ]));
    }
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(timeout)
        .tls_config(config.build())
        .build()
        .new_agent();
    let response = agent.get(format!("https://{addr}/")).call();
    let group = peer.join().unwrap();
    assert_eq!(response.is_ok(), group.is_some());
    group
}

#[test]
fn hybrid_preferred_and_required() {
    assert_eq!(
        negotiate(false, false, true),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        negotiate(true, false, true),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(negotiate(false, true, true), Some(NamedGroup::X25519));
    assert_eq!(negotiate(true, true, true), None);
    assert_eq!(negotiate(true, false, false), None);
}
