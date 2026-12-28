//! Fetches one file over HTTP/0.9 with noq, over one or two paths.
//! Built as an example inside the noq source tree (.github/workflows/measure-noq.yml).
//!
//!   mp <server> <remote,local of path 1 | -> <event> <path> <out file> <qlog dir> <ca.der>
//!
//! ca.der is the only root the server's certificate may come from.
//! event, 1.5 seconds after the request: none, close0 (abandon path 0) or
//! keyupdate. Prints what noq counted per path; a script compares that with
//! the capture.

use std::{io::Write, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, anyhow, bail};
use noq::{ClientConfig, Endpoint, FourTuple, Path, PathId, PathStatus, TransportConfig};
use proto::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use tokio_stream::StreamExt;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [server, second, event, path, out, qlog, ca] = a.as_slice() else {
        bail!("seven arguments wanted");
    };

    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(ca)?))?;
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"hq-interop".to_vec()];
    let mut transport = TransportConfig::default();
    transport
        // Not the server's number, so the qlog shows whose limit it is.
        .max_concurrent_multipath_paths(6)
        // A dead path is abandoned after three seconds of silence.
        .default_path_max_idle_timeout(Some(Duration::from_secs(3)))
        .default_path_keep_alive_interval(Some(Duration::from_millis(500)))
        .qlog_from_path(qlog, "noq");
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    let endpoint = Endpoint::client("0.0.0.0:0".parse::<SocketAddr>()?)?;
    endpoint.set_default_client_config(config);

    let conn = endpoint.connect(server.parse()?, "localhost")?.await?;
    println!("multipath {}", conn.is_multipath_enabled());
    let mut events = conn.path_events();
    tokio::spawn(async move {
        while let Some(e) = events.next().await {
            println!("event {e:?}");
        }
    });
    let first = conn
        .path(PathId::ZERO)
        .ok_or_else(|| anyhow!("no path 0"))?;
    let mut paths: Vec<Path> = vec![first];
    conn.handshake_confirmed().await?;
    if let Some((remote, local)) = second.split_once(',') {
        let four = FourTuple::new(remote.parse()?, Some(local.parse()?));
        paths.push(conn.open_path(four, PathStatus::Available).await?);
    }

    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(format!("GET {path}\r\n").as_bytes()).await?;
    send.finish()?;
    let (c, event, zero) = (conn.clone(), event.clone(), conn.path(PathId::ZERO));
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        match event.as_str() {
            "close0" => println!("close path 0: {:?}", zero.map(|p| p.close())),
            "keyupdate" => c.force_key_update(),
            _ => {}
        }
    });

    let mut file = std::fs::File::create(out)?;
    while let Some(chunk) = recv.read_chunk(usize::MAX).await? {
        file.write_all(&chunk)?;
    }
    conn.close(0u32.into(), b"done");
    endpoint.wait_all_draining().await;
    for p in &paths {
        let s = p.stats();
        println!(
            "path {} rx_bytes {} rx_datagrams {}",
            p.id(),
            s.udp_rx.bytes,
            s.udp_rx.datagrams
        );
        println!("path {} frames_rx {:?}", p.id(), s.frame_rx);
        println!("path {} frames_tx {:?}", p.id(), s.frame_tx);
    }
    println!("closed {:?}", conn.close_reason());
    Ok(())
}
