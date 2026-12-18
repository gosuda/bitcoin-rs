use std::io::{self, Read};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin_rs_consensus::latch::LatchWriter;
use bitcoin_rs_wire::{Auth, Handler, RpcServer, context::Context};
use log::{Level, LevelFilter, Log, Metadata, Record};

struct HttpDiagnostics(AtomicBool);

impl Log for HttpDiagnostics {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() == Level::Debug && metadata.target() == "bitcoin_rs_wire::server"
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn flush(&self) {}
}

#[test]
fn http_logger_observes_an_idle_timeout_but_not_an_orderly_close() -> io::Result<()> {
    static HTTP: HttpDiagnostics = HttpDiagnostics(AtomicBool::new(false));
    tracing::subscriber::set_global_default(tracing::subscriber::NoSubscriber::default())
        .map_err(io::Error::other)?;
    log::set_logger(&HTTP).map_err(io::Error::other)?;
    log::set_max_level(LevelFilter::Debug);

    for shutdown in [Some(Shutdown::Write), None] {
        let server = RpcServer::bind(
            "127.0.0.1:0",
            Arc::new(Auth::basic("test", "unused")),
            Arc::new(Handler::new(Arc::new(Context::new()))),
            4,
            Duration::from_millis(100),
            false,
        )?;
        let mut client = TcpStream::connect(server.local_addr()?)?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        if let Some(how) = shutdown {
            client.shutdown(how)?;
        }
        let stop = LatchWriter::new();
        let reader = stop.reader();
        let worker = std::thread::spawn(move || server.serve_with_shutdown(reader));
        let eof = client.read(&mut [0]);
        stop.trigger();
        worker
            .join()
            .map_err(|_| io::Error::other("listener panicked"))??;
        assert_eq!(eof?, 0);
        assert_eq!(HTTP.0.swap(false, Ordering::SeqCst), shutdown.is_none());
    }
    Ok(())
}
