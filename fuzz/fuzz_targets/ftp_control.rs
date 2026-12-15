//! `netget::server::ftp::control::ControlReader` and `netget::server::ftp::data::answer_setup` —
//! the FTP control connection, pre-authentication.
//!
//! Everything a client sends before `USER` goes through these two: the line framing (the 8 KiB
//! line bound, Telnet `IAC` removal, the `ABOR\r` urgent-data special case) and the commands the
//! server answers itself without a handler (`TYPE`, `MODE`, `STRU`, `REST`, `PBSZ`, `PROT`,
//! `PORT`, `EPRT`, with the bounce guard). `PASV` and `EPSV` are left out: they bind a listener,
//! which is not parsing. FTP has no nesting, so the corpus's depth bomb (thousands of nested
//! brackets and `IAC` sequences in one line) is there to hold the line bound, not a recursion.
//!
//! The input is the whole of what a peer sent before closing; a reader over it yields lines
//! until `Eof`, and every line must account for the bytes it took.

#![no_main]

use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use netget::server::ftp::control::{CommandLine, ControlReader};
use netget::server::ftp::data::{
    answer_setup, from_network_ascii, to_network_ascii, ControlEnds, DataState, Verb,
};
use netget::server::ftp::MAX_COMMAND_LINE;

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let ends = ControlEnds {
        bind_ip: IpAddr::from([127, 0, 0, 1]),
        local: SocketAddr::from(([127, 0, 0, 1], 21)),
        peer: SocketAddr::from(([127, 0, 0, 1], 40000)),
    };
    let mut state = DataState::default();
    // `PBSZ` and `PROT` are answered differently once `AUTH TLS` has succeeded, which the
    // reader cannot reach without a handshake; the input's length picks the state.
    state.control_tls = data.len() % 2 == 1;
    let mut reader = ControlReader::from_received(data);
    let mut taken = 0usize;
    // Every call takes at least one byte or ends, so this terminates; the bound is a backstop.
    for _ in 0..=data.len() + 1 {
        let Some((outcome, n)) = reader.take_line(MAX_COMMAND_LINE) else {
            panic!("a reader with no socket must never wait");
        };
        taken += n;
        assert!(
            taken <= data.len(),
            "lines took {taken} of {} bytes",
            data.len()
        );
        let line = match outcome {
            CommandLine::Eof => return,
            CommandLine::TooLong => continue,
            CommandLine::Line(line) => line,
        };
        assert!(n <= MAX_COMMAND_LINE, "a {n}-byte line passed the bound");
        let command = line.trim();
        let verb = Verb::of(command);
        if verb.is_setup() && !matches!(verb, Verb::Pasv | Verb::Epsv) {
            let reply = runtime().block_on(answer_setup(verb, command, &mut state, &ends));
            assert!(reply.reply.ends_with("\r\n"), "{:?}", reply.reply);
            assert!(
                !reply.reply.trim_end().contains(['\r', '\n']),
                "a setup reply spans lines: {:?}",
                reply.reply
            );
            let code = reply.reply.get(..3).unwrap_or("");
            assert!(
                code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()),
                "a setup reply without a code: {:?}",
                reply.reply
            );
        }
        // A STOR in TYPE A goes through the NVT-ASCII decoder, a RETR through the encoder.
        let decoded = from_network_ascii(line.as_bytes());
        assert!(decoded.len() <= line.len());
        let encoded = to_network_ascii(&decoded);
        assert!(encoded.len() <= decoded.len() * 2);
    }
    panic!("the reader never reported Eof");
});
