//! `netget::server::scep::message` — the PKIOperation decoder a SCEP requester reaches with its
//! first request, before anything about it has been checked.
//!
//! Every pkiMessage is BER/DER all the way down: the SignedData, the certificates it carries,
//! the signed attributes, then (after decryption) the pkcsPKIEnvelope and the PKCS#10 or
//! IssuerAndSerialNumber inside it. RustCrypto's `der` decodes nested values recursively, so
//! the defence is `screen`: a byte cap (`MAX_MESSAGE_BYTES`) and the iterative `der_depth`
//! walk (`MAX_DEPTH`), applied before every typed decode. The corpus carries `depth_bomb` and
//! `signed_data_depth_bomb` (20,000 nested SEQUENCEs, bare and as a SignedData's content),
//! `at_depth_limit` and `past_depth_limit` (32 and 33 deep), lengths that lie, and a real
//! PKCSReq from sscep 0.10.0 whose signer certificate has a 32-octet serial.
//!
//! The fuzzer cannot decrypt an envelope, so the decoders that read decrypted content
//! (`read_issuer_and_subject`, `read_issuer_and_serial`, `read_certs_only`, `Csr::parse`) are
//! driven on the raw input too, which is the same bytes they would see from a requester that
//! encrypted them to the CA. The contract asserted: `der_depth` is deterministic and never
//! reports more than its limit; every screened decoder refuses what `screen` refuses.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::est::csr::Csr;
use netget::server::scep::message::{
    der_depth, envelope_cipher, read_certs_only, read_envelope, read_issuer_and_serial,
    read_issuer_and_subject, screen, self_signed, PkiMessage, MAX_DEPTH,
};

fn decoded(data: &[u8]) {
    let Ok(message) = PkiMessage::decode(data) else {
        return;
    };
    if let Some(cert) = message.signer_certificate() {
        let _ = self_signed(cert);
        let _ = message.verify(&cert.tbs_certificate.subject_public_key_info);
    }
    let _ = message.digest_name();
    if let Some(content) = &message.content {
        if let Ok(envelope) = read_envelope(content) {
            let _ = envelope_cipher(&envelope);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let depth = der_depth(data, MAX_DEPTH);
    if let Ok(d) = &depth {
        assert!(*d <= MAX_DEPTH, "der_depth reported {d} past its limit");
    }
    assert_eq!(depth.is_ok(), der_depth(data, MAX_DEPTH).is_ok());
    let screened = screen(data).is_ok();

    decoded(data);
    for accepted in [
        PkiMessage::decode(data).is_ok(),
        read_envelope(data).is_ok(),
        read_issuer_and_subject(data).is_ok(),
        read_issuer_and_serial(data).is_ok(),
        read_certs_only(data).is_ok(),
    ] {
        assert!(
            screened || !accepted,
            "a decoder accepted what screen refused"
        );
    }
    // The server parses the decrypted PKCS#10 only after `screen` accepted it.
    if screened {
        let _ = Csr::parse(data);
    }
});
