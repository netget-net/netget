//! A Produce request's record batches inflate only as far as `MAX_INFLATED_PRODUCE_BYTES`, and
//! decode only as far as `MAX_PRODUCE_RECORDS` records, not as far as the batches say.
//!
//! `kafka-protocol`'s gzip, zstd and lz4 decompressors copy the whole inflated stream into a
//! buffer before a single record is decoded, so a gzip batch of 64 MiB of zeros — about 64 KiB
//! on the wire — cost 64 MiB in the broker, and one request at the 100 MiB request cap could
//! ask for ~100 GiB. And every record decodes into a 176-byte `Record` from as little as 7
//! bytes, compressed or not. The broker decodes through `decode_record_batches`, which inflates
//! through a reader bounded by the request's remaining budget and reads each batch's record
//! count before decoding it. These drive that function directly with batches `kafka-protocol`'s
//! own encoder produced; `fuzz/fuzz_targets/kafka_request.rs` carries the same bomb in its
//! corpus.

use bytes::Bytes;
use netget::server::kafka::kafka_protocol::records::{
    Compression, Record, RecordBatchEncoder, RecordEncodeOptions, TimestampType,
};
use netget::server::kafka::{
    decode_record_batches, BatchError, ProduceBudget, MAX_INFLATED_PRODUCE_BYTES,
    MAX_PRODUCE_HEADERS, MAX_PRODUCE_RECORDS,
};

type Compressor = fn(&mut bytes::BytesMut, &mut Vec<u8>, Compression) -> anyhow::Result<()>;

const CODECS: [Compression; 4] = [
    Compression::Gzip,
    Compression::Zstd,
    Compression::Lz4,
    Compression::Snappy,
];

fn record(offset: i64, value: Option<Bytes>) -> Record {
    Record {
        transactional: false,
        control: false,
        partition_leader_epoch: 0,
        producer_id: -1,
        producer_epoch: -1,
        timestamp_type: TimestampType::Creation,
        offset,
        // The encoder starts a new batch whenever `offset - sequence` changes.
        sequence: offset as i32,
        timestamp: 1_700_000_000_000,
        key: None,
        value,
        headers: Default::default(),
    }
}

fn encode(records: &[Record], compression: Compression) -> Vec<u8> {
    let mut buf = Vec::new();
    RecordBatchEncoder::encode_with_custom_compression::<_, _, Compressor>(
        &mut buf,
        records,
        &RecordEncodeOptions {
            version: 2,
            compression,
        },
        None,
    )
    .expect("test record batch must encode");
    buf
}

/// One batch holding one record of `value_len` zero bytes.
fn batch(value_len: usize, compression: Compression) -> Vec<u8> {
    encode(
        &[record(0, Some(Bytes::from(vec![0u8; value_len])))],
        compression,
    )
}

/// One batch holding `count` empty records — the 7-byte minimum each.
fn many(count: usize, compression: Compression) -> Vec<u8> {
    let records: Vec<Record> = (0..count as i64).map(|i| record(i, None)).collect();
    encode(&records, compression)
}

#[test]
fn a_compressed_batch_inflating_past_the_budget_is_refused_for_every_codec() {
    for compression in CODECS {
        let bomb = batch(MAX_INFLATED_PRODUCE_BYTES * 4, compression);
        assert!(
            bomb.len() < MAX_INFLATED_PRODUCE_BYTES / 4,
            "{compression:?}: the fixture is meant to be small on the wire, got {} bytes",
            bomb.len()
        );
        let mut budget = ProduceBudget::per_request();
        match decode_record_batches(&bomb, &mut budget) {
            Err(BatchError::TooLarge) => {}
            Err(other) => {
                panic!("{compression:?}: refused, but not as too large: {other:?}")
            }
            Ok(records) => panic!(
                "{compression:?}: a {}-byte batch inflated to {} records ({} value bytes) past \
                 the {MAX_INFLATED_PRODUCE_BYTES}-byte budget",
                bomb.len(),
                records.len(),
                records
                    .iter()
                    .map(|r| r.value.as_ref().map_or(0, |v| v.len()))
                    .sum::<usize>()
            ),
        }
    }
}

#[test]
fn the_budget_is_shared_by_every_batch_of_one_request() {
    let third = MAX_INFLATED_PRODUCE_BYTES * 2 / 5;
    let one = batch(third, Compression::Gzip);
    let mut budget = ProduceBudget::per_request();

    let first = decode_record_batches(&one, &mut budget).expect("the first batch fits");
    assert_eq!(first[0].value.as_ref().map(|v| v.len()), Some(third));
    assert!(budget.inflated_bytes < MAX_INFLATED_PRODUCE_BYTES - third);
    decode_record_batches(&one, &mut budget).expect("the second batch still fits");
    assert!(
        matches!(
            decode_record_batches(&one, &mut budget),
            Err(BatchError::TooLarge)
        ),
        "a third batch takes the request past its budget and must be refused"
    );
}

#[test]
fn an_uncompressed_batch_costs_no_inflation_budget() {
    let plain = batch(1024, Compression::None);
    let mut budget = ProduceBudget::per_request();
    let records = decode_record_batches(&plain, &mut budget).expect("plain batch decodes");
    assert_eq!(records.len(), 1);
    assert_eq!(budget.inflated_bytes, MAX_INFLATED_PRODUCE_BYTES);
    assert_eq!(budget.records, MAX_PRODUCE_RECORDS - 1);
}

/// What one single-record batch of `value_len` bytes inflates to: the budget it consumes.
fn inflated_len(value_len: usize, compression: Compression) -> usize {
    let roomy = 1usize << 40;
    let mut budget = ProduceBudget {
        inflated_bytes: roomy,
        records: MAX_PRODUCE_RECORDS,
        headers: MAX_PRODUCE_HEADERS,
    };
    decode_record_batches(&batch(value_len, compression), &mut budget)
        .expect("a probe batch decodes with a budget far above its size");
    roomy - budget.inflated_bytes
}

#[test]
fn a_batch_inflating_to_exactly_the_budget_is_taken_and_one_byte_more_is_refused() {
    for compression in CODECS {
        // A record's framing is a few varints; between 2^21 and 2^28 bytes of value their
        // widths do not change, so the overhead measured at 4 MiB holds at the budget too.
        let probe = 4 * 1024 * 1024;
        let overhead = inflated_len(probe, compression) - probe;
        let exact = MAX_INFLATED_PRODUCE_BYTES - overhead;

        let mut budget = ProduceBudget::per_request();
        let records = match decode_record_batches(&batch(exact, compression), &mut budget) {
            Ok(records) => records,
            Err(other) => panic!(
                "{compression:?}: a batch inflating to exactly {MAX_INFLATED_PRODUCE_BYTES} \
                 bytes must be taken, got {other:?}"
            ),
        };
        assert_eq!(records[0].value.as_ref().map(|v| v.len()), Some(exact));
        assert_eq!(
            budget.inflated_bytes, 0,
            "{compression:?}: the exact fit uses the whole budget"
        );

        let mut budget = ProduceBudget::per_request();
        match decode_record_batches(&batch(exact + 1, compression), &mut budget) {
            Err(BatchError::TooLarge) => {}
            Err(other) => panic!("{compression:?}: one byte over refused as {other:?}"),
            Ok(_) => panic!(
                "{compression:?}: one byte past the {MAX_INFLATED_PRODUCE_BYTES}-byte budget \
                 must be MESSAGE_TOO_LARGE"
            ),
        }
    }
}

#[test]
fn exactly_the_record_bound_is_taken_and_one_record_more_is_refused() {
    for compression in [Compression::None, Compression::Gzip] {
        let mut budget = ProduceBudget::per_request();
        let records =
            match decode_record_batches(&many(MAX_PRODUCE_RECORDS, compression), &mut budget) {
                Ok(records) => records,
                Err(other) => panic!(
                    "{compression:?}: a batch of exactly {MAX_PRODUCE_RECORDS} records must be \
                 taken, got {other:?}"
                ),
            };
        assert_eq!(records.len(), MAX_PRODUCE_RECORDS);
        assert_eq!(
            budget.records, 0,
            "{compression:?}: the exact fit uses the whole bound"
        );

        let mut budget = ProduceBudget::per_request();
        match decode_record_batches(&many(MAX_PRODUCE_RECORDS + 1, compression), &mut budget) {
            Err(BatchError::TooManyRecords) => {}
            Err(other) => panic!("{compression:?}: one record over refused as {other:?}"),
            Ok(records) => panic!(
                "{compression:?}: {} records past the {MAX_PRODUCE_RECORDS}-record bound must \
                 be MESSAGE_TOO_LARGE",
                records.len()
            ),
        }
        assert_eq!(
            budget,
            ProduceBudget::per_request(),
            "{compression:?}: a batch refused on its declared count costs nothing"
        );
    }
}

#[test]
fn the_record_bound_is_shared_by_every_batch_of_one_request() {
    let most = many(MAX_PRODUCE_RECORDS * 3 / 5, Compression::None);
    let mut budget = ProduceBudget::per_request();
    decode_record_batches(&most, &mut budget).expect("the first batch fits");
    assert!(
        matches!(
            decode_record_batches(&most, &mut budget),
            Err(BatchError::TooManyRecords)
        ),
        "a second batch takes the request past its record bound and must be refused"
    );
}

#[test]
fn a_header_declaring_more_records_than_its_bytes_hold_is_corrupt_before_it_is_decoded() {
    // recordsCount says i32::MAX in a batch whose records take 7 bytes, uncompressed and
    // gzip. The CRC is left wrong on purpose: the count is checked before anything is decoded,
    // so the refusal must be the screen's own sentence, not the decoder's CRC or EOF error —
    // and the decoder, which reserves for the count, is never reached.
    for compression in [Compression::None, Compression::Gzip] {
        let mut hostile = many(1, compression);
        hostile[57..61].copy_from_slice(&i32::MAX.to_be_bytes());
        let mut budget = ProduceBudget::per_request();
        match decode_record_batches(&hostile, &mut budget) {
            Err(BatchError::Corrupt(e)) => assert!(
                e.to_string().contains("more than its"),
                "{compression:?}: refused by the decoder, not by the count screen: {e:#}"
            ),
            other => panic!(
                "{compression:?}: a batch declaring i32::MAX records must be CORRUPT_MESSAGE: \
                 {other:?}"
            ),
        }
        assert_eq!(budget, ProduceBudget::per_request(), "{compression:?}");
    }
}

/// One snappy batch holding one record of `value_len` zero bytes, framed the way snappy-java's
/// `SnappyOutputStream` writes it — which is what Apache Kafka's Java client produces: the
/// stream header (`\x82SNAPPY\0`, version 1, compatible version 1), then blocks of a big-endian
/// length and that much raw snappy. librdkafka and `kafka-protocol`'s own encoder write one raw
/// block with no header instead, which is what `batch(_, Compression::Snappy)` builds.
fn xerial_snappy_batch(value_len: usize, block: usize) -> Vec<u8> {
    let frame = move |input: &mut bytes::BytesMut,
                      out: &mut Vec<u8>,
                      _: Compression|
          -> anyhow::Result<()> {
        out.extend_from_slice(&[0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0]);
        out.extend_from_slice(&1i32.to_be_bytes());
        out.extend_from_slice(&1i32.to_be_bytes());
        for chunk in input.chunks(block) {
            let compressed = snap::raw::Encoder::new().compress_vec(chunk)?;
            out.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
            out.extend_from_slice(&compressed);
        }
        Ok(())
    };
    let mut buf = Vec::new();
    RecordBatchEncoder::encode_with_custom_compression(
        &mut buf,
        &[record(0, Some(Bytes::from(vec![0u8; value_len])))],
        &RecordEncodeOptions {
            version: 2,
            compression: Compression::Snappy,
        },
        Some(frame),
    )
    .expect("test record batch must encode");
    buf
}

#[test]
fn a_snappy_batch_in_the_java_clients_stream_framing_decodes() {
    // snappy-java's default block is 32 KiB, so a 100 KiB record crosses several blocks.
    let value_len = 100 * 1024;
    let framed = xerial_snappy_batch(value_len, 32 * 1024);
    let mut budget = ProduceBudget::per_request();
    let records = decode_record_batches(&framed, &mut budget)
        .expect("a snappy batch framed as the Java client frames it must decode");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].value.as_ref().map(|v| v.len()), Some(value_len));
    assert!(
        budget.inflated_bytes <= MAX_INFLATED_PRODUCE_BYTES - value_len,
        "what the blocks inflated to is charged to the request's budget"
    );

    // A raw snappy decoder — all the broker had — cannot read the stream form: the header is
    // not a snappy block.
    let mut stream = vec![
        0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0, 0, 0, 0, 1, 0, 0, 0, 1,
    ];
    let block = snap::raw::Encoder::new().compress_vec(b"record").unwrap();
    stream.extend_from_slice(&(block.len() as u32).to_be_bytes());
    stream.extend_from_slice(&block);
    assert!(snap::raw::Decoder::new().decompress_vec(&stream).is_err());

    // The raw form, as librdkafka writes it, still decodes to the same record.
    let mut budget = ProduceBudget::per_request();
    let raw = decode_record_batches(&batch(value_len, Compression::Snappy), &mut budget)
        .expect("a raw snappy batch decodes");
    assert_eq!(raw[0].value, records[0].value);
}

#[test]
fn a_stream_framed_snappy_batch_is_held_to_the_inflation_budget_across_its_blocks() {
    // The same overhead a raw snappy batch has: the framing changes the compressed bytes only.
    let probe = 4 * 1024 * 1024;
    let overhead = inflated_len(probe, Compression::Snappy) - probe;
    let exact = MAX_INFLATED_PRODUCE_BYTES - overhead;
    let block = 1024 * 1024;

    let mut budget = ProduceBudget::per_request();
    let records = decode_record_batches(&xerial_snappy_batch(exact, block), &mut budget)
        .expect("blocks inflating to exactly the budget in total must be taken");
    assert_eq!(records[0].value.as_ref().map(|v| v.len()), Some(exact));
    assert_eq!(budget.inflated_bytes, 0);

    let mut budget = ProduceBudget::per_request();
    match decode_record_batches(&xerial_snappy_batch(exact + 1, block), &mut budget) {
        Err(BatchError::TooLarge) => {}
        Err(other) => panic!("one byte over, across blocks, refused as {other:?}"),
        Ok(_) => panic!(
            "blocks inflating one byte past the {MAX_INFLATED_PRODUCE_BYTES}-byte budget in \
             total must be MESSAGE_TOO_LARGE"
        ),
    }

    // A stream whose last block is shorter than its declared length is corrupt, not a panic.
    // The batch length and CRC are rewritten so the batch itself is whole and the decoder
    // reaches the blocks.
    let mut cut = xerial_snappy_batch(1024, 512);
    cut.truncate(cut.len() - 3);
    let length = (cut.len() - 12) as i32;
    cut[8..12].copy_from_slice(&length.to_be_bytes());
    let crc = crc32c(&cut[21..]);
    cut[17..21].copy_from_slice(&crc.to_be_bytes());
    let mut budget = ProduceBudget::per_request();
    assert!(
        matches!(
            decode_record_batches(&cut, &mut budget),
            Err(BatchError::Corrupt(_))
        ),
        "a snappy block shorter than its declared length is a corrupt batch"
    );
}

/// CRC-32C (Castagnoli), bitwise: what a v2 record batch carries over everything after it.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// One batch of one record carrying `headers` headers, each with its own key (the decoder keys
/// them in a map, so only distinct keys cost anything) and an empty value, in `compression`.
fn with_headers(headers: usize, compression: Compression) -> Vec<u8> {
    let mut r = record(0, Some(Bytes::from_static(b"v")));
    for i in 0..headers {
        r.headers.insert(
            netget::server::kafka::kafka_protocol::protocol::StrBytes::from_string(format!("h{i}")),
            Some(Bytes::new()),
        );
    }
    encode(&[r], compression)
}

/// `MAX_PRODUCE_HEADERS` on both sides, uncompressed and gzip, counted from the inflated record
/// bytes before the records are decoded, and the decode at the bound timed.
#[test]
fn a_request_decodes_at_most_100_000_record_headers() {
    for compression in [Compression::None, Compression::Gzip] {
        let mut budget = ProduceBudget::per_request();
        let started = std::time::Instant::now();
        let records =
            decode_record_batches(&with_headers(MAX_PRODUCE_HEADERS, compression), &mut budget)
                .unwrap_or_else(|e| {
                    panic!("{compression:?}: exactly the header bound must be taken: {e:?}")
                });
        let took = started.elapsed();
        assert_eq!(records[0].headers.len(), MAX_PRODUCE_HEADERS);
        assert_eq!(
            budget.headers, 0,
            "{compression:?}: the exact fit uses the whole bound"
        );
        assert!(
            took < std::time::Duration::from_secs(10),
            "{compression:?}: decoding 100000 headers took {took:?}"
        );

        let mut budget = ProduceBudget::per_request();
        match decode_record_batches(
            &with_headers(MAX_PRODUCE_HEADERS + 1, compression),
            &mut budget,
        ) {
            Err(BatchError::TooManyHeaders) => {}
            Err(other) => panic!("{compression:?}: one header over refused as {other:?}"),
            Ok(_) => panic!(
                "{compression:?}: one header past the {MAX_PRODUCE_HEADERS}-header bound must be \
                 MESSAGE_TOO_LARGE"
            ),
        }
    }

    // The bound is the request's: two batches of 60 000 headers each are refused at the second.
    let half = with_headers(60_000, Compression::None);
    let mut budget = ProduceBudget::per_request();
    decode_record_batches(&half, &mut budget).expect("the first batch fits");
    assert!(
        matches!(
            decode_record_batches(&half, &mut budget),
            Err(BatchError::TooManyHeaders)
        ),
        "a second batch takes the request past its header bound and must be refused"
    );
}

/// A header whose value is null. Kafka writes it as length -1, and so does `kafka-protocol`'s
/// encoder, but the crate's decoder reads only -2 as null and took -1 for a length, so every
/// batch carrying one was refused as corrupt. The broker rewrites the null to the form the
/// decoder reads; the header must come back null, beside a non-null one, uncompressed and gzip.
#[test]
fn a_record_header_with_a_null_value_decodes_as_null() {
    use netget::server::kafka::kafka_protocol::protocol::StrBytes;
    for compression in [Compression::None, Compression::Gzip] {
        let mut r = record(0, Some(Bytes::from_static(b"v")));
        r.headers.insert(StrBytes::from_static_str("absent"), None);
        r.headers.insert(
            StrBytes::from_static_str("present"),
            Some(Bytes::from_static(b"yes")),
        );
        let batch = encode(&[r], compression);
        let mut budget = ProduceBudget::per_request();
        let records = decode_record_batches(&batch, &mut budget).unwrap_or_else(|e| {
            panic!("{compression:?}: a record with a null header value must decode: {e:?}")
        });
        let headers = &records[0].headers;
        assert_eq!(headers.len(), 2, "{compression:?}");
        assert_eq!(
            headers.get(&StrBytes::from_static_str("absent")),
            Some(&None),
            "{compression:?}"
        );
        assert_eq!(
            headers.get(&StrBytes::from_static_str("present")),
            Some(&Some(Bytes::from_static(b"yes"))),
            "{compression:?}"
        );
        assert_eq!(budget.headers, MAX_PRODUCE_HEADERS - 2);
    }
}
