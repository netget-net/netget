//! What the gpsd server reads out of a handler's NMEA sentences, and what it refuses: the
//! checksum (computed when left off, checked when given), the 82-character and 16-sentence
//! bounds on both sides, and malformed fields.
use super::wire_test::MUNICH;
use netget::server::gpsd::nmea::{checksum, normalize, Fix, MAX_SENTENCES, MAX_SENTENCE_LEN};
use serde_json::json;

fn owned(sentences: &[&str]) -> Vec<String> {
    sentences.iter().map(|s| s.to_string()).collect()
}

/// A sentence whose body pads to exactly `length` characters with its checksum.
fn sentence_of_length(length: usize) -> String {
    let head = "GPTXT,01,01,02,";
    let body = format!("{head}{}", "A".repeat(length - head.len() - 4));
    format!("${body}*{:02X}", checksum(&body))
}

#[test]
fn a_full_fix_reads_into_tpv_and_sky() {
    let fix = Fix::parse(&owned(&MUNICH)).unwrap();
    assert_eq!(fix.mode, 3);
    assert_eq!(fix.sentences, owned(&MUNICH));
    let tpv = serde_json::Value::Object(fix.tpv("/dev/gps0"));
    super::wire_test::assert_munich_tpv(&tpv, "/dev/gps0");
    assert_eq!(tpv["geoidSep"], 46.9);
    super::wire_test::assert_munich_sky(&serde_json::Value::Object(fix.sky("/dev/gps0")));
}

#[test]
fn the_mode_follows_gsa_then_gga_then_rmc() {
    let rmc_void = "$GPRMC,123520.00,V,,,,,,,141226,,,N*78";
    let fix = Fix::parse(&owned(&[rmc_void])).unwrap();
    assert_eq!(fix.mode, 1);
    let tpv = serde_json::Value::Object(fix.tpv("d"));
    assert_eq!(
        tpv["time"], "2026-12-14T12:35:20.000Z",
        "time without a fix"
    );
    assert!(tpv.get("lat").is_none());
    // RMC valid alone is a 2D fix; southern and eastern hemispheres carry their signs.
    let south = "$GPRMC,081836.50,A,3751.65,S,14507.36,E,000.0,360.0,141226,011.3,E*41";
    let fix = Fix::parse(&owned(&[south])).unwrap();
    assert_eq!(fix.mode, 2);
    let tpv = serde_json::Value::Object(fix.tpv("d"));
    assert_eq!(tpv["lat"], -37.860833333);
    assert_eq!(tpv["lon"], 145.122666667);
    assert_eq!(tpv["time"], "2026-12-14T08:18:36.500Z");
    assert!(tpv.get("alt").is_none(), "no altitude in 2D");
    // GGA without a date: a position and an altitude, but no time.
    let fix = Fix::parse(&owned(&[MUNICH[1]])).unwrap();
    assert_eq!(fix.mode, 3);
    assert_eq!(fix.time, None);
    // GSA saying 2D wins over GGA's altitude.
    let gsa_2d = normalize("$GPGSA,A,2,04,05,,,,,,,,,,,2.5,1.3,2.1").unwrap();
    let fix = Fix::parse(&[MUNICH[1].to_string(), gsa_2d]).unwrap();
    assert_eq!(fix.mode, 2);
    assert!(serde_json::Value::Object(fix.tpv("d")).get("alt").is_none());
    // VTG supplies course and speed when RMC does not.
    let vtg = normalize("$GPVTG,054.7,T,034.4,M,005.5,N,010.2,K").unwrap();
    let fix = Fix::parse(&[MUNICH[1].to_string(), vtg]).unwrap();
    assert_eq!(fix.track, Some(54.7));
    assert_eq!(
        serde_json::Value::Object(fix.tpv("d"))["speed"],
        json!(2.829)
    );
}

#[test]
fn the_checksum_is_computed_when_left_off_and_checked_when_given() {
    let bare = MUNICH[2].split('*').next().unwrap();
    assert_eq!(normalize(bare).unwrap(), MUNICH[2]);
    // A checksum with a hex letter: given in lower case, it is accepted and written upper.
    let lettered = "$GPVTG,054.7,T,034.4,M,005.5,N,010.0,K*4A";
    assert_eq!(
        normalize(&lettered.replace("*4A", "*4a")).unwrap(),
        lettered,
        "hex digits in either case"
    );
    assert!(normalize(&lettered.replace("*4A", "*4B")).is_err());
    for wrong in [
        MUNICH[2].replace("*39", "*38"),
        MUNICH[2].replace("*39", "*3"),
        MUNICH[2].replace("*39", "*+9"),
        MUNICH[2].replace("$", ""),
        format!("{}\r", MUNICH[2]),
        MUNICH[2].replace("GPGSA", "gpgsa"),
        format!("{}{}", MUNICH[2], MUNICH[3]),
    ] {
        assert!(normalize(&wrong).is_err(), "{wrong:?} is refused");
        assert!(Fix::parse(&[wrong]).is_err());
    }
}

#[test]
fn the_sentence_length_bound_admits_82_and_refuses_83() {
    let at_limit = sentence_of_length(MAX_SENTENCE_LEN);
    assert_eq!(at_limit.len(), 82);
    assert_eq!(normalize(&at_limit).unwrap(), at_limit);
    assert!(Fix::parse(&[at_limit]).is_ok());
    let over = sentence_of_length(MAX_SENTENCE_LEN + 1);
    assert!(normalize(&over).is_err());
    assert!(Fix::parse(&[over]).is_err());
}

#[test]
fn the_sentence_count_bound_admits_16_and_refuses_17() {
    let many = |n: usize| vec![MUNICH[0].to_string(); n];
    assert!(Fix::parse(&many(MAX_SENTENCES)).is_ok());
    assert!(Fix::parse(&many(MAX_SENTENCES + 1)).is_err());
    assert!(Fix::parse(&[]).is_err());
}

#[test]
fn malformed_fields_refuse_the_answer() {
    for body in [
        "GPRMC,123519.00,X,4807.038,N,01131.000,E,022.4,084.4,141226,003.1,W",
        "GPRMC,123519.00,A,4807.038,Q,01131.000,E,022.4,084.4,141226,003.1,W",
        "GPRMC,123519.00,A,4867.038,N,01131.000,E,022.4,084.4,141226,003.1,W",
        "GPRMC,123519.00,A,9107.038,N,01131.000,E,022.4,084.4,141226,003.1,W",
        "GPRMC,123519.00,A,4807.038,N,,E,022.4,084.4,141226,003.1,W",
        "GPRMC,253519.00,A,4807.038,N,01131.000,E,022.4,084.4,141226,003.1,W",
        "GPRMC,123519.00,A,4807.038,N,01131.000,E,fast,084.4,141226,003.1,W",
        "GPRMC,123519.00,A,4807.038,N,01131.000,E,022.4,084.4,311326,003.1,W",
        "GPRMC,123519.00,A,4807.038,N,01131.000,E,inf,084.4,141226,003.1,W",
        "GPRMC,123519.00,A",
        "GPGGA,123519.00,4807.038,N,01131.000,E,12,08,0.9,545.4,M,46.9,M,,",
        "GPGSA,A,4,04,05,,09,12,,,24,,,,,2.5,1.3,2.1",
        "GPGSV,1,1,01,04,95,083,46",
        "GPGSV,1,1,01,04,40,360,46",
    ] {
        let sentence = format!("${body}");
        assert!(
            Fix::parse(std::slice::from_ref(&sentence)).is_err(),
            "{sentence} is refused"
        );
    }
}

#[test]
fn the_satellite_bound_admits_64_and_refuses_65() {
    let gsv = |first: u16| {
        let sats: Vec<String> = (first..first + 4)
            .map(|p| format!("{p:03},10,100,30"))
            .collect();
        normalize(&format!("$GPGSV,9,1,99,{}", sats.join(","))).unwrap()
    };
    let list = |count: u16| (0..count / 4).map(|i| gsv(1 + i * 4)).collect::<Vec<_>>();
    let fix = Fix::parse(&list(64)[..16]).unwrap();
    assert_eq!(fix.satellites.len(), 64);
    // A 65th satellite needs a 17th sentence, which the count bound already refuses; the
    // satellite bound itself is reached through repeats being replaced, not appended.
    let mut repeated = list(64)[..15].to_vec();
    repeated.push(gsv(1));
    assert_eq!(Fix::parse(&repeated).unwrap().satellites.len(), 60);
}
