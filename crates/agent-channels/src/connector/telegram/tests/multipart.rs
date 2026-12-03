use super::{FilePart, encode_multipart};
use crate::connector::DeliveryError;

#[test]
fn encode_multipart_accepts_valid_rfc9110_media_types() {
    let cases = [
        (
            "notes.md",
            "text/markdown; charset=utf-8",
            b"# Notes\n".as_slice(),
        ),
        (
            "report.csv",
            "text/csv; charset=utf-8",
            b"a,b\n1,2\n".as_slice(),
        ),
        (
            "notes.txt",
            "text/plain; charset=utf-8",
            b"hello\n".as_slice(),
        ),
        (
            "data.json",
            "application/json; charset=utf-8",
            b"{}".as_slice(),
        ),
        (
            "blob.bin",
            "application/octet-stream",
            b"\x00\x01".as_slice(),
        ),
        (
            "sheet.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            b"PK".as_slice(),
        ),
        (
            "quoted.csv",
            "text/csv; charset=\"utf-8\"",
            b"x,y\n".as_slice(),
        ),
        (
            "multi.csv",
            "text/csv; charset=\"utf-8\"; header=present",
            b"x,y\n".as_slice(),
        ),
        (
            "escaped.txt",
            "text/plain; note=\"quoted \\\"text\\\" with \\\\ and ;\"",
            b"hi".as_slice(),
        ),
        ("compact.csv", "text/csv;charset=utf-8", b"1,2".as_slice()),
        ("ows.csv", "text/csv ; charset=utf-8", b"1,2".as_slice()),
        (
            "empty-quoted.txt",
            "text/plain; note=\"\"",
            b"hi".as_slice(),
        ),
    ];

    for (file_name, content_type, bytes) in cases {
        let (header, body) = encode_multipart(
            "test-boundary",
            [("chat_id", "42".into())],
            FilePart {
                field: "document",
                file_name,
                content_type,
                bytes,
            },
        )
        .unwrap_or_else(|err| panic!("expected {content_type:?} to succeed, got {err:?}"));

        assert_eq!(header, "multipart/form-data; boundary=test-boundary");
        let expected_header = format!(
            "--test-boundary\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{file_name}\"\r\nContent-Type: {content_type}\r\n\r\n"
        );
        assert!(
            body.windows(expected_header.len())
                .any(|window| window == expected_header.as_bytes()),
            "missing Content-Type header for {content_type:?}"
        );
    }
}

#[test]
fn encode_multipart_rejects_malformed_or_injecting_media_types() {
    let cases = [
        "",
        " ",
        "text",
        "/csv",
        "text/",
        "text/csv/extra",
        " text/csv",
        "text/csv ",
        "text/csv; charset=utf-8 ",
        "text /csv",
        "text/ csv",
        "text/csv\r\nX-Injected: true",
        "text/csv; charset=utf-8\r\nX-Injected: true",
        "text/csv; charset=\"utf-8\r\nX-Injected: true\"",
        "text/csv; charset=\"utf-8\\\r\n\"",
        "text/csv\n",
        "text/csv\r",
        "text/csv\0",
        "text/csv; charset=utf-8\0",
        "text/csv;\tcharset=utf-8",
        "text/csv; charset=\"\t\"",
        "text/csv\x07",
        "text/csv\x7f",
        "text/csv;",
        "text/csv; ",
        "text/csv; ; charset=utf-8",
        "text/csv; charset",
        "text/csv; charset=",
        "text/csv; =utf-8",
        "text/csv; charset = utf-8",
        "text/csv; charset=utf 8",
        "text/csv; charset=\"utf-8",
        "text/csv; charset=\"utf-8\\",
        "text/csv; charset=\"utf-8\"extra",
        "text/csv; charset=utf\"8",
        "text/c\u{00e9}sv",
        "text/csv; charset=\"caf\u{00e9}\"",
    ];

    for content_type in cases {
        let err = encode_multipart(
            "test-boundary",
            [("chat_id", "42".into())],
            FilePart {
                field: "document",
                file_name: "report.csv",
                content_type,
                bytes: b"a,b\n",
            },
        )
        .expect_err(&format!("expected {content_type:?} to be rejected"));
        assert_eq!(err, DeliveryError::InvalidMessage, "case: {content_type:?}");
    }
}
