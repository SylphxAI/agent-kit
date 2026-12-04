//! Multipart wire encoding; callers own source admission, limits and I/O.

use super::bot_api::media_method;
use super::markdown_to_telegram_html;
use crate::connector::DeliveryError;

pub struct FilePart<'a> {
    pub field: &'a str,
    pub file_name: &'a str,
    pub content_type: &'a str,
    pub bytes: &'a [u8],
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn after_token(input: &str) -> Option<&str> {
    let len = input.bytes().take_while(|&b| is_tchar(b)).count();
    (len != 0).then(|| &input[len..])
}

fn after_parameter_value(input: &str) -> Option<&str> {
    let Some(quoted) = input.strip_prefix('"') else {
        return after_token(input);
    };
    let mut bytes = quoted.bytes().enumerate();
    while let Some((index, b)) = bytes.next() {
        match b {
            b'"' => return Some(&quoted[index + 1..]),
            b'\\' => {
                let (_, escaped) = bytes.next()?;
                if !(b' '..=b'~').contains(&escaped) {
                    return None;
                }
            }
            b' '..=b'~' => {}
            _ => return None,
        }
    }
    None
}

/// RFC 9110 §§5.6.2, 5.6.4, 5.6.6, 8.3.1 syntax for a generated multipart
/// Content-Type: each semicolon must introduce a parameter. Only ASCII space
/// is accepted as OWS, and quoted values must be printable ASCII. No control
/// bytes (including HTAB) or obsolete non-ASCII text reach the header.
fn is_valid_media_type(value: &str) -> bool {
    let Some(mut rest) = after_token(value)
        .and_then(|input| input.strip_prefix('/'))
        .and_then(after_token)
    else {
        return false;
    };
    while !rest.is_empty() {
        let Some(next) = rest
            .trim_start_matches(' ')
            .strip_prefix(';')
            .and_then(|input| after_token(input.trim_start_matches(' ')))
            .and_then(|input| input.strip_prefix('='))
            .and_then(after_parameter_value)
        else {
            return false;
        };
        rest = next;
    }
    true
}

/// Encode form fields and one bounded file. Use a fresh, unpredictable boundary
/// per request; it must be an unquoted ASCII token.
pub fn encode_multipart<'a>(
    boundary: &str,
    fields: impl IntoIterator<Item = (&'a str, String)>,
    file: FilePart<'_>,
) -> Result<(String, Vec<u8>), DeliveryError> {
    let mut op = super::super::Operation::start("telegram", "multipart.encode");
    op.details().metric("upload_bytes", file.bytes.len() as f64);
    let result = encode(boundary, fields, file);
    op.result(result, DeliveryError::completion)
}

/// Execute one upload through the host transport. The operation includes
/// encoding, transport, and acknowledgement; it never includes file contents.
pub async fn upload_multipart<'a, I>(
    transport: &dyn crate::connector::ChannelTransport,
    token: &crate::connector::Secret,
    method: &str,
    boundary: &str,
    fields: I,
    file: FilePart<'_>,
) -> Result<(), DeliveryError>
where
    I: IntoIterator<Item = (&'a str, String)> + Send,
{
    use crate::connector::{ChannelKind, Completion, DeliveryRequest, Operation, outbound};
    let mut op = Operation::start("telegram", "multipart.upload");
    op.details().metric("upload_bytes", file.bytes.len() as f64);
    let mut status = None;
    let result = op
        .scope(async {
            let path = super::bot_api_path(token, method)?;
            let (content_type, body) = encode(boundary, fields, file)?;
            let response = transport
                .post(DeliveryRequest {
                    correlation: agent_telemetry::Correlation::current(),
                    channel: ChannelKind::Telegram,
                    path,
                    headers: Vec::new(),
                    query: Vec::new(),
                    content_type,
                    body,
                })
                .await?;
            status = Some(response.status);
            outbound::check_response(ChannelKind::Telegram, &response)
        })
        .await;
    let mut end = result
        .as_ref()
        .err()
        .map_or(Completion::OK, DeliveryError::completion);
    end.status_code = status;
    op.finish(end);
    result
}

fn encode<'a>(
    boundary: &str,
    fields: impl IntoIterator<Item = (&'a str, String)>,
    file: FilePart<'_>,
) -> Result<(String, Vec<u8>), DeliveryError> {
    let name = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !(1..=70).contains(&boundary.len())
        || !boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !name(file.field)
        || !is_valid_media_type(file.content_type)
    {
        return Err(DeliveryError::InvalidMessage);
    }
    let file_name = file
        .file_name
        .replace('"', "%22")
        .replace('\\', "%5C")
        .replace(char::is_control, "_");
    let mut payload = Vec::with_capacity(file.bytes.len() + 1024);
    for (field, value) in fields {
        if !name(field) {
            return Err(DeliveryError::InvalidMessage);
        }
        payload.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"\r\n\r\n{value}\r\n").as_bytes());
    }
    payload.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"; filename=\"{file_name}\"\r\nContent-Type: {}\r\n\r\n", file.field, file.content_type).as_bytes());
    payload.extend_from_slice(file.bytes);
    payload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), payload))
}

/// Prepare the fixed Bot API method, file part name, and text fields. An
/// explicit reply field can be added by the host for each delivery attempt.
pub fn media_upload_fields(
    chat_id: i64,
    kind: &str,
    caption: Option<&str>,
    title: Option<&str>,
    performer: Option<&str>,
    thread: Option<i64>,
) -> (&'static str, &'static str, Vec<(&'static str, String)>) {
    let (method, field) = media_method(kind);
    let mut fields = vec![("chat_id", chat_id.to_string())];
    if let Some(caption) = caption.filter(|s| !s.trim().is_empty()) {
        fields.push(("caption", markdown_to_telegram_html(caption)));
        fields.push(("parse_mode", "HTML".into()));
    }
    if field == "audio" {
        for (key, value) in [("title", title), ("performer", performer)] {
            if let Some(value) = value.map(str::trim).filter(|s| !s.is_empty()) {
                fields.push((key, value.into()));
            }
        }
    }
    if let Some(id) = thread {
        fields.push(("message_thread_id", id.to_string()));
    }
    (method, field, fields)
}
