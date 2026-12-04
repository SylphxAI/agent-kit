//! Thin `MEMORY.md` topic index helpers and bounded session snapshot pinning.
//!
//! Keeps a human-readable `MEMORY.md` index alongside raw-history retrieval.
//! An [`IndexBudget`] bounds both the index and its prompt wrapper without
//! rewriting or replacing immutable raw history.

use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use crate::raw::sha256_hex;

/// Default UTF-8 byte budget, including the prompt wrapper.
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024;
/// Default line budget, including the prompt wrapper.
pub const DEFAULT_MAX_LINES: usize = 2_000;

const MAX_INDEX_BYTES: usize = 512 * 1024;
const MAX_INDEX_LINES: usize = 10_000;
const MAX_DESCRIPTION_CHARS: usize = 512;
const SECTION_HEADER: &str = "<learned_memory>\n# Learned memory (session snapshot)\n";
const SECTION_FOOTER: &str = "</learned_memory>\n";
const SECTION_BYTES: usize = SECTION_HEADER.len() + SECTION_FOOTER.len();
const SECTION_LINES: usize = 3;
const MARKER: &str = "[Memory truncated; consult the configured source for full text.]\n";
const OMITTED_SUFFIX: &str = " more memory topics not shown — list or search memory to view all)\n";
const MIN_INDEX_BYTES: usize =
    SECTION_BYTES + "(+".len() + usize::MAX.ilog10() as usize + 1 + OMITTED_SUFFIX.len();

/// Byte and line limits shared by a generated index and its pinned prompt section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexBudget {
    max_bytes: usize,
    max_lines: usize,
}

impl Default for IndexBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_lines: DEFAULT_MAX_LINES,
        }
    }
}

impl IndexBudget {
    /// Set explicit limits. Budgets must hold the prompt wrapper and an omission
    /// notice, and cannot exceed 512 KiB or 10,000 lines.
    pub fn new(max_bytes: usize, max_lines: usize) -> io::Result<Self> {
        if !(MIN_INDEX_BYTES..=MAX_INDEX_BYTES).contains(&max_bytes)
            || !(SECTION_LINES + 1..=MAX_INDEX_LINES).contains(&max_lines)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "index budget must be {MIN_INDEX_BYTES}..={MAX_INDEX_BYTES} bytes and {}..={MAX_INDEX_LINES} lines",
                    SECTION_LINES + 1
                ),
            ));
        }
        Ok(Self {
            max_bytes,
            max_lines,
        })
    }

    /// Estimate 1.56% of the context window at four bytes per token, with one
    /// line per 512 context tokens. Both limits are clamped between the default
    /// and the hard ceiling. These are size limits, not tokenizer guarantees.
    pub fn for_context_tokens(context_window_tokens: usize) -> Self {
        Self {
            max_bytes: (context_window_tokens / 16).clamp(DEFAULT_MAX_BYTES, MAX_INDEX_BYTES),
            max_lines: (context_window_tokens / 512).clamp(DEFAULT_MAX_LINES, MAX_INDEX_LINES),
        }
    }

    pub fn max_bytes(self) -> usize {
        self.max_bytes
    }

    pub fn max_lines(self) -> usize {
        self.max_lines
    }
}

/// Immutable session snapshot of a bounded memory section.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryPin {
    pub session_id: String,
    /// Digest of the exact bounded section, independent of later file edits.
    pub sha256: String,
    pub section: String,
}

/// Summary metadata for one Markdown topic file under `memory/`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryTopicEntry {
    pub slug: String,
    pub filename: String,
    pub description: String,
    pub updated_at_ms: i64,
    pub bytes: usize,
}

/// Escape `<learned_memory>` / `</learned_memory>` tags in untrusted text so
/// injected content cannot close the prompt delimiter.
pub fn sanitize_memory_delimiters(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &input[i + 1..];
            let rest_trim = rest.strip_prefix('/').unwrap_or(rest);
            if rest_trim
                .get(..14)
                .is_some_and(|s| s.eq_ignore_ascii_case("learned_memory"))
            {
                out.push_str("&lt;");
                i += 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Render a `<learned_memory>` section with the default budget.
pub fn bounded_section(input: &str) -> String {
    bounded_section_with_budget(input, IndexBudget::default())
}

/// Wrap arbitrary memory text, marking truncation if it exceeds the budget.
/// A generated index already accounts for the wrapper; pass the same budget
/// used to rebuild it to preserve all its links and its exact omission count.
pub fn bounded_section_with_budget(input: &str, budget: IndexBudget) -> String {
    let mut body = sanitize_memory_delimiters(input);
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    let body_bytes = budget.max_bytes - SECTION_BYTES;
    let body_lines = budget.max_lines - SECTION_LINES;
    if body.len() <= body_bytes && body.lines().count() <= body_lines {
        return format!("{SECTION_HEADER}{body}{SECTION_FOOTER}");
    }

    // Reserve a line for the generic marker and a byte for a possible newline.
    let available = body_bytes - MARKER.len() - 1;
    let mut prefix = &body[..body.floor_char_boundary(available.min(body.len()))];
    if body_lines == 1 {
        prefix = "";
    } else if let Some((i, _)) = prefix.match_indices('\n').nth(body_lines - 2) {
        prefix = &prefix[..=i];
    }
    let separator = if prefix.is_empty() || prefix.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    format!("{SECTION_HEADER}{prefix}{separator}{MARKER}{SECTION_FOOTER}")
}

/// Write `bytes` atomically to `path` via a unique sibling temporary file and `sync_all`.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".memory-{}.tmp", uuid::Uuid::now_v7()));
    let result = (|| {
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        fs::rename(&temp, path)?;
        #[cfg(unix)]
        {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err()
        && let Err(error) = fs::remove_file(temp)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        agent_telemetry::record_failure("agent-memory", "file.cleanup", "remove_file_failed");
    }
    result
}

/// Read an existing pin and validate its SHA-256 and the global size ceilings.
/// Changes to the host's budget affect new pins only.
pub fn read_pin(agent_root: &Path, session_id: &str) -> io::Result<MemoryPin> {
    let path = agent_root
        .join("sessions")
        .join(sha256_hex(session_id.as_bytes()))
        .join("memory-pin.json");
    let bytes = fs::read(&path)?;
    let pin: MemoryPin = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if pin.session_id != session_id
        || pin.sha256 != sha256_hex(pin.section.as_bytes())
        || pin.section.len() > MAX_INDEX_BYTES
        || pin.section.lines().count() > MAX_INDEX_LINES
    {
        return Err(io::Error::other("invalid persisted memory pin"));
    }
    Ok(pin)
}

/// Snapshot `<agent_root>/memory/MEMORY.md` once for `session_id`.
pub fn pin_session(agent_root: &Path, session_id: &str) -> io::Result<MemoryPin> {
    pin_session_with_budget(agent_root, session_id, IndexBudget::default())
}

/// Snapshot the generated index with the budget used to rebuild it.
pub fn pin_session_with_budget(
    agent_root: &Path,
    session_id: &str,
    budget: IndexBudget,
) -> io::Result<MemoryPin> {
    pin_session_from_source_with_budget(
        agent_root,
        session_id,
        Some(Path::new("memory/MEMORY.md")),
        budget,
    )
}

/// Snapshot a caller-selected file (relative to `agent_root`) with the default budget.
pub fn pin_session_from_source(
    agent_root: &Path,
    session_id: &str,
    source: Option<&Path>,
) -> io::Result<MemoryPin> {
    pin_session_from_source_with_budget(agent_root, session_id, source, IndexBudget::default())
}

/// Snapshot a caller-selected file, or an empty section when `source` is `None`.
/// Existing session pins are read back unchanged.
pub fn pin_session_from_source_with_budget(
    agent_root: &Path,
    session_id: &str,
    source: Option<&Path>,
    budget: IndexBudget,
) -> io::Result<MemoryPin> {
    if session_id.trim().is_empty() {
        return Err(io::Error::other("empty session identity"));
    }
    match read_pin(agent_root, session_id) {
        Ok(pin) => return Ok(pin),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let path = agent_root
        .join("sessions")
        .join(sha256_hex(session_id.as_bytes()))
        .join("memory-pin.json");
    let input = match source.map(|source| fs::File::open(agent_root.join(source))) {
        None => String::new(),
        Some(Ok(file)) => {
            let mut bytes = Vec::new();
            let read_limit = budget.max_bytes + 4;
            file.take(read_limit as u64).read_to_end(&mut bytes)?;
            match std::str::from_utf8(&bytes) {
                Ok(text) => text.to_owned(),
                Err(error) if error.error_len().is_none() && bytes.len() == read_limit => {
                    std::str::from_utf8(&bytes[..error.valid_up_to()])
                        .unwrap()
                        .to_owned()
                }
                Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
            }
        }
        Some(Err(e)) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Some(Err(e)) => return Err(e),
    };
    let section = bounded_section_with_budget(&input, budget);
    let pin = MemoryPin {
        session_id: session_id.into(),
        sha256: sha256_hex(section.as_bytes()),
        section,
    };
    atomic_write(&path, &serde_json::to_vec(&pin).map_err(io::Error::other)?)?;
    Ok(pin)
}

/// Normalize a raw topic name into a safe lowercase slug (rejecting `MEMORY` and empty inputs).
pub fn sanitize_topic_slug(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    let without_ext = trimmed
        .strip_suffix(".md")
        .or_else(|| trimmed.strip_suffix(".MD"))
        .unwrap_or(trimmed)
        .trim();
    let mut slug = String::with_capacity(without_ext.len());
    let mut prev_dash = false;
    for ch in without_ext.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.')
            && !slug.is_empty()
            && !prev_dash
        {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.len() > 80 {
        slug.truncate(80);
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if slug.is_empty() || slug.eq_ignore_ascii_case("memory") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "memory topic slug must be a non-empty alphanumeric identifier other than MEMORY",
        ));
    }
    Ok(slug)
}

fn clean_single_line(raw: &str) -> String {
    let sanitized = sanitize_memory_delimiters(raw);
    let cleaned: String = sanitized
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clean_single_line_description(raw: &str) -> String {
    let line = clean_single_line(raw);
    let Some((end, _)) = line.char_indices().nth(MAX_DESCRIPTION_CHARS) else {
        return line;
    };
    // Leave room for an ellipsis, preferring a nearby word boundary when possible.
    let (ellipsis_at, _) = line[..end].char_indices().next_back().unwrap();
    let prefix = &line[..ellipsis_at];
    let clipped = prefix
        .rfind(' ')
        .filter(|&i| i >= prefix.len() * 2 / 3)
        .map_or(prefix, |i| &prefix[..i]);
    format!("{}…", clipped.trim_end())
}

/// Parse YAML frontmatter fields (`name`, `description`, `created_at_ms`, `updated_at_ms`)
/// and return the remaining Markdown body.
pub fn parse_topic_frontmatter_full<'a>(
    slug: &str,
    text: &'a str,
) -> (String, String, Option<i64>, Option<i64>, &'a str) {
    let mut name = slug.to_string();
    let mut description = String::new();
    let mut created_at_ms = None;
    let mut updated_at_ms = None;
    let trimmed = text.trim_start();
    let body = if let Some(after_open) = trimmed.strip_prefix("---\n")
        && let Some(end_idx) = after_open.find("\n---")
    {
        let fm = &after_open[..end_idx];
        for line in fm.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("name:") {
                let v = rest.trim().trim_matches('"').trim_matches('\'').trim();
                if !v.is_empty() {
                    name = v.to_string();
                }
            } else if let Some(rest) = l.strip_prefix("description:") {
                let v = rest.trim().trim_matches('"').trim_matches('\'').trim();
                if !v.is_empty() {
                    description = v.to_string();
                }
            } else if let Some(rest) = l.strip_prefix("created_at_ms:") {
                created_at_ms = rest.trim().parse::<i64>().ok();
            } else if let Some(rest) = l.strip_prefix("updated_at_ms:") {
                updated_at_ms = rest.trim().parse::<i64>().ok();
            }
        }
        let body = after_open[end_idx + 4..].trim_start_matches(['-', '\r', '\n']);
        if description.is_empty() {
            for line in body.lines() {
                let clean = line
                    .trim()
                    .trim_start_matches('#')
                    .trim_start_matches('-')
                    .trim();
                if !clean.is_empty() {
                    description = clean.to_string();
                    break;
                }
            }
        }
        body
    } else {
        for line in trimmed.lines() {
            let clean = line
                .trim()
                .trim_start_matches('#')
                .trim_start_matches('-')
                .trim();
            if !clean.is_empty() {
                description = clean.to_string();
                break;
            }
        }
        trimmed
    };
    let clipped = clean_single_line_description(&description);
    (name, clipped, created_at_ms, updated_at_ms, body)
}

/// Extract `(name, description)` from topic Markdown frontmatter.
pub fn parse_topic_frontmatter(slug: &str, text: &str) -> (String, String) {
    let (name, description, _, _, _) = parse_topic_frontmatter_full(slug, text);
    (name, description)
}

/// List all Markdown topic files under `<agent_root>/memory/` (excluding `MEMORY.md` and hidden files).
pub fn list_memory_topics(agent_root: &Path) -> io::Result<Vec<MemoryTopicEntry>> {
    let mem_dir = agent_root.join("memory");
    if !mem_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&mem_dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.')
            || fname.eq_ignore_ascii_case("MEMORY.md")
            || !fname.ends_with(".md")
            || !path.is_file()
        {
            continue;
        }
        let slug = fname.strip_suffix(".md").unwrap_or(fname).to_string();
        let meta = fs::metadata(&path)?;
        let fs_mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
            .unwrap_or(0);
        let raw = fs::read(&path).unwrap_or_default();
        let text = String::from_utf8_lossy(&raw);
        let (_, description, _, fm_updated_ms, _) = parse_topic_frontmatter_full(&slug, &text);
        let updated_at_ms = fm_updated_ms.filter(|&ts| ts > 0).unwrap_or(fs_mtime_ms);
        entries.push(MemoryTopicEntry {
            slug,
            filename: fname.to_string(),
            description,
            updated_at_ms,
            bytes: raw.len(),
        });
    }
    entries.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(entries)
}

fn ensure_private_memory_dir(agent_root: &Path) -> io::Result<PathBuf> {
    let mem_dir = agent_root.join("memory");
    fs::create_dir_all(agent_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&mem_dir)?;
        let meta = fs::symlink_metadata(&mem_dir)?;
        if !meta.file_type().is_symlink() && (meta.mode() & 0o007) != 0 {
            let safe_mode = if meta.uid() == meta.gid() {
                0o700
            } else {
                meta.mode() & 0o7770
            };
            fs::set_permissions(&mem_dir, fs::Permissions::from_mode(safe_mode))?;
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&mem_dir)?;
    }
    Ok(mem_dir)
}

fn topic_line(topic: &MemoryTopicEntry) -> String {
    let mut line = String::from("- [");
    for ch in clean_single_line(&topic.slug).chars() {
        if matches!(ch, '[' | ']' | '\\') {
            line.push('\\');
        }
        line.push(ch);
    }
    line.push_str("](");
    for byte in topic.filename.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            line.push(char::from(byte));
        } else {
            write!(line, "%{byte:02X}").unwrap();
        }
    }
    let description = if topic.description.is_empty() {
        "topic"
    } else {
        &topic.description
    };
    writeln!(line, ") — {description}").unwrap();
    line
}

fn omission_notice(count: usize) -> String {
    format!("(+{count}{OMITTED_SUFFIX}")
}

fn render_memory_index(
    topics: &[MemoryTopicEntry],
    agent_name: &str,
    role: Option<&str>,
    budget: IndexBudget,
) -> String {
    let max_bytes = budget.max_bytes - SECTION_BYTES;
    let max_lines = budget.max_lines - SECTION_LINES;
    let name = clean_single_line(agent_name);
    let role_suffix = role
        .map(clean_single_line)
        .filter(|s| !s.is_empty())
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    let header = format!("# {name}{role_suffix} — Memory Index\n");
    let empty = "- No topic files recorded yet.\n";
    let fallback = if topics.is_empty() {
        empty.to_owned()
    } else {
        omission_notice(topics.len())
    };
    // Even an oversized title must leave room for navigation.
    let mut index = if header.len() + fallback.len() <= max_bytes && max_lines > 1 {
        header
    } else {
        String::new()
    };
    if topics.is_empty() {
        index.push_str(empty);
        return index;
    }
    let header_lines = usize::from(!index.is_empty());
    let mut ends = vec![index.len()];
    for topic in topics {
        if header_lines + ends.len() > max_lines {
            break;
        }
        let line = topic_line(topic);
        if index.len() + line.len() > max_bytes {
            break;
        }
        index.push_str(&line);
        ends.push(index.len());
    }
    if ends.len() - 1 < topics.len() {
        // Free just enough space for the actual notice. Removing an entry may
        // increase the digit count, so recalculate each time the prefix shrinks.
        loop {
            let notice = omission_notice(topics.len() - (ends.len() - 1));
            if index.len() + notice.len() <= max_bytes && header_lines + ends.len() <= max_lines {
                index.push_str(&notice);
                break;
            }
            ends.pop();
            index.truncate(*ends.last().unwrap());
        }
    }
    index
}

/// Rebuild `<agent_root>/memory/MEMORY.md` with the default budget.
pub fn rebuild_memory_index(
    agent_root: &Path,
    agent_name: &str,
    role: Option<&str>,
) -> io::Result<String> {
    rebuild_memory_index_with_budget(agent_root, agent_name, role, IndexBudget::default())
}

/// Rebuild a bounded index of topic files, newest first (ties by slug).
/// Omitted topics remain discoverable through [`list_memory_topics`].
pub fn rebuild_memory_index_with_budget(
    agent_root: &Path,
    agent_name: &str,
    role: Option<&str>,
    budget: IndexBudget,
) -> io::Result<String> {
    let mem_dir = ensure_private_memory_dir(agent_root)?;
    let mut topics = list_memory_topics(agent_root)?;
    topics.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.slug.cmp(&b.slug))
    });
    let full = render_memory_index(&topics, agent_name, role, budget);
    let mem_path = mem_dir.join("MEMORY.md");
    match fs::read(&mem_path) {
        Ok(current) if current == full.as_bytes() => {}
        Ok(_) => atomic_write(&mem_path, full.as_bytes())?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            atomic_write(&mem_path, full.as_bytes())?
        }
        Err(error) => return Err(error),
    }
    Ok(full)
}

/// Create or update `<agent_root>/memory/<slug>.md` and rebuild `MEMORY.md`.
pub fn upsert_memory_topic(
    agent_root: &Path,
    agent_name: &str,
    role: Option<&str>,
    topic: &str,
    description: Option<&str>,
    content: &str,
    now_ms: i64,
) -> io::Result<(PathBuf, MemoryTopicEntry, String)> {
    upsert_memory_topic_with_budget(
        agent_root,
        agent_name,
        role,
        topic,
        description,
        content,
        now_ms,
        IndexBudget::default(),
    )
}

/// Create or update a topic and rebuild the index with a caller-provided budget.
#[allow(clippy::too_many_arguments)]
pub fn upsert_memory_topic_with_budget(
    agent_root: &Path,
    agent_name: &str,
    role: Option<&str>,
    topic: &str,
    description: Option<&str>,
    content: &str,
    now_ms: i64,
    budget: IndexBudget,
) -> io::Result<(PathBuf, MemoryTopicEntry, String)> {
    let slug = sanitize_topic_slug(topic)?;
    let mem_dir = ensure_private_memory_dir(agent_root)?;
    let filename = format!("{slug}.md");
    let path = mem_dir.join(&filename);
    let existing_created_ms = fs::read_to_string(&path)
        .ok()
        .and_then(|old_text| parse_topic_frontmatter_full(&slug, &old_text).2);
    let trimmed = content.trim();
    let (_, inferred_desc, fm_created_ms, _, body_without_fm) =
        parse_topic_frontmatter_full(&slug, trimmed);
    let created_at_ms = fm_created_ms
        .or(existing_created_ms)
        .filter(|&ts| ts > 0)
        .unwrap_or(now_ms);
    let desc = description
        .map(clean_single_line_description)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if inferred_desc.is_empty() {
                format!("Notes for {slug}")
            } else {
                inferred_desc
            }
        });
    let safe_desc = desc.replace('"', "'");
    let clean_body = sanitize_memory_delimiters(body_without_fm.trim());
    let formatted = format!(
        "---\nname: {slug}\ndescription: \"{safe_desc}\"\nmetadata:\n  node_type: memory\n  created_at_ms: {created_at_ms}\n  updated_at_ms: {now_ms}\n---\n\n{clean_body}\n"
    );
    atomic_write(&path, formatted.as_bytes())?;
    let index = rebuild_memory_index_with_budget(agent_root, agent_name, role, budget)?;
    let entry = MemoryTopicEntry {
        slug,
        filename,
        description: desc,
        updated_at_ms: now_ms,
        bytes: formatted.len(),
    };
    Ok((path, entry, index))
}

/// Remove `<agent_root>/memory/<slug>.md` (if present) and rebuild `MEMORY.md`.
pub fn delete_memory_topic(
    agent_root: &Path,
    agent_name: &str,
    role: Option<&str>,
    topic: &str,
) -> io::Result<(bool, String)> {
    delete_memory_topic_with_budget(agent_root, agent_name, role, topic, IndexBudget::default())
}

/// Remove a topic and rebuild the index with a caller-provided budget.
pub fn delete_memory_topic_with_budget(
    agent_root: &Path,
    agent_name: &str,
    role: Option<&str>,
    topic: &str,
    budget: IndexBudget,
) -> io::Result<(bool, String)> {
    let slug = sanitize_topic_slug(topic)?;
    let path = agent_root.join("memory").join(format!("{slug}.md"));
    let existed = if path.is_file() {
        fs::remove_file(&path)?;
        true
    } else {
        false
    };
    let index = rebuild_memory_index_with_budget(agent_root, agent_name, role, budget)?;
    Ok((existed, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_bounded(section: &str, budget: IndexBudget) {
        assert!(section.len() <= budget.max_bytes());
        assert!(section.lines().count() <= budget.max_lines());
    }

    #[test]
    fn context_budget_scales_between_defaults_and_ceilings() {
        assert_eq!(IndexBudget::for_context_tokens(0), IndexBudget::default());
        let small = IndexBudget::for_context_tokens(1_000_000);
        let middle = IndexBudget::for_context_tokens(3_000_000);
        let close = IndexBudget::for_context_tokens(3_000_512);
        let large = IndexBudget::for_context_tokens(10_000_000);
        assert_eq!(small, IndexBudget::default());
        assert_eq!((middle.max_bytes(), middle.max_lines()), (187_500, 5_859));
        assert_eq!(close.max_bytes() - middle.max_bytes(), 32);
        assert_eq!(close.max_lines() - middle.max_lines(), 1);
        assert_eq!((large.max_bytes(), large.max_lines()), (512 * 1024, 10_000));
        assert_eq!(IndexBudget::for_context_tokens(usize::MAX), large);
        assert!(IndexBudget::new(MIN_INDEX_BYTES - 1, 4).is_err());
        assert!(IndexBudget::new(MIN_INDEX_BYTES, 3).is_err());
        assert!(IndexBudget::new(MAX_INDEX_BYTES + 1, 4).is_err());
        assert!(IndexBudget::new(MAX_INDEX_BYTES, MAX_INDEX_LINES + 1).is_err());
    }

    fn write_topic_fixtures(root: &Path, batches: usize) -> Vec<String> {
        let notes = root.join("memory");
        fs::create_dir(&notes).unwrap();
        let topics = [
            (
                "incident-handoff",
                "Summarize customer impact, what changed, and how the next person can verify recovery.",
            ),
            (
                "release-checklist",
                "Verify health endpoints and error rates before closing the release; keep the rollback revision handy.",
            ),
            (
                "support-escalation",
                "Record the affected workspace and reproduction steps; link the case instead of copying customer details.",
            ),
            (
                "backup-restore",
                "Restore the last verified snapshot to a disposable environment, then compare row counts before switching traffic.",
            ),
            (
                "query-profiling",
                "Capture the query plan and compare it with a warmed cache before changing indexes or retrying the benchmark.",
            ),
            (
                "migration-notes",
                "Backfill historical rows, verify the expected counts, then remove the old read path once rollback is ready.",
            ),
        ];
        let mut slugs = Vec::new();
        for service in 0..batches {
            for (name, description) in topics {
                let slug = format!("service-{service:03}-{name}");
                fs::write(
                    notes.join(format!("{slug}.md")),
                    format!("---\nupdated_at_ms: {}\ndescription: {description}\n---\nDetails for service {service}.\n", service + 1),
                ).unwrap();
                slugs.push(slug);
            }
        }
        slugs
    }

    #[test]
    fn default_index_links_all_300_topics_and_pins_them_without_an_omission_notice() {
        let dir = crate::test_tempdir();
        let root = dir.path();
        let slugs = write_topic_fixtures(root, 50);
        let index = rebuild_memory_index(root, "Operator", Some("engineer")).unwrap();
        assert_eq!(
            index.lines().filter(|line| line.starts_with("- [")).count(),
            300
        );
        for slug in slugs {
            assert!(index.contains(&format!("- [{slug}]({slug}.md) — ")));
        }
        let pin = pin_session(root, "default-budget").unwrap();
        assert_bounded(&pin.section, IndexBudget::default());
        assert_eq!(
            pin.section,
            format!("{SECTION_HEADER}{index}{SECTION_FOOTER}")
        );
        assert!(!pin.section.contains("not shown"));
    }

    #[test]
    fn byte_and_line_overflow_report_the_exact_count_without_cutting_rows() {
        let dir = crate::test_tempdir();
        let root = dir.path();
        write_topic_fixtures(root, 2);
        let header = "# Operator — Memory Index\n";
        let newest = "- [service-001-backup-restore](service-001-backup-restore.md) — Restore the last verified snapshot to a disposable environment, then compare row counts before switching traffic.\n";
        let footer = "(+11 more memory topics not shown — list or search memory to view all)\n";
        for budget in [
            IndexBudget::new(
                SECTION_BYTES + header.len() + newest.len() + footer.len(),
                100,
            )
            .unwrap(),
            IndexBudget::new(DEFAULT_MAX_BYTES, SECTION_LINES + 3).unwrap(),
        ] {
            let index = rebuild_memory_index_with_budget(root, "Operator", None, budget).unwrap();
            assert_eq!(index, format!("{header}{newest}{footer}"));
            let section = bounded_section_with_budget(&index, budget);
            assert_bounded(&section, budget);
            assert_eq!(section, format!("{SECTION_HEADER}{index}{SECTION_FOOTER}"));
        }
        let budget = IndexBudget::new(MIN_INDEX_BYTES, SECTION_LINES + 1).unwrap();
        let index =
            rebuild_memory_index_with_budget(root, &"x".repeat(1_000), None, budget).unwrap();
        assert_eq!(
            index,
            "(+12 more memory topics not shown — list or search memory to view all)\n"
        );
        assert_bounded(&bounded_section_with_budget(&index, budget), budget);
        assert_eq!(list_memory_topics(root).unwrap().len(), 12);
    }

    #[test]
    fn exact_fit_preserves_every_topic_without_reserving_an_unneeded_footer() {
        let dir = crate::test_tempdir();
        let root = dir.path();
        write_topic_fixtures(root, 1);
        let full = rebuild_memory_index(root, "Operator", None).unwrap();
        let exact = IndexBudget::new(
            SECTION_BYTES + full.len(),
            SECTION_LINES + full.lines().count(),
        )
        .unwrap();
        assert_eq!(
            rebuild_memory_index_with_budget(root, "Operator", None, exact).unwrap(),
            full
        );
    }

    #[test]
    fn context_budget_survives_writes_and_immutable_pin_readback() {
        let dir = crate::test_tempdir();
        let root = dir.path();
        write_topic_fixtures(root, 200);
        let budget = IndexBudget::for_context_tokens(3_000_000);
        let (_, _, index) = upsert_memory_topic_with_budget(
            root,
            "Operator",
            None,
            "Escalation contacts",
            None,
            "Review the updated list.",
            1000,
            budget,
        )
        .unwrap();
        assert!(index.len() > DEFAULT_MAX_BYTES);
        assert!(index.contains("not shown — list or search memory"));
        let pin = pin_session_with_budget(root, "large-pin", budget).unwrap();
        assert_bounded(&pin.section, budget);
        assert_eq!(
            pin.section,
            format!("{SECTION_HEADER}{index}{SECTION_FOOTER}")
        );
        let (deleted, after_delete) =
            delete_memory_topic_with_budget(root, "Operator", None, "Escalation contacts", budget)
                .unwrap();
        assert!(deleted);
        assert!(after_delete.len() > DEFAULT_MAX_BYTES);
        assert!(!after_delete.contains("escalation-contacts"));
        assert_eq!(read_pin(root, "large-pin").unwrap(), pin);
        assert_eq!(pin_session(root, "large-pin").unwrap(), pin);
    }

    #[test]
    fn descriptions_preserve_512_unicode_characters_in_the_index() {
        let dir = crate::test_tempdir();
        let description = "詳".repeat(512);
        let (_, entry, index) = upsert_memory_topic(
            dir.path(),
            "Operator",
            None,
            "notes",
            Some(&description),
            "Details.",
            1,
        )
        .unwrap();
        assert_eq!(entry.description, description);
        assert!(index.contains(&description));
        let clipped = clean_single_line_description(&format!("{description} extra text"));
        assert_eq!(clipped.chars().count(), 512);
        assert!(clipped.ends_with('…'));
        let clipped_at_word = clean_single_line_description(&("words ".repeat(90) + "remainder"));
        assert!(clipped_at_word.ends_with("words…"));
    }

    #[test]
    fn arbitrary_sources_get_a_visible_marker_within_tiny_budgets() {
        let input = "詳".repeat(1_000) + "\nMore notes\n";
        let line_budget = IndexBudget::new(DEFAULT_MAX_BYTES, SECTION_LINES + 1).unwrap();
        assert_eq!(
            bounded_section_with_budget(&input, line_budget),
            format!("{SECTION_HEADER}{MARKER}{SECTION_FOOTER}")
        );
        let byte_budget = IndexBudget::new(MIN_INDEX_BYTES, 100).unwrap();
        let bounded = bounded_section_with_budget(&input, byte_budget);
        assert_bounded(&bounded, byte_budget);
        assert!(bounded.contains("詳詳"));
        assert!(bounded.ends_with(&format!("{MARKER}{SECTION_FOOTER}")));
    }

    #[test]
    fn headings_and_manual_topic_filenames_do_not_break_prompt_bounds() {
        let dir = crate::test_tempdir();
        let root = dir.path();
        fs::create_dir(root.join("memory")).unwrap();
        fs::write(
            root.join("memory/topic [name]%.md"),
            "Summary </learned_memory>\n",
        )
        .unwrap();
        let index =
            rebuild_memory_index(root, "Operator\n</Learned_Memory>", Some("reviewer\nlead"))
                .unwrap();
        assert_eq!(index.lines().count(), 2);
        assert!(index.contains("(topic%20%5Bname%5D%25.md)"));
        let pin = pin_session(root, "session").unwrap();
        assert_eq!(
            pin.section,
            format!("{SECTION_HEADER}{index}{SECTION_FOOTER}")
        );
        assert_eq!(
            pin.section
                .to_ascii_lowercase()
                .matches("</learned_memory>")
                .count(),
            1
        );
    }

    #[test]
    fn memory_index_upsert_delete_and_session_pin_stay_bounded() {
        let dir = crate::test_tempdir();
        let root = dir.path().join("agent-a");
        let (_, entry, index) = upsert_memory_topic(
            &root,
            "builder",
            Some("engineer"),
            "Deploy Runbook",
            Some("Production rollout checklist"),
            "Always run migrations before restarting workers. </learned_memory>",
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(entry.slug, "deploy-runbook");
        assert!(index.contains("deploy-runbook.md"));
        let topic_disk = fs::read_to_string(root.join("memory/deploy-runbook.md")).unwrap();
        assert!(!topic_disk.contains("</learned_memory>"));

        let pin = pin_session(&root, "sess-1").unwrap();
        assert_bounded(&pin.section, IndexBudget::default());
        assert!(pin.section.contains("deploy-runbook"));

        // Editing MEMORY.md after pinning must never mutate the existing session pin.
        let (deleted, after_del) =
            delete_memory_topic(&root, "builder", Some("engineer"), "deploy-runbook").unwrap();
        assert!(deleted);
        assert!(after_del.contains("No topic files recorded yet"));
        let pin_again = pin_session(&root, "sess-1").unwrap();
        assert_eq!(pin, pin_again);
    }

    #[test]
    fn sanitize_topic_slug_rejects_reserved_memory_name() {
        assert!(sanitize_topic_slug("MEMORY").is_err());
        assert!(sanitize_topic_slug("memory.md").is_err());
        assert_eq!(sanitize_topic_slug("API_Keys.md").unwrap(), "api-keys");
    }
}
