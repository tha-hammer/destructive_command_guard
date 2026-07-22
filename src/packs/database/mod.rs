//! Database pack - protections for database management commands.
//!
//! This pack provides protection against destructive database operations:
//! - `PostgreSQL` (`psql`, `dropdb`, `pg_dump`)
//! - `MySQL`/`MariaDB` (`mysql`, `mysqldump`)
//! - `MongoDB` (`mongosh`, `mongodump`)
//! - `Redis` (`redis-cli`)
//! - `SQLite` (`sqlite3`)
//! - Snowflake (modern `snow sql` CLI)
//! - `Supabase` (`supabase db`, `supabase migration`, `supabase projects`)

pub mod mongodb;
#[allow(
    dead_code,
    reason = "production consumers are rewired in MongoDB PR D refactor"
)]
pub(crate) mod mongodb_analyzer;
pub mod mysql;
pub(crate) mod mysql_analyzer;
pub mod postgresql;
#[allow(
    dead_code,
    reason = "production consumers are rewired in psql PR B refactor"
)]
pub(crate) mod psql_analyzer;
pub mod redis;
pub(crate) mod redis_analyzer;
pub mod snowflake;
pub mod sqlite;
#[allow(
    dead_code,
    reason = "production consumers are rewired in SQLite PR E refactor"
)]
pub(crate) mod sqlite_analyzer;
pub mod supabase;

pub(crate) fn file_path_may_read_stdin(path: &str) -> bool {
    let normalized = path.trim().trim_matches(['\'', '"']);
    matches!(
        normalized,
        "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0"
    ) || normalized.starts_with("/dev/fd/0/")
        || normalized.starts_with("/proc/self/fd/0/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandFileOperand<'payload> {
    Path(&'payload str),
    Missing,
}

pub(crate) fn command_file_operand<'payload>(
    line: &'payload str,
    commands: &[&str],
) -> Option<CommandFileOperand<'payload>> {
    let trimmed = line.trim_start();
    let command_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let command = &trimmed[..command_end];
    if !commands.contains(&command) {
        return None;
    }

    let remainder = trimmed[command_end..].trim();
    if remainder.is_empty() {
        return Some(CommandFileOperand::Missing);
    }
    let operand = match remainder.as_bytes().first().copied() {
        Some(quote @ (b'\'' | b'"')) => remainder[1..]
            .find(char::from(quote))
            .map(|end| &remainder[1..=end]),
        _ => remainder
            .find(char::is_whitespace)
            .map_or(Some(remainder), |end| Some(&remainder[..end])),
    };
    Some(
        operand
            .filter(|value| !value.is_empty())
            .map_or(CommandFileOperand::Missing, CommandFileOperand::Path),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatabaseMetaDialect {
    PostgreSql,
    MySql,
}

pub(crate) fn database_backslash_meta_fragments(
    payload: &str,
    dialect: DatabaseMetaDialect,
) -> Vec<&str> {
    let bytes = payload.as_bytes();
    let mut fragments = Vec::new();
    let mut index = 0usize;
    let mut quote = None;
    let mut quote_backslash_escapes = false;
    let mut block_comment = false;
    while index < bytes.len() {
        if block_comment {
            if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                block_comment = false;
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(active_quote) = quote {
            if quote_backslash_escapes && bytes[index] == b'\\' {
                let Some(next) = payload[index + 1..].chars().next() else {
                    index = bytes.len();
                    continue;
                };
                index += 1 + next.len_utf8();
                continue;
            }
            if bytes[index] == active_quote {
                if bytes.get(index + 1) == Some(&active_quote) {
                    index += 2;
                } else {
                    quote = None;
                    index += 1;
                }
            } else {
                index += 1;
            }
            continue;
        }
        if bytes[index] == b'-' && bytes.get(index + 1) == Some(&b'-') {
            index = database_line_comment_end(payload, index + 2);
            continue;
        }
        if dialect == DatabaseMetaDialect::MySql && bytes[index] == b'#' {
            index = database_line_comment_end(payload, index + 1);
            continue;
        }
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
            block_comment = true;
            index += 2;
            continue;
        }
        if matches!(bytes[index], b'\'' | b'"')
            || (dialect == DatabaseMetaDialect::MySql && bytes[index] == b'`')
        {
            quote = Some(bytes[index]);
            let postgres_escape_string = dialect == DatabaseMetaDialect::PostgreSql
                && bytes[index] == b'\''
                && index > 0
                && matches!(bytes[index - 1], b'e' | b'E')
                && (index == 1
                    || !bytes[index - 2].is_ascii_alphanumeric() && bytes[index - 2] != b'_');
            quote_backslash_escapes =
                dialect == DatabaseMetaDialect::MySql || postgres_escape_string;
            index += 1;
            continue;
        }
        if bytes[index] == b'\\' {
            let end = payload[index..]
                .find('\n')
                .map_or(bytes.len(), |offset| index + offset);
            fragments.push(payload[index..end].trim_start());
            index += 1;
            continue;
        }
        index += 1;
    }
    fragments
}

fn database_line_comment_end(payload: &str, start: usize) -> usize {
    payload[start..]
        .find(['\n', '\r'])
        .map_or(payload.len(), |offset| start + offset + 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NestedReference<'payload> {
    pub(crate) path: &'payload str,
    pub(crate) relative_to_parent: bool,
    pub(crate) deferred_error: Option<NestedReferenceScanError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "remaining typed variants are activated by MySQL, MongoDB, and SQLite extraction PRs"
)]
pub(crate) enum NestedReferenceScanError {
    MissingOperand,
    DynamicPostgresqlPath,
    PsqlIncludeAfterChangedDirectory,
    DynamicMysqlPath,
    MongoLoadNotStatic,
    DynamicSqlitePath,
}

impl NestedReferenceScanError {
    #[allow(
        dead_code,
        reason = "production scanner errors are mapped during psql PR B refactor"
    )]
    pub(crate) const fn stable_reason(&self) -> &'static str {
        match self {
            Self::MissingOperand => "an executable database include has no file operand",
            Self::DynamicPostgresqlPath => {
                "an executable database.postgresql include uses a dynamic file path"
            }
            Self::PsqlIncludeAfterChangedDirectory => {
                "a psql include follows \\cd, so its effective directory cannot be proven statically"
            }
            Self::DynamicMysqlPath => {
                "an executable database.mysql include uses a dynamic file path"
            }
            Self::MongoLoadNotStatic => {
                "a MongoDB load() call does not contain one static quoted path"
            }
            Self::DynamicSqlitePath => {
                "an executable database.sqlite include uses a dynamic file path"
            }
        }
    }
}

pub(crate) type NestedReferenceScan<'payload> =
    Result<Vec<NestedReference<'payload>>, NestedReferenceScanError>;
