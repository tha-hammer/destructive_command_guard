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
pub mod mysql;
pub mod postgresql;
pub mod redis;
#[allow(
    dead_code,
    reason = "production consumers are rewired in Redis Behavior A3"
)]
pub(crate) mod redis_analyzer;
pub mod snowflake;
pub mod sqlite;
pub mod supabase;

pub(crate) fn file_path_may_read_stdin(path: &str) -> bool {
    let normalized = path.trim().trim_matches(['\'', '"']);
    matches!(
        normalized,
        "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0"
    ) || normalized.starts_with("/dev/fd/0/")
        || normalized.starts_with("/proc/self/fd/0/")
}
