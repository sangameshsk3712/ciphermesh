use crate::crypto::{AuditEntry, EncryptedEnvelope};
use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMemory {
    pub id: String,
    pub title: String,
    pub category: String,
    pub source: String,
    pub app_name: String,
    pub summary: String,
    pub envelope: EncryptedEnvelope,
    pub embedding: Vec<f32>,
    pub tags: Vec<String>,
    pub redaction_count: usize,
    pub created_at_ms: i64,
    pub compressed: bool,
}

pub struct VaultStore {
    conn: Connection,
}

impl VaultStore {
    pub fn open(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS memories (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                app_name TEXT NOT NULL,
                summary TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                embedding_json TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                redaction_count INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                compressed INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY,
                id TEXT NOT NULL UNIQUE,
                timestamp_ms INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                category TEXT,
                decision TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL
            );
            ",
        )?;
        Ok(Self { conn })
    }

    pub fn insert_memory(&self, mem: &StoredMemory) -> Result<()> {
        let envelope_json = serde_json::to_string(&mem.envelope).unwrap_or_default();
        let embedding_json = serde_json::to_string(&mem.embedding).unwrap_or_default();
        let tags_json = serde_json::to_string(&mem.tags).unwrap_or_default();

        self.conn.execute(
            "INSERT OR REPLACE INTO memories
             (id, title, category, source, app_name, summary, envelope_json, embedding_json, tags_json, redaction_count, created_at_ms, compressed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                mem.id,
                mem.title,
                mem.category,
                mem.source,
                mem.app_name,
                mem.summary,
                envelope_json,
                embedding_json,
                tags_json,
                mem.redaction_count as i64,
                mem.created_at_ms,
                if mem.compressed { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    pub fn list_memories(&self) -> Result<Vec<StoredMemory>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, category, source, app_name, summary, envelope_json, embedding_json, tags_json, redaction_count, created_at_ms, compressed
             FROM memories ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let env_str: String = row.get(6)?;
            let emb_str: String = row.get(7)?;
            let tags_str: String = row.get(8)?;
            let envelope: EncryptedEnvelope = serde_json::from_str(&env_str)
                .unwrap_or(EncryptedEnvelope {
                    algorithm: "AES-256-GCM".into(),
                    iv: String::new(),
                    ciphertext: String::new(),
                    key_fingerprint: String::new(),
                });
            let embedding: Vec<f32> = serde_json::from_str(&emb_str).unwrap_or_default();
            let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
            Ok(StoredMemory {
                id: row.get(0)?,
                title: row.get(1)?,
                category: row.get(2)?,
                source: row.get(3)?,
                app_name: row.get(4)?,
                summary: row.get(5)?,
                envelope,
                embedding,
                tags,
                redaction_count: row.get::<_, i64>(9)? as usize,
                created_at_ms: row.get(10)?,
                compressed: row.get::<_, i64>(11)? != 0,
            })
        })?;
        rows.collect()
    }

    pub fn append_audit(&self, entry: &AuditEntry) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit_log
             (seq, id, timestamp_ms, actor, action, category, decision, details, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.seq as i64,
                entry.id,
                entry.timestamp_ms,
                entry.actor,
                entry.action,
                entry.category,
                entry.decision,
                entry.details,
                entry.prev_hash,
                entry.hash,
            ],
        )?;
        Ok(())
    }

    pub fn list_audit(&self) -> Result<Vec<AuditEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, id, timestamp_ms, actor, action, category, decision, details, prev_hash, hash
             FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditEntry {
                seq: row.get::<_, i64>(0)? as u64,
                id: row.get(1)?,
                timestamp_ms: row.get(2)?,
                actor: row.get(3)?,
                action: row.get(4)?,
                category: row.get(5)?,
                decision: row.get(6)?,
                details: row.get(7)?,
                prev_hash: row.get(8)?,
                hash: row.get(9)?,
            })
        })?;
        rows.collect()
    }
}
