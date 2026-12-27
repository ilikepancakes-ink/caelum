//! Repairing messages that could not be decrypted when they came.
//!
//! A placeholder is kept with its ids (see `timeline::saved`), so a
//! later run knows what to ask the archive for again. When a
//! conversation opens and holds placeholders, the archive is paged
//! back over them once: each stanza that comes again is decrypted
//! afresh, from the history cache first, and a readable copy replaces
//! its placeholder in place (see `timeline`). That recovers what the
//! keys still allow: a skipped key kept since, a body cached since,
//! a session that has since been built. A message whose key was
//! dropped before it could be kept stays unreadable, and no local
//! means can change that.
//!
//! Attempts are remembered per message, so a permanently unreadable
//! message is not asked for on every open: at most
//! [`MAX_ATTEMPTS`] sweeps, at least [`RETRY_AFTER_MS`] apart, and
//! each sweep pages at most [`MAX_PAGES`] archive pages.

use std::collections::BTreeMap;

use anyhow::Result;
use caelum_core::now_ms;
use serde::{Deserialize, Serialize};
use tokio_xmpp::jid::BareJid;

use crate::{MamQuery, Session};

/// Sweeps one message gets before it is left as it is.
const MAX_ATTEMPTS: u32 = 3;
/// How long between sweeps of one message.
const RETRY_AFTER_MS: i64 = 24 * 60 * 60 * 1000;
/// Archive pages one sweep asks for, newest first.
const MAX_PAGES: u32 = 20;
/// Where attempts are kept, sealed with the OMEMO state like the
/// messages themselves.
const FILE: &str = "repair-attempts";

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Attempt {
    count: u32,
    last_ms: i64,
}

/// What repair sweeps have tried, by conversation and message id.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct RepairAttempts {
    #[serde(default)]
    tried: BTreeMap<String, Attempt>,
    /// Read from disk already, so a missing file is not read again.
    #[serde(skip)]
    loaded: bool,
}

impl RepairAttempts {
    fn key(conversation: &BareJid, id: &str) -> String {
        format!("{conversation}\u{1}{id}")
    }

    /// Whether `id` may be swept for now.
    fn due(&self, conversation: &BareJid, id: &str, now: i64) -> bool {
        match self.tried.get(&Self::key(conversation, id)) {
            None => true,
            Some(attempt) => {
                attempt.count < MAX_ATTEMPTS && now - attempt.last_ms >= RETRY_AFTER_MS
            }
        }
    }

    fn record(&mut self, conversation: &BareJid, id: &str, now: i64) {
        let attempt = self.tried.entry(Self::key(conversation, id)).or_default();
        attempt.count += 1;
        attempt.last_ms = now;
    }
}

/// One repair sweep in flight: what it still hopes to reach.
pub(crate) struct RepairQuery {
    /// When the oldest placeholder it sweeps for was sent; paging
    /// stops once a page reaches before it.
    oldest_ms: i64,
    pages_left: u32,
}

impl Session {
    fn load_repair_attempts(&mut self) {
        if self.repair.loaded {
            return;
        }
        self.repair.loaded = true;
        let Some(omemo) = &self.e2e.omemo else { return };
        match omemo.read_file(FILE) {
            Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
                Ok(tried) => self.repair.tried = tried,
                Err(e) => log::warn!("reading repair attempts: {e}"),
            },
            Ok(None) => {}
            Err(e) => log::warn!("reading repair attempts: {e}"),
        }
    }

    fn save_repair_attempts(&self) {
        let Some(omemo) = &self.e2e.omemo else { return };
        let written = serde_json::to_vec(&self.repair.tried)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| omemo.write_file(FILE, &bytes).map_err(Into::into));
        if let Err(e) = written {
            log::warn!("keeping repair attempts: {e:#}");
        }
    }

    /// Asks the archive again for the placeholders of an open
    /// conversation, where a sweep is due. Called when a conversation
    /// opens and when one that opened offline gets its connection.
    pub(crate) async fn repair_undecryptable(&mut self, conversation: &BareJid) -> Result<()> {
        if !self.reachable(conversation) || !self.open.contains(conversation) {
            return Ok(());
        }
        if self
            .mam_queries
            .values()
            .any(|q| q.conversation == *conversation && q.repair.is_some())
        {
            return Ok(());
        }
        self.load_messages(conversation);
        let placeholders = self.timelines.undecryptable(conversation);
        if placeholders.is_empty() {
            return Ok(());
        }
        self.load_repair_attempts();
        let now = now_ms();
        let due: Vec<&(String, i64)> = placeholders
            .iter()
            .filter(|(id, _)| self.repair.due(conversation, id, now))
            .collect();
        if due.is_empty() {
            return Ok(());
        }
        let oldest_ms = due.iter().map(|(_, at)| *at).min().unwrap_or(now);
        for (id, _) in &due {
            self.repair.record(conversation, id, now);
        }
        self.save_repair_attempts();
        log::info!(
            "asking the archive again for {} unreadable messages",
            due.len()
        );
        self.query_repair(
            conversation.clone(),
            String::new(),
            RepairQuery {
                oldest_ms,
                pages_left: MAX_PAGES,
            },
        )
        .await
    }

    /// One page of a repair sweep, before the archive id `before`
    /// (empty for the newest page).
    async fn query_repair(
        &mut self,
        conversation: BareJid,
        before: String,
        repair: RepairQuery,
    ) -> Result<()> {
        let query = MamQuery::repair(conversation, repair);
        self.send_mam_query(query, before).await
    }

    /// A repair page came in: go on paging while placeholders remain
    /// in reach, or stop. Returns whether this was a repair query.
    pub(crate) async fn repair_answered(
        &mut self,
        query: MamQuery,
        first: Option<String>,
        complete: bool,
    ) -> Result<bool> {
        let Some(mut repair) = query.repair else {
            return Ok(false);
        };
        let conversation = query.conversation;
        // Whatever was repaired is forgotten, so its attempt record
        // does not linger; what remains decides whether to page on.
        let remaining = self.timelines.undecryptable(&conversation);
        let before = self.repair.tried.len();
        let prefix = format!("{conversation}\u{1}");
        self.repair.tried.retain(|key, _| {
            !key.starts_with(&prefix)
                || remaining
                    .iter()
                    .any(|(id, _)| key == &RepairAttempts::key(&conversation, id))
        });
        if self.repair.tried.len() != before {
            self.save_repair_attempts();
        }
        repair.pages_left = repair.pages_left.saturating_sub(1);
        let reached = self
            .history
            .get(&conversation)
            .and_then(|h| h.reached)
            .is_some_and(|reached| reached <= repair.oldest_ms);
        if complete || remaining.is_empty() || repair.pages_left == 0 || reached {
            return Ok(true);
        }
        let Some(first) = first else {
            return Ok(true);
        };
        self.query_repair(conversation, first, repair).await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bo() -> BareJid {
        BareJid::new("bo@example.org").unwrap()
    }

    #[test]
    fn attempts_are_capped_and_spaced() {
        let mut attempts = RepairAttempts::default();
        let now = 10 * RETRY_AFTER_MS;
        assert!(attempts.due(&bo(), "a", now));
        attempts.record(&bo(), "a", now);
        // Not again the same day, however often the chat opens.
        assert!(!attempts.due(&bo(), "a", now + 1000));
        assert!(attempts.due(&bo(), "a", now + RETRY_AFTER_MS));
        attempts.record(&bo(), "a", now + RETRY_AFTER_MS);
        attempts.record(&bo(), "a", now + 2 * RETRY_AFTER_MS);
        // The cap holds for good after that.
        assert!(!attempts.due(&bo(), "a", now + 100 * RETRY_AFTER_MS));
        // Another message is unaffected.
        assert!(attempts.due(&bo(), "b", now));
    }

    #[test]
    fn old_attempt_files_load() {
        // Nothing written yet, and a file from before a field existed.
        let attempts: RepairAttempts = serde_json::from_str("{}").unwrap();
        assert!(attempts.tried.is_empty());
        let attempts: RepairAttempts =
            serde_json::from_str(r#"{"tried":{"bo@example.orga":{"count":2}}}"#)
                .unwrap_or_default();
        assert!(attempts.tried.len() <= 1);
    }
}
