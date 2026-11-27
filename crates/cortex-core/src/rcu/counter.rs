//! `rowid_id`-indexed lock-free paged atomic access counter (`PagedAtomicCounter`, §4.1, `M14`).

#![forbid(unsafe_code)]

use crate::rcu::COUNTER_PAGE_SIZE;
use arc_swap::ArcSwap;
use rusqlite::{Connection, params};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

/// `rowid_id`-indexed paged atomic access counter (§4.1).
pub struct PagedAtomicCounter {
    pages: ArcSwap<Vec<Arc<[AtomicU32; COUNTER_PAGE_SIZE]>>>,
    grow_lock: Mutex<()>,
}

impl Default for PagedAtomicCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl PagedAtomicCounter {
    pub fn new() -> Self {
        Self {
            pages: ArcSwap::from_pointee(Vec::new()),
            grow_lock: Mutex::new(()),
        }
    }

    fn ensure_page(&self, page_idx: usize) {
        if self.pages.load().len() > page_idx {
            return;
        }
        let _guard = self.grow_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.pages.load_full();
        if current.len() > page_idx {
            return;
        }
        let mut next = (*current).clone();
        while next.len() <= page_idx {
            let page: Box<[AtomicU32; COUNTER_PAGE_SIZE]> = (0..COUNTER_PAGE_SIZE)
                .map(|_| AtomicU32::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice()
                .try_into()
                .expect("exact COUNTER_PAGE_SIZE");
            next.push(Arc::from(page));
        }
        self.pages.store(Arc::new(next));
    }

    pub fn increment(&self, rowid_id: i64) -> u32 {
        if rowid_id < 0 {
            return 0;
        }
        let idx = rowid_id as usize;
        let page_idx = idx / COUNTER_PAGE_SIZE;
        let slot_idx = idx % COUNTER_PAGE_SIZE;
        self.ensure_page(page_idx);
        let pages = self.pages.load();
        pages[page_idx][slot_idx].fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn get(&self, rowid_id: i64) -> u32 {
        if rowid_id < 0 {
            return 0;
        }
        let idx = rowid_id as usize;
        let page_idx = idx / COUNTER_PAGE_SIZE;
        let slot_idx = idx % COUNTER_PAGE_SIZE;
        let pages = self.pages.load();
        pages
            .get(page_idx)
            .map(|p| p[slot_idx].load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn set_max(&self, rowid_id: i64, value: u32) {
        if rowid_id < 0 || value == 0 {
            return;
        }
        let idx = rowid_id as usize;
        let page_idx = idx / COUNTER_PAGE_SIZE;
        let slot_idx = idx % COUNTER_PAGE_SIZE;
        self.ensure_page(page_idx);
        let pages = self.pages.load();
        pages[page_idx][slot_idx].fetch_max(value, Ordering::Relaxed);
    }

    /// Restore persisted `node_access_counts` from SQLite on startup so restarts never clobber
    /// accumulated access telemetry (`M14`).
    pub fn load_from_sqlite(&self, conn: &Connection) -> rusqlite::Result<usize> {
        let mut stmt = conn.prepare(
            "SELECT rowid_id, access_count FROM node_access_counts WHERE access_count > 0",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        let mut loaded = 0usize;
        for row in rows {
            let (rowid_id, count) = row?;
            if rowid_id >= 0 && count > 0 {
                let val = u32::try_from(count).unwrap_or(u32::MAX);
                self.set_max(rowid_id, val);
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    pub fn flush_to_sqlite(&self, conn: &Connection, now: &str) -> rusqlite::Result<usize> {
        let pages = self.pages.load_full();
        let mut flushed = 0usize;
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO node_access_counts (rowid_id, access_count, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(rowid_id) DO UPDATE SET
                     access_count = MAX(node_access_counts.access_count, excluded.access_count),
                     updated_at = excluded.updated_at",
            )?;
            for (p_idx, page) in pages.iter().enumerate() {
                for (s_idx, cell) in page.iter().enumerate() {
                    let count = cell.load(Ordering::Relaxed);
                    if count > 0 {
                        let rowid = (p_idx * COUNTER_PAGE_SIZE + s_idx) as i64;
                        stmt.execute(params![rowid, count as i64, now])?;
                        flushed += 1;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(flushed)
    }
}
