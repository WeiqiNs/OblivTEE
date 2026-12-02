//! The untrusted host: it stores sealed rows by bucket index and sees every index read and written. Rows never
//! written read back as zeros, which the cipher recognises from the bucket's version, so no tree is built up front.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use crate::tree::BucketIndex;

/// A sealed bucket as the host stores it.
pub type Row = Vec<u8>;

/// Where sealed rows live. Every implementation is untrusted: it may be watched, and may lie.
pub trait Storage {
    /// Reads the rows at `buckets`, in order. Rows never written are all zeros.
    ///
    /// # Errors
    /// Any I/O error of the backend.
    fn read(&mut self, buckets: &[BucketIndex]) -> std::io::Result<Vec<Row>>;

    /// Writes each row at its bucket.
    ///
    /// # Errors
    /// Any I/O error of the backend.
    fn write(&mut self, rows: &[(BucketIndex, Row)]) -> std::io::Result<()>;
}

/// Rows in memory.
#[derive(Debug)]
pub struct MemStorage {
    rows: Vec<Option<Row>>,
    row_len: usize,
}

impl MemStorage {
    /// Room for `num_buckets` rows of `row_len` bytes.
    #[must_use]
    pub fn new(num_buckets: u64, row_len: usize) -> Self {
        Self {
            rows: vec![None; usize::try_from(num_buckets).unwrap_or(usize::MAX)],
            row_len,
        }
    }
}

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

/// Refuses a row that is not exactly `row_len` bytes, so it can never spill into a neighbouring row.
fn check_len(row: &[u8], row_len: usize) -> std::io::Result<()> {
    if row.len() == row_len {
        Ok(())
    } else {
        Err(invalid("row length does not match the store"))
    }
}

impl Storage for MemStorage {
    fn read(&mut self, buckets: &[BucketIndex]) -> std::io::Result<Vec<Row>> {
        buckets
            .iter()
            .map(|&bucket| {
                let cell = usize::try_from(bucket.0)
                    .ok()
                    .and_then(|index| self.rows.get(index))
                    .ok_or_else(|| invalid("bucket index out of range"))?;
                Ok(cell.clone().unwrap_or_else(|| vec![0; self.row_len]))
            })
            .collect()
    }

    fn write(&mut self, rows: &[(BucketIndex, Row)]) -> std::io::Result<()> {
        for (bucket, row) in rows {
            check_len(row, self.row_len)?;
            let cell = usize::try_from(bucket.0)
                .ok()
                .and_then(|index| self.rows.get_mut(index))
                .ok_or_else(|| invalid("bucket index out of range"))?;
            *cell = Some(row.clone());
        }
        Ok(())
    }
}

/// Rows in a fresh sparse file: what a cloud host's disk sees.
#[derive(Debug)]
pub struct FileStorage {
    file: File,
    num_buckets: u64,
    row_len: usize,
}

impl FileStorage {
    /// Creates (or truncates) `path` as a sparse file of `num_buckets` rows. A store is never reopened: its key and
    /// bucket versions live only in memory.
    ///
    /// # Errors
    /// Any error creating or sizing the file.
    pub fn create(
        path: impl AsRef<Path>,
        num_buckets: u64,
        row_len: usize,
    ) -> std::io::Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(num_buckets * row_len as u64)?;
        Ok(Self {
            file,
            num_buckets,
            row_len,
        })
    }

    fn offset(&self, bucket: BucketIndex) -> std::io::Result<u64> {
        if bucket.0 >= self.num_buckets {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bucket index out of range",
            ));
        }
        Ok(bucket.0 * self.row_len as u64)
    }
}

impl Storage for FileStorage {
    fn read(&mut self, buckets: &[BucketIndex]) -> std::io::Result<Vec<Row>> {
        buckets
            .iter()
            .map(|&bucket| {
                let mut row = vec![0; self.row_len];
                self.file.read_exact_at(&mut row, self.offset(bucket)?)?;
                Ok(row)
            })
            .collect()
    }

    fn write(&mut self, rows: &[(BucketIndex, Row)]) -> std::io::Result<()> {
        for (bucket, row) in rows {
            check_len(row, self.row_len)?;
            self.file.write_all_at(row, self.offset(*bucket)?)?;
        }
        Ok(())
    }
}

/// One host-visible event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The bucket was read.
    Read(BucketIndex),
    /// The bucket was written.
    Write(BucketIndex),
}

/// A shared handle to the events a [`Traced`] storage recorded.
#[derive(Clone, Debug, Default)]
pub struct TraceLog(Arc<Mutex<Vec<Event>>>);

impl TraceLog {
    /// Returns and clears the recorded events.
    #[must_use]
    pub fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn extend(&self, events: impl IntoIterator<Item = Event>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(events);
    }
}

/// Storage that records every bucket the host sees read or written: the attacker's view.
#[derive(Debug)]
pub struct Traced<S> {
    inner: S,
    log: TraceLog,
}

impl<S> Traced<S> {
    /// Wraps `inner`; read the events through the returned log.
    pub fn new(inner: S) -> (Self, TraceLog) {
        let log = TraceLog::default();
        (
            Self {
                inner,
                log: log.clone(),
            },
            log,
        )
    }
}

impl<S: Storage> Storage for Traced<S> {
    fn read(&mut self, buckets: &[BucketIndex]) -> std::io::Result<Vec<Row>> {
        self.log.extend(buckets.iter().copied().map(Event::Read));
        self.inner.read(buckets)
    }

    fn write(&mut self, rows: &[(BucketIndex, Row)]) -> std::io::Result<()> {
        self.log
            .extend(rows.iter().map(|(bucket, _)| Event::Write(*bucket)));
        self.inner.write(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(storage: &mut impl Storage) {
        assert_eq!(storage.read(&[BucketIndex(2)]).unwrap(), [vec![0; 4]]);
        storage
            .write(&[(BucketIndex(2), vec![1, 2, 3, 4])])
            .unwrap();
        assert_eq!(
            storage.read(&[BucketIndex(2), BucketIndex(0)]).unwrap(),
            [vec![1, 2, 3, 4], vec![0; 4]]
        );
        assert!(storage.read(&[BucketIndex(3)]).is_err());
    }

    #[test]
    fn memory_and_file_storage_read_back_writes_and_zeros_elsewhere() {
        round_trip(&mut MemStorage::new(3, 4));
        let dir = std::env::temp_dir().join(format!("oblivtee-storage-{}", std::process::id()));
        round_trip(&mut FileStorage::create(&dir, 3, 4).unwrap());
        std::fs::remove_file(dir).unwrap();
    }

    #[test]
    fn traced_storage_records_what_the_host_sees() {
        let (mut storage, log) = Traced::new(MemStorage::new(3, 4));
        storage.write(&[(BucketIndex(1), vec![0; 4])]).unwrap();
        let _ = storage.read(&[BucketIndex(0), BucketIndex(1)]).unwrap();
        assert_eq!(
            log.take(),
            [
                Event::Write(BucketIndex(1)),
                Event::Read(BucketIndex(0)),
                Event::Read(BucketIndex(1))
            ]
        );
        assert_eq!(log.take(), []);
    }
}
