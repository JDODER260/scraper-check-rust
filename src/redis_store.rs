use crate::store::{Store, StoreError};
use redis::{Client, Commands, Connection, ExistenceCheck, RedisError, SetExpiry, SetOptions};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Both in one go, so that a counter can never be left without an end.
const INCR: &str = "redis.call('SET', KEYS[1], 0, 'NX', 'EX', ARGV[1]) return redis.call('INCR', KEYS[1])";
const TIMEOUT: Duration = Duration::from_secs(1);

/// In Redis (or Valkey), shared by all servers.
pub struct RedisStore {
    client: Client,
    idle: Mutex<Vec<Connection>>,
}

impl RedisStore {
    /// `redis://localhost/0`. It connects when it is first needed.
    pub fn new(url: &str) -> Result<Self, StoreError> {
        Ok(Self { client: Client::open(url)?, idle: Mutex::default() })
    }

    fn go<T>(&self, work: impl Fn(&mut Connection) -> Result<T, RedisError>) -> Result<T, StoreError> {
        let idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner).pop();
        // One that lay there for long may have been closed. Then a new one, once.
        let kept = idle.and_then(|mut connection| work(&mut connection).ok().map(|found| (connection, found)));
        let (connection, found) = match kept {
            Some(both) => both,
            None => {
                let mut connection = self.client.get_connection_with_timeout(TIMEOUT)?;
                connection.set_read_timeout(Some(TIMEOUT))?;
                connection.set_write_timeout(Some(TIMEOUT))?;
                let found = work(&mut connection)?;
                (connection, found)
            }
        };
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < 16 {
            idle.push(connection);
        }
        Ok(found)
    }
}

impl Store for RedisStore {
    fn add(&self, key: &str, value: &str, seconds: u64) -> Result<bool, StoreError> {
        let how = SetOptions::default().conditional_set(ExistenceCheck::NX).with_expiration(SetExpiry::EX(seconds));
        self.go(|redis| redis.set_options::<_, _, Option<String>>(key, value, how.clone()).map(|said| said.is_some()))
    }

    fn incr(&self, key: &str, seconds: u64) -> Result<u64, StoreError> {
        self.go(|redis| redis::cmd("EVAL").arg(INCR).arg(1).arg(key).arg(seconds).query(redis))
    }

    fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
        self.go(|redis| redis.get(key))
    }

    fn set(&self, key: &str, value: &str, seconds: u64) -> Result<(), StoreError> {
        self.go(|redis| redis.set_ex(key, value, seconds))
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.go(|redis| redis.del(key))
    }
}
