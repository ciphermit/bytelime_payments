use sqlx::PgPool;

use crate::application::ports::unit_of_work::{UnitOfWork, UnitOfWorkError, UnitOfWorkTransaction};

pub struct PgUnitOfWork {
    pool: PgPool,
}

impl PgUnitOfWork {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}
