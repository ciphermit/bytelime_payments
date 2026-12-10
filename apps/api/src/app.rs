use crate::config::AppConfig;

enum AppError {}

pub struct App {
    config: AppConfig,
}

impl App {
    pub async fn new(config: AppConfig) -> Result<Self, AppError> {
        Ok(Self { config })
    }

    pub async fn run(self) -> Result<(), AppError> {
        Ok(())
    }
}
