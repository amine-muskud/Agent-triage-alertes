from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    environment: str = "dev"

    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_user: str = "triage"
    postgres_password: str = "changeme"
    postgres_db: str = "triage"

    siem_provider: str = "replay"
    replay_data_dir: str = ""
    elastic_url: str = "http://localhost:9200"

    elastic_password: str = ""
    kibana_password: str = ""
    kibana_encryption_key: str = ""
    llm_provider: str = "groq"
    openai_base_url: str = "http://localhost:11434/v1"
    openai_api_key: str = ""
    openai_model: str = "qwen2.5:14b"

    cors_origins: str = "http://localhost:3000"

    groq_api_key: str = ""
    groq_model: str = "qwen/qwen3.6-27b"
    groq_fallback_model: str = "openai/gpt-oss-120b"

    collector_interval_seconds: int = 60
    collector_lookback_days: int = 30

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
