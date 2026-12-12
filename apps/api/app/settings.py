from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

from packages.runtime_security import require_production_secret


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    postgres_db: str = "agent_black_box"
    postgres_user: str = "agentbb"
    postgres_password: str = "agentbb_dev"
    postgres_host: str = "localhost"
    postgres_port: int = 5432

    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "agentbb_dev"

    api_host: str = "0.0.0.0"
    api_port: int = 8000

    @property
    def postgres_dsn(self) -> str:
        return (
            f"postgresql://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    require_production_secret("POSTGRES_PASSWORD", settings.postgres_password)
    require_production_secret("NEO4J_PASSWORD", settings.neo4j_password)
    return settings
