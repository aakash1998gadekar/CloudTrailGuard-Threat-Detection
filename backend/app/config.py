from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "CloudTrailGuard"
    DEMO_MODE: bool = True
    PORT: int = 8001

    class Config:
        env_file = ".env"


settings = Settings()
