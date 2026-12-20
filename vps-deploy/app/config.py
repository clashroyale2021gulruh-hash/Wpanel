from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    admin_username: str = "admin"
    admin_password: str = ""
    session_secret: str = ""
    session_cookie_secure: bool = True
    encryption_key: str = ""

    database_url: str = "sqlite:///./data/panel.db"
    xray_binary: str = "/usr/local/bin/xray"
    xray_config_path: str = "/etc/xray/config.json"
    xray_backup_dir: str = "/data/backups"
    xray_log_path: str = "/var/log/xray/access.log"
    xray_api_addr: str = "xray:10085"
    panel_public_url: str = "http://localhost:8000"
    stats_interval_seconds: int = 180

    # Backups
    backup_encryption_key: str = ""
    backup_dir: str = "/data/backups/archives"
    backup_retention_count: int = 14
    backup_schedule_hours: int = 24
    backup_remote_type: str = "none"  # none | s3 | sftp
    backup_s3_endpoint: str = ""
    backup_s3_bucket: str = ""
    backup_s3_region: str = "auto"
    backup_s3_prefix: str = "xray-panel-backups"
    backup_s3_access_key: str = ""
    backup_s3_secret_key: str = ""
    backup_sftp_host: str = ""
    backup_sftp_port: int = 22
    backup_sftp_user: str = ""
    backup_sftp_key_path: str = ""
    backup_sftp_remote_dir: str = "/backups/xray-panel"


settings = Settings()

