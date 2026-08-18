"""日志模块"""
import logging
import sys
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path
def setup_logger(name: str = "ai_security_agent", level: str = "INFO",
                 log_file: str = None, backup_count: int = 7,
                 when: str = "midnight") -> logging.Logger:
    """初始化日志器。
    log_file 为 None 时仅输出到控制台；否则写入文件并按时间轮转，
    自动保留最近 backup_count 个日志文件（旧的自动删除）。
    """
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    if logger.handlers:
        return logger

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # 控制台输出
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    logger.addHandler(console)

    # 文件输出（按时间轮转，自动清理旧日志）
    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = TimedRotatingFileHandler(
            log_file, when=when, backupCount=backup_count, encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)

    return logger
