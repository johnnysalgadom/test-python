# logging_config.py
import logging
from logging.handlers import TimedRotatingFileHandler
import os
import json
from datetime import datetime

LOG_DIR = "logs"
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

class JSONFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "timestamp": datetime.utcnow().isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)

def setup_logger():
    logger = logging.getLogger("metis_sql_engine")
    logger.setLevel(logging.INFO)

    log_file = os.path.join(LOG_DIR, "metis_sql_engine.log")

    handler = TimedRotatingFileHandler(
        log_file, when="midnight", interval=1, backupCount=14, encoding="utf-8"
    )
    handler.setFormatter(JSONFormatter())

    logger.addHandler(handler)
    return logger

logger = setup_logger()
