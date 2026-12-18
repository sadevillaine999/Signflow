import os
from pathlib import Path

from alembic import command
from alembic.config import Config


def url():
    return os.getenv("DATABASE_URL", "sqlite:///data/catalog.db")


def migrate(engine):
    config = Config()
    config.set_main_option(
        "script_location", str(Path(__file__).with_name("migrations"))
    )
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
