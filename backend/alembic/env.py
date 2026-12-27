import asyncio
import functools
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.core.config import settings
from app.core.db import ADVISORY_LOCK_INIT_ID, Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

configured_url = config.get_main_option("sqlalchemy.url")
if not configured_url:
    config.set_main_option("sqlalchemy.url", settings.database_url)
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url") or settings.database_url
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection, *, manage_transaction: bool = True) -> None:
    dialect_name = getattr(getattr(connection, "dialect", None), "name", "")
    is_pg = dialect_name == "postgresql"
    if is_pg:
        connection.exec_driver_sql(f"SELECT pg_advisory_lock({ADVISORY_LOCK_INIT_ID})")
    try:
        if is_pg:
            connection.exec_driver_sql(
                "CREATE TABLE IF NOT EXISTS alembic_version ("
                "version_num VARCHAR(64) NOT NULL, "
                "CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)"
                ")"
            )
            connection.exec_driver_sql(
                "ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR(64)"
            )
            if manage_transaction and connection.in_transaction():
                connection.commit()
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
        if manage_transaction and connection.in_transaction():
            connection.commit()
    finally:
        if is_pg:
            connection.exec_driver_sql(f"SELECT pg_advisory_unlock({ADVISORY_LOCK_INIT_ID})")
            if manage_transaction and connection.in_transaction():
                connection.commit()


async def run_async_migrations() -> None:
    connectable_from_attr = config.attributes.get("connection")
    if connectable_from_attr is not None:
        do_run_migrations(connectable_from_attr, manage_transaction=False)
        return

    configuration = config.get_section(config.config_ini_section, {})
    if not configuration.get("sqlalchemy.url"):
        configuration["sqlalchemy.url"] = config.get_main_option("sqlalchemy.url") or settings.database_url
    connectable = async_engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(functools.partial(do_run_migrations, manage_transaction=True))
    await connectable.dispose()


def run_migrations_online() -> None:
    connectable_from_attr = config.attributes.get("connection")
    if connectable_from_attr is not None:
        do_run_migrations(connectable_from_attr, manage_transaction=False)
        return
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
