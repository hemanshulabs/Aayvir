"""Database engine factory; schema migrations will be introduced with persistence models."""

from sqlalchemy import create_engine


def make_engine(url: str = "sqlite:///./aayvir.db"):
    options = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=options, future=True)
