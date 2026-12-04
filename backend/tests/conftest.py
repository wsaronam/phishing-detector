import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import rate_limit
from app.database import Base, get_db
from app.main import app
from tests.test_scanner import no_whois  # noqa: F401 (fixture used by `client`)




@pytest.fixture(autouse=True)
def fresh_rate_limits():
    '''
    The rate limiters live in memory for the whole test run. Reset them before
    every test so one test's scans never count against another's.
    '''
    rate_limit.visitor_limiter.reset()
    rate_limit.total_limiter.reset()


@pytest.fixture
def session_factory():
    '''
    A fresh in-memory database for every test, so tests never touch scans.db
    or affect each other. Closed again after the test.
    '''
    engine = create_engine(
        'sqlite://',
        connect_args={'check_same_thread': False},
        poolclass=StaticPool,  # one shared connection, so the in-memory DB persists
    )
    Base.metadata.create_all(bind=engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


@pytest.fixture
def client(no_whois, session_factory):
    '''
    The real API, using the test database instead of scans.db.
    '''
    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()