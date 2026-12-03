import hashlib
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import db_models
from tests.test_scanner import no_whois  # noqa: F401 (fixture)




# Two visitors, each with their own random client ID (as their browsers would create)
ALICE = {'X-Client-Id': 'alice-' + 'a' * 40}
BOB = {'X-Client-Id': 'bob-' + 'b' * 40}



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


def scan(client, headers, url='http://paypa1-secure.tk/login'):
    response = client.post('/api/analyze', json={'url': url}, headers=headers)
    assert response.status_code == 200
    return response


def history(client, headers):
    response = client.get('/api/history', headers=headers)
    assert response.status_code == 200
    return response.json()



# ---- Every route needs a valid client ID -------------------------------------

@pytest.mark.parametrize('method, path', [
    ('post', '/api/analyze'),
    ('get', '/api/history'),
    ('delete', '/api/history/1'),
])
@pytest.mark.parametrize('headers', [
    {},                                   # missing
    {'X-Client-Id': 'too-short'},         # guessable
    {'X-Client-Id': 'x' * 40 + '<script>'},  # characters we never generate
])
def test_requires_a_valid_client_id(client, method, path, headers):
    kwargs = {'json': {'url': 'example.com'}} if method == 'post' else {}
    response = getattr(client, method)(path, headers=headers, **kwargs)
    assert response.status_code == 400



# ---- Each visitor only sees and controls their own scans ---------------------

def test_history_only_shows_your_own_scans(client):
    scan(client, ALICE, 'http://paypa1-secure.tk/login')
    scan(client, BOB, 'https://bit.ly/abc')

    assert [item['url'] for item in history(client, ALICE)] == ['http://paypa1-secure.tk/login']
    assert [item['url'] for item in history(client, BOB)] == ['https://bit.ly/abc']


def test_you_cannot_delete_someone_elses_scan(client):
    scan(client, ALICE)
    alice_scan_id = history(client, ALICE)[0]['id']

    response = client.delete(f'/api/history/{alice_scan_id}', headers=BOB)

    assert response.status_code == 404           # same answer as "doesn't exist"
    assert len(history(client, ALICE)) == 1      # and Alice's scan is untouched


def test_you_can_delete_your_own_scan_once(client):
    scan(client, ALICE)
    scan_id = history(client, ALICE)[0]['id']

    assert client.delete(f'/api/history/{scan_id}', headers=ALICE).status_code == 204
    assert history(client, ALICE) == []
    assert client.delete(f'/api/history/{scan_id}', headers=ALICE).status_code == 404



# ---- What gets stored and sent back ------------------------------------------

def test_only_a_hash_of_the_client_id_is_stored(client, session_factory):
    scan(client, ALICE)

    with session_factory() as db:
        record = db.query(db_models.ScanRecord).one()
    raw_id = ALICE['X-Client-Id']

    assert record.owner_hash == hashlib.sha256(raw_id.encode()).hexdigest()
    assert raw_id not in record.owner_hash


def test_history_never_reveals_owner_information(client):
    scan(client, ALICE)
    item = history(client, ALICE)[0]
    assert 'owner_hash' not in item
    assert ALICE['X-Client-Id'] not in str(item)