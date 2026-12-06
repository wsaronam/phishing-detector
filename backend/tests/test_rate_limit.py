import pytest
from app import settings
from app.api import rate_limit
from app.api.rate_limit import SlidingWindowLimiter




class FakeClock:
    '''
    A clock the test controls, so we never have to actually wait a minute.
    '''
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now



# ---- The limiter on its own ----------------------------------------------------

def test_allows_up_to_the_limit_then_blocks():
    limiter = SlidingWindowLimiter(limit=3, window_seconds=60, clock=FakeClock())
    assert [limiter.hit('visitor') for _ in range(3)] == [None, None, None]
    assert limiter.hit('visitor') == pytest.approx(60)  # wait a full minute


def test_old_hits_slide_out_of_the_window():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(limit=2, window_seconds=60, clock=clock)
    limiter.hit('visitor')
    clock.now += 30
    limiter.hit('visitor')
    assert limiter.hit('visitor') == pytest.approx(30)  # first hit expires in 30 s

    clock.now += 31
    assert limiter.hit('visitor') is None               # it has expired now


def test_each_key_has_its_own_limit():
    limiter = SlidingWindowLimiter(limit=1, window_seconds=60, clock=FakeClock())
    assert limiter.hit('alice') is None
    assert limiter.hit('bob') is None
    assert limiter.hit('alice') is not None



# ---- The limit on the real API -------------------------------------------------

VISITOR = {'X-Client-Id': 'visitor-' + 'v' * 40}


def scan(client, headers=VISITOR):
    return client.post('/api/analyze', json={'url': 'example.com'}, headers=headers)


def test_too_many_scans_get_429_with_retry_after(client):
    for _ in range(rate_limit.SCANS_PER_VISITOR_PER_MINUTE):
        assert scan(client).status_code == 200

    response = scan(client)
    assert response.status_code == 429
    assert 0 < int(response.headers['Retry-After']) <= 60
    assert 'too quickly' in response.json()['detail']


def test_new_client_ids_do_not_reset_the_limit(client):
    '''
    The limit is per IP, so making up fresh client IDs doesn't help an attacker.
    '''
    for i in range(rate_limit.SCANS_PER_VISITOR_PER_MINUTE):
        scan(client, {'X-Client-Id': f'fresh-id-{i:02d}-' + 'x' * 32})
    assert scan(client, {'X-Client-Id': 'yet-another-id-' + 'y' * 32}).status_code == 429


def test_trusted_ip_header_gives_each_visitor_their_own_limit(client, monkeypatch):
    monkeypatch.setattr(settings, 'CLIENT_IP_HEADER', 'cf-connecting-ip')
    alice = {**VISITOR, 'cf-connecting-ip': '198.51.100.1'}
    bob = {**VISITOR, 'cf-connecting-ip': '198.51.100.2'}

    for _ in range(rate_limit.SCANS_PER_VISITOR_PER_MINUTE):
        scan(client, alice)

    assert scan(client, alice).status_code == 429
    assert scan(client, bob).status_code == 200


def test_ip_header_is_ignored_unless_configured(client):
    '''
    Locally there's no proxy, so anyone could send the header: it must not count.
    '''
    for i in range(rate_limit.SCANS_PER_VISITOR_PER_MINUTE):
        scan(client, {**VISITOR, 'cf-connecting-ip': f'198.51.100.{i}'})
    assert scan(client, {**VISITOR, 'cf-connecting-ip': '198.51.100.99'}).status_code == 429


def test_total_limit_protects_the_server_from_many_ips(client, monkeypatch):
    monkeypatch.setattr(settings, 'CLIENT_IP_HEADER', 'cf-connecting-ip')
    for i in range(rate_limit.SCANS_PER_MINUTE_TOTAL):
        assert scan(client, {**VISITOR, 'cf-connecting-ip': f'203.0.113.{i}'}).status_code == 200

    response = scan(client, {**VISITOR, 'cf-connecting-ip': '203.0.113.250'})
    assert response.status_code == 429
    assert 'busy' in response.json()['detail']


def test_history_is_not_rate_limited(client):
    for _ in range(rate_limit.SCANS_PER_VISITOR_PER_MINUTE):
        scan(client)
    assert client.get('/api/history', headers=VISITOR).status_code == 200



# ---- CORS: only our frontend, only what it needs ------------------------------

def preflight(client, origin, method='POST', headers='content-type,x-client-id'):
    return client.options('/api/analyze', headers={
        'Origin': origin,
        'Access-Control-Request-Method': method,
        'Access-Control-Request-Headers': headers,
    })


def test_cors_allows_our_frontend(client):
    response = preflight(client, 'http://localhost:5173')
    assert response.status_code == 200
    assert response.headers['access-control-allow-origin'] == 'http://localhost:5173'


def test_cors_rejects_other_websites(client):
    response = preflight(client, 'https://evil.example')
    assert 'access-control-allow-origin' not in response.headers


@pytest.mark.parametrize('method, headers', [('PUT', 'content-type'), ('POST', 'authorization')])
def test_cors_rejects_methods_and_headers_we_never_use(client, method, headers):
    assert preflight(client, 'http://localhost:5173', method, headers).status_code == 400