import pytest
from app.models.schemas import SignalResult
from app.services import scanner
from app.services.scanner import scan_url, _calculate_verdict




class FakeDb:
    '''stands in for a SQLAlchemy session and records what gets saved'''
    def __init__(self):
        self.added = []
        self.committed = False

    def add(self, record):
        self.added.append(record)

    def commit(self):
        self.committed = True


OWNER = 'a' * 64  # any 64-character hash works for these tests

@pytest.fixture
def no_whois(monkeypatch):
    async def fake_domain_age(self, url):
        return SignalResult(name='domain_age', flagged=False, detail='skipped in tests', weight=self.weight)
    monkeypatch.setattr(scanner.DomainAgeSignal, 'analyze', fake_domain_age)


@pytest.mark.parametrize('score, verdict', [
    (0, 'low_risk'), (29, 'low_risk'),
    (30, 'medium_risk'), (59, 'medium_risk'),
    (60, 'high_risk'), (100, 'high_risk'),
])
def test_verdict_thresholds(score, verdict):
    assert _calculate_verdict(score) == verdict


async def test_safe_url_scores_low(no_whois):
    db = FakeDb()
    result = await scan_url('https://www.google.com', db, OWNER)
    assert result.verdict == 'low_risk'
    assert result.risk_score == 0
    assert len(result.signals) == len(scanner.SIGNALS)


async def test_obvious_phishing_url_scores_higher(no_whois):
    db = FakeDb()
    result = await scan_url('http://paypa1-secure.tk/login', db, OWNER)
    assert result.risk_score > 0
    flagged = {s.name for s in result.signals if s.flagged}
    assert {'suspicious_tld', 'typosquatting'} <= flagged


async def test_scan_is_saved_to_database(no_whois):
    db = FakeDb()
    await scan_url('https://bit.ly/abc', db, OWNER)
    assert db.committed is True
    assert len(db.added) == 1
    assert db.added[0].url == 'https://bit.ly/abc'
    assert db.added[0].owner_hash == OWNER


@pytest.mark.parametrize('url, verdict', [
    # One strong finding on its own must not look "low risk"
    ('http://paypa1.com/login', 'medium_risk'),
    ('http://192.168.4.20/login', 'medium_risk'),
    # Several findings together are high risk
    ('http://paypa1-secure.tk/login', 'high_risk'),
    ('https://paypal.tk', 'high_risk'),
    ('https://login.paypal.secure-verify.top', 'high_risk'),
    # Real sites stay low
    ('https://www.paypal.com', 'low_risk'),
    ('https://www.paypal.co.uk', 'low_risk'),
])
async def test_verdicts_for_realistic_urls(no_whois, url, verdict):
    result = await scan_url(url, FakeDb(), OWNER)
    assert result.verdict == verdict, result.signals


async def test_score_never_exceeds_100(no_whois, monkeypatch):
    # Pretend every signal fires at once
    async def flag_everything(self, url):
        return scanner.SignalResult(name=self.name, flagged=True, detail='test', weight=self.weight)
    for signal in scanner.SIGNALS:
        monkeypatch.setattr(type(signal), 'analyze', flag_everything)

    result = await scan_url('http://example.com', FakeDb(), OWNER)
    assert result.risk_score == 100