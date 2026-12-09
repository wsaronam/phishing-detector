import pytest
from pydantic import ValidationError
from app.models.schemas import AnalyzeRequest, MAX_URL_LENGTH
from app.services.scanner import scan_url
from tests.test_scanner import FakeDb, no_whois, OWNER  # noqa: F401 (fixture)




@pytest.mark.parametrize('typed, expected', [
    # People usually type URLs without "http://"
    ('paypa1-secure.tk/login', 'http://paypa1-secure.tk/login'),
    ('  bit.ly/abc  ', 'http://bit.ly/abc'),
    # Complete URLs are kept as they are
    ('https://www.google.com', 'https://www.google.com'),
    ('HTTP://Example.com/Path', 'HTTP://Example.com/Path'),
     # A colon followed by a number is a port, not a scheme
    ('example.com:8080/login', 'http://example.com:8080/login'),
])
def test_normalizes_urls(typed, expected):
    assert AnalyzeRequest(url=typed).url == expected


@pytest.mark.parametrize('bad', [
    '',
    '   ',
    'ftp://files.example.com',
    'javascript://alert(1)',
    'http://',
    'http://exa mple.com',
    'http://example.com/' + 'a' * MAX_URL_LENGTH,
    # Real-world forms of other schemes have no "//" after the colon
    'javascript:alert(1)',
    'JavaScript:alert(document.cookie)',
    'data:text/html,<script>alert(1)</script>',
    'mailto:someone@example.com',
])
def test_rejects_invalid_urls(bad):
    with pytest.raises(ValidationError):
        AnalyzeRequest(url=bad)


async def test_url_typed_without_scheme_is_still_detected(no_whois):
    '''
    Regression test: without http://, every signal used to see no domain and score 0.
    '''
    request = AnalyzeRequest(url='paypa1-secure.tk/login')
    result = await scan_url(request.url, FakeDb(), OWNER)
    flagged = {s.name for s in result.signals if s.flagged}
    assert {'suspicious_tld', 'typosquatting'} <= flagged
    assert result.risk_score > 0