import pytest
from app.signals.typosquatting import TyposquattingSignal




@pytest.mark.parametrize('url', [
    'http://paypa1.com/login',
    'http://gooogle.com',
    'http://secure-amaz0n.net/account'
])
async def test_flags_lookalike_domains(url):
    result = await TyposquattingSignal().analyze(url)
    assert result.flagged is True
    assert result.weight == TyposquattingSignal.weight


@pytest.mark.parametrize('url', [
    'https://www.paypal.com',
    'https://google.com/search?q=test',
    # The brand's own country domains are normal: "co.uk" is one domain ending
    'https://www.paypal.co.uk',
    'https://www.amazon.de',
    # Subdomains of the real brand are fine
    'https://mail.google.com',
])
async def test_real_brand_domain_is_not_flagged(url):
    result = await TyposquattingSignal().analyze(url)
    assert result.flagged is False


@pytest.mark.parametrize('url, reason', [
    # The exact brand name on an ending phishers favour
    ('https://paypal.tk', 'unusual domain ending'),
    ('http://netflix.top/billing', 'unusual domain ending'),
    # The brand hidden in a subdomain of someone else's domain
    ('https://login.paypal.secure-verify.top', 'subdomain'),
    ('http://paypal.com.account-check.xyz/login', 'subdomain'),
    # A look-alike on a country domain
    ('http://paypa1.co.uk', 'resembles'),
])
async def test_flags_brand_impersonation_tricks(url, reason):
    result = await TyposquattingSignal().analyze(url)
    assert result.flagged is True
    assert reason in result.detail


@pytest.mark.parametrize('url', [
    'https://wikipedia.org',
    'https://www.okay.com',      # 2 letters from "ebay": too short a word to call a look-alike
    'http://192.168.1.1/admin',  # IP addresses are the IP-URL signal's job
])
async def test_unrelated_domain_is_not_flagged(url):
    result = await TyposquattingSignal().analyze(url)
    assert result.flagged is False


async def test_malformed_url_is_not_flagged():
    result = await TyposquattingSignal().analyze('not a url')
    assert result.flagged is False