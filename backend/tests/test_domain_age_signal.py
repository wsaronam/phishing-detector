from app.signals.domain_age import DomainAgeSignal




async def test_whois_is_asked_about_the_registered_domain(monkeypatch):
    '''
    WHOIS has no records for subdomains like "login.paypal.secure-verify.top".
    '''
    asked = []

    async def fake_lookup(self, domain):
        asked.append(domain)
        return None

    monkeypatch.setattr(DomainAgeSignal, '_lookup_creation_date', fake_lookup)
    await DomainAgeSignal().analyze('https://login.paypal.secure-verify.top/account')
    assert asked == ['secure-verify.top']