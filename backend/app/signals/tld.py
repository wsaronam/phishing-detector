from app.signals.base import Signal
from app.models.schemas import SignalResult
from app.signals.domain import split_domain




# Popular TLDs used for phishing or spams.
# Add more here
SUSPICIOUS_TLDS = {
    'tk', "ml", "ga", "cf", "gq", "top", "xyz", "work", "click", 
    "link", "buzz", "surf", "rest", "loan", "gdn"
}



class SuspiciousTldSignal(Signal):
    name = 'suspicious_tld'
    weight = 25


    async def analyze(self, url: str) -> SignalResult:
        parts = split_domain(url)
        tld = parts.suffix.rsplit('.', 1)[-1] if parts else ''

        if tld in SUSPICIOUS_TLDS:
            return SignalResult(
                name=self.name,
                flagged=True,
                detail=f'Domain uses a commonly-abused TLD for phishing/spam: .{tld}',
                weight=self.weight
            )
        
        return SignalResult(
            name=self.name,
            flagged=False,
            detail=f'TLD .{tld} is not on the suspicious list' if tld else 'Could not determine TLD',
            weight=self.weight
        )