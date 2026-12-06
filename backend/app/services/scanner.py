from app.signals.tld import SuspiciousTldSignal
from app.signals.ip_url import IpUrlSignal
from app.signals.typosquatting import TyposquattingSignal
from app.signals.url_shortener import UrlShortenerSignal
from app.signals.domain_age import DomainAgeSignal
from app.models.schemas import AnalyzeResponse, SignalResult
from app.signals.base import Signal
from sqlalchemy.orm import Session
from app.models.db_models import ScanRecord




# List of all created signals go here.
# Add new signals here
SIGNALS: list[Signal] = [
    SuspiciousTldSignal(),
    IpUrlSignal(),
    TyposquattingSignal(),
    UrlShortenerSignal(),
    DomainAgeSignal()
]


# Each signal's weight is how many risk points that finding adds on its own.
# Points add up and are capped at 100, so one strong finding is never drowned
# out by signals that didn't fire (a URL can't be an IP address *and* a brand
# look-alike, so dividing by the total of all weights could never reach 100).
MAX_SCORE = 100



def _calculate_verdict(score: int) -> str:
    if score >= 60:
        return 'high_risk'
    if score >= 30:
        return 'medium_risk'
    return 'low_risk'


async def scan_url(url: str, db: Session, owner_hash: str) -> AnalyzeResponse:
    '''
    Runs all signals against the URL to get the results
    Saves the results for this visitor and returns them
    '''
    results: list[SignalResult] = [await signal.analyze(url) for signal in SIGNALS]

    risk_score = min(MAX_SCORE, sum(result.weight for result in results if result.flagged))
    verdict = _calculate_verdict(risk_score)

    record = ScanRecord(
        owner_hash=owner_hash,
        url=url,
        risk_score=risk_score,
        verdict=verdict,
        signals=[result.model_dump() for result in results]
    )
    db.add(record)
    db.commit()

    return AnalyzeResponse(
        url=url,
        risk_score=risk_score,
        verdict=verdict,
        signals=results
    )


def get_scan_history(db: Session, owner_hash: str, limit: int = 20) -> list[ScanRecord]:
    '''
    Returns the most recent scans sorted by the newest first
    '''
    return (
        db.query(ScanRecord)
        .filter(ScanRecord.owner_hash == owner_hash)
        .order_by(ScanRecord.scanned_at.desc())
        .limit(limit)
        .all()
    )


def delete_scan(db: Session, scan_id: int, owner_hash: str) -> bool:
    '''
    Deletes one of this visitor's scans. Someone else's scan counts as "not found".
    '''
    record = (
        db.query(ScanRecord)
        .filter(ScanRecord.id == scan_id, ScanRecord.owner_hash == owner_hash)
        .first()
    )
    if record is None:
        return False
    else:
        db.delete(record)
        db.commit()
        return True