from fastapi import APIRouter, Depends, HTTPException
from app.models.schemas import AnalyzeResponse, AnalyzeRequest, ScanHistoryItem
from app.services.scanner import scan_url, get_scan_history, delete_scan
from app.api.ownership import get_owner_hash
from app.database import get_db
from sqlalchemy.orm import Session
from app.api.rate_limit import limit_scans



router = APIRouter()


# Depends() runs before each route: get_db opens a database session, and
# get_owner_hash works out which visitor is asking (or rejects the request).

@router.post('/analyze', response_model=AnalyzeResponse, dependencies=[Depends(limit_scans)])
async def analyze_url(
    request: AnalyzeRequest, 
    db: Session = Depends(get_db),
    owner_hash: str = Depends(get_owner_hash)
) -> AnalyzeResponse:
    return await scan_url(request.url, db, owner_hash)


@router.get('/history', response_model=list[ScanHistoryItem])
def scan_history(
    db: Session = Depends(get_db),
    owner_hash: str = Depends(get_owner_hash)
) -> list[ScanHistoryItem]:
    return get_scan_history(db, owner_hash)


@router.delete('/history/{scan_id}', status_code=204)
def delete_scan_record(
    scan_id: int, 
    db: Session = Depends(get_db),
    owner_hash: str = Depends(get_owner_hash)
) -> None:
    if not delete_scan(db, scan_id, owner_hash):
        # Same answer whether the scan doesn't exist or belongs to someone else,
        # so this can't be used to discover other visitors' scans.
        raise HTTPException(status_code=404, detail='Scan not found')