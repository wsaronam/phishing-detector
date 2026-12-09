from pydantic import BaseModel, Field, ConfigDict, field_validator
from typing import Literal
from datetime import datetime
from urllib.parse import urlparse
import re




# Browsers and servers commonly cap URLs around this length; anything longer is
# almost certainly not a real link and would only waste work.
MAX_URL_LENGTH = 2048

# Matches the start of links like "javascript:alert(1)", "data:..." or "mailto:...":
# a scheme name and a colon, with no "//" after it. A colon followed by a digit
# is a port instead ("example.com:8080"), so that is not matched.
SCHEME_WITHOUT_SLASHES = re.compile(r'^[a-z][a-z0-9+.-]*:(?!\d)', re.IGNORECASE)


class SignalResult(BaseModel):
    '''
    Result from a detection signal (ex. typosquatting)
    '''
    name: str = Field(..., description='Identifier for the signal ex. \'suspicious_tld\'')
    flagged: bool = Field(..., description='If this signal is a red flag')
    detail: str = Field(..., description='Explanation of the result')
    weight: int = Field(..., description='Points of this signal that contribute to the risk score if flagged')



class AnalyzeRequest(BaseModel):
    '''
    Request body for the /analyze endpoint
    '''
    url: str = Field(
        ...,
        min_length=1,
        max_length=MAX_URL_LENGTH,
        description='The URL to be analyzed. "http://" is added if it is missing.',
        examples=['paypa1-secure.tk/login'],
    )

    @field_validator('url')
    @classmethod
    def normalize_url(cls, value: str) -> str:
        '''
        Cleans up the URL before any signal sees it.
        Without a scheme ("http://"), urlparse can't find the domain, so every
        signal would see nothing and the URL would wrongly score as low risk.
        '''
        value = value.strip()
        if any(char.isspace() for char in value):
            raise ValueError('A URL cannot contain spaces')
        if '://' not in value:
            if SCHEME_WITHOUT_SLASHES.match(value):
                raise ValueError('Only http:// and https:// links can be analyzed')
            value = f'http://{value}'
        if len(value) > MAX_URL_LENGTH:
            raise ValueError(f'URLs can be at most {MAX_URL_LENGTH} characters')

        parsed = urlparse(value)
        if parsed.scheme.lower() not in ('http', 'https'):
            raise ValueError('Only http:// and https:// links can be analyzed')
        if not parsed.hostname:
            raise ValueError('Could not find a domain name in this URL')
        return value



class AnalyzeResponse(BaseModel):
    '''
    Response body for the /analyze endpoint
    '''
    url: str
    risk_score: int = Field(..., ge=0, le=100, description='Overall risk score from 0-100')
    verdict: Literal['low_risk', 'medium_risk', 'high_risk']
    signals: list[SignalResult]



class ScanHistoryItem(BaseModel):
    '''
    past scan object from /history endpoint
    '''
    id: int
    url: str
    risk_score: int
    verdict: Literal['low_risk', 'medium_risk', 'high_risk']
    signals: list[SignalResult]
    scanned_at: datetime

    # class Config:
    #     from_attributes = True # allows us to build from scanrecord

    model_config = ConfigDict(from_attributes=True)  # allows us to build from ScanRecord