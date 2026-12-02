import hashlib
import re
from typing import Annotated
from fastapi import Header, HTTPException




# The browser creates a random ID (see frontend/src/services/clientId.js).
# Long and random = impossible to guess; the allowed characters keep junk out.
CLIENT_ID_PATTERN = re.compile(r'^[A-Za-z0-9_-]{32,128}$')


def get_owner_hash(x_client_id: Annotated[str | None, Header()] = None) -> str:
    '''
    Identifies which visitor a request belongs to, without accounts.

    The X-Client-Id header carries the visitor's random ID. We only ever store
    its SHA-256 hash, so a leaked database can't be used to read anyone's history.
    '''
    if x_client_id is None or not CLIENT_ID_PATTERN.fullmatch(x_client_id):
        raise HTTPException(status_code=400, detail='Missing or invalid X-Client-Id header')
    return hashlib.sha256(x_client_id.encode()).hexdigest()