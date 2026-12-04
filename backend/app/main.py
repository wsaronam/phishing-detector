from fastapi import FastAPI
from app.api.routes import router
from fastapi.middleware.cors import CORSMiddleware
from app.database import init_db
from contextlib import asynccontextmanager
from app import settings




@asynccontextmanager
async def lifespan(app: FastAPI):
    '''
    Runs once when the server starts (before `yield`) and once when it stops (after).
    '''
    init_db()  # create the tables if they don't exist yet
    yield


app = FastAPI(
    lifespan=lifespan,
    title='Phishing URL Detector API',
    description='Analyzes URLs for phishing indicators and returns a risk score',
    version='1.0'
)

# Which websites may call this API from a browser, and with what.
# Only exactly what our frontend uses is allowed.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_methods=['GET', 'POST', 'DELETE'],
    allow_headers=['Content-Type', 'X-Client-Id'],
)

app.include_router(router, prefix='/api')
    

@app.get('/health')
def health_check():
    '''
    Simple check to confirm the API is running
    '''
    return {'status': 'ok'}