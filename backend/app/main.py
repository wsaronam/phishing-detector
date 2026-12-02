from fastapi import FastAPI
from app.api.routes import router
from fastapi.middleware.cors import CORSMiddleware
from app.database import init_db
from contextlib import asynccontextmanager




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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173",
                   'https://phishing-detector-80290sc21-wsaronam1.vercel.app'
                    ],
    allow_methods=['*'],
    allow_headers=['*']
)

app.include_router(router, prefix='/api')
    

@app.get('/health')
def health_check():
    '''
    Simple check to confirm the API is running
    '''
    return {'status': 'ok'}