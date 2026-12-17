from fastapi import APIRouter

from app.api.routes import abuse, health, incident, ocr, pii, similarity, threat

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(abuse.analyze_router)
api_router.include_router(abuse.router)
api_router.include_router(threat.analyze_router)
api_router.include_router(threat.router)
api_router.include_router(similarity.analyze_router)
api_router.include_router(similarity.router)
api_router.include_router(pii.analyze_router)
api_router.include_router(pii.router)
api_router.include_router(ocr.analyze_router)
api_router.include_router(ocr.router)
api_router.include_router(incident.analyze_router)
api_router.include_router(incident.router)
