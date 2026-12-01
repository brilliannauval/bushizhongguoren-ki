from fastapi import APIRouter

from . import auth, items, jobs, profiles, sharing, system

router = APIRouter()
for feature_router in (system.router, auth.router, items.router, profiles.router, jobs.router, sharing.router):
    router.include_router(feature_router)
