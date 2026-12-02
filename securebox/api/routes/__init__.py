from fastapi import APIRouter

from . import auth, grants, items, jobs, keys, profiles, sharing, system

router = APIRouter()
for feature_router in (system.router, auth.router, items.router, profiles.router, jobs.router, sharing.router, keys.router, grants.router):
    router.include_router(feature_router)
