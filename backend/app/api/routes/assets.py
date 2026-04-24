from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.models.asset import Asset
from app.schemas.asset import AssetCreate, AssetRead

router = APIRouter(tags=['assets'])


@router.get('/assets', response_model=list[AssetRead])
def get_assets(db: Session = Depends(db_session)) -> list[Asset]:
    return list(db.scalars(select(Asset).order_by(Asset.id)))


@router.post('/assets', response_model=AssetRead, status_code=status.HTTP_201_CREATED)
def create_asset(payload: AssetCreate, db: Session = Depends(db_session)) -> Asset:
    existing = db.scalar(select(Asset).where(Asset.name == payload.name))
    if existing:
        raise HTTPException(status_code=409, detail='Asset with this name already exists')

    asset = Asset(**payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset
