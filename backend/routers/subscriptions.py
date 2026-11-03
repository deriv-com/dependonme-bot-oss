"""Subscription management router."""

from fastapi import APIRouter, Depends, HTTPException

from models import (
    SubscriptionResponse,
    SubscriptionUpdate,
    subscriptions_store,
    repositories_store,
)
from deps import get_current_user
from services.cron_service import calculate_next_scan_at

router = APIRouter()


@router.get("", response_model=list[SubscriptionResponse])
async def list_subscriptions(
    current_user: dict = Depends(get_current_user),
):
    """List all user's subscriptions."""
    subscriptions = subscriptions_store.find_many(user_id=current_user["id"])
    
    return [
        SubscriptionResponse(
            id=sub["id"],
            repository_id=sub["repository_id"],
            frequency=sub["frequency"],
            enabled=sub.get("enabled", True),
            schedule_hour=sub.get("schedule_hour", 9),
            schedule_day_of_week=sub.get("schedule_day_of_week"),
            schedule_day_of_month=sub.get("schedule_day_of_month"),
            last_scan_at=sub.get("last_scan_at"),
            next_scan_at=sub.get("next_scan_at"),
            created_at=sub["created_at"],
        )
        for sub in subscriptions
    ]


@router.get("/{subscription_id}", response_model=SubscriptionResponse)
async def get_subscription(
    subscription_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Get a specific subscription."""
    subscription = subscriptions_store.get_by_id(subscription_id)
    
    if not subscription or subscription.get("user_id") != current_user["id"]:
        raise HTTPException(status_code=404, detail="Subscription not found")
    
    return SubscriptionResponse(
        id=subscription["id"],
        repository_id=subscription["repository_id"],
        frequency=subscription["frequency"],
        enabled=subscription.get("enabled", True),
        schedule_hour=subscription.get("schedule_hour", 9),
        schedule_day_of_week=subscription.get("schedule_day_of_week"),
        schedule_day_of_month=subscription.get("schedule_day_of_month"),
        last_scan_at=subscription.get("last_scan_at"),
        next_scan_at=subscription.get("next_scan_at"),
        created_at=subscription["created_at"],
    )


@router.patch("/{subscription_id}", response_model=SubscriptionResponse)
async def update_subscription(
    subscription_id: str,
    update: SubscriptionUpdate,
    current_user: dict = Depends(get_current_user),
):
    """Update subscription settings."""
    subscription = subscriptions_store.get_by_id(subscription_id)
    
    if not subscription or subscription.get("user_id") != current_user["id"]:
        raise HTTPException(status_code=404, detail="Subscription not found")

    repo = repositories_store.get_by_id(subscription.get("repository_id") or "")
    if repo and repo.get("org_scan_included"):
        schedule_touch = (
            update.frequency is not None
            or update.schedule_hour is not None
            or update.schedule_day_of_week is not None
            or update.schedule_day_of_month is not None
        )
        if schedule_touch:
            raise HTTPException(
                status_code=400,
                detail="Scan schedule for this repository is managed by organization-wide scanning.",
            )
    
    updates = {}
    recalculate_next_scan = False

    if update.frequency is not None:
        updates["frequency"] = update.frequency.value
        recalculate_next_scan = True
    if update.enabled is not None:
        updates["enabled"] = update.enabled
    if update.schedule_hour is not None:
        updates["schedule_hour"] = update.schedule_hour
        recalculate_next_scan = True
    if update.schedule_day_of_week is not None:
        updates["schedule_day_of_week"] = update.schedule_day_of_week
        recalculate_next_scan = True
    if update.schedule_day_of_month is not None:
        updates["schedule_day_of_month"] = update.schedule_day_of_month
        recalculate_next_scan = True

    # Recalculate next_scan_at when frequency or schedule parameters change
    if recalculate_next_scan:
        # Get current values, merge with updates
        current_frequency = updates.get("frequency", subscription.get("frequency"))
        current_schedule_hour = updates.get("schedule_hour", subscription.get("schedule_hour", 9))
        current_schedule_day_of_week = updates.get("schedule_day_of_week", subscription.get("schedule_day_of_week"))
        current_schedule_day_of_month = updates.get("schedule_day_of_month", subscription.get("schedule_day_of_month"))

        updates["next_scan_at"] = calculate_next_scan_at(
            frequency=current_frequency,
            schedule_hour=current_schedule_hour,
            schedule_day_of_week=current_schedule_day_of_week,
            schedule_day_of_month=current_schedule_day_of_month,
        )

    if updates:
        subscriptions_store.update(subscription_id, updates)
        subscription = subscriptions_store.get_by_id(subscription_id)
    
    return SubscriptionResponse(
        id=subscription["id"],
        repository_id=subscription["repository_id"],
        frequency=subscription["frequency"],
        enabled=subscription.get("enabled", True),
        schedule_hour=subscription.get("schedule_hour", 9),
        schedule_day_of_week=subscription.get("schedule_day_of_week"),
        schedule_day_of_month=subscription.get("schedule_day_of_month"),
        last_scan_at=subscription.get("last_scan_at"),
        next_scan_at=subscription.get("next_scan_at"),
        created_at=subscription["created_at"],
    )


@router.delete("/{subscription_id}")
async def delete_subscription(
    subscription_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Delete a subscription (keeps repository and issues)."""
    subscription = subscriptions_store.get_by_id(subscription_id)
    
    if not subscription or subscription.get("user_id") != current_user["id"]:
        raise HTTPException(status_code=404, detail="Subscription not found")
    
    subscriptions_store.delete(subscription_id)
    
    return {"success": True, "message": "Subscription deleted"}
