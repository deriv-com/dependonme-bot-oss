"""Next-scan time calculation for repository subscriptions."""

from datetime import datetime, timedelta

from models.schemas import SubscriptionFrequency


def calculate_next_scan_at(
    frequency: str,
    schedule_hour: int = 9,
    schedule_day_of_week: int = None,
    schedule_day_of_month: int = None,
    from_time: datetime = None
) -> str:
    """
    Calculate the next scan time based on frequency and scheduled time.

    Args:
        frequency: "daily", "weekly", or "monthly"
        schedule_hour: Hour of day to run scan (0-23, UTC)
        schedule_day_of_week: Day of week for weekly scans (0=Monday, 6=Sunday)
        schedule_day_of_month: Day of month for monthly scans (1-31)
        from_time: Current time (defaults to now)

    Returns:
        ISO format datetime string for next scan
    """
    if from_time is None:
        from_time = datetime.utcnow()

    # Calculate next occurrence of the scheduled time
    if frequency == SubscriptionFrequency.daily.value:
        # Next occurrence of schedule_hour today or tomorrow
        next_scan = from_time.replace(hour=schedule_hour, minute=0, second=0, microsecond=0)
        if next_scan <= from_time:
            # If scheduled time has passed today, schedule for tomorrow
            next_scan += timedelta(days=1)

    elif frequency == SubscriptionFrequency.weekly.value:
        # Next occurrence of schedule_hour on schedule_day_of_week
        current_day = from_time.weekday()  # 0=Monday, 6=Sunday
        target_day = schedule_day_of_week if schedule_day_of_week is not None else 0  # Default to Monday

        # Calculate days until target day
        days_ahead = target_day - current_day
        if days_ahead < 0:
            # Target day already passed this week, schedule for next week
            days_ahead += 7
        elif days_ahead == 0:
            # Same day - check if time has passed
            next_scan = from_time.replace(hour=schedule_hour, minute=0, second=0, microsecond=0)
            if next_scan <= from_time:
                # Time has passed, schedule for next week
                days_ahead = 7

        next_scan = from_time.replace(hour=schedule_hour, minute=0, second=0, microsecond=0) + timedelta(days=days_ahead)

    elif frequency == SubscriptionFrequency.monthly.value:
        # Next occurrence of schedule_hour on schedule_day_of_month
        target_day = schedule_day_of_month if schedule_day_of_month is not None else 1  # Default to 1st

        # Start with current month
        next_scan = from_time.replace(day=1, hour=schedule_hour, minute=0, second=0, microsecond=0)

        # Try to set the target day
        try:
            next_scan = next_scan.replace(day=min(target_day, 28))  # Safe day that exists in all months
            # Check if we can use the actual target day
            import calendar
            max_day = calendar.monthrange(next_scan.year, next_scan.month)[1]
            next_scan = next_scan.replace(day=min(target_day, max_day))

            # If time has passed this month, move to next month
            if next_scan <= from_time:
                # Move to next month
                if next_scan.month == 12:
                    next_scan = next_scan.replace(year=next_scan.year + 1, month=1, day=1)
                else:
                    next_scan = next_scan.replace(month=next_scan.month + 1, day=1)

                # Set target day for next month
                max_day = calendar.monthrange(next_scan.year, next_scan.month)[1]
                next_scan = next_scan.replace(day=min(target_day, max_day))
        except ValueError:
            # Invalid day for month, use last day of month
            import calendar
            max_day = calendar.monthrange(next_scan.year, next_scan.month)[1]
            next_scan = next_scan.replace(day=max_day)
    else:
        # Default to daily
        next_scan = from_time.replace(hour=schedule_hour, minute=0, second=0, microsecond=0)
        if next_scan <= from_time:
            next_scan += timedelta(days=1)

    return next_scan.isoformat() + "Z"
