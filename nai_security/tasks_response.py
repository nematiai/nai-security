from ._celery import shared_task


@shared_task(name='security.expire_unverified_accounts')
def expire_unverified_accounts():
    """Deactivate accounts never verified within unverified_expiry_hours. Run hourly."""
    from .response.expiry import expire_unverified_accounts as run

    return run()


@shared_task(name='security.sweep_account_risk')
def sweep_account_risk():
    """Re-score accounts that signed up within risk_sweep_days. Run every 15 minutes."""
    from .response.hooks import sweep_recent_accounts

    return sweep_recent_accounts()
