from django.contrib import admin, messages


@admin.action(description="Reset auto-response circuit breaker", permissions=["change"])
def reset_circuit_breaker(modeladmin, request, queryset):
    """Resume automated locks and expiries. tripped_at stays, so only deactivations after it count."""
    rows = list(queryset.filter(auto_response_tripped=True))
    for row in rows:
        row.auto_response_tripped = False
        row.save(update_fields=['auto_response_tripped'])
        modeladmin.log_change(request, row, "Reset the auto-response circuit breaker")
    if rows:
        modeladmin.message_user(
            request, "Circuit breaker reset: automated locks and expiries resume.", messages.SUCCESS
        )
    else:
        modeladmin.message_user(request, "The circuit breaker was not tripped.", messages.INFO)
