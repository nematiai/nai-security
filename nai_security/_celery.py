"""celery.shared_task, or a pass-through when Celery is not installed. A leaf module: every tasks_*
module imports it, so none of them depends on another being imported first."""


def passthrough_task(*args, **kwargs):
    """Stands in for celery.shared_task when Celery is not installed."""

    def decorator(func):
        return func

    return decorator(args[0]) if args and callable(args[0]) else decorator


try:
    from celery import shared_task
except ImportError:
    shared_task = passthrough_task
