from django.apps import apps
from django.contrib import admin

try:
    from unfold.admin import ModelAdmin
except ImportError:
    from django.contrib.admin import ModelAdmin

try:
    from import_export import resources
    from import_export.admin import ImportExportModelAdmin

    IMPORT_EXPORT_BASES: tuple[type, ...] = (ImportExportModelAdmin, ModelAdmin)
except ImportError:
    resources = None
    IMPORT_EXPORT_BASES = (ModelAdmin,)

if apps.is_installed('axes'):
    from axes.models import AccessAttempt
    from axes.utils import reset as axes_reset

    try:
        admin.site.unregister(AccessAttempt)
    except admin.sites.NotRegistered:
        pass
    AXES_INSTALLED = True
else:
    AXES_INSTALLED = False
    axes_reset = None  # type: ignore[assignment]

__all__ = [
    'AXES_INSTALLED',
    'IMPORT_EXPORT_BASES',
    'ModelAdmin',
    'axes_reset',
    'resources',
]
