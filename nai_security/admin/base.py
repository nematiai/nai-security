try:
    from unfold.admin import ModelAdmin
except ImportError:
    from django.contrib.admin import ModelAdmin
try:
    from import_export import resources
    from import_export.admin import ImportExportModelAdmin
    IMPORT_EXPORT_BASES = (ImportExportModelAdmin, ModelAdmin)
except ImportError:
    resources = None
    IMPORT_EXPORT_BASES = (ModelAdmin,)
