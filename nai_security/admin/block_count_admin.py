from django.contrib import admin

from ..block_counts import buffered
from ..cache import cache
from .base import ModelAdmin


class BlockCountAdmin(ModelAdmin):
    """Blocks column = persisted + buffered; a changelist page reads every buffered count in one get_many."""

    block_key = ''

    def changelist_view(self, request, extra_context=None):
        response = super().changelist_view(request, extra_context)
        cl = (getattr(response, 'context_data', None) or {}).get('cl')
        if cl is not None:
            rows = {self.block_key.format(obj.pk): obj for obj in cl.result_list}
            counts = cache.get_many(list(rows)) if rows else {}
            for key, obj in rows.items():
                obj.buffered_blocks = counts.get(key) or 0
        return response

    @admin.display(description="Blocks", ordering="block_count")
    def blocks(self, obj):
        extra = getattr(obj, 'buffered_blocks', None)
        return obj.block_count + (buffered(self.block_key, obj.pk) if extra is None else extra)
