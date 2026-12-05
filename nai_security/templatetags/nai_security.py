from django import template
from django.utils.html import format_html

from ..honeypot import field_name

register = template.Library()


@register.simple_tag
def nai_honeypot_field():
    """A text input people never see or fill; bots that fill every field trip it."""
    return format_html(
        '<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;'
        'overflow:hidden"><input type="text" name="{}" value="" tabindex="-1" autocomplete="off"></div>',
        field_name(),
    )
