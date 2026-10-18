import sys
import types

from django.http import HttpResponse


def view(request):
    return HttpResponse('ok')


def urlconf(*patterns):
    """ROOT_URLCONF takes a module path; override_settings clears the URL caches for us."""
    name = f'tests._urls_{len(sys.modules)}'
    module = types.ModuleType(name)
    module.urlpatterns = list(patterns)
    sys.modules[name] = module
    return name


def ids(warnings):
    return [w.id for w in warnings]
