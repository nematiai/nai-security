from unittest import mock

from django.http import HttpResponse

from nai_security.middleware import SecurityMiddleware
from nai_security.models import SecurityLog
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import set_security


def _app(request):
    return HttpResponse(status=401 if request.GET.get('bad') else 200)


class RotatingProbeTest(SecurityMiddlewareBaseTest):
    def setUp(self):
        super().setUp()
        self.middleware = SecurityMiddleware(_app)
        set_security(rotating_probe_ips=50, rotating_probe_window_minutes=40)
        patcher = mock.patch('nai_security.rotating.send_alert')
        self.alert = patcher.start()
        self.addCleanup(patcher.stop)

    def _probe(self, ips, times, path='/accounts/login/?bad=1', first=0, **extra):
        for n in range(first, first + ips):
            for _ in range(times):
                self.middleware(self._make_request(path, ip=f'45.{n // 250}.{n % 250}.7', **extra))

    def _alerts(self):
        return SecurityLog.objects.filter(action='ROTATING_PROBE')

    def test_fifty_ips_probing_twice_raise_one_alert(self):
        self._probe(50, 2)
        self.assertEqual(self._alerts().count(), 1)
        self.assertEqual(self._alerts().get().details, '50 IPs sent 99 probes in 40 min')
        self.alert.assert_called_once()
        self.assertTrue(self.alert.call_args.kwargs['always'])

    def test_a_wrapper_that_has_no_response_yet_still_counts_refusals(self):
        self.middleware = SecurityMiddleware(lambda request: None)
        self.assertIsNone(self.middleware(self._make_request('/accounts/login/', ip='46.0.0.7')))
        self._probe(50, 1, path='/.env')
        self.assertEqual(self._alerts().count(), 1)

    def test_below_the_threshold_stays_quiet(self):
        self._probe(49, 2)
        self.assertFalse(self._alerts().exists())

    def test_mostly_accepted_sign_ins_stay_quiet(self):
        for n in range(60):
            self._probe(1, 3, path='/accounts/login/', first=n)
            self._probe(1, 1, first=n)
        self.assertFalse(self._alerts().exists())

    def test_heavy_hitters_are_not_rotation(self):
        set_security(rotating_probe_ips=5)
        self._probe(4, 20)
        self._probe(1, 3, first=4)
        self.assertFalse(self._alerts().exists())

    def test_hostile_refusals_count_on_any_path(self):
        set_security(rotating_probe_ips=5)
        self._probe(5, 1, path='/.env')
        self.assertEqual(self._alerts().count(), 1)

    def test_other_paths_and_other_sites_pages_are_ignored(self):
        set_security(rotating_probe_ips=5)
        self._probe(5, 2, path='/blog/?bad=1')
        self._probe(5, 2, HTTP_SEC_FETCH_SITE='cross-site')
        self.assertFalse(self._alerts().exists())

    def test_off_by_default_touches_nothing(self):
        set_security(rotating_probe_ips=0)
        with mock.patch('nai_security.middleware.security.observe') as observe:
            self._probe(3, 1)
        observe.assert_not_called()
