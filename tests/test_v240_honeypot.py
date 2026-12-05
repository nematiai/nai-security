from django.template import Context, Template

from nai_security.models import BlockedIP, SecurityLog
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import set_security


class HoneypotTest(SecurityMiddlewareBaseTest):
    def _post(self, path='/contact/', **data):
        request = self.factory.post(path, data)
        request.META['REMOTE_ADDR'] = '6.6.6.6'
        request.META['HTTP_USER_AGENT'] = 'bot'
        from django.contrib.auth.models import AnonymousUser

        request.user = AnonymousUser()
        return request

    def test_a_decoy_path_shows_a_fake_login_and_blocks(self):
        set_security(honeypot_paths='/admin/\n')
        response = self.middleware(self._make_request('/admin/login/', ip='6.6.6.6'))
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'type="password"', response.content)
        self.assertEqual(SecurityLog.objects.filter(action='HONEYPOT').count(), 1)
        self.assertTrue(BlockedIP.objects.filter(ip_address='6.6.6.6').exists())

    def test_a_decoy_another_site_embeds_never_blocks_its_viewers(self):
        from nai_security.services.auto_blocker import AutoBlocker

        set_security(honeypot_paths='/admin/\n', auto_block_ip_threshold=3)
        for _ in range(3):
            response = self.middleware(self._make_request('/admin/', ip='6.6.6.6', HTTP_SEC_FETCH_SITE='cross-site'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(SecurityLog.objects.filter(action='HONEYPOT_CROSS_SITE').count(), 3)
        self.assertFalse(AutoBlocker.check_and_block_ip('6.6.6.6'))
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_cross_site_form_filling_the_field_never_blocks(self):
        set_security(honeypot_field_enabled=True)
        request = self._post(nai_hp='x')
        request.META['HTTP_SEC_FETCH_SITE'] = 'cross-site'
        self.assertEqual(self.middleware(request).status_code, 403)
        self.assertFalse(BlockedIP.objects.exists())
        same = self._post(nai_hp='x')
        same.META['HTTP_SEC_FETCH_SITE'] = 'same-origin'
        self.middleware(same)
        self.assertTrue(BlockedIP.objects.exists())

    def test_posting_to_a_decoy_is_refused(self):
        set_security(honeypot_paths='/admin/', honeypot_auto_block=False)
        self.assertEqual(self.middleware(self._post('/admin/', username='root')).status_code, 403)
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_filled_hidden_field_is_refused_when_enabled(self):
        set_security(honeypot_field_enabled=True, honeypot_auto_block=False)
        self.assertEqual(self.middleware(self._post(nai_hp='http://spam')).status_code, 403)
        self.assertEqual(self.middleware(self._post(nai_hp='', name='Ann')).status_code, 200)

    def test_the_hidden_field_is_ignored_when_disabled(self):
        self.assertEqual(self.middleware(self._post(nai_hp='http://spam')).status_code, 200)

    def test_the_template_tag_renders_an_unfocusable_field(self):
        html = Template('{% load nai_security %}{% nai_honeypot_field %}').render(Context())
        self.assertIn('name="nai_hp"', html)
        self.assertIn('tabindex="-1"', html)
        self.assertIn('aria-hidden="true"', html)
