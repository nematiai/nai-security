from unittest.mock import MagicMock

from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase

from nai_security.models import SecuritySettings

User = get_user_model()


class LoginSignalBaseTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.user = User.objects.create_user(username='signaluser', password='pass')
        SecuritySettings.objects.update_or_create(
            pk=1,
            defaults={
                'login_history_enabled': True,
                'alert_on_new_country': True,
                'alert_on_new_ip': False,
                'max_countries_per_day': 3,
            },
        )

    def _make_request(self, ip='8.8.8.8', user_agent='Mozilla/5.0'):
        request = self.factory.post('/login/')
        request.META['REMOTE_ADDR'] = ip
        request.META['HTTP_USER_AGENT'] = user_agent
        request.session = MagicMock()
        request.session.session_key = 'test-session-key'
        return request
