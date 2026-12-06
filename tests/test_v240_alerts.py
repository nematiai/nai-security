from unittest import mock

import requests
from django.core import mail
from django.test import TestCase, override_settings

from nai_security.alerts import deliver, send_alert
from nai_security.services.auto_blocker import AutoBlocker
from tests._v240 import FakeResponse, set_security


class AlertTest(TestCase):
    """notify_on_auto_block, notification_email and telegram_notifications were admin fields no code read."""

    def setUp(self):
        eager = mock.patch('nai_security.tasks.send_security_alert.delay', side_effect=deliver, create=True)
        eager.start()
        self.addCleanup(eager.stop)

    def test_a_broker_outage_still_delivers_inline(self):
        set_security(notification_email='sec@example.com')
        broker_down = OSError('broker down')
        with mock.patch('nai_security.tasks.send_security_alert.delay', side_effect=broker_down, create=True):
            send_alert('subject', 'body')
        self.assertEqual(len(mail.outbox), 1)

    def test_an_auto_block_emails_the_configured_address(self):
        set_security(notification_email='sec@example.com')
        AutoBlocker.block_ip('6.6.6.6', 'probe')
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('6.6.6.6', mail.outbox[0].subject)
        self.assertEqual(mail.outbox[0].to, ['sec@example.com'])

    def test_nothing_is_sent_when_notifications_are_off(self):
        set_security(notification_email='sec@example.com', notify_on_auto_block=False)
        AutoBlocker.block_ip('6.6.6.6', 'probe')
        self.assertEqual(mail.outbox, [])

    @override_settings(NAI_SECURITY_ALERTS_PER_HOUR=2)
    def test_alerts_are_capped_per_hour(self):
        set_security(notification_email='sec@example.com')
        for n in range(5):
            send_alert(f"alert {n}", 'body')
        self.assertEqual(len(mail.outbox), 3)
        self.assertEqual(mail.outbox[2].subject, '[nai-security] Alert cap reached')

    @override_settings(NAI_SECURITY_TELEGRAM_BOT_TOKEN='123:SECRET', NAI_SECURITY_TELEGRAM_CHAT_ID='42')
    def test_telegram_gets_the_alert(self):
        set_security(telegram_notifications=True)
        with mock.patch('nai_security.alerts.requests.post', return_value=FakeResponse({})) as post:
            self.assertEqual(deliver('subject', 'body'), ['telegram'])
        self.assertEqual(post.call_args.kwargs['json'], {'chat_id': '42', 'text': 'subject\nbody'})
        self.assertEqual(post.call_args.kwargs['timeout'], 10)

    @override_settings(
        NAI_SECURITY_TELEGRAM_BOT_TOKEN='123:SECRET',
        NAI_SECURITY_TELEGRAM_CHAT_ID='42',
        NAI_SECURITY_TELEGRAM_TIMEOUT=3,
    )
    def test_the_telegram_timeout_is_a_setting(self):
        set_security(telegram_notifications=True)
        with mock.patch('nai_security.alerts.requests.post', return_value=FakeResponse({})) as post:
            deliver('subject', 'body')
        self.assertEqual(post.call_args.kwargs['timeout'], 3)

    @override_settings(NAI_SECURITY_TELEGRAM_BOT_TOKEN='123:SECRET', NAI_SECURITY_TELEGRAM_CHAT_ID='42')
    def test_a_telegram_failure_never_logs_the_token(self):
        set_security(telegram_notifications=True)
        error = requests.ConnectionError('https://api.telegram.org/bot123:SECRET/sendMessage')
        with (
            mock.patch('nai_security.alerts.requests.post', side_effect=error),
            self.assertLogs('nai_security') as logs,
        ):
            self.assertEqual(deliver('subject', 'body'), [])
        self.assertNotIn('SECRET', '\n'.join(logs.output))
