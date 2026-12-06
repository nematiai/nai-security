from unittest import mock

from django.core import mail
from django.core.signals import request_started
from django.test import TestCase, override_settings

from nai_security.alerts import channels, deliver, send_alert
from nai_security.apps import ALERT_CHANNEL_UID, warn_unreachable_alerts_once
from nai_security.checks_signup import check_notification_channel
from nai_security.response import evaluate_account
from tests._response import configure, make_user, reset, risky

TELEGRAM = {'NAI_SECURITY_TELEGRAM_BOT_TOKEN': 'token', 'NAI_SECURITY_TELEGRAM_CHAT_ID': '42'}


class ChannelsTest(TestCase):
    def test_what_counts_as_a_channel(self):
        self.assertEqual(channels(configure()), [])
        self.assertEqual(channels(configure(telegram_notifications=True)), [])
        self.assertEqual(channels(configure(notification_email='ops@example.org')), ['email'])
        with override_settings(**TELEGRAM):
            self.assertEqual(channels(configure(notification_email='', telegram_notifications=True)), ['telegram'])

    def test_the_incident_config_drops_alerts_loudly(self):
        configure(notify_on_auto_block=True)
        with (
            mock.patch('nai_security.alerts.deliver') as deliver,
            self.assertLogs('nai_security.alerts', 'WARNING') as logs,
        ):
            send_alert('Auto-block', 'body')
        deliver.assert_not_called()
        self.assertIn('ALERT_DROPPED (no notification channel configured): Auto-block', logs.output[0])

    def test_always_ignores_the_auto_block_toggle_but_not_the_channel(self):
        configure(notify_on_auto_block=False, notification_email='ops@example.org')
        with (
            mock.patch('nai_security.alerts.deliver') as deliver,
            mock.patch('nai_security.tasks.send_security_alert') as task,
        ):
            task.delay.side_effect = RuntimeError('no broker')
            send_alert('Account lock', 'body')
            deliver.assert_not_called()
            send_alert('Account lock', 'body', always=True)
        deliver.assert_called_once_with('Account lock', 'body')


class NotificationCheckTest(TestCase):
    def test_warns_when_alerting_features_have_no_channel(self):
        configure(notify_on_auto_block=False)
        self.assertEqual(check_notification_channel(None), [])
        configure(notify_on_auto_block=True)
        self.assertEqual([w.id for w in check_notification_channel(None)], ['nai_security.W019'])
        configure(notify_on_auto_block=False, auto_response_enabled=True)
        self.assertIn('auto_response_enabled', check_notification_channel(None)[0].msg)
        configure(notification_email='ops@example.org')
        self.assertEqual(check_notification_channel(None), [])

    def test_the_first_request_logs_it_once(self):
        configure(notify_on_auto_block=True)
        request_started.connect(warn_unreachable_alerts_once, dispatch_uid=ALERT_CHANNEL_UID)
        with self.assertLogs('nai_security', 'WARNING') as logs:
            self.client.get('/')
            self.client.get('/')
        self.assertEqual(sum('no notification channel' in line for line in logs.output), 1)


class AlertCapTest(TestCase):
    def setUp(self):
        reset(auto_response_dry_run=False, auto_lock_limit=1, risk_lock_score=100)
        eager = mock.patch('nai_security.tasks.send_security_alert.delay', side_effect=deliver, create=True)
        eager.start()
        self.addCleanup(eager.stop)

    def subjects(self):
        return [message.subject.removeprefix('[nai-security] ') for message in mail.outbox]

    @override_settings(NAI_SECURITY_ALERTS_PER_HOUR=2)
    def test_locks_and_the_breaker_trip_outlive_the_cap(self):
        for name in ('a', 'b'):
            evaluate_account(risky(make_user(name)))
        configure(risk_lock_score=80)
        for name in ('c', 'd'):
            evaluate_account(make_user(name))
        expected = ['Account alert', 'Account alert', 'Account lock', 'Auto-response circuit breaker tripped']
        self.assertEqual(self.subjects(), [*expected, 'Alert cap reached'])

    @override_settings(NAI_SECURITY_ALERTS_PER_HOUR=1)
    def test_the_cap_notice_is_sent_once_per_hour(self):
        with (
            mock.patch('nai_security.alerts.time') as clock,
            self.assertLogs('nai_security.alerts', 'WARNING') as logs,
        ):
            clock.time.return_value = 7200.0
            for n in range(4):
                send_alert(f'alert {n}', 'body')
            clock.time.return_value = 10800.0
            for n in range(4, 7):
                send_alert(f'alert {n}', 'body')
        self.assertEqual(self.subjects(), ['alert 0', 'Alert cap reached', 'alert 4', 'Alert cap reached'])
        self.assertIn('Alert cap of 1/hour reached', mail.outbox[1].body)
        self.assertEqual(sum('ALERT_DROPPED' in line for line in logs.output), 5)
