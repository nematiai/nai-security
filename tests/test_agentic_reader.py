from nai_security.models import BlockedIP, SecurityLog
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import set_security

READER = 'Claude-User (claude-code/2.1.0; +https://support.anthropic.com/)'
IP = '45.33.9.9'


class ReaderThenAttackTest(SecurityMiddlewareBaseTest):
    def _send(self, path='/', ua='Mozilla/5.0', ip=IP, **extra):
        return self.middleware(self._make_request(path, ip=ip, user_agent=ua, **extra))

    def _escalations(self):
        return SecurityLog.objects.filter(action='AGENTIC_ATTACK', details__startswith='reader then')

    def test_a_reader_then_a_refused_request_blocks_the_ip(self):
        self.assertEqual(self._send(ua=READER).status_code, 200)
        self.assertEqual(self._send('/.env', ua='curl/8.5').status_code, 403)
        self.assertEqual(self._escalations().get().details, 'reader then PATH_BLOCK')
        self.assertTrue(BlockedIP.objects.get(ip_address=IP).is_active)

    def test_every_listed_reader_counts(self):
        for n, ua in enumerate(('QwenCode/0.4', 'KimiCLI/1.2', 'opencode/0.9', 'agent-zero/1.0')):
            ip = f'45.33.10.{n + 1}'
            self._send(ua=ua, ip=ip)
            self._send('/.git/config', ip=ip)
            self.assertTrue(BlockedIP.objects.filter(ip_address=ip).exists(), ua)

    def test_a_reader_alone_is_never_logged_or_blocked(self):
        for _ in range(3):
            self.assertEqual(self._send(ua=READER).status_code, 200)
        self.assertFalse(SecurityLog.objects.exists())
        self.assertFalse(BlockedIP.objects.exists())

    def test_an_attack_without_a_reader_keeps_its_own_outcome(self):
        self.assertEqual(self._send('/.env').status_code, 403)
        self.assertEqual(list(SecurityLog.objects.values_list('action', flat=True)), ['PATH_BLOCK'])
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_reader_after_the_attack_does_not_escalate(self):
        self._send('/.env')
        self._send(ua=READER)
        self.assertFalse(self._escalations().exists())

    def test_a_reader_on_another_ip_does_not_escalate(self):
        self._send(ua=READER, ip='45.33.9.10')
        self._send('/.env')
        self.assertFalse(self._escalations().exists())

    def test_one_escalation_per_ip_and_hour(self):
        set_security(agentic_auto_block=False)
        self._send(ua=READER)
        self._send('/.env')
        self._send('/.git/config')
        self.assertEqual(self._escalations().count(), 1)
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_log_only_signature_does_not_escalate_but_a_blocking_one_does(self):
        self._send(ua=READER)
        self._send('/search?q=1 UNION SELECT password FROM users')
        self.assertTrue(SecurityLog.objects.filter(action='SIGNATURE_MATCH').exists())
        self.assertFalse(self._escalations().exists())
        set_security(signature_blocking_enabled=True)
        self._send(ua=READER)
        self.assertEqual(self._send('/search?q=1 UNION SELECT password FROM users').status_code, 403)
        self.assertEqual(self._escalations().get().details, 'reader then SIGNATURE_MATCH')

    def test_a_request_another_page_triggered_does_not_escalate(self):
        self._send(ua=READER)
        self._send('/.env', HTTP_SEC_FETCH_SITE='cross-site')
        self.assertFalse(self._escalations().exists())

    def test_detection_off_marks_nothing(self):
        set_security(agentic_detection_enabled=False)
        self._send(ua=READER)
        set_security(agentic_detection_enabled=True)
        self._send('/.env')
        self.assertFalse(self._escalations().exists())
