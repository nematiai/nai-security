from django.test import RequestFactory, SimpleTestCase, override_settings

from nai_security.signatures import match_signature, scan_request

MATCHES = [
    ('SQLI_UNION', "id=1 UNION SELECT null,null"),
    ('SQLI_BOOLEAN', "id=1' OR '1'='1"),
    ('SQLI_STACKED', "id=1; DROP TABLE users"),
    ('SQLI_TIME', "id=1 AND SLEEP(5)"),
    ('SQLI_ERROR', "id=extractvalue(1,concat(0x7e,version()))"),
    ('SQLI_INLINE_COMMENT', "id=/*!50000union*/"),
    ('NOSQL_OPERATOR', '{"user": {"$ne": null}}'),
    ('GRAPHQL_INTROSPECTION', "query={__schema { types { name } }}"),
    ('LDAP_INJECTION', "user=*)(uid=*"),
    ('SSTI_TEMPLATE', "q={{self.__class__.__mro__}}"),
    ('XXE_ENTITY', "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]>"),
    ('HQL_INJECTION', "q=from User where 1=1"),
    ('XPATH_INJECTION', "u=count(/*)"),
]

BENIGN = [
    "page=2&sort=name",
    "q=how to union two lists in python",
    "search=O'Brien",
    "name=Bob&city=Portland",
    "next=/dashboard/",
    "token=abc123def456",
    "q=select a country from the dropdown",
    "note=the union representative signed off",
    "",
]


class MatchSignatureTest(SimpleTestCase):
    def test_each_class_is_detected(self):
        for rule_id, payload in MATCHES:
            with self.subTest(rule_id):
                self.assertEqual(match_signature(payload), rule_id)

    def test_ordinary_traffic_does_not_match(self):
        for payload in BENIGN:
            with self.subTest(payload):
                self.assertIsNone(match_signature(payload))

    def test_percent_encoding_is_decoded(self):
        self.assertEqual(match_signature("id=1%2527%2520UNION%2520SELECT"), 'SQLI_UNION')

    def test_inline_comments_are_stripped_before_matching(self):
        self.assertEqual(match_signature("id=1/**/UNION/**/SELECT/**/pass"), 'SQLI_UNION')

    def test_scanning_is_byte_capped(self):
        # The payload sits past NAI_SECURITY_SIGNATURE_MAX_BYTES, so it must not be reached.
        self.assertIsNone(match_signature("a" * 5000 + " UNION SELECT x"))

    @override_settings(NAI_SECURITY_SIGNATURE_MAX_BYTES=8192)
    def test_the_scan_cap_is_a_setting(self):
        self.assertEqual(match_signature("a" * 5000 + " UNION SELECT x"), 'SQLI_UNION')


class ScanRequestTest(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def test_query_string(self):
        request = self.factory.get('/search/', {'q': "1' OR '1'='1"})
        self.assertEqual(scan_request(request), 'SQLI_BOOLEAN')

    def test_form_body(self):
        request = self.factory.post('/login/', {'user': "admin' OR '1'='1"})
        self.assertEqual(scan_request(request), 'SQLI_BOOLEAN')

    def test_cookie(self):
        request = self.factory.get('/')
        request.COOKIES['sid'] = "1 UNION SELECT password FROM users"
        self.assertEqual(scan_request(request), 'SQLI_UNION')

    def test_user_agent(self):
        request = self.factory.get('/', HTTP_USER_AGENT="1' OR '1'='1")
        self.assertEqual(scan_request(request), 'SQLI_BOOLEAN')

    def test_referer(self):
        request = self.factory.get('/', HTTP_REFERER="http://x/?id=1; DROP TABLE t")
        self.assertEqual(scan_request(request), 'SQLI_STACKED')

    def test_clean_request(self):
        request = self.factory.get('/articles/', {'page': '2'}, HTTP_USER_AGENT='Mozilla/5.0')
        self.assertIsNone(scan_request(request))

    def test_json_body_is_not_read(self):
        # Reading a non-form body would consume an upload stream on every request.
        request = self.factory.post('/api/', data='{"q": "1 UNION SELECT x"}', content_type='application/json')
        self.assertIsNone(scan_request(request))
