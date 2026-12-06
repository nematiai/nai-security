from django.test import RequestFactory, TestCase


class ClientIPBaseTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def _make_request(self, **meta):
        request = self.factory.get('/')
        request.META.update(meta)
        return request
