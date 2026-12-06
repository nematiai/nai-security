"""The library's own allauth wiring, run against the installed allauth."""

from unittest import mock

from allauth.account.models import EmailAddress
from allauth.socialaccount.models import SocialAccount
from django.contrib.auth import get_user_model
from django.test import TestCase

from nai_security.response.accounts import unverified


class UnverifiedTest(TestCase):
    def test_a_verified_address_or_a_social_login_counts_as_verified(self):
        users = get_user_model().objects
        verified, social, pending, bare = (users.create_user(name) for name in ('v', 's', 'p', 'b'))
        EmailAddress.objects.create(user=verified, email='v@example.org', verified=True, primary=True)
        EmailAddress.objects.create(user=pending, email='p@example.org', verified=False, primary=True)
        SocialAccount.objects.create(user=social, provider='google', uid='1')
        self.assertEqual(set(unverified(users.all())), {pending, bare})


class SignupSignalTest(TestCase):
    def test_allauth_user_signed_up_scores_the_account_as_a_signup(self):
        data = {'email': 'new.user@example.org', 'password1': 'a-long-pass-phrase-42'}
        with mock.patch('nai_security.response.hooks.evaluate_account') as evaluate:
            self.client.post('/accounts/signup/', data)
        user = get_user_model().objects.get(email='new.user@example.org')
        signups = [c for c in evaluate.call_args_list if c.kwargs.get('source') == 'signup']
        self.assertEqual(len(signups), 1)
        self.assertEqual((signups[0].args, signups[0].kwargs['ip']), ((user,), '127.0.0.1'))
