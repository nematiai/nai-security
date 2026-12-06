from nai_security.signup import CaptchaResult


class GoodTokenOnly:
    """A CAPTCHA provider that passes the token 'good' and fails every other one, without the network."""

    def verify(self, token, ip):
        return CaptchaResult(token == 'good', () if token == 'good' else ('invalid-input-response',))
