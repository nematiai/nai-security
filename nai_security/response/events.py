"""account_flagged: sent after every automated decision with user, score, reasons, action ('alert', 'lock' or
'expire') and dry_run, e.g. to revoke API tokens. A receiver's error is logged, never raised into the caller."""

from django.dispatch import Signal

account_flagged = Signal()
