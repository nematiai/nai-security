# Upgrading

```bash
pip install -U nai-security
python manage.py migrate
```

Each release has its own page in `wiki/upgrading/`. Read every page between your installed version
and the one you are moving to.

- [[4.2.0]]
- [[4.1.0]]
- [[4.0.0]]
- [[3.1.0]]
- [[3.0.0]]
- [[2.4.0]]
- [[2.3.0]]
- [[2.2.0]]
- [[2.1.0]]
- [[2.0.0]]
- [[1.18.0]]
- [[1.17.0]]
- [[1.16.0]]
- [[1.15.0]]
- [[1.14.1]]
- [[1.14.0]]
- [[1.13.0]]
- [[1.12.2]]
- [[1.12.1]]
- [[1.12.0]]
- [[1.11.0]]
- [[1.10.1]]
- [[1.9.1]]

## After every upgrade

1. `pip install -U nai-security[...]`
2. `python manage.py migrate`
3. Restart web workers
4. Smoke-test login + one blocked IP/country path
