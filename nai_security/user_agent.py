def parse_user_agent(user_agent: str) -> dict:
    """Parse user agent string to extract device info."""
    result = {
        'device_type': 'unknown',
        'browser': '',
        'os': '',
    }

    if not user_agent:
        return result

    ua_lower = user_agent.lower()

    if any(x in ua_lower for x in ['mobile', 'android', 'iphone', 'ipad']):
        if 'ipad' in ua_lower or 'tablet' in ua_lower:
            result['device_type'] = 'tablet'
        else:
            result['device_type'] = 'mobile'
    else:
        result['device_type'] = 'desktop'

    # Browser (order matters — specific before generic)
    if 'edg' in ua_lower:
        result['browser'] = 'Edge'
    elif 'opera' in ua_lower or 'opr' in ua_lower:
        result['browser'] = 'Opera'
    elif 'chrome' in ua_lower:
        result['browser'] = 'Chrome'
    elif 'firefox' in ua_lower:
        result['browser'] = 'Firefox'
    elif 'safari' in ua_lower:
        result['browser'] = 'Safari'

    # OS (order matters — specific before generic)
    if 'iphone' in ua_lower or 'ipad' in ua_lower:
        result['os'] = 'iOS'
    elif 'android' in ua_lower:
        result['os'] = 'Android'
    elif 'windows' in ua_lower:
        result['os'] = 'Windows'
    elif 'mac os' in ua_lower or 'macos' in ua_lower:
        result['os'] = 'macOS'
    elif 'linux' in ua_lower:
        result['os'] = 'Linux'

    return result
