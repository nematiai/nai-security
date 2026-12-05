"""Crawlers that publish their IP ranges, so a User-Agent claiming to be one can be checked."""

# key: (published range list, User-Agent tokens that claim it)
VERIFIED_CRAWLERS = {
    'googlebot': ('https://developers.google.com/static/search/apis/ipranges/googlebot.json', ('googlebot',)),
    'bingbot': ('https://www.bing.com/toolbox/bingbot.json', ('bingbot',)),
    'applebot': ('https://search.developer.apple.com/applebot.json', ('applebot',)),
    'gptbot': ('https://openai.com/gptbot.json', ('gptbot',)),
    'oai-searchbot': ('https://openai.com/searchbot.json', ('oai-searchbot',)),
    'chatgpt-user': ('https://openai.com/chatgpt-user.json', ('chatgpt-user',)),
    'anthropic': ('https://claude.com/crawling/bots.json', ('claudebot', 'claude-user', 'claude-searchbot')),
}


def claimed_crawler(user_agent: str) -> str | None:
    ua = user_agent.lower()
    return next((key for key, (_, tokens) in VERIFIED_CRAWLERS.items() if any(t in ua for t in tokens)), None)
