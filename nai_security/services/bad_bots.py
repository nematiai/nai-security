"""User-agent patterns BadBotSync seeds as BlockedUserAgent rows: (pattern, block_type, category, description).
AI rows carry their purpose, so block_ai_training / _search / _assistants decide them as they do synced ones."""

DEFAULT_BAD_BOTS = (
    ('AhrefsBot', 'contains', 'scraper', 'SEO scraper'),
    ('SemrushBot', 'contains', 'scraper', 'SEO scraper'),
    ('MJ12bot', 'contains', 'scraper', 'SEO scraper'),
    ('DotBot', 'contains', 'scraper', 'SEO scraper'),
    ('BLEXBot', 'contains', 'scraper', 'SEO scraper'),
    ('serpstatbot', 'contains', 'scraper', 'SEO scraper'),
    ('SeekportBot', 'contains', 'scraper', 'SEO scraper'),
    ('zgrab', 'contains', 'attack', 'Security scanner'),
    ('masscan', 'contains', 'attack', 'Security scanner'),
    ('Nuclei', 'contains', 'attack', 'Security scanner'),
    ('sqlmap', 'contains', 'attack', 'SQL injection tool'),
    ('nikto', 'contains', 'attack', 'Vulnerability scanner'),
    ('nmap', 'contains', 'attack', 'Network scanner'),
    ('libwww-perl', 'contains', 'bot', 'Generic bot'),
    ('Scrapy', 'contains', 'scraper', 'Web scraper'),
    ('CCBot', 'contains', 'ai_training', 'Common Crawl bot'),
    ('Bytespider', 'contains', 'ai_training', 'ByteDance spider'),
    ('GPTBot', 'contains', 'ai_training', 'OpenAI crawler'),
    ('ClaudeBot', 'contains', 'ai_training', 'Anthropic crawler'),
    ('anthropic-ai', 'contains', 'ai_training', 'Anthropic crawler'),
    ('ChatGPT-User', 'contains', 'ai_assistant', 'OpenAI assistant fetching for a person'),
)
