"""Extract named aggregate observations from published vendor product pages."""
import re
import unicodedata

from bs4 import BeautifulSoup


_PAGES = {('p03', 'expertise_metrics'), ('p04', 'overview'), ('p05', 'source_product'),
          ('p07', 'overview'), ('p07', 'product')}
METRICS = {
    'published_correlation_rules_count': (r'правил\s+корреляции', 'count'),
    'published_detection_rules_count': (r'(?:действительно\s+работающих\s+)?правил\s+выявления', 'count'),
    'published_event_sources_count': (
        r'источников(?:\s+(?:событий|данных)|(?=\s*[:·]|\s+\d+\s*K))', 'count'),
    'published_processing_eps': (r'EPS', 'EPS'),
    'published_attack_techniques_count': (r'техник\s+MITRE\s+ATT&CK', 'count'),
}


def metric_facts(vendor_id, source_id, mode, content):
    if (vendor_id, source_id) not in _PAGES or mode != 'generic':
        return []
    soup = BeautifulSoup(content, 'html.parser')
    for node in soup(['script', 'style', 'header', 'footer', 'nav']):
        node.decompose()
    text = ' '.join(unicodedata.normalize('NFC', soup.get_text(' ', strip=True)).split())
    facts = []
    for key, (label, unit) in METRICS.items():
        # EPS values are accepted only with a capacity claim, never sizing examples.
        if unit == 'EPS':
            pattern = (r'(?:поддержка потока событий\s+(?P<qual>более|до)\s+'
                       r'(?P<amount>\d+(?: \d{3})*)\s+EPS|'
                       r'(?P<short>\d+)\s*K\s*\+\s*EPS\s+производительность'
                       r'\s+централизованной обработки событий)')
        else:
            pattern = rf'(?<!\w)(?:(?P<qual>более|свыше|превысила)\s+)?(?P<amount>\d+(?: \d{{3}})*)\s*(?P<plus>\+)?\s+{label}\b'
        for match in re.finditer(pattern, text, re.I):
            fields = match.groupdict()
            amount = int(fields['short']) * 1000 if fields.get('short') else int(fields['amount'].replace(' ', ''))
            qualifier = 'upper' if fields.get('qual') == 'до' else 'lower' if (
                fields.get('plus') or fields.get('qual') or fields.get('short')) else 'exact'
            facts.append({'field': 'published_quantity', 'metric_key': key, 'unit': unit, 'value': amount,
                          'metric_qualifier': qualifier, 'evidence_excerpt': match[0]})
    return facts
