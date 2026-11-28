"""Read SIEManal for the evidence matrix and ranking inputs."""
import re
from io import BytesIO
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from .metric_values import metric_id


_PRODUCTS = dict(zip('BCDEFGHIJ', ('p04', 'p10', 'p03', 'p11', 'p13', 'p12', 'p06', 'p02', 'p01')))


def read_workbook(path: Path | BytesIO) -> dict:
    with ZipFile(path) as book:
        strings = [''.join(n.text or '' for n in item.findall('.//{*}t'))
                   for item in ET.fromstring(book.read('xl/sharedStrings.xml'))]
        sheets = {s.get('name'): s for s in ET.fromstring(book.read('xl/workbook.xml')).findall('.//{*}sheet')}
        relations = {r.get('Id'): r.get('Target')
                     for r in ET.fromstring(book.read('xl/_rels/workbook.xml.rels'))}

        def cells(name):
            sheet = sheets[name]
            relation = next(value for key, value in sheet.attrib.items() if key.endswith('}id'))
            target = relations[relation]
            root = ET.fromstring(book.read(target.lstrip('/') if target.startswith('/') else 'xl/' + target))
            result = {}
            for cell in root.findall('.//{*}c'):
                value = cell.findtext('{*}v')
                if value is not None:
                    result[cell.get('r')] = strings[int(value)] if cell.get('t') == 's' else value
                elif cell.get('t') == 'inlineStr':
                    result[cell.get('r')] = ''.join(node.text or '' for node in cell.findall('.//{*}t'))
            return result

        analysis = cells('АнализSIEM')
        expected = ('Alertix', 'Ankey SIEM NG', 'R-Vision SIEM', 'Solar SIEM',
                    'KOMRAD Enterprise SIEM', 'KUMA', 'MaxPatrol SIEM', 'СёрчИнформ SIEM', 'RuSIEM')
        if tuple(analysis.get(f'{col}1') for col in _PRODUCTS) != expected:
            raise ValueError('Изменилась структура листа АнализSIEM')
        matrix = {}
        group = ''
        for row in sorted(int(ref[1:]) for ref in analysis if re.fullmatch(r'A\d+', ref) and ref != 'A1'):
            label = analysis[f'A{row}'].strip()
            if not label:
                continue
            values = {product: {'raw': analysis[f'{col}{row}'], 'locator': f'АнализSIEM!{col}{row}'}
                      for col, product in _PRODUCTS.items() if analysis.get(f'{col}{row}', '').strip()}
            known_id = metric_id(label)
            if known_id or values:
                key = known_id or f'unregistered_{row}'
                if key in matrix:
                    raise ValueError(f'Повтор показателя в листе АнализSIEM: {label}')
                matrix[key] = {'label': label, 'group': group, 'values': values}
            else:
                group = label
        comparison = {
            product: {
                metric: matrix[f'xlsx_{row}']['values'][product]
                for metric, row in {'certificate': 8, 'gossopka': 12, 'largest_deployment': 15,
                                    'deployments_count': 16, 'on_premise': 22, 'saas': 23,
                                    'transfer_compression': 43, 'storage_compression': 44,
                                    'eps_limits': 46, 'hardware_at_10000_eps': 47,
                                    'published_source_count': 82, 'incident_fields_count': 143,
                                    'normalization_rules_count': 188, 'filter_rules_count': 189,
                                    'correlation_rules_count': 190, 'connector_count': 192, 'reports': 195,
                                    'support_response': 239, 'support_resolution': 240,
                                    'deployment_partners_count': 262, 'support_partners_count': 263}.items()
                if product in matrix.get(f'xlsx_{row}', {}).get('values', {})
            }
            for product in _PRODUCTS.values()
        }
        prices = cells('РасчетSIEM')
        expected_prices = ('RuSIEM', 'СёрчИнформ', 'R-Vision', 'Alertix', 'Security Capsule',
                           'MaxPatrol', 'Саврус', 'BI.Zone', 'UserGate', 'Ankey(PT)', 'Solar', 'KUMA', 'KOMRAD')
        if tuple(prices.get(f'A{i}') for i in range(2, 15)) != expected_prices:
            raise ValueError('Изменилась структура листа РасчетSIEM')
        return {
            'comparison': comparison,
            'matrix': matrix,
            'historical_quotes': {
                f'p{i-1:02}': {'raw': prices[f'B{i}'], 'locator': f'РасчетSIEM!B{i}'}
                for i in range(2, 15) if prices.get(f'B{i}')
            },
            'price_anchors': {
                f'p{i-1:02}': {
                    key: {'raw': prices[f'{col}{i}'], 'locator': f'РасчетSIEM!{col}{i}'}
                    for key, col in {'quote': 'B', 'tariff_eps': 'C', 'minimum': 'N'}.items()
                    if prices.get(f'{col}{i}')
                }
                for i in range(2, 15)
            },
        }
